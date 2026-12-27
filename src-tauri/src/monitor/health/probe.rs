//! Active-node reachability checks and failure accounting.

use super::*;

impl HealthMonitor {
    async fn probe_single_url_for_node(
        &self,
        node: &ProxyNode,
        probe_url: &str,
        status: &CoreStatusInfo,
        settings: &crate::model::AppSettings,
    ) -> Result<i64, String> {
        if status.active_core != Some(CoreType::Xray) {
            if let Some(port) = status.actual_clash_api_port {
                let tag = active_probe_tag(&self.core_manager, status, node)
                    .ok_or_else(|| "当前节点已切换，请稍后重试".to_owned())?;
                return probe_clash_api_delay(
                    port,
                    self.core_manager.active_clash_api_secret().as_deref(),
                    &[&tag],
                    probe_url,
                    self.probe_timeout,
                )
                .await;
            }
        }
        // local_sysproxy_port is an HTTP listener, while a standalone Xray core
        // may expose authenticated SOCKS instead. Never cache credentials by port.
        let proxy_url = crate::service::runtime::build_updater_proxy_url(status, Some(settings))
            .ok_or_else(|| "当前内核未提供可用的本地代理端口".to_owned())?;
        let proxy = reqwest::Proxy::all(proxy_url).map_err(|_| "本地代理地址无效")?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "无法初始化健康检查")?;
        let start = std::time::Instant::now();
        let response = client
            .get(probe_url)
            .timeout(self.probe_timeout)
            .send()
            .await
            .map_err(|_| "无法通过当前代理完成健康检查")?;
        if !response.status().is_success() && !response.status().is_redirection() {
            return Err(format!("健康检查返回 HTTP {}", response.status().as_u16()));
        }
        Ok(start.elapsed().as_millis().max(1) as i64)
    }

    /// Performs a single probe check of the currently running node (with dual-target confirmation).
    pub async fn check_once(&self) -> Result<HealthCheckResult, HealthError> {
        let watch = ProbeWatch::new(&self.db, &self.core_manager);
        let settings = self.db.get_app_settings()?;
        let (core_status, listener) = self.core_manager.status_with_listener();
        let live_settings = listener.as_ref().unwrap_or(&settings);
        let effective_mode = self
            .core_manager
            .active_routing_mode()
            .unwrap_or(settings.routing_mode);

        // F-03: In Direct mode, traffic does not go through any proxy node; never probe or failover.
        if effective_mode == RoutingMode::Direct {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            return Ok(HealthCheckResult {
                node_id: settings.active_node_id.unwrap_or_default(),
                node_name: "DIRECT".to_string(),
                latency_ms: Some(0),
                success: true,
                error: None,
            });
        }

        let runtime_id = core_status
            .runtime_active_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .ok_or_else(|| HealthError::General("No active node configured".into()))?;

        self.sync_failure_context(&runtime_id, core_status.instance_id);

        let node = self.db.get_node(&runtime_id)?;
        if self.is_suppressed() {
            return Ok(HealthCheckResult {
                node_id: runtime_id,
                node_name: node.map_or_else(|| "PROXY".into(), |node| node.name),
                latency_ms: None,
                success: true,
                error: Some("Health probe suppressed during network/resume cooldown".to_string()),
            });
        }

        let Some(node) = node else {
            // NP-B-02: Never silently drop health monitoring when the live runtime node was
            // deleted or pruned by a subscription refresh; count it as a probe failure so
            // auto-failover or health alerts can recover/notify instead of stalling forever.
            let count = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
            let threshold = self.effective_failure_threshold(&settings);
            let err_msg = format!(
                "Active runtime node was removed from database (failure {}/{})",
                count, threshold
            );
            tracing::warn!(target: "monitor::health", "{}", err_msg);
            let res = HealthCheckResult {
                node_id: runtime_id.clone(),
                node_name: "PROXY".into(),
                latency_ms: None,
                success: false,
                error: Some(err_msg),
            };
            *self.last_result.write() = Some(res.clone());
            return Ok(res);
        };

        let probe_res = if matches!(core_status.lifecycle, CoreLifecycleState::Running) {
            let resolved_ips = resolve_node_ips_for_probe(&node).await;
            let (primary_url, secondary_url) = resolve_health_probe_urls(&node, &resolved_ips);
            let first = self
                .probe_single_url_for_node(&node, primary_url, &core_status, live_settings)
                .await;
            if first.is_ok() || watch.invalid() {
                first
            } else {
                let second = self
                    .probe_single_url_for_node(&node, secondary_url, &core_status, live_settings)
                    .await;
                match (first, second) {
                    (_, Ok(ms)) => Ok(ms),
                    (Err(e1), Err(e2)) => Err(format!("primary: {e1}; secondary: {e2}")),
                    (Ok(ms), _) => Ok(ms),
                }
            }
        } else {
            tcp_ping(&node.server, node.port, self.probe_timeout).await
        };

        // Re-verify node/run instance did not change while awaiting the probe
        let post_status = self.core_manager.status();
        let post_settings = self.db.get_app_settings()?;
        let post_runtime_id = post_status
            .runtime_active_node_id
            .clone()
            .or(post_settings.active_node_id);
        let discarded = || {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            Ok(HealthCheckResult {
                node_id: node.id.clone(),
                node_name: node.name.clone(),
                latency_ms: None,
                success: true,
                error: Some("健康检查期间节点或内核已更改".to_string()),
            })
        };
        if watch.invalid()
            || post_runtime_id.as_deref() != Some(runtime_id.as_str())
            || post_status.instance_id != core_status.instance_id
        {
            return discarded();
        }

        let (success, latency_ms, err_msg) = match probe_res {
            Ok(ms) => (true, Some(ms), None),
            Err(e) => (false, None, Some(e)),
        };

        let res = HealthCheckResult {
            node_id: node.id.clone(),
            node_name: node.name.clone(),
            latency_ms,
            success,
            error: err_msg.clone(),
        };

        match self.db.record_probe_results(
            std::slice::from_ref(&node),
            &[(
                node.id.clone(),
                latency_ms,
                "health_probe".to_owned(),
                err_msg,
            )],
        ) {
            Ok(indices) if indices.is_empty() => return discarded(),
            Err(_) => {
                tracing::warn!(target: "monitor::health", "Could not persist health probe latency")
            }
            _ => {}
        }

        *self.last_result.write() = Some(res.clone());

        let threshold = self.effective_failure_threshold(&settings);
        if success {
            self.consecutive_failures.store(0, Ordering::SeqCst);
        } else {
            let count = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
            tracing::warn!("Active node probe failed (failure {}/{})", count, threshold);
        }

        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn authenticated_health_probe_uses_the_live_listener_and_never_exposes_its_url() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let request = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (_, headers, _) = crate::http_request::read_with_headers(&mut stream)
                .await
                .unwrap();
            stream
                .write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let _ = stream.shutdown().await;
            headers.to_ascii_lowercase()
        });
        let work = crate::test_support::WorkDir::new();
        let manager = CoreManager::new(&work.0, &work.0);
        let mut status = manager.status();
        status.lifecycle = CoreLifecycleState::Running;
        status.active_core = Some(CoreType::Mihomo);
        status.actual_mixed_port = Some(port);
        let db = Database::open_in_memory().unwrap();
        let mut settings = db.get_app_settings().unwrap();
        settings.allow_lan = true;
        settings.allow_lan_username = "demo".into();
        settings.allow_lan_password = "test-fixture".into();
        let monitor = HealthMonitor::new(db, manager);
        let node = crate::parser::parse_share_link("socks5://127.0.0.1:1080#target").unwrap();
        let error = monitor
            .probe_single_url_for_node(&node, "http://example.invalid", &status, &settings)
            .await
            .unwrap_err();
        assert_eq!(error, "健康检查返回 HTTP 503");
        assert!(request
            .await
            .unwrap()
            .contains("proxy-authorization: basic "));
    }
}
