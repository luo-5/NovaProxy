//! Active-node reachability checks and failure accounting.

use super::*;

impl HealthMonitor {
    #[allow(clippy::too_many_arguments)]
    async fn probe_single_url_for_node(
        &self,
        node: &ProxyNode,
        probe_url: &str,
        core_status: &CoreStatusInfo,
        settings: &crate::model::AppSettings,
        effective_mode: RoutingMode,
        region: NodeRegion,
        mihomo_name: Option<&str>,
    ) -> Result<i64, String> {
        let runtime_secret = self.core_manager.active_clash_api_secret();
        if core_status.active_core != Some(CoreType::Xray) && core_status.upstream_core.is_none() {
            if let Some(clash_port) = core_status.actual_clash_api_port {
                let relay_tag = format!("relay-{}", node.id);
                let mut candidates: Vec<&str> = Vec::with_capacity(4);
                if let Some(mname) = mihomo_name {
                    candidates.push(mname);
                }
                candidates.push(node.id.as_str());
                candidates.push(node.name.as_str());
                candidates.push(relay_tag.as_str());

                let clash_res = probe_clash_api_delay(
                    clash_port,
                    runtime_secret.as_deref(),
                    &candidates,
                    probe_url,
                    self.probe_timeout,
                )
                .await;
                if clash_res.is_ok() {
                    return clash_res;
                }
                if region == NodeRegion::ChinaMainland && effective_mode == RoutingMode::Rule {
                    return clash_res;
                }
            }
        }
        let mixed_port = core_status
            .local_sysproxy_port
            .or(core_status.actual_mixed_port)
            .unwrap_or(settings.mixed_port);
        probe_url_via_socks_proxy(mixed_port, probe_url, self.probe_timeout).await
    }

    /// Performs a single probe check of the currently running node (with dual-target confirmation).
    pub async fn check_once(&self) -> Result<HealthCheckResult, HealthError> {
        let settings = self.db.get_app_settings()?;
        let core_status = self.core_manager.status();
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

        self.sync_failure_context(&runtime_id, core_status.started_at);

        let Some(node) = self.db.get_node(&runtime_id)? else {
            // NP-B-02: Never silently drop health monitoring when the live runtime node was
            // deleted or pruned by a subscription refresh; count it as a probe failure so
            // auto-failover or health alerts can recover/notify instead of stalling forever.
            let count = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
            let threshold = self.effective_failure_threshold(&settings);
            let err_msg = format!(
                "Active runtime node '{}' was removed from database (failure {}/{})",
                runtime_id, count, threshold
            );
            tracing::warn!(target: "monitor::health", "{}", err_msg);
            let res = HealthCheckResult {
                node_id: runtime_id.clone(),
                node_name: runtime_id,
                latency_ms: None,
                success: false,
                error: Some(err_msg),
            };
            *self.last_result.write() = Some(res.clone());
            return Ok(res);
        };

        if self.is_suppressed() {
            return Ok(HealthCheckResult {
                node_id: node.id,
                node_name: node.name,
                latency_ms: None,
                success: true,
                error: Some("Health probe suppressed during network/resume cooldown".to_string()),
            });
        }

        let probe_res = if matches!(core_status.lifecycle, CoreLifecycleState::Running) {
            let resolved_ips = resolve_node_ips_for_probe(&node).await;
            let region = detect_node_region(&node.server, &resolved_ips);
            let (primary_url, secondary_url) = resolve_health_probe_urls(&node, &resolved_ips);
            // This tag belongs to the live configuration, including duplicate-name
            // disambiguation. A subscription refresh may have changed DB ordering.
            let mihomo_name = self.core_manager.active_mihomo_tag(&node.id);

            let first = self
                .probe_single_url_for_node(
                    &node,
                    primary_url,
                    &core_status,
                    &settings,
                    effective_mode,
                    region,
                    mihomo_name.as_deref(),
                )
                .await;

            if first.is_ok() {
                first
            } else {
                let second = self
                    .probe_single_url_for_node(
                        &node,
                        secondary_url,
                        &core_status,
                        &settings,
                        effective_mode,
                        region,
                        mihomo_name.as_deref(),
                    )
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
        if post_runtime_id.as_deref() != Some(runtime_id.as_str())
            || post_status.started_at != core_status.started_at
        {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            return Ok(HealthCheckResult {
                node_id: node.id,
                node_name: node.name,
                latency_ms: None,
                success: true,
                error: Some("Active node or core instance changed during probe".to_string()),
            });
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

        if self
            .db
            .record_latency(&node.id, latency_ms, "health_probe", err_msg.as_deref())
            .is_err()
        {
            // A failed history write must not change a successful probe into a failover.
            tracing::warn!(target: "monitor::health", "Could not persist health probe latency");
        }

        *self.last_result.write() = Some(res.clone());

        let threshold = self.effective_failure_threshold(&settings);
        if success {
            self.consecutive_failures.store(0, Ordering::SeqCst);
        } else {
            let count = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
            tracing::warn!(
                "Active node '{}' ({}) probe failed (failure {}/{})",
                node.name,
                node.id,
                count,
                threshold
            );
        }

        Ok(res)
    }
}
