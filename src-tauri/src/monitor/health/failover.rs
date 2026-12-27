//! Pick a compatible fallback and return to the preferred node after recovery.

use super::*;
use crate::core::manager::SwitchSnapshot;

// A network change invalidates the entire probe, even if it takes longer
// than the suppression window. Stopping the monitor sends the same signal.
struct SwitchProbe {
    inventory: ProbeWatch,
    session: SwitchSnapshot,
    wake: tokio::sync::watch::Receiver<()>,
}

impl SwitchProbe {
    fn interrupted(&self) -> bool {
        self.wake.has_changed().unwrap_or(true) || self.inventory.invalid()
    }
}

// The running core knows canonical IDs. SQLite may still hold a legacy name
// or a replacement picked by subscription refresh after the old ID vanished.
fn failover_preference<'a>(
    nodes: &'a [ProxyNode],
    settings: &crate::model::AppSettings,
    status: &CoreStatusInfo,
    chosen: &'a ProxyNode,
) -> &'a ProxyNode {
    settings
        .active_node_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .and_then(|id| crate::service::runtime::find_target_node(nodes, settings, Some(id)))
        .or_else(|| {
            let id = status.preferred_node_id.as_deref()?;
            nodes.iter().find(|n| n.id == id)
        })
        .unwrap_or(chosen)
}

// A successful hot switch has no restart snapshot. Keep that distinct from
// abandoning a stale probe after a manual switch, stop or restart.
struct AppliedSwitch {
    restarted: Option<CoreStatusInfo>,
}

impl HealthMonitor {
    fn switch_probe(&self) -> SwitchProbe {
        SwitchProbe {
            inventory: ProbeWatch::new(&self.db, &self.core_manager),
            wake: self.wake.subscribe(),
            session: self.core_manager.switch_snapshot(),
        }
    }

    async fn apply_runtime_node_switch(
        &self,
        target: &ProxyNode,
        all_nodes: &[ProxyNode],
        settings: &crate::model::AppSettings,
        preferred_id: &str,
        probe: &SwitchProbe,
        failover_reason: Option<&str>,
    ) -> Result<Option<AppliedSwitch>, HealthError> {
        let mut wake = probe.wake.clone();
        let mut inventory = probe.inventory.clone();
        let (resolved_ips, _hot_switch_guard) = tokio::select! {
            biased;
            _ = wake.changed() => return Ok(None),
            _ = inventory.changed() => return Ok(None),
            ready = async {
                let ips = resolve_node_ips_for_probe(target).await;
                (ips, self.core_manager.lock_hot_switch().await)
            } => ready,
        };
        let live_status = &probe.session.status;
        // Compare SQLite with the original SQLite snapshot. The manager
        // separately validates the live session under the lifecycle lock.
        let latest_settings = self.db.get_app_settings()?;
        if probe.interrupted() || &latest_settings != settings {
            tracing::debug!(target: "monitor::health", "Skipping switch after a preference change");
            return Ok(None);
        }

        let effective_mode = self
            .core_manager
            .active_routing_mode()
            .unwrap_or(settings.routing_mode);
        let groups = self.db.list_groups()?;
        let dns = self.db.get_dns_settings()?;
        let mut routing = self.db.get_routing_settings()?;
        routing.mode = settings.routing_mode;
        let is_failover = failover_reason.is_some();

        let mut req = self
            .core_manager
            .plan_start_request_with_resolved_ips(
                None,
                live_status.requested_port,
                Some(settings.allow_lan),
                Some(settings.auto_port_fallback),
                all_nodes,
                &groups,
                settings,
                &dns,
                &routing,
                Some(&target.id),
                &resolved_ips,
            )
            .map_err(|e| HealthError::General(e.to_string()))?;

        if is_failover && req.core_type == Some(CoreType::Mihomo) {
            let tag = crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                all_nodes, &routing,
            )
            .remove(preferred_id);
            *self.preferred_mihomo_tag.write() = tag.map(|name| (preferred_id.to_owned(), name));
        }
        req.preferred_node_id = Some(preferred_id.to_string());
        req.runtime_active_node_id = Some(target.id.clone());
        req.is_failover_active = is_failover;
        req.failover_reason = failover_reason.map(ToString::to_string);

        let dns_changed =
            self.core_manager.active_effective_remote_dns() != req.effective_remote_dns;
        let ipv6_changed =
            self.core_manager.active_effective_ipv6() != req.effective_ipv6.unwrap_or(true);
        let tun_ips_changed = self.core_manager.active_tun_excluded_ips() != req.tun_excluded_ips;

        let topology_matches = !self.core_manager.is_config_dirty()
            && !dns_changed
            && !ipv6_changed
            && !tun_ips_changed
            && live_status.active_core == req.core_type
            && live_status.upstream_core == req.upstream_core_type
            && req.upstream_core_type.is_none()
            && live_status.actual_clash_api_port.is_some();

        let tags: Vec<_> = if topology_matches {
            req.expected_proxy_tags.iter().map(String::as_str).collect()
        } else {
            Vec::new()
        };
        if probe.interrupted() {
            return Ok(None);
        }
        let Some(switch) = self
            .core_manager
            .begin_node_switch(&probe.session, effective_mode, &tags)
            .await
        else {
            return Ok(None);
        };
        if let Some(active_core) = switch.hot_switched {
            if let Some(reason) = failover_reason {
                self.core_manager.record_failover_hot_switch(
                    active_core,
                    preferred_id,
                    &target.id,
                    reason,
                    req,
                );
            } else {
                self.core_manager
                    .record_hot_switch(active_core, &target.id, req);
            }
            return Ok(Some(AppliedSwitch { restarted: None }));
        }

        // The selector may have failed while a stop or a network change
        // arrived. Once a restart begins it must run to completion.
        if probe.interrupted() {
            return Ok(None);
        }
        let new_status = switch
            .restart(req)
            .await
            .map_err(|e| HealthError::General(e.to_string()))?;
        Ok(Some(AppliedSwitch {
            restarted: Some(new_status),
        }))
    }

    async fn probe_without_controller(
        &self,
        candidate: &ProxyNode,
        inventory: &[ProxyNode],
        settings: &crate::model::AppSettings,
        url: &str,
        probe: &SwitchProbe,
    ) -> bool {
        use crate::monitor::latency::{test_single_node_latency_with_context, LatencyTestMode};
        let mut wake = probe.wake.clone();
        let mut changes = probe.inventory.clone();
        let needs_tunnel = is_udp_only_node(candidate)
            || candidate.dialer_proxy.as_deref().is_some_and(|hop| {
                !hop.trim().is_empty() && !hop.trim().eq_ignore_ascii_case("direct")
            });
        let (mode, timeout, dns) = if needs_tunnel {
            let Ok(dns) = self.db.get_dns_settings() else {
                return false;
            };
            (LatencyTestMode::Url, Duration::from_secs(5), Some(dns))
        } else {
            (LatencyTestMode::Tcp, Duration::from_millis(1500), None)
        };
        tokio::select! {
            biased;
            _ = wake.changed() => false,
            _ = changes.changed() => false,
            result = test_single_node_latency_with_context(
                &self.core_manager, candidate, inventory, settings, dns.as_ref(),
                mode, url, self.probe_timeout.min(timeout), None,
            ) => result.is_ok(),
        }
    }

    fn alert_without_switch(
        &self,
        runtime_id: &str,
        runtime_name: &str,
        failures: u32,
        reason: String,
    ) {
        self.consecutive_failures.store(0, Ordering::SeqCst);
        let now_ts = Utc::now().timestamp_millis();
        let last_alert = self.last_alert_at.load(Ordering::SeqCst);
        if last_alert != 0
            && now_ts.saturating_sub(last_alert) < self.alert_cooldown.as_millis() as i64
        {
            return;
        }
        if self
            .last_alert_at
            .compare_exchange(last_alert, now_ts, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        tracing::warn!(target: "monitor::health", "{}", reason);
        if let Some(ref cb) = self.on_health_alert {
            cb(&HealthAlertEvent {
                node_id: runtime_id.to_owned(),
                node_name: runtime_name.to_owned(),
                failure_count: failures,
                reason,
            });
        }
    }

    /// Evaluates if failover is required and temporarily switches to a safe, healthy node
    /// WITHOUT mutating the user's persisted `app_settings.active_node_id`.
    pub async fn evaluate_failover(&self) -> Result<Option<FailoverEvent>, HealthError> {
        let probe = self.switch_probe();
        if self.is_suppressed() {
            return Ok(None);
        }

        let settings = self.db.get_app_settings()?;
        let threshold = self.effective_failure_threshold(&settings);
        let failures = self.consecutive_failures.load(Ordering::SeqCst);
        if failures < threshold {
            return Ok(None);
        }

        let effective_mode = self
            .core_manager
            .active_routing_mode()
            .unwrap_or(settings.routing_mode);
        if effective_mode == RoutingMode::Direct {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let status = &probe.session.status;
        let runtime_id = status
            .runtime_active_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .unwrap_or_default();

        // The last probe may already have returned when a manual switch or
        // restart changes the session. Do not charge its failures to this one.
        let stale = {
            let context = self.failure_context.read();
            !context.0.is_empty() && (context.0 != runtime_id || context.1 != status.instance_id)
        };
        if stale || probe.interrupted() {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        // Default-off auto-failover: emit an alert notification only, never silently switch nodes.
        // Reset the streak once the threshold is reached so passive monitoring returns to zero timers.
        if !settings.auto_failover_enabled {
            let runtime_name = match status.runtime_active_node_id.as_deref() {
                Some(id) => self.db.runtime_node_name(id)?,
                None => self.db.node_display_name(Some(&runtime_id))?,
            }
            .unwrap_or_else(|| "PROXY".into());
            self.alert_without_switch(
                &runtime_id,
                &runtime_name,
                failures,
                format!("当前节点连续 {failures} 次健康检查失败，自动故障转移未开启"),
            );
            return Ok(None);
        }

        let cooldown_ms = self.failover_cooldown.as_millis() as i64;
        if cooldown_ms > 0 {
            let last_ts = self.last_failover_at.load(Ordering::SeqCst);
            let now_ts = Utc::now().timestamp_millis();
            if last_ts > 0 && now_ts.saturating_sub(last_ts) < cooldown_ms {
                tracing::debug!("Skipping failover evaluation: cooldown still active");
                return Ok(None);
            }
        }

        let all_nodes = self.db.list_nodes()?;
        let runtime_node = all_nodes.iter().find(|n| n.id == runtime_id);
        let runtime_name = runtime_node
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "PROXY".into());

        let current_ips = match runtime_node {
            Some(n) => resolve_node_ips_for_probe(n).await,
            None => Vec::new(),
        };
        let current_region = runtime_node
            .map(|n| detect_node_region(&n.server, &current_ips))
            .unwrap_or(NodeRegion::Unknown);
        let current_sub_id = runtime_node.and_then(|n| n.subscription_id.as_deref());

        let available_cores = self.core_manager.available_cores();
        let mut candidates: Vec<(ProxyNode, NodeRegion, bool)> = Vec::new();
        for n in &all_nodes {
            if n.id == runtime_id {
                continue;
            }
            if self
                .core_manager
                .capabilities()
                .select_core_for_node(
                    n,
                    n.preferred_core.or(settings.preferred_core),
                    &available_cores,
                )
                .is_err()
            {
                continue;
            }
            let cand_region = detect_node_region(&n.server, &[]);
            if !is_failover_region_compatible(current_region, cand_region) {
                continue;
            }
            if current_region != NodeRegion::ChinaMainland && is_domestic_or_lan_node(n, &[]) {
                continue;
            }
            let same_sub = current_sub_id
                .zip(n.subscription_id.as_deref())
                .is_some_and(|(a, b)| a == b);
            candidates.push((n.clone(), cand_region, same_sub));
        }

        // Rank: same subscription -> exact same region -> lowest positive latency
        candidates.sort_by(|(a, a_reg, a_sub), (b, b_reg, b_sub)| {
            b_sub
                .cmp(a_sub)
                .then_with(|| (*b_reg == current_region).cmp(&(*a_reg == current_region)))
                .then_with(
                    || match (a.latency.filter(|&v| v > 0), b.latency.filter(|&v| v > 0)) {
                        (Some(la), Some(lb)) => la.cmp(&lb),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    },
                )
                .then_with(|| a.sort_order.cmp(&b.sort_order))
        });

        let core_was_running = matches!(status.lifecycle, CoreLifecycleState::Running);
        let mut chosen: Option<ProxyNode> = None;
        if core_was_running {
            let runtime_secret = self.core_manager.active_clash_api_secret();
            let mihomo_names = if status.active_core == Some(CoreType::Mihomo) {
                crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                    &all_nodes,
                    &self.db.get_routing_settings()?,
                )
            } else {
                Default::default()
            };
            for (cand, _, _) in candidates.iter().take(5) {
                if probe.interrupted() {
                    return Ok(None);
                }
                let cand_ips = resolve_node_ips_for_probe(cand).await;
                let cand_region = detect_node_region(&cand.server, &cand_ips);
                if !is_failover_region_compatible(current_region, cand_region) {
                    continue;
                }
                let probe_url = resolve_health_probe_url(cand, &cand_ips);
                let alive = if let Some(clash_port) = status.actual_clash_api_port {
                    let mut cands_ref: Vec<&str> = Vec::with_capacity(3);
                    if status.active_core == Some(CoreType::Mihomo) {
                        if let Some(mn) = mihomo_names.get(&cand.id) {
                            cands_ref.push(mn.as_str());
                        }
                    }
                    cands_ref.push(cand.id.as_str());
                    cands_ref.push(cand.name.as_str());
                    probe_clash_api_delay(
                        clash_port,
                        runtime_secret.as_deref(),
                        &cands_ref,
                        probe_url,
                        self.probe_timeout.min(Duration::from_millis(5000)),
                    )
                    .await
                    .is_ok()
                } else {
                    self.probe_without_controller(cand, &all_nodes, &settings, probe_url, &probe)
                        .await
                };
                if alive {
                    chosen = Some(cand.clone());
                    break;
                }
            }
        } else {
            chosen = candidates.into_iter().next().map(|(n, _, _)| n);
        }

        if probe.interrupted() {
            return Ok(None);
        }
        let Some(chosen) = chosen else {
            self.alert_without_switch(
                &runtime_id,
                &runtime_name,
                failures,
                format!("当前节点连续 {failures} 次健康检查失败，暂无健康且兼容的备用节点"),
            );
            return Err(HealthError::NoHealthyNode);
        };
        let preferred = failover_preference(&all_nodes, &settings, status, &chosen);
        let preferred_id = preferred.id.clone();
        let preferred_name = preferred.name.clone();

        let reason = format!("当前节点连续 {failures} 次健康检查失败");
        tracing::info!("Auto-failover triggered after {failures} failures");

        let restarted_status = if core_was_running {
            let Some(applied) = self
                .apply_runtime_node_switch(
                    &chosen,
                    &all_nodes,
                    &settings,
                    &preferred_id,
                    &probe,
                    (chosen.id != preferred_id).then_some(reason.as_str()),
                )
                .await?
            else {
                self.consecutive_failures.store(0, Ordering::SeqCst);
                return Ok(None);
            };
            applied.restarted
        } else {
            None
        };

        // CRITICAL: Never overwrite `app_settings.active_node_id` during failover!
        self.core_manager.telemetry().record_failover();
        self.consecutive_failures.store(0, Ordering::SeqCst);
        self.preferred_recovery_streak.store(0, Ordering::SeqCst);
        let new_instance = self.core_manager.status().instance_id;
        self.sync_failure_context(&chosen.id, new_instance);
        self.last_failover_at
            .store(Utc::now().timestamp_millis(), Ordering::SeqCst);

        let event = FailoverEvent {
            previous_node_id: runtime_id,
            previous_node_name: runtime_name,
            new_node_id: chosen.id,
            new_node_name: chosen.name,
            preferred_node_id: preferred_id,
            preferred_node_name: preferred_name,
            is_failback: false,
            failure_count: failures,
            reason,
        };

        if let Some(ref cb) = self.on_failover {
            cb(&event, restarted_status.as_ref());
        }

        Ok(Some(event))
    }

    /// Periodically probes the user's original preferred node during temporary failover and
    /// switches back automatically after 3 consecutive healthy checks.
    pub async fn evaluate_failback(&self) -> Result<Option<FailoverEvent>, HealthError> {
        let probe = self.switch_probe();
        if self.is_suppressed() {
            return Ok(None);
        }
        let status = &probe.session.status;
        if !status.is_failover_active || !matches!(status.lifecycle, CoreLifecycleState::Running) {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let settings = self.db.get_app_settings()?;
        if !settings.auto_failover_enabled {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        }
        let preferred_id = status
            .preferred_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .unwrap_or_default();
        let runtime_id = status.runtime_active_node_id.clone().unwrap_or_default();
        if preferred_id.is_empty() || preferred_id == runtime_id {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let Some(pref_node) = self.db.get_node(&preferred_id)? else {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            if !runtime_id.is_empty() && self.db.get_node(&runtime_id)?.is_some() {
                tracing::info!(
                    target: "monitor::health",
                    "Preferred node no longer exists, promoting the healthy runtime node"
                );
                self.core_manager
                    .clear_deleted_preferred_failover(&runtime_id);
            }
            return Ok(None);
        };
        let pref_ips = resolve_node_ips_for_probe(&pref_node).await;
        let probe_url = resolve_health_probe_url(&pref_node, &pref_ips);
        let runtime_secret = self.core_manager.active_clash_api_secret();
        let recovered_now = if let Some(clash_port) = status.actual_clash_api_port {
            let mut cands_ref: Vec<&str> = Vec::with_capacity(3);
            let preferred_tag = self.preferred_mihomo_tag.read().clone();
            if status.active_core == Some(CoreType::Mihomo) {
                if let Some((_, tag)) = preferred_tag.as_ref().filter(|(id, _)| id == &preferred_id)
                {
                    cands_ref.push(tag.as_str());
                }
            }
            cands_ref.push(pref_node.id.as_str());
            cands_ref.push(pref_node.name.as_str());
            match probe_clash_api_delay(
                clash_port,
                runtime_secret.as_deref(),
                &cands_ref,
                probe_url,
                self.probe_timeout.min(Duration::from_millis(5000)),
            )
            .await
            {
                Ok(_) => true,
                // NP-P1-06: Inactive Tor/Tailscale nodes are omitted from sing-box outbounds and return 404
                // on Clash API; fall back to TCP reachability probe instead of deadlocking failback forever.
                Err(err) if err.contains("404") && !is_udp_only_node(&pref_node) => tcp_ping(
                    &pref_node.server,
                    pref_node.port,
                    self.probe_timeout.min(Duration::from_millis(1500)),
                )
                .await
                .is_ok(),
                Err(_) => false,
            }
        } else if !is_udp_only_node(&pref_node) {
            tcp_ping(
                &pref_node.server,
                pref_node.port,
                self.probe_timeout.min(Duration::from_millis(1500)),
            )
            .await
            .is_ok()
        } else {
            false
        };

        if probe.interrupted() || !recovered_now {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let streak = self
            .preferred_recovery_streak
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        if streak < 3 {
            return Ok(None);
        }

        // Only the actual switch needs a complete configuration snapshot.
        let all_nodes = self.db.list_nodes()?;
        let runtime_name = all_nodes
            .iter()
            .find(|n| n.id == runtime_id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "PROXY".into());
        let reason = format!("Preferred node recovered ({} consecutive checks)", streak);
        let Some(applied) = self
            .apply_runtime_node_switch(
                &pref_node,
                &all_nodes,
                &settings,
                &preferred_id,
                &probe,
                None,
            )
            .await?
        else {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        };
        let restarted_status = applied.restarted;

        self.preferred_recovery_streak.store(0, Ordering::SeqCst);
        self.consecutive_failures.store(0, Ordering::SeqCst);
        let new_instance = self.core_manager.status().instance_id;
        self.sync_failure_context(&pref_node.id, new_instance);

        tracing::info!(
            target: "monitor::health",
            "Auto-failback restored the preferred node"
        );

        let event = FailoverEvent {
            previous_node_id: runtime_id,
            previous_node_name: runtime_name,
            new_node_id: pref_node.id.clone(),
            new_node_name: pref_node.name.clone(),
            preferred_node_id: pref_node.id,
            preferred_node_name: pref_node.name,
            is_failback: true,
            failure_count: 0,
            reason,
        };
        if let Some(ref cb) = self.on_failover {
            cb(&event, restarted_status.as_ref());
        }
        Ok(Some(event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failover_resolves_legacy_names_and_replaced_preferences() {
        let first = crate::parser::parse_share_link("socks5://127.0.0.1:1080#first").unwrap();
        let second = crate::parser::parse_share_link("socks5://127.0.0.1:1081#second").unwrap();
        let fallback = crate::parser::parse_share_link("socks5://127.0.0.1:1082#third").unwrap();
        let status = CoreStatusInfo {
            preferred_node_id: Some(first.id.clone()),
            ..Default::default()
        };
        let mut settings = crate::model::AppSettings {
            active_node_id: Some(" first ".into()),
            ..Default::default()
        };
        let nodes = [first, second, fallback];
        let chosen = &nodes[1];
        assert_eq!(
            failover_preference(&nodes, &settings, &CoreStatusInfo::default(), chosen).id,
            nodes[0].id
        );

        // Refresh replaced the old preference. Selecting the replacement
        // should not leave an active failover pointing at the deleted ID.
        settings.active_node_id = Some(chosen.id.clone());
        let remaining = &nodes[1..];
        assert_eq!(
            failover_preference(remaining, &settings, &status, &nodes[2]).id,
            chosen.id
        );
        assert_eq!(
            failover_preference(remaining, &settings, &status, chosen).id,
            chosen.id
        );
        settings.active_node_id = None;
        assert_eq!(
            failover_preference(remaining, &settings, &status, chosen).id,
            chosen.id
        );
    }

    #[tokio::test]
    async fn a_listening_tcp_port_does_not_prove_an_unverified_udp_or_relay_candidate_is_healthy() {
        let work = crate::test_support::WorkDir::new();
        let manager = CoreManager::new(&work.0, &work.0);
        let db = Database::open_in_memory().unwrap();
        let settings = db.get_app_settings().unwrap();
        let monitor = HealthMonitor::new(db, manager);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/ping");
        let probe = monitor.switch_probe();
        let mut candidate =
            crate::parser::parse_share_link(&format!("socks5://{addr}#test")).unwrap();
        assert!(
            monitor
                .probe_without_controller(&candidate, &[], &settings, &url, &probe)
                .await
        );
        candidate.dialer_proxy = Some("missing".into());
        assert!(
            !monitor
                .probe_without_controller(&candidate, &[], &settings, &url, &probe)
                .await
        );
        let udp = crate::parser::parse_share_link(&format!(
            "vless://11111111-2222-4333-8444-555555555555@{addr}?type=quic#test"
        ))
        .unwrap();
        assert!(
            !monitor
                .probe_without_controller(&udp, &[], &settings, &url, &probe)
                .await
        );
    }

    #[tokio::test]
    async fn updates_manual_switch_network_change_or_stop_discard_a_queued_switch() {
        let work = crate::test_support::WorkDir::new();
        let manager = CoreManager::new(&work.0, &work.0);
        let db = Database::open_in_memory().unwrap();
        let settings = db.get_app_settings().unwrap();
        let monitor = HealthMonitor::new(db, manager.clone());
        let node = crate::parser::parse_share_link("socks5://127.0.0.1:1080#target").unwrap();
        let _busy = manager.lock_hot_switch().await;
        for event in ["edit", "refresh", "switch", "network", "stop"] {
            let probe = monitor.switch_probe();
            let pending = monitor.apply_runtime_node_switch(
                &node,
                std::slice::from_ref(&node),
                &settings,
                &node.id,
                &probe,
                None,
            );
            tokio::pin!(pending);
            tokio::select! {
                biased;
                _ = &mut pending => panic!("switch did not wait for the lock"),
                _ = tokio::task::yield_now() => {}
            }
            match event {
                "edit" => monitor.db.upsert_node(&node).unwrap(),
                "refresh" => super::super::tests::insert_test_sub(&monitor.db, "test"),
                "switch" => {
                    manager.record_hot_switch(CoreType::Mihomo, "target", Default::default())
                }
                "stop" => monitor.stop(),
                _ => {
                    monitor.notify_network_or_resume_event("test");
                    monitor
                        .suppress_failover_until_ms
                        .store(0, Ordering::SeqCst);
                }
            }
            assert!(probe.interrupted());
            tokio::select! {
                biased;
                result = pending => assert!(result.unwrap().is_none()),
                _ = tokio::task::yield_now() => panic!("stale switch kept waiting"),
            }
        }
    }
}
