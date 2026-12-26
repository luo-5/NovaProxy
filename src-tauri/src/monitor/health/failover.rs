//! Pick a compatible fallback and return to the preferred node after recovery.

use super::*;

// A successful hot switch has no restart snapshot. Keep that distinct from
// abandoning a stale probe after a manual switch, stop or restart.
struct AppliedSwitch {
    restarted: Option<CoreStatusInfo>,
}

fn same_runtime(expected: &CoreStatusInfo, current: &CoreStatusInfo) -> bool {
    current.lifecycle == CoreLifecycleState::Running
        && current.started_at == expected.started_at
        && current.pid == expected.pid
        && current.runtime_active_node_id == expected.runtime_active_node_id
        && current.preferred_node_id == expected.preferred_node_id
}

impl HealthMonitor {
    async fn apply_runtime_node_switch(
        &self,
        target: &ProxyNode,
        all_nodes: &[ProxyNode],
        settings: &crate::model::AppSettings,
        preferred_id: &str,
        expected: &CoreStatusInfo,
        failover_reason: Option<&str>,
    ) -> Result<Option<AppliedSwitch>, HealthError> {
        let resolved_ips = resolve_node_ips_for_probe(target).await;
        let _hot_switch_guard = self.core_manager.lock_hot_switch().await;
        let live_status = self.core_manager.status();
        if !same_runtime(expected, &live_status) {
            return Ok(None);
        }
        // Abort if the user manually selected a different node while we were probing.
        let latest_settings = self.db.get_app_settings()?;
        if &latest_settings != settings
            || latest_settings
                .active_node_id
                .as_deref()
                .is_some_and(|latest| !preferred_id.is_empty() && latest != preferred_id)
        {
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

        if topology_matches {
            if let (Some(active_core), Some(clash_port)) =
                (live_status.active_core, live_status.actual_clash_api_port)
            {
                let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                    all_nodes, &routing,
                );
                let mut candidate_storage: Vec<String> = Vec::with_capacity(3);
                if matches!(active_core, CoreType::Mihomo) {
                    if let Some(mname) = mihomo_names.get(&target.id) {
                        candidate_storage.push(mname.clone());
                    }
                }
                candidate_storage.push(target.id.clone());
                candidate_storage.push(target.name.clone());
                let candidate_refs: Vec<&str> =
                    candidate_storage.iter().map(String::as_str).collect();
                let runtime_secret = self.core_manager.active_clash_api_secret();

                let switched = crate::core::try_hot_switch_for_core(
                    active_core,
                    effective_mode,
                    clash_port,
                    runtime_secret.as_deref(),
                    &candidate_refs,
                )
                .await
                .is_ok();
                if !same_runtime(expected, &self.core_manager.status()) {
                    return Ok(None);
                }
                if switched {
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
            }
        }

        let new_status = self
            .core_manager
            .restart(req)
            .await
            .map_err(|e| HealthError::General(e.to_string()))?;
        Ok(Some(AppliedSwitch {
            restarted: Some(new_status),
        }))
    }

    /// Evaluates if failover is required and temporarily switches to a safe, healthy node
    /// WITHOUT mutating the user's persisted `app_settings.active_node_id`.
    pub async fn evaluate_failover(&self) -> Result<Option<FailoverEvent>, HealthError> {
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

        let status = self.core_manager.status();
        let preferred_id = status
            .preferred_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .unwrap_or_default();
        let runtime_id = status
            .runtime_active_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .unwrap_or_default();

        // Default-off auto-failover: emit an alert notification only, never silently switch nodes.
        if !settings.auto_failover_enabled {
            let runtime_name = self
                .db
                .node_display_name(Some(&runtime_id))?
                .unwrap_or_else(|| runtime_id.clone());
            let now_ts = Utc::now().timestamp_millis();
            let last_alert = self.last_alert_at.load(Ordering::SeqCst);
            let alert_cd_ms = self.alert_cooldown.as_millis() as i64;
            if last_alert == 0 || now_ts.saturating_sub(last_alert) >= alert_cd_ms {
                self.last_alert_at.store(now_ts, Ordering::SeqCst);
                let reason = format!(
                    "Node '{}' failed {} consecutive dual-target health checks (auto-failover is off)",
                    runtime_name, failures
                );
                tracing::warn!(target: "monitor::health", "{}", reason);
                if let Some(ref cb) = self.on_health_alert {
                    cb(&HealthAlertEvent {
                        node_id: runtime_id,
                        node_name: runtime_name,
                        failure_count: failures,
                        reason,
                    });
                }
            }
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
        let preferred_node = all_nodes.iter().find(|n| n.id == preferred_id);
        let runtime_name = runtime_node
            .map(|n| n.name.clone())
            .unwrap_or_else(|| runtime_id.clone());
        let preferred_name = preferred_node
            .map(|n| n.name.clone())
            .unwrap_or_else(|| preferred_id.clone());

        if all_nodes.is_empty() {
            return Err(HealthError::NoHealthyNode);
        }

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

        if candidates.is_empty() {
            return Err(HealthError::NoHealthyNode);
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
                } else if !is_udp_only_node(cand) {
                    tcp_ping(
                        &cand.server,
                        cand.port,
                        self.probe_timeout.min(Duration::from_millis(1500)),
                    )
                    .await
                    .is_ok()
                } else {
                    true
                };
                if alive {
                    chosen = Some(cand.clone());
                    break;
                }
            }
        } else {
            chosen = candidates.into_iter().next().map(|(n, _, _)| n);
        }

        let Some(chosen) = chosen else {
            return Err(HealthError::NoHealthyNode);
        };

        let reason = format!(
            "Active node failed {} consecutive dual-target health checks",
            failures
        );
        tracing::info!(
            "Auto-failover triggered: temporarily switching '{}' -> '{}' ({}) while preserving preferred '{}'",
            runtime_name,
            chosen.name,
            chosen.id,
            preferred_name
        );

        let restarted_status = if core_was_running {
            let Some(applied) = self
                .apply_runtime_node_switch(
                    &chosen,
                    &all_nodes,
                    &settings,
                    &preferred_id,
                    &status,
                    Some(&reason),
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
        let new_started_at = self.core_manager.status().started_at;
        self.sync_failure_context(&chosen.id, new_started_at);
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
        if self.is_suppressed() {
            return Ok(None);
        }
        let status = self.core_manager.status();
        if !status.is_failover_active || !matches!(status.lifecycle, CoreLifecycleState::Running) {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let settings = self.db.get_app_settings()?;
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
                    "Preferred node '{}' no longer exists; promoting healthy runtime node '{}'",
                    preferred_id,
                    runtime_id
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

        if !recovered_now {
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
            .unwrap_or_else(|| runtime_id.clone());
        let reason = format!(
            "Preferred node '{}' recovered ({} consecutive checks)",
            pref_node.name, streak
        );
        let Some(applied) = self
            .apply_runtime_node_switch(
                &pref_node,
                &all_nodes,
                &settings,
                &preferred_id,
                &status,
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
        let new_started_at = self.core_manager.status().started_at;
        self.sync_failure_context(&pref_node.id, new_started_at);

        tracing::info!(
            target: "monitor::health",
            "Auto-failback triggered: restored preferred node '{}' ({}) from '{}'",
            pref_node.name,
            pref_node.id,
            runtime_name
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
    fn runtime_snapshot_expires_after_switch_restart_or_stop() {
        let expected = CoreStatusInfo {
            lifecycle: CoreLifecycleState::Running,
            started_at: Some(17),
            pid: Some(77),
            runtime_active_node_id: Some("original".into()),
            ..Default::default()
        };
        assert!(same_runtime(&expected, &expected));
        let mut current = expected.clone();
        current.runtime_active_node_id = Some("manual".into());
        assert!(!same_runtime(&expected, &current));
        current = expected.clone();
        current.pid = Some(78);
        assert!(!same_runtime(&expected, &current));
        current = expected.clone();
        current.lifecycle = CoreLifecycleState::Stopped;
        assert!(!same_runtime(&expected, &current));
    }
}
