use super::*;

pub async fn hot_switch_or_restart_node(
    platform: &impl Platform,
    state: &AppState,
    id: String,
) -> Result<(), String> {
    let _hot_switch_guard = state.core_manager.lock_hot_switch().await;

    for attempt in 0..2 {
        let db_read = state.db.clone();
        let settings = crate::service::run_blocking(move || {
            db_read.get_app_settings().map_err(|e| e.to_string())
        })
        .await?;
        let snapshot = state.core_manager.switch_snapshot();
        let status = &snapshot.status;

        // If core is running, plan/switch/restart BEFORE persisting active_node_id so a failed
        // switch never corrupts DB state; also use on-demand core download for Lite builds (D-14).
        if matches!(status.lifecycle, CoreLifecycleState::Running) {
            let planned = plan_core_request_with_auto_download(
                state,
                None,
                status.requested_port,
                Some(settings.allow_lan),
                Some(settings.auto_port_fallback),
                Some(&id),
            )
            .await?;
            ensure_required_cores_installed(state, &planned).await?;

            let dns_changed =
                state.core_manager.active_effective_remote_dns() != planned.effective_remote_dns;
            let ipv6_changed = state.core_manager.active_effective_ipv6()
                != planned.effective_ipv6.unwrap_or(true);
            let tun_ips_changed =
                state.core_manager.active_tun_excluded_ips() != planned.tun_excluded_ips;
            // On desktop TUN without Windows IPv4 forwarding/hotspot sharing loop risk, domain
            // node changes can hot-switch via Clash API in milliseconds instead of tearing down
            // and rebuilding the Wintun adapter on every node click.
            let tun_ip_restart_required =
                if tun_ips_changed && state.core_manager.is_active_session_tun() {
                    cfg!(target_os = "windows")
                        && (status.tun_routing_warning.is_some()
                            || crate::system::format_windows_ipv4_forwarding_warning().is_some())
                } else {
                    false
                };
            let topology_matches = !state.core_manager.is_config_dirty()
                && !dns_changed
                && !ipv6_changed
                && !tun_ip_restart_required
                && status.active_core == planned.core_type
                && status.upstream_core == planned.upstream_core_type
                && planned.upstream_core_type.is_none()
                && status.actual_clash_api_port.is_some();

            let node_exists = if topology_matches {
                let db_node = state.db.clone();
                let id_for_lookup = id.clone();
                crate::service::run_blocking(move || {
                    db_node
                        .get_node(&id_for_lookup)
                        .map(|n| n.is_some())
                        .map_err(|e| e.to_string())
                })
                .await?
            } else {
                false
            };
            let tags: Vec<_> = if topology_matches && node_exists {
                planned
                    .expected_proxy_tags
                    .iter()
                    .map(String::as_str)
                    .collect()
            } else {
                Vec::new()
            };
            let mode = state
                .core_manager
                .active_routing_mode()
                .unwrap_or(settings.routing_mode);
            let Some(switch) = state
                .core_manager
                .begin_node_switch(&snapshot, mode, &tags)
                .await
            else {
                // Retry once automatically if only a concurrent config_generation edit raced
                // with planning while the same core instance remained Running.
                let latest = state.core_manager.switch_snapshot();
                if attempt == 0
                    && matches!(latest.status.lifecycle, CoreLifecycleState::Running)
                    && latest.status.instance_id == status.instance_id
                    && latest.status.runtime_active_node_id == status.runtime_active_node_id
                {
                    continue;
                }
                return Err("Core session or configuration changed while switching nodes".into());
            };
            if let Some(core) = switch.hot_switched {
                // The selector already changed. Even a failed preference write
                // must leave runtime state and the Android tile on the live node.
                let db_save = state.db.clone();
                let id_for_save = id.clone();
                let saved =
                    crate::service::run_blocking(move || db_save.save_node_selection(&id_for_save))
                        .await;
                state.core_manager.record_hot_switch(core, &id, planned);
                platform.tile(state, &id);
                return saved;
            }

            let new_status = match switch.restart(planned).await {
                Ok(s) => s,
                Err(e) => {
                    platform.rollback(state);
                    return Err(e.to_string());
                }
            };
            // NP-P1-04: Sync OS proxy & Android VPN regardless of DB write outcome, and reload latest settings first.
            sync_sysproxy_after_start(state, &new_status);
            if let Err(err) = platform.sync_vpn(state, &new_status) {
                let _ = switch.stop().await;
                platform.rollback(state);
                return Err(err);
            }
            let db_save = state.db.clone();
            let id_for_save = id.clone();
            crate::service::run_blocking(move || db_save.save_node_selection(&id_for_save)).await?;
            return Ok(());
        }

        let db_save = state.db.clone();
        let id_for_save = id.clone();
        crate::service::run_blocking(move || db_save.save_node_selection(&id_for_save)).await?;
        platform.tile(state, &id);
        return Ok(());
    }

    Err("Core session or configuration changed while switching nodes".into())
}

pub fn resolve_running_clash_api(state: &AppState) -> Option<(u16, Option<String>)> {
    let status = state.core_manager.status();
    if !matches!(status.lifecycle, CoreLifecycleState::Running) {
        return None;
    }
    let port = status.actual_clash_api_port?;
    let secret = state.core_manager.active_clash_api_secret();
    Some((port, secret))
}

pub trait Platform: Sync {
    fn stop_vpn(&self) {}
    fn sync_vpn(&self, _state: &AppState, _status: &CoreStatusInfo) -> Result<(), String> {
        Ok(())
    }
    fn tile(&self, _state: &AppState, _id: &str) {}
    fn rollback(&self, state: &AppState) {
        self.stop_vpn();
        if state.sysproxy_manager.is_active() {
            let _ = state.sysproxy_manager.restore_original();
        }
    }
}
impl Platform for () {}
