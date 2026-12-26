use super::*;

// Never query the database from inside its non-reentrant settings lock.
pub(in crate::service) fn save_selection(
    db: &crate::storage::Database,
    id: &str,
) -> Result<(), String> {
    db.modify_app_settings_atomic(false, false, |settings| {
        settings.active_node_id = Some(id.to_owned());
        Ok((true, ()))
    })
}

pub async fn hot_switch_or_restart_node(
    platform: &impl Platform,
    state: &AppState,
    id: String,
) -> Result<(), String> {
    let _hot_switch_guard = state.core_manager.lock_hot_switch().await;
    let settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let status = state.core_manager.status();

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
        let ipv6_changed =
            state.core_manager.active_effective_ipv6() != planned.effective_ipv6.unwrap_or(true);
        let tun_ips_changed =
            state.core_manager.active_tun_excluded_ips() != planned.tun_excluded_ips;
        let topology_matches = !state.core_manager.is_config_dirty()
            && !dns_changed
            && !ipv6_changed
            && !tun_ips_changed
            && status.active_core == planned.core_type
            && status.upstream_core == planned.upstream_core_type
            && planned.upstream_core_type.is_none()
            && status.actual_clash_api_port.is_some();

        if topology_matches {
            if let (Some(active_core), Some(clash_port), Some(node)) = (
                status.active_core,
                status.actual_clash_api_port,
                state.db.get_node(&id).map_err(|e| e.to_string())?,
            ) {
                let mut candidate_storage = planned.expected_proxy_tags.clone();
                if !candidate_storage.contains(&node.id) {
                    candidate_storage.push(node.id.clone());
                }
                if !candidate_storage.contains(&node.name) {
                    candidate_storage.push(node.name.clone());
                }
                let candidate_refs: Vec<&str> =
                    candidate_storage.iter().map(String::as_str).collect();

                let runtime_secret = state.core_manager.active_clash_api_secret();
                let runtime_mode = state
                    .core_manager
                    .active_routing_mode()
                    .unwrap_or(settings.routing_mode);
                let hot_res = crate::core::try_hot_switch_for_core(
                    active_core,
                    runtime_mode,
                    clash_port,
                    runtime_secret.as_deref(),
                    &candidate_refs,
                )
                .await;

                if hot_res.is_ok() {
                    // NP-P1-04: Reload latest settings before saving active_node_id so concurrent edits aren't clobbered.
                    save_selection(&state.db, &id)?;
                    state
                        .core_manager
                        .record_hot_switch(active_core, &id, planned);
                    platform.tile(state, &id);
                    tracing::info!(
                        "Successfully hot-switched active proxy node to {} ({:?}/{:?})",
                        node.name,
                        active_core,
                        runtime_mode
                    );
                    return Ok(());
                }
                tracing::debug!(
                    "Hot-switch not supported or failed ({:?}), falling back to core restart",
                    hot_res
                );
            }
        }

        let new_status = match state.core_manager.restart(planned).await {
            Ok(s) => s,
            Err(e) => {
                platform.rollback(state);
                return Err(e.to_string());
            }
        };
        // NP-P1-04: Sync OS proxy & Android VPN regardless of DB write outcome, and reload latest settings first.
        sync_sysproxy_after_start(state, &new_status);
        if let Err(err) = platform.sync_vpn(state, &new_status) {
            let _ = state.core_manager.stop().await;
            platform.rollback(state);
            return Err(err);
        }
        save_selection(&state.db, &id)?;
        return Ok(());
    }

    save_selection(&state.db, &id)?;
    platform.tile(state, &id);
    Ok(())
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
