use super::runtime::resolve_target_node_ips;
use super::{run_blocking, AppState};
use crate::core::CoreLifecycleState;
use crate::model::{AppSettings, CoreType, DnsSettings, ProxyNode};
use crate::monitor::sanitize_config_text;
use std::path::PathBuf;
pub(crate) fn treat_unresolvable_stored_node_as_unset(
    settings: &mut AppSettings,
    nodes: &[ProxyNode],
) {
    let Some(stored) = settings
        .active_node_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    else {
        return;
    };
    let valid = nodes
        .iter()
        .any(|n| n.id == stored || n.name.trim() == stored);
    if !valid {
        settings.active_node_id = None;
    }
}

fn read_running_runtime_config(state: &AppState) -> Option<String> {
    let status = state.core_manager.status();
    if !matches!(status.lifecycle, CoreLifecycleState::Running) {
        return None;
    }
    let path = status.config_path.as_deref()?;
    let path_buf = PathBuf::from(path);
    let work_dir = state.core_manager.work_dir();
    if !path_buf.starts_with(work_dir) {
        return None;
    }
    std::fs::read_to_string(&path_buf).ok()
}

pub async fn generate_effective_runtime_config_preview(
    state: &AppState,
    explicit: Option<CoreType>,
) -> Result<String, String> {
    // Prefer the file the running core actually loaded: it already includes ruleset
    // rewrites, port fallback, and the Clash API secret issued at start.
    if let Some(raw) = read_running_runtime_config(state).filter(|_| explicit.is_none()) {
        return Ok(sanitize_config_text(&raw));
    }

    let mut app_settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let status = state.core_manager.status();
    if matches!(
        status.lifecycle,
        CoreLifecycleState::Running | CoreLifecycleState::Starting
    ) {
        if let Some(secret) = state.core_manager.active_clash_api_secret() {
            app_settings.clash_api_secret = Some(secret);
        }
    }
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
    treat_unresolvable_stored_node_as_unset(&mut app_settings, &nodes);
    let groups = state.db.list_groups().map_err(|e| e.to_string())?;
    let dns = state.db.get_dns_settings().map_err(|e| e.to_string())?;
    let mut routing = state.db.get_routing_settings().map_err(|e| e.to_string())?;
    routing.mode = app_settings.routing_mode;
    let resolved_ips = resolve_target_node_ips(&nodes, &app_settings, &dns, None).await;

    let planned = state
        .core_manager
        .plan_start_request_with_resolved_ips(
            explicit,
            None,
            None,
            None,
            &nodes,
            &groups,
            &app_settings,
            &dns,
            &routing,
            None,
            &resolved_ips,
        )
        .map_err(|e| e.to_string())?;
    let raw = planned.config_json.unwrap_or_default();
    let core = planned.core_type.unwrap_or(CoreType::SingBox);
    let work_dir = state.core_manager.work_dir().to_path_buf();
    let status = state.core_manager.status();
    let runtime_ext = if core == CoreType::Mihomo {
        "yaml"
    } else {
        "json"
    };
    let runtime_path = work_dir.join(format!("runtime_{}.{}", core.as_str(), runtime_ext));
    let preview = if matches!(
        status.lifecycle,
        CoreLifecycleState::Running | CoreLifecycleState::Starting
    ) && explicit.is_none()
        && runtime_path.is_file()
    {
        std::fs::read_to_string(&runtime_path).unwrap_or(raw)
    } else {
        // Preview must not download rulesets or write cache entries.
        let cache_dir = work_dir.join("rulesets");
        crate::core::rulesets::rewrite_core_rulesets_from_cache(core, &raw, &cache_dir, &work_dir)
            .await
            .unwrap_or(raw)
    };
    // Same structured (JSON / YAML) redaction as the diagnostic bundle export.
    Ok(sanitize_config_text(&preview))
}
pub async fn switch_scene_group_target_impl(
    state: &AppState,
    scene_id: String,
    target_mode: crate::model::SceneTargetMode,
    target_node_id: Option<String>,
    target_group_id: Option<String>,
) -> Result<crate::model::SceneSwitchResult, String> {
    let db = state.db.clone();
    let core_manager = state.core_manager.clone();
    // Preserve commit order through selector acknowledgement. This also
    // serializes scene changes against node switches and automatic failover.
    let _switch = core_manager.lock_hot_switch().await;
    let snapshot = core_manager.switch_snapshot();
    let planned = &snapshot.status;
    let planned_core = planned.active_core;
    let relay = planned
        .runtime_active_node_id
        .clone()
        .zip(planned.upstream_core);
    let clean_scene_id = scene_id.trim().to_string();
    let target_group_id = target_group_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_owned);
    let clean_node_id = target_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (prev_mode, scene_routing_enabled, scene_enabled, target_label, clash_target_candidates) =
        run_blocking(move || {
            let mut routing = db.get_routing_settings().map_err(|e| e.to_string())?;
            let before = routing.clone();
            let nodes = db.list_nodes().map_err(|e| e.to_string())?;
            if routing.scene_groups.is_empty() {
                routing.scene_groups = crate::model::default_scene_groups();
            }
            let scene_routing_enabled = routing.scene_routing_enabled;
            let Some(scene) = routing
                .scene_groups
                .iter_mut()
                .find(|g| g.id == clean_scene_id)
            else {
                return Err("Scene group not found".to_string());
            };
            let prev = scene.target_mode;
            let scene_enabled = scene.enabled;
            if target_group_id.is_some()
                && (target_mode != crate::model::SceneTargetMode::Auto || clean_node_id.is_some())
            {
                return Err("Group selection requires Auto mode".into());
            }
            scene.target_group_id = target_group_id.clone();
            scene.target_mode = target_mode;
            scene.target_node_id = if target_mode == crate::model::SceneTargetMode::Node {
                clean_node_id.clone()
            } else {
                None
            };
            routing.scene_groups =
                crate::model::routing::normalize_scene_groups(&routing.scene_groups);
            let label = match target_mode {
                crate::model::SceneTargetMode::Auto if target_group_id.is_some() => {
                    let id = target_group_id.as_deref().unwrap_or_default();
                    let g = db
                        .get_group(id)
                        .map_err(|_| "Could not load group")?
                        .filter(|g| g.is_user_defined)
                        .ok_or("Unknown policy group")?;
                    if super::groups::resolve_group_member_node_ids(&g, &nodes).is_empty() {
                        return Err("Empty policy group".into());
                    }
                    g.name
                }
                crate::model::SceneTargetMode::Auto => "AUTO".to_owned(),
                crate::model::SceneTargetMode::Direct => "DIRECT".to_owned(),
                crate::model::SceneTargetMode::Block => "REJECT".to_owned(),
                crate::model::SceneTargetMode::Node => {
                    let node = clean_node_id
                        .as_deref()
                        .and_then(|nid| nodes.iter().find(|n| n.id == nid))
                        .ok_or_else(|| "Selected target node not found".to_string())?;
                    node.name.clone()
                }
            };
            let candidates = planned_core
                .and_then(|core| {
                    crate::core::CoreManager::build_scene_reconcile_targets(
                        core,
                        &routing,
                        &nodes,
                        relay.as_ref().map(|(id, kind)| (id.as_str(), *kind)),
                    )
                    .into_iter()
                    .find(|target| target.group_tag == clean_scene_id)
                })
                .map(|target| target.expected_candidates)
                .unwrap_or_default();
            db.save_scene_changes(before, routing)
                .map_err(|e| e.to_string())?;
            Ok((
                prev,
                scene_routing_enabled,
                scene_enabled,
                label,
                candidates,
            ))
        })
        .await?;

    let status = core_manager.status();
    let is_running = matches!(status.lifecycle, CoreLifecycleState::Running);
    let active_in_rule_mode =
        core_manager.active_routing_mode() == Some(crate::model::RoutingMode::Rule);
    let involves_singbox_block = status.active_core == Some(CoreType::SingBox)
        && (prev_mode == crate::model::SceneTargetMode::Block
            || target_mode == crate::model::SceneTargetMode::Block);
    let clean_scene_id_for_api = scene_id.trim();

    if is_running
        && status.supports_clash_api
        && status.active_core == planned_core
        && core_manager.switch_is_current(&snapshot, false)
        && status.upstream_core == planned.upstream_core
        && status.runtime_active_node_id == planned.runtime_active_node_id
        && !core_manager.is_config_dirty()
        && scene_routing_enabled
        && scene_enabled
        && active_in_rule_mode
        && !involves_singbox_block
    {
        if let Some(port) = status.actual_clash_api_port {
            let secret = core_manager.active_clash_api_secret();
            for candidate in &clash_target_candidates {
                if crate::core::hot_reload::try_hot_switch_proxy(
                    port,
                    secret.as_deref(),
                    clean_scene_id_for_api,
                    candidate,
                )
                .await
                .is_ok()
                    && core_manager.switch_is_current(&snapshot, false)
                {
                    return Ok(crate::model::SceneSwitchResult {
                        hot_switched: true,
                        requires_restart: false,
                        target_label,
                    });
                }
            }
        }
    }

    let affects_runtime = scene_routing_enabled && scene_enabled && active_in_rule_mode;
    if affects_runtime {
        core_manager.mark_config_dirty();
    }
    Ok(crate::model::SceneSwitchResult {
        hot_switched: false,
        requires_restart: is_running && affects_runtime,
        target_label,
    })
}

pub fn resolve_simulator_ipv4_only(
    app_settings: &AppSettings,
    dns: &DnsSettings,
    nodes: &[ProxyNode],
    active_id: Option<&str>,
) -> bool {
    let active_node = active_id
        .and_then(|id| nodes.iter().find(|n| n.id == id || n.name == id))
        .or_else(|| nodes.first());
    crate::generator::dns::resolve_effective_ipv4_only_dns(app_settings, dns, active_node).1
}

// Build the simulator once per command. A batch never consults the online
// diagnostics path or the connection feed, even when a target needs DNS.
pub(super) struct Simulator {
    pub routing: crate::model::RoutingSettings,
    pub nodes: Vec<ProxyNode>,
    pub groups: Vec<crate::model::NodeGroup>,
    pub active_id: Option<String>,
    pub ipv4_only: bool,
    pub primary: Option<CoreType>,
}

impl Simulator {
    pub(super) fn load(
        state: &AppState,
        once: bool,
        explicit: Option<CoreType>,
    ) -> Result<Self, String> {
        let core_manager = &state.core_manager;
        let crate::storage::db::SimulationInputs {
            app_settings,
            nodes,
            groups,
            dns,
            mut routing,
        } = state
            .db
            .simulation_inputs(once)
            .map_err(|_| "expect:storage")?
            .ok_or("expect:disabled")?;
        let (status, live_dns) = core_manager.diagnostic_snapshot();
        routing.mode = live_dns
            .as_ref()
            .and_then(|d| d.mode)
            .unwrap_or(app_settings.routing_mode);
        let running = status.lifecycle == CoreLifecycleState::Running;
        let active_id = super::runtime::find_target_node(
            &nodes,
            &app_settings,
            if running {
                status.runtime_active_node_id.as_deref()
            } else {
                None
            },
        )
        .map(|n| n.id.as_str());
        let ipv4_only = live_dns.map_or_else(
            || resolve_simulator_ipv4_only(&app_settings, &dns, &nodes, active_id),
            |d| !d.ipv6,
        );
        let primary = if explicit.is_some() {
            explicit
        } else if running {
            status.active_core
        } else {
            // Avoid building a configuration on the common non-Xray path.
            let installed = core_manager.available_cores();
            if installed.is_empty() || installed.contains(&CoreType::Xray) {
                core_manager
                    .plan_start_request(
                        None,
                        None,
                        None,
                        None,
                        &nodes,
                        &groups,
                        &app_settings,
                        &dns,
                        &routing,
                        None,
                    )
                    .ok()
                    .and_then(|r| r.core_type)
            } else {
                None
            }
        };

        Ok(Self {
            active_id: active_id.map(str::to_owned),
            routing,
            nodes,
            groups,
            ipv4_only,
            primary,
        })
    }

    pub(super) fn simulate(
        &self,
        input: &crate::generator::rule_simulator::RuleSimulationInput,
    ) -> Result<crate::generator::rule_simulator::RuleSimulationResult, String> {
        crate::generator::rule_simulator::simulate_for_core(
            input,
            &self.routing,
            &self.nodes,
            &self.groups,
            self.active_id.as_deref(),
            self.ipv4_only,
            self.primary,
        )
    }
}

pub async fn simulate_routing_rule_impl(
    once: bool,
    state: &AppState,
    input: crate::generator::rule_simulator::RuleSimulationInput,
) -> Result<crate::generator::rule_simulator::RuleSimulationResult, String> {
    let state = state.clone();
    run_blocking(move || Simulator::load(&state, once, None)?.simulate(&input)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scene_switch_waits_for_other_selector_changes_before_saving() {
        let dir = crate::test_support::WorkDir::new();
        let db = crate::storage::Database::open_in_memory().unwrap();
        let state = AppState {
            core_manager: crate::core::CoreManager::new(&dir.0, dir.0.join("runtime")),
            sysproxy_manager: crate::system::SystemProxyManager::new(),
            traffic_stats: crate::monitor::TrafficStatsRecorder::new(db.clone()),
            db,
            app_data_dir: dir.0.clone(),
            app_update_cancel: Default::default(),
            app_update_in_progress: Default::default(),
            exit_check_cancel: Default::default(),
            #[cfg(feature = "gui")]
            deep_link_tickets: Default::default(),
        };
        let guard = state.core_manager.lock_hot_switch().await;
        let scene = crate::model::default_scene_groups().remove(0);
        let switch = switch_scene_group_target_impl(
            &state,
            scene.id,
            crate::model::SceneTargetMode::Direct,
            None,
            None,
        );
        tokio::pin!(switch);
        tokio::select! {
            biased;
            _ = &mut switch => panic!("switch bypassed the selector lock"),
            _ = tokio::task::yield_now() => {},
        }
        drop(guard);
        // Tokio's mutex is FIFO. A later waiter must not acquire it first,
        // even if the original switch yielded to SQLite on the blocking pool.
        tokio::select! {
            biased;
            _ = state.core_manager.lock_hot_switch() => panic!("switch was not queued first"),
            result = &mut switch => assert!(!result.unwrap().hot_switched),
        }
    }
}
