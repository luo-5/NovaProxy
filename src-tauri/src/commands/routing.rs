use crate::core::CoreLifecycleState;
use crate::model::{AppSettings, CoreType, DnsSettings, ProxyNode, RoutingSettings, RuleItem};
use crate::monitor::sanitize_config_text;
use std::path::PathBuf;
use tauri::State;

use super::core::resolve_target_node_ips;
use super::{run_blocking, AppState};

#[tauri::command]
pub async fn get_routing_settings(state: State<'_, AppState>) -> Result<RoutingSettings, String> {
    let db = state.db.clone();
    run_blocking(move || db.get_routing_settings().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn save_routing_settings(
    state: State<'_, AppState>,
    mut settings: RoutingSettings,
) -> Result<RoutingSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        if let Some(raw_mirror) = settings.ruleset_mirror_base.as_deref() {
            let trimmed = raw_mirror.trim();
            if trimmed.is_empty() {
                settings.ruleset_mirror_base = None;
            } else {
                let normalized = crate::generator::routing::normalize_ruleset_mirror_base(Some(
                    trimmed,
                ))
                .ok_or_else(|| {
                    "Invalid ruleset_mirror_base: expected a clean http:// or https:// base URL without query, fragment, or whitespace".to_string()
                })?;
                settings.ruleset_mirror_base = Some(normalized);
            }
        }
        settings.scene_groups =
            crate::model::routing::normalize_scene_groups(&settings.scene_groups);
        state
            .db
            .save_routing_settings(&settings)
            .map_err(|e| e.to_string())?;
        if let Ok(mut app_settings) = state.db.get_app_settings() {
            if app_settings.routing_mode != settings.mode {
                app_settings.routing_mode = settings.mode;
                if let Err(e) = state.db.save_app_settings(&app_settings) {
                    tracing::warn!("Failed to sync routing_mode into app_settings: {}", e);
                }
            }
        }
        state.core_manager.mark_config_dirty();
        Ok(settings)
    })
    .await
}

#[tauri::command]
pub async fn list_routing_rules(state: State<'_, AppState>) -> Result<Vec<RuleItem>, String> {
    let db = state.db.clone();
    run_blocking(move || db.list_routing_rules().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn upsert_routing_rule(
    state: State<'_, AppState>,
    rule: RuleItem,
) -> Result<RuleItem, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .upsert_routing_rule(&rule)
            .map_err(|e| e.to_string())?;
        state.core_manager.mark_config_dirty();
        Ok(rule)
    })
    .await
}

#[tauri::command]
pub async fn delete_routing_rule(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let deleted = state
            .db
            .delete_routing_rule(&id)
            .map_err(|e| e.to_string())?;
        if deleted {
            state.core_manager.mark_config_dirty();
        }
        Ok(deleted)
    })
    .await
}

#[tauri::command]
pub async fn reorder_routing_rules(
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<(), String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .reorder_routing_rules(&ids)
            .map_err(|e| e.to_string())?;
        state.core_manager.mark_config_dirty();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn get_dns_settings(state: State<'_, AppState>) -> Result<DnsSettings, String> {
    let db = state.db.clone();
    run_blocking(move || db.get_dns_settings().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn save_dns_settings(
    state: State<'_, AppState>,
    settings: DnsSettings,
) -> Result<DnsSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .save_dns_settings(&settings)
            .map_err(|e| e.to_string())?;
        let expected_ipv6 =
            !(settings.disable_ipv6 || settings.strategy == crate::model::DnsStrategy::Ipv4Only);
        if let Ok(mut app_settings) = state.db.get_app_settings() {
            if app_settings.ipv6 != expected_ipv6 {
                app_settings.ipv6 = expected_ipv6;
                if let Err(e) = state.db.save_app_settings(&app_settings) {
                    tracing::warn!("Failed to sync ipv6 into app_settings: {}", e);
                }
            }
        }
        state.core_manager.mark_config_dirty();
        Ok(settings)
    })
    .await
}

#[tauri::command]
pub async fn generate_config(
    state: State<'_, AppState>,
    core_type: Option<CoreType>,
    active_node_id: Option<String>,
) -> Result<String, String> {
    let mut app_settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
    if active_node_id.is_none() {
        treat_unresolvable_stored_node_as_unset(&mut app_settings, &nodes);
    }
    let groups = state.db.list_groups().map_err(|e| e.to_string())?;
    let dns = state.db.get_dns_settings().map_err(|e| e.to_string())?;
    let mut routing = state.db.get_routing_settings().map_err(|e| e.to_string())?;
    routing.mode = app_settings.routing_mode;
    let resolved_ips =
        resolve_target_node_ips(&nodes, &app_settings, &dns, active_node_id.as_deref()).await;

    let planned = state
        .core_manager
        .plan_start_request_with_resolved_ips(
            core_type,
            None,
            None,
            None,
            &nodes,
            &groups,
            &app_settings,
            &dns,
            &routing,
            active_node_id.as_deref(),
            &resolved_ips,
        )
        .map_err(|e| e.to_string())?;
    Ok(planned.config_json.unwrap_or_default())
}

fn treat_unresolvable_stored_node_as_unset(settings: &mut AppSettings, nodes: &[ProxyNode]) {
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

#[tauri::command]
pub async fn get_effective_runtime_config(state: State<'_, AppState>) -> Result<String, String> {
    // Prefer the file the running core actually loaded: it already includes ruleset
    // rewrites, port fallback, and the Clash API secret issued at start.
    if let Some(raw) = read_running_runtime_config(&state) {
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
    ) && runtime_path.is_file()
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

#[tauri::command]
pub fn get_default_scene_groups() -> Vec<crate::model::SceneGroup> {
    crate::model::default_scene_groups()
}

#[tauri::command]
pub async fn switch_scene_group_target(
    state: State<'_, AppState>,
    scene_id: String,
    target_mode: crate::model::SceneTargetMode,
    target_node_id: Option<String>,
) -> Result<crate::model::SceneSwitchResult, String> {
    let db = state.db.clone();
    let core_manager = state.core_manager.clone();
    let clean_scene_id = scene_id.trim().to_string();
    let clean_node_id = target_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (prev_mode, scene_routing_enabled, scene_enabled, target_label, clash_target_candidates) =
        run_blocking(move || {
            let mut routing = db.get_routing_settings().map_err(|e| e.to_string())?;
            let nodes = db.list_nodes().map_err(|e| e.to_string())?;
            let scene_routing_enabled = routing.scene_routing_enabled;
            let Some(scene) = routing
                .scene_groups
                .iter_mut()
                .find(|g| g.id == clean_scene_id)
            else {
                return Err(format!("Scene group '{clean_scene_id}' not found"));
            };
            let prev = scene.target_mode;
            let scene_enabled = scene.enabled;
            scene.target_mode = target_mode;
            scene.target_node_id = if target_mode == crate::model::SceneTargetMode::Node {
                clean_node_id.clone()
            } else {
                None
            };
            routing.scene_groups =
                crate::model::routing::normalize_scene_groups(&routing.scene_groups);
            let (label, candidates) = match target_mode {
                crate::model::SceneTargetMode::Auto => (
                    "AUTO".to_string(),
                    vec!["auto".to_string(), "AUTO".to_string()],
                ),
                crate::model::SceneTargetMode::Direct => (
                    "DIRECT".to_string(),
                    vec!["direct".to_string(), "DIRECT".to_string()],
                ),
                crate::model::SceneTargetMode::Block => {
                    ("REJECT".to_string(), vec!["REJECT".to_string()])
                }
                crate::model::SceneTargetMode::Node => {
                    let node = clean_node_id
                        .as_deref()
                        .and_then(|nid| nodes.iter().find(|n| n.id == nid))
                        .ok_or_else(|| "Selected target node not found".to_string())?;
                    let mut mihomo_names =
                        crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                            &nodes, &routing,
                        );
                    let mut cands = Vec::with_capacity(3);
                    if let Some(mname) = mihomo_names.remove(&node.id) {
                        cands.push(mname);
                    }
                    cands.push(node.id.clone());
                    cands.push(node.name.clone());
                    (node.name.clone(), cands)
                }
            };
            db.save_routing_settings(&routing)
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
        && scene_routing_enabled
        && scene_enabled
        && active_in_rule_mode
        && !involves_singbox_block
    {
        if let Some(port) = status.actual_clash_api_port {
            let secret = core_manager.active_clash_api_secret();
            let ordered: Vec<&str> = match status.active_core {
                Some(CoreType::SingBox) => clash_target_candidates
                    .iter()
                    .map(String::as_str)
                    .filter(|s| *s != "AUTO" && *s != "DIRECT" && *s != "REJECT")
                    .collect(),
                _ => clash_target_candidates.iter().map(String::as_str).collect(),
            };
            for candidate in ordered {
                if crate::core::hot_reload::try_hot_switch_proxy(
                    port,
                    secret.as_deref(),
                    clean_scene_id_for_api,
                    candidate,
                )
                .await
                .is_ok()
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

pub(super) fn resolve_simulator_ipv4_only(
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

#[tauri::command]
pub async fn simulate_routing_rule(
    state: State<'_, AppState>,
    input: crate::generator::rule_simulator::RuleSimulationInput,
) -> Result<crate::generator::rule_simulator::RuleSimulationResult, String> {
    let db = state.db.clone();
    let core_manager = state.core_manager.clone();
    run_blocking(move || {
        let app_settings = db.get_app_settings().map_err(|e| e.to_string())?;
        if !app_settings.rule_simulator_enabled {
            return Err("Routing rule simulator is disabled".to_string());
        }
        let nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let dns = db.get_dns_settings().map_err(|e| e.to_string())?;
        let mut routing = db.get_routing_settings().map_err(|e| e.to_string())?;
        routing.mode = app_settings.routing_mode;
        let active_id = core_manager
            .status()
            .runtime_active_node_id
            .or(app_settings.active_node_id.clone());
        let ipv4_only =
            resolve_simulator_ipv4_only(&app_settings, &dns, &nodes, active_id.as_deref());
        crate::generator::rule_simulator::simulate_routing_rule(
            &input,
            &routing,
            &nodes,
            active_id.as_deref(),
            ipv4_only,
        )
    })
    .await
}
