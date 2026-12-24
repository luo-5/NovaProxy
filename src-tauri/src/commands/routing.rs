use crate::core::CoreLifecycleState;
use crate::model::{CoreType, DnsSettings, RoutingSettings, RuleItem};
use crate::monitor::sanitize_config_text;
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
    let app_settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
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

#[tauri::command]
pub async fn get_effective_runtime_config(state: State<'_, AppState>) -> Result<String, String> {
    let app_settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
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
