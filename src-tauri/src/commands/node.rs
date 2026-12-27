use crate::model::{NodeGroup, ProxyNode};
use crate::parser::{
    import_local_config_into_db, node_to_share_link, parse_share_link, parse_subscription_content,
    LocalConfigImportResult, SubscriptionParseReport,
};
use tauri::State;

use super::core::clear_stale_active_node;
use super::{run_blocking, AppState};

#[tauri::command]
pub async fn parse_link(uri: String) -> Result<ProxyNode, String> {
    run_blocking(move || parse_share_link(&uri).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn export_node_link(node: ProxyNode) -> Result<String, String> {
    run_blocking(move || node_to_share_link(&node).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn import_clipboard_nodes(
    state: State<'_, AppState>,
    content: String,
) -> Result<SubscriptionParseReport, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let mut report = parse_subscription_content(&content).map_err(|e| e.to_string())?;
        let parsed_nodes = report.nodes.clone();
        let saved = state
            .db
            .import_manual_nodes(report.nodes)
            .map_err(|e| e.to_string())?;
        report.groups = state
            .db
            .sync_groups(None, &parsed_nodes, &saved, report.groups)
            .map_err(|e| e.to_string())?;
        report.nodes = saved;
        state.core_manager.mark_config_dirty();
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn import_config_file(
    state: State<'_, AppState>,
    path: String,
) -> Result<LocalConfigImportResult, String> {
    crate::service::subscription::import_local_config_file(&state, path).await
}

#[tauri::command]
pub async fn import_config_content(
    state: State<'_, AppState>,
    file_name: String,
    content: String,
) -> Result<LocalConfigImportResult, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let res = import_local_config_into_db(&state.db, &file_name, &content)?;
        state.core_manager.mark_config_dirty();
        tracing::info!(
            target: "novaproxy::import",
            "Imported local config content '{}' ({} nodes, replaced={})",
            res.subscription.name,
            res.report.nodes.len(),
            res.replaced_existing
        );
        Ok(res)
    })
    .await
}

#[tauri::command]
pub async fn list_groups(
    state: State<'_, AppState>,
    resolve_members: Option<bool>,
) -> Result<Vec<NodeGroup>, String> {
    let db = state.db.clone();
    run_blocking(move || {
        let mut groups = db.list_groups().map_err(|_| "Could not list groups")?;
        if resolve_members.unwrap_or(false) && groups.iter().any(|g| g.is_user_defined) {
            let nodes = db
                .list_nodes()
                .map_err(|_| "Could not load group members")?;
            for group in groups.iter_mut().filter(|g| g.is_user_defined) {
                group.node_ids =
                    crate::service::groups::resolve_group_member_node_ids(group, &nodes);
            }
        }
        Ok(groups)
    })
    .await
}

#[tauri::command]
pub async fn list_nodes(
    state: State<'_, AppState>,
    subscription_id: Option<String>,
) -> Result<Vec<ProxyNode>, String> {
    let db = state.db.clone();
    run_blocking(move || match subscription_id {
        Some(sub_id) => db
            .list_nodes_by_subscription(&sub_id)
            .map_err(|e| e.to_string()),
        None => db.list_nodes().map_err(|e| e.to_string()),
    })
    .await
}

#[tauri::command]
pub async fn upsert_node(state: State<'_, AppState>, node: ProxyNode) -> Result<ProxyNode, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        crate::service::nodes::save(&state.db, &node)?;
        state.core_manager.mark_config_dirty();
        Ok(node)
    })
    .await
}

#[tauri::command]
pub async fn delete_node(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let deleted = state.db.delete_node(&id).map_err(|e| e.to_string())?;
        if deleted {
            clear_stale_active_node(&state, Some(&id));
            state.core_manager.mark_config_dirty();
        }
        Ok(deleted)
    })
    .await
}

#[tauri::command]
pub async fn check_node_exit_health(
    state: State<'_, AppState>,
    node_id: String,
    include_speed_test: Option<bool>,
) -> Result<crate::monitor::NodeExitCheckReport, String> {
    let watch = crate::monitor::latency::ProbeWatch::new(&state.db, &state.core_manager);
    let cancel = state.exit_check_cancel.start_new();

    let db = state.db.clone();
    let id_lookup = node_id.clone();
    let (node, all_nodes, settings, dns_settings) = run_blocking(move || {
        let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let node = all_nodes
            .iter()
            .find(|n| n.id == id_lookup)
            .cloned()
            .ok_or_else(|| format!("Node not found: {id_lookup}"))?;
        let settings = db.get_app_settings().map_err(|e| e.to_string())?;
        if !settings.exit_check_enabled {
            return Err("Node exit health check is disabled".to_string());
        }
        let dns_settings = db.get_dns_settings().ok();
        Ok((node, all_nodes, settings, dns_settings))
    })
    .await?;

    let probe = crate::monitor::check_node_exit_health_impl(
        &state.core_manager,
        &node,
        &all_nodes,
        &settings,
        dns_settings.as_ref(),
        include_speed_test.unwrap_or(false),
        cancel.clone(),
    );
    watch.guard_exit(&cancel, probe).await
}

#[tauri::command]
pub fn cancel_node_exit_check(state: State<'_, AppState>) -> Result<(), String> {
    state.exit_check_cancel.cancel_current();
    Ok(())
}
