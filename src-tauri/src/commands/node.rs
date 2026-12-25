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
    let state = state.inner().clone();
    run_blocking(move || {
        use std::io::Read as _;

        const MAX_LOCAL_CONFIG_BYTES: u64 = 10 * 1024 * 1024;
        const ALLOWED_EXTS: &[&str] = &["yaml", "yml", "json", "txt", "conf", "ini", "sub", "uri"];

        let p = std::path::Path::new(&path);
        let sym_meta = std::fs::symlink_metadata(p)
            .map_err(|e| format!("Failed to inspect config file: {e}"))?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return Err("Dropped item must be a regular non-symlink file".to_string());
        }
        let ext_ok = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| ALLOWED_EXTS.contains(&e.to_ascii_lowercase().as_str()))
            .unwrap_or(false);
        if !ext_ok {
            return Err(
                "Unsupported config file extension (allowed: .yaml, .yml, .json, .txt, .conf, .ini, .sub, .uri)"
                    .to_string(),
            );
        }
        if sym_meta.len() > MAX_LOCAL_CONFIG_BYTES {
            return Err("Local config file exceeds maximum size of 10 MiB".to_string());
        }
        let file =
            std::fs::File::open(p).map_err(|e| format!("Failed to open config file: {e}"))?;
        let mut buf = Vec::with_capacity(sym_meta.len().min(MAX_LOCAL_CONFIG_BYTES) as usize);
        file.take(MAX_LOCAL_CONFIG_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed to read config file: {e}"))?;
        if buf.len() as u64 > MAX_LOCAL_CONFIG_BYTES {
            return Err("Local config file exceeds maximum size of 10 MiB".to_string());
        }
        let content = String::from_utf8(buf)
            .map_err(|_| "Local config file is not valid UTF-8 text".to_string())?;
        let res = import_local_config_into_db(&state.db, &path, &content)?;
        state.core_manager.mark_config_dirty();
        tracing::info!(
            target: "novaproxy::import",
            "Imported local config file '{}' ({} nodes, replaced={})",
            res.subscription.name,
            res.report.nodes.len(),
            res.replaced_existing
        );
        Ok(res)
    })
    .await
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
pub async fn list_groups(state: State<'_, AppState>) -> Result<Vec<NodeGroup>, String> {
    let db = state.db.clone();
    run_blocking(move || db.list_groups().map_err(|e| e.to_string())).await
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
        state.db.upsert_node(&node).map_err(|e| e.to_string())?;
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
    use std::sync::atomic::Ordering;

    state.exit_check_cancel.store(false, Ordering::SeqCst);
    let cancel = state.exit_check_cancel.clone();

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
        let dns_settings = db.get_dns_settings().ok();
        Ok((node, all_nodes, settings, dns_settings))
    })
    .await?;

    crate::monitor::check_node_exit_health_impl(
        &state.core_manager,
        &node,
        &all_nodes,
        &settings,
        dns_settings.as_ref(),
        include_speed_test.unwrap_or(false),
        cancel,
    )
    .await
}

#[tauri::command]
pub fn cancel_node_exit_check(state: State<'_, AppState>) -> Result<(), String> {
    state
        .exit_check_cancel
        .store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}
