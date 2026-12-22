use crate::core::{CoreLifecycleState, CoreManager};
use crate::model::Subscription;
use crate::parser::{
    apply_userinfo_to_subscription, fetch_and_parse_subscription, parse_subscription_content,
    SubscriptionParseReport,
};
use crate::storage::Database;
use crate::system::parse_deep_link;
use std::sync::Arc;
use tauri::{AppHandle, State};
#[cfg(target_os = "android")]
use tauri_plugin_android_vpn::AndroidVpnExt;

use super::core::{clear_stale_active_node, pick_fallback_node};
use super::{run_blocking, AppState};

#[tauri::command]
pub async fn parse_subscription_text(content: String) -> Result<SubscriptionParseReport, String> {
    run_blocking(move || parse_subscription_content(&content).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn list_subscriptions(state: State<'_, AppState>) -> Result<Vec<Subscription>, String> {
    let db = state.db.clone();
    run_blocking(move || db.list_subscriptions().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn upsert_subscription(
    state: State<'_, AppState>,
    subscription: Subscription,
) -> Result<Subscription, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .upsert_subscription(&subscription)
            .map_err(|e| e.to_string())?;
        state.core_manager.mark_config_dirty();
        Ok(subscription)
    })
    .await
}

#[tauri::command]
pub async fn delete_subscription(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let deleted = state
            .db
            .delete_subscription(&id)
            .map_err(|e| e.to_string())?;
        if deleted {
            remove_subscription_refresh_mutex(&id);
            clear_stale_active_node(&state, None);
            state.core_manager.mark_config_dirty();
        }
        Ok(deleted)
    })
    .await
}

fn subscription_refresh_lock_map(
) -> &'static parking_lot::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static LOCKS: OnceLock<parking_lot::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    LOCKS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

fn subscription_refresh_mutex(id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = subscription_refresh_lock_map().lock();
    if map.len() > 64 {
        map.retain(|k, v| k == id || Arc::strong_count(v) > 1);
    }
    map.entry(id.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn remove_subscription_refresh_mutex(id: &str) {
    let mut map = subscription_refresh_lock_map().lock();
    if let Some(lock) = map.get(id) {
        if Arc::strong_count(lock) <= 1 {
            map.remove(id);
        }
    }
}

/// Shared single-flight subscription refresh implementation used by both the IPC command
/// and the background auto-refresh scheduler (NP-P1-06 / NP-P2-02).
pub async fn refresh_subscription_by_id(
    db: &Database,
    core_manager: &CoreManager,
    id: &str,
) -> Result<SubscriptionParseReport, String> {
    let lock = subscription_refresh_mutex(id);
    let _guard = lock.lock().await;

    let db_for_read = db.clone();
    let id_owned = id.to_string();
    let mut sub = run_blocking(move || {
        db_for_read
            .get_subscription(&id_owned)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Subscription not found: {id_owned}"))
    })
    .await?;

    if sub.url.starts_with(crate::parser::LOCAL_CONFIG_URL_PREFIX) {
        return Err(
            "Local imported config cannot be refreshed online; drag or select a local file to update it."
                .to_string(),
        );
    }

    let core_status = core_manager.status();
    let local_port = if matches!(core_status.lifecycle, CoreLifecycleState::Running) {
        core_status.actual_mixed_port.or(core_status.requested_port)
    } else {
        None
    };

    let (report, user_info) = match fetch_and_parse_subscription(&sub, local_port, 15, 2).await {
        Ok(res) => {
            core_manager.telemetry().record_subscription_refresh(true);
            res
        }
        Err(err) => {
            core_manager.telemetry().record_subscription_refresh(false);
            tracing::warn!(
                target: "novaproxy::subscription",
                "Failed to refresh subscription '{}': {}",
                sub.name,
                err
            );
            return Err(err.to_string());
        }
    };
    tracing::info!(
        target: "novaproxy::subscription",
        "Refreshed subscription '{}': {} nodes",
        sub.name,
        report.nodes.len()
    );

    let db_for_write = db.clone();
    let cm_for_write = core_manager.clone();
    let report = run_blocking(move || {
        let mut report = report;
        apply_userinfo_to_subscription(&mut sub, &user_info);
        db_for_write
            .upsert_subscription(&sub)
            .map_err(|e| e.to_string())?;

        let prev_settings = db_for_write.get_app_settings().ok();
        let prev_active_node = prev_settings
            .as_ref()
            .and_then(|s| s.active_node_id.as_deref())
            .and_then(|nid| db_for_write.get_node(nid).ok().flatten());
        let prev_sub_id = prev_active_node
            .as_ref()
            .and_then(|n| n.subscription_id.clone());
        let prev_region = prev_active_node
            .as_ref()
            .map(|n| crate::generator::dns::detect_node_region(&n.server, &[]));

        let parsed_nodes = report.nodes.clone();
        let synced_nodes = db_for_write
            .sync_subscription_nodes(&sub.id, report.nodes)
            .map_err(|e| e.to_string())?;

        report.groups = db_for_write
            .sync_groups(Some(&sub.id), &parsed_nodes, &synced_nodes, report.groups)
            .map_err(|e| e.to_string())?;
        report.nodes = synced_nodes;

        let all_nodes = db_for_write.list_nodes().map_err(|e| e.to_string())?;
        let existing_node_ids: std::collections::HashSet<&str> =
            all_nodes.iter().map(|n| n.id.as_str()).collect();
        let _ = db_for_write.modify_app_settings_atomic(false, false, |settings| {
            if let Some(ref active_id) = settings.active_node_id {
                if !existing_node_ids.contains(active_id.as_str()) {
                    let preferred_sub = prev_sub_id.as_deref().or(Some(sub.id.as_str()));
                    if let Some(fallback) =
                        pick_fallback_node(&all_nodes, preferred_sub, prev_region)
                    {
                        tracing::info!(
                            target: "novaproxy::subscription",
                            "Previously selected node '{}' was removed by subscription '{}'; falling back to '{}' ({})",
                            active_id,
                            sub.name,
                            fallback.name,
                            fallback.id
                        );
                        settings.active_node_id = Some(fallback.id.clone());
                    } else {
                        settings.active_node_id = None;
                    }
                    return Ok((true, ()));
                }
            }
            Ok((false, ()))
        });

        cm_for_write.mark_config_dirty();
        Ok(report)
    })
    .await?;

    Ok(report)
}

#[tauri::command]
pub async fn refresh_subscription(
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionParseReport, String> {
    refresh_subscription_by_id(&state.db, &state.core_manager, &id).await
}

/// Helper used by both IPC command and background deep-link wakeup to store a subscription URL.
/// NP-P1-06: Deduplicates by normalized subscription URL so repeated deep-link deliveries never
/// create duplicate subscription rows.
pub fn enqueue_deep_link_subscription(
    db: &Database,
    uri: &str,
) -> Result<Option<Subscription>, String> {
    let Some(action) = parse_deep_link(uri) else {
        return Ok(None);
    };

    let normalized_url = action.subscription_url.trim();
    if let Ok(existing_list) = db.list_subscriptions() {
        if let Some(mut existing) = existing_list
            .into_iter()
            .find(|s| s.url.trim().eq_ignore_ascii_case(normalized_url))
        {
            if let Some(ref new_name) = action.name {
                if !new_name.trim().is_empty() {
                    existing.name = new_name.trim().to_string();
                }
            }
            existing.enabled = true;
            db.upsert_subscription(&existing)
                .map_err(|e| e.to_string())?;
            return Ok(Some(existing));
        }
    }

    let sub = Subscription {
        id: format!("sub-{}", uuid::Uuid::new_v4()),
        name: action
            .name
            .unwrap_or_else(|| "Imported Subscription".to_string()),
        url: normalized_url.to_string(),
        enabled: true,
        user_agent: Some("clash.meta".to_string()),
        update_interval_mins: Some(crate::model::SUBSCRIPTION_REFRESH_MANUAL),
        use_proxy: false,
        updated_at: None,
        upload: None,
        download: None,
        total: None,
        expire: None,
        home_url: None,
        sort_order: 0,
    };

    db.upsert_subscription(&sub).map_err(|e| e.to_string())?;
    Ok(Some(sub))
}

#[tauri::command]
pub fn take_pending_deep_links(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<Subscription>, String> {
    #[cfg_attr(not(target_os = "android"), allow(unused_mut))]
    let mut raw_uris = crate::drain_pending_deep_links();
    #[cfg(target_os = "android")]
    {
        if let Ok(android_urls) = app.android_vpn().take_pending_deep_links() {
            for u in android_urls {
                if !raw_uris.contains(&u) {
                    raw_uris.push(u);
                }
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
    let mut imported = Vec::new();
    for uri in raw_uris {
        if let Ok(Some(sub)) = enqueue_deep_link_subscription(&state.db, &uri) {
            imported.push(sub);
        }
    }
    Ok(imported)
}

#[tauri::command]
pub async fn handle_deep_link_url(
    state: State<'_, AppState>,
    uri: String,
) -> Result<Option<Subscription>, String> {
    enqueue_deep_link_subscription(&state.db, &uri)
}
