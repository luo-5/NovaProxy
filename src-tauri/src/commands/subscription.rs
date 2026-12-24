use crate::core::{CoreLifecycleState, CoreManager};
use crate::model::Subscription;
use crate::parser::{
    apply_userinfo_to_subscription, fetch_and_parse_subscription, parse_subscription_content,
    validate_subscription_url_with_options, SubscriptionParseReport,
};
use crate::storage::Database;
use crate::system::{mask_url_sensitive_params, parse_deep_link, PendingDeepLink};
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

pub(super) fn normalize_subscription_for_save(sub: &mut Subscription) -> Result<(), String> {
    let trimmed_url = sub.url.trim().to_string();
    if trimmed_url.is_empty() {
        return Err("Subscription URL is required".to_string());
    }
    sub.url = trimmed_url;
    if sub
        .url
        .get(..crate::parser::LOCAL_CONFIG_URL_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(crate::parser::LOCAL_CONFIG_URL_PREFIX))
    {
        sub.allow_insecure_http = false;
        return Ok(());
    }
    let parsed =
        reqwest::Url::parse(&sub.url).map_err(|e| format!("Invalid subscription URL: {e}"))?;
    match parsed.scheme() {
        "https" => {
            sub.allow_insecure_http = false;
            Ok(())
        }
        "http" => {
            if !sub.allow_insecure_http {
                return Err(
                    "Plaintext http:// subscription URLs require explicit opt-in ('Allow insecure HTTP subscription')."
                        .to_string(),
                );
            }
            Ok(())
        }
        other => Err(format!(
            "Unsupported subscription URL scheme '{other}' (only https://, or explicitly allowed http://, is supported)"
        )),
    }
}

#[tauri::command]
pub async fn upsert_subscription(
    state: State<'_, AppState>,
    mut subscription: Subscription,
) -> Result<Subscription, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        normalize_subscription_for_save(&mut subscription)?;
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

/// Parses a deep-link URI into a confirmation payload without writing to SQLite or refreshing (WP-02).
pub fn preview_deep_link_subscription(
    db: &Database,
    uri: &str,
) -> Result<Option<PendingDeepLink>, String> {
    let Some(action) = parse_deep_link(uri) else {
        return Ok(None);
    };

    let normalized_url = action.subscription_url.trim();
    let parsed = reqwest::Url::parse(normalized_url)
        .map_err(|e| format!("Invalid subscription URL in deep link: {e}"))?;
    let is_http = match parsed.scheme() {
        "http" => true,
        "https" => false,
        other => {
            return Err(format!(
                "Unsupported URL scheme '{other}' in deep link"
            ))
        }
    };

    let existing_subscription_name = db.list_subscriptions().ok().and_then(|list| {
        list.into_iter()
            .find(|s| s.url.trim().eq_ignore_ascii_case(normalized_url))
            .map(|s| s.name)
    });

    Ok(Some(PendingDeepLink {
        url: normalized_url.to_string(),
        display_url: mask_url_sensitive_params(normalized_url),
        name: action
            .name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty()),
        is_http,
        existing_subscription_name,
    }))
}

/// Validates and persists a user-confirmed deep-link subscription.
/// Enforces HTTPS-by-default (unless `allow_insecure_http` is true) and full SSRF checks (WP-02, WP-08).
pub fn save_confirmed_deep_link_subscription(
    db: &Database,
    url: &str,
    name: Option<&str>,
    allow_insecure_http: bool,
) -> Result<Subscription, String> {
    let normalized_url = url.trim();
    let validated = validate_subscription_url_with_options(normalized_url, allow_insecure_http)?;
    let effective_allow_http = validated.scheme() == "http" && allow_insecure_http;
    let cleaned_name = name.map(str::trim).filter(|n| !n.is_empty());

    if let Ok(existing_list) = db.list_subscriptions() {
        if let Some(mut existing) = existing_list
            .into_iter()
            .find(|s| s.url.trim().eq_ignore_ascii_case(normalized_url))
        {
            if let Some(new_name) = cleaned_name {
                existing.name = new_name.to_string();
            }
            existing.enabled = true;
            existing.allow_insecure_http = effective_allow_http;
            db.upsert_subscription(&existing)
                .map_err(|e| e.to_string())?;
            return Ok(existing);
        }
    }

    let sub = Subscription {
        id: format!("sub-{}", uuid::Uuid::new_v4()),
        name: cleaned_name.unwrap_or("Imported Subscription").to_string(),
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
        allow_insecure_http: effective_allow_http,
    };

    db.upsert_subscription(&sub).map_err(|e| e.to_string())?;
    Ok(sub)
}

#[tauri::command]
pub async fn confirm_deep_link_subscription(
    state: State<'_, AppState>,
    url: String,
    name: Option<String>,
    allow_insecure_http: bool,
) -> Result<Subscription, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let sub = save_confirmed_deep_link_subscription(
            &state.db,
            &url,
            name.as_deref(),
            allow_insecure_http,
        )?;
        state.core_manager.mark_config_dirty();
        Ok(sub)
    })
    .await
}

#[tauri::command]
pub fn take_pending_deep_links(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<PendingDeepLink>, String> {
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
    let mut pending = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for uri in raw_uris {
        match preview_deep_link_subscription(&state.db, &uri) {
            Ok(Some(item)) => {
                let key = item.url.to_ascii_lowercase();
                if seen.insert(key) {
                    pending.push(item);
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!("Ignored invalid queued deep-link URI: {}", err);
            }
        }
    }
    Ok(pending)
}

#[tauri::command]
pub async fn handle_deep_link_url(
    state: State<'_, AppState>,
    uri: String,
) -> Result<Option<PendingDeepLink>, String> {
    let db = state.db.clone();
    run_blocking(move || preview_deep_link_subscription(&db, &uri)).await
}
