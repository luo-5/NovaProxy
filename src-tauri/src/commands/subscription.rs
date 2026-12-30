use crate::model::Subscription;
use crate::parser::{
    parse_subscription_content, validate_subscription_url_with_options, SubscriptionParseReport,
};
use crate::storage::Database;
use crate::system::{parse_deep_link, PendingDeepLink};
use tauri::{AppHandle, State};
#[cfg(target_os = "android")]
use tauri_plugin_android_vpn::AndroidVpnExt;
#[cfg(target_os = "ios")]
use tauri_plugin_ios_vpn::IosVpnExt;

use super::core::clear_stale_active_node;
use super::{run_blocking, AppState};

mod preview;
pub use crate::service::subscription::*;
pub use preview::*;
#[tauri::command]
pub async fn parse_subscription_text(content: String) -> Result<SubscriptionParseReport, String> {
    run_blocking(move || parse_subscription_content(&content).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn list_subscriptions(state: State<'_, AppState>) -> Result<Vec<Subscription>, String> {
    let db = state.db.clone();
    run_blocking(move || {
        let mut subs = db.list_subscriptions().map_err(|e| e.to_string())?;
        for sub in &mut subs {
            sub.update_interval_mins = sub
                .update_interval_mins
                .map(effective_refresh_interval_mins);
        }
        Ok(subs)
    })
    .await
}

pub(crate) fn save_subscription_in_db(
    db: &Database,
    subscription: &mut Subscription,
) -> Result<(), String> {
    normalize_subscription_for_save(subscription)?;
    db.upsert_subscription(subscription)
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn upsert_subscription(
    state: State<'_, AppState>,
    mut subscription: Subscription,
) -> Result<Subscription, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        save_subscription_in_db(&state.db, &mut subscription)?;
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

#[tauri::command]
pub async fn refresh_subscription(
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionParseReport, String> {
    refresh_subscription_by_id(&state.db, &state.core_manager, &id).await
}

pub use crate::service::tickets::*;

fn safe_link_name(name: &str) -> String {
    if name.contains("://") {
        "链接订阅".into()
    } else {
        crate::monitor::sanitize_log_message(name)
    }
}

/// Parses a deep-link URI into a confirmation payload and issues a one-time server ticket
/// without writing to SQLite or refreshing (WP-02, WP-05).
pub fn preview_deep_link_subscription(
    db: &Database,
    tickets: &DeepLinkTicketStore,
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
        other => return Err(format!("Unsupported URL scheme '{other}' in deep link")),
    };

    let existing_subscription_name = db.list_subscriptions().ok().and_then(|list| {
        list.into_iter()
            .find(|s| reqwest::Url::parse(s.url.trim()).is_ok_and(|u| u == parsed))
            .map(|s| safe_link_name(&s.name))
    });

    let cleaned_name = action
        .name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    // The ticket holds the source. Neither the path nor arbitrary query values
    // are safe to echo in an event, even when the key is not named "token".
    let display_url = format!("{}/***", parsed.origin().ascii_serialization());
    let ticket_id = tickets.issue(parsed.to_string(), cleaned_name.clone(), is_http);

    Ok(Some(PendingDeepLink {
        ticket_id,
        url: display_url.clone(),
        display_url,
        name: cleaned_name.as_deref().map(safe_link_name),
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

    let sub = Subscription {
        id: format!("sub-{}", uuid::Uuid::new_v4()),
        name: cleaned_name.unwrap_or("导入的订阅").to_string(),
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

    db.save_link_subscription(sub, &validated, cleaned_name.is_some())
        .map_err(|_| "订阅保存失败，请重试".to_owned())
}

/// Atomically consumes a one-time preview ticket before validating and persisting the subscription (WP-05).
pub(crate) fn confirm_deep_link_ticket_with_http(
    db: &Database,
    tickets: &DeepLinkTicketStore,
    ticket_id: &str,
    allow_insecure_http: bool,
) -> Result<Subscription, String> {
    tickets.confirm(ticket_id, allow_insecure_http, |url, name, allow_http| {
        save_confirmed_deep_link_subscription(db, url, name, allow_http)
    })
}

#[tauri::command]
pub async fn confirm_deep_link_subscription(
    state: State<'_, AppState>,
    ticket_id: String,
    allow_insecure_http: Option<bool>,
) -> Result<Subscription, String> {
    let state = state.inner().clone();
    let allow_insecure_http = allow_insecure_http.unwrap_or(false);
    run_blocking(move || {
        let mut sub = confirm_deep_link_ticket_with_http(
            &state.db,
            &state.deep_link_tickets,
            &ticket_id,
            allow_insecure_http,
        )?;
        state.core_manager.mark_config_dirty();
        sub.url = "已隐藏".into();
        sub.name = safe_link_name(&sub.name);
        sub.home_url = None;
        Ok(sub)
    })
    .await
}

#[tauri::command]
pub fn cancel_deep_link_subscription(state: State<'_, AppState>, ticket_id: String) -> bool {
    state.deep_link_tickets.discard(&ticket_id)
}

#[tauri::command]
pub fn take_pending_deep_links(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<PendingDeepLink>, String> {
    #[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(unused_mut))]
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
    #[cfg(target_os = "ios")]
    {
        if let Ok(ios_urls) = app.ios_vpn().take_pending_deep_links() {
            for u in ios_urls {
                if !raw_uris.contains(&u) {
                    raw_uris.push(u);
                }
            }
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let _ = app;
    let mut pending = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for uri in raw_uris {
        match preview_deep_link_subscription(&state.db, &state.deep_link_tickets, &uri) {
            Ok(Some(item)) => {
                let key = item.ticket_id.clone();
                if seen.insert(key) {
                    pending.push(item);
                }
            }
            Ok(None) => {}
            Err(_) => {
                tracing::warn!("已忽略无效的订阅链接");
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
    let tickets = state.deep_link_tickets.clone();
    run_blocking(move || preview_deep_link_subscription(&db, &tickets, &uri)).await
}

#[tauri::command]
pub async fn get_subscription_quota(
    state: State<'_, AppState>,
    id: String,
) -> Result<Option<serde_json::Value>, String> {
    let db = state.db.clone();
    run_blocking(move || {
        db.subscription_quota(&id)
            .map_err(|_| "Could not read quota".to_owned())
    })
    .await
}
