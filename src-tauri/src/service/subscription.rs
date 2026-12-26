use super::runtime::pick_fallback_node;
use super::{run_blocking, AppState};
use crate::core::{CoreLifecycleState, CoreManager};
use crate::model::Subscription;
use crate::parser::{
    apply_userinfo_to_subscription, fetch_and_parse_subscription, SubscriptionParseReport,
};
use crate::storage::Database;
use crate::{
    model,
    parser::{import_local_config_into_db, LocalConfigImportResult},
};
use std::collections::HashMap;
use std::sync::Arc;
pub fn normalize_subscription_for_save(sub: &mut Subscription) -> Result<(), String> {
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

fn subscription_refresh_lock_map(
) -> &'static parking_lot::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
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

pub fn remove_subscription_refresh_mutex(id: &str) {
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
        core_status
            .local_sysproxy_port
            .or(core_status.actual_mixed_port)
            .or(core_status.requested_port)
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

/// Normalizes Unix timestamps stored as seconds (current) or legacy milliseconds into seconds.
fn normalize_unix_secs(raw: i64) -> i64 {
    if raw > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

/// Evaluates whether a subscription should be refreshed during the startup pass or a periodic tick.
/// Uses Unix seconds to match `subscriptions.updated_at` (`Utc::now().timestamp()`).
pub fn should_auto_refresh_subscription(
    sub: &model::Subscription,
    now_secs: i64,
    startup_pass: bool,
) -> bool {
    if !sub.enabled || sub.url.starts_with(crate::parser::LOCAL_CONFIG_URL_PREFIX) {
        return false;
    }
    let mins = sub
        .update_interval_mins
        .unwrap_or(model::SUBSCRIPTION_REFRESH_MANUAL);
    if mins == model::SUBSCRIPTION_REFRESH_MANUAL {
        return false;
    }
    if mins == model::SUBSCRIPTION_REFRESH_ON_STARTUP {
        return startup_pass;
    }
    if startup_pass {
        return false;
    }
    let interval_secs = (mins as i64).saturating_mul(60);
    let last_secs = normalize_unix_secs(sub.updated_at.unwrap_or(0));
    now_secs.saturating_sub(last_secs) >= interval_secs
}

pub async fn import_local_config_file(
    state: &AppState,
    path: String,
) -> Result<LocalConfigImportResult, String> {
    let state = state.clone();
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
        let mut options=std::fs::OpenOptions::new();
        #[cfg(unix)]{
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);
        }
        let file=options.read(true).open(p).map_err(|e| format!("Failed to open config file: {e}"))?;
        if !file.metadata().is_ok_and(|m|m.is_file()){
            return Err("Expected regular file".into())
        }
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
