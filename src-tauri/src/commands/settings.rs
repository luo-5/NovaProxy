use crate::model::AppSettings;
use crate::monitor::set_verbose_logging;
use tauri::State;

use super::{run_blocking, AppState};

#[tauri::command]
pub async fn get_app_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let db = state.db.clone();
    run_blocking(move || db.get_app_settings().map_err(|e| e.to_string())).await
}

fn sync_dns_ipv6_from_app_settings(db: &crate::storage::Database, ipv6: bool) {
    if let Ok(mut dns_settings) = db.get_dns_settings() {
        let mut changed = false;
        if ipv6 {
            if dns_settings.disable_ipv6 {
                dns_settings.disable_ipv6 = false;
                changed = true;
            }
            if dns_settings.strategy == crate::model::DnsStrategy::Ipv4Only {
                dns_settings.strategy = crate::model::DnsStrategy::PreferIpv4;
                changed = true;
            }
        } else {
            if !dns_settings.disable_ipv6 {
                dns_settings.disable_ipv6 = true;
                changed = true;
            }
            if dns_settings.strategy != crate::model::DnsStrategy::Ipv4Only {
                dns_settings.strategy = crate::model::DnsStrategy::Ipv4Only;
                changed = true;
            }
        }
        if changed {
            if let Err(e) = db.save_dns_settings(&dns_settings) {
                tracing::warn!("Failed to sync ipv6 into dns_settings: {}", e);
            }
        }
    }
}

#[tauri::command]
pub async fn save_app_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .save_app_settings(&settings)
            .map_err(|e| e.to_string())?;
        if let Ok(mut routing_settings) = state.db.get_routing_settings() {
            if routing_settings.mode != settings.routing_mode {
                routing_settings.mode = settings.routing_mode;
                if let Err(e) = state.db.save_routing_settings(&routing_settings) {
                    tracing::warn!("Failed to sync routing_mode into routing_settings: {}", e);
                }
            }
        }
        sync_dns_ipv6_from_app_settings(&state.db, settings.ipv6);
        set_verbose_logging(settings.should_enable_verbose_logging());
        state.core_manager.mark_config_dirty();
        Ok(settings)
    })
    .await
}

/// Pure helper that merges a partial JSON patch into `AppSettings` and reports whether
/// any core-affecting field changed (F-02).
pub fn merge_app_settings_patch(
    current: &AppSettings,
    patch: &serde_json::Value,
) -> Result<(AppSettings, bool), String> {
    let Some(patch_map) = patch.as_object() else {
        return Err("patch_app_settings expects a JSON object".to_string());
    };
    let mut merged_val = serde_json::to_value(current).map_err(|e| e.to_string())?;
    let Some(base_map) = merged_val.as_object_mut() else {
        return Err("Failed to serialize current AppSettings as JSON object".to_string());
    };

    let mut affects_core_config = false;
    for (k, v) in patch_map {
        // NP-P1-06: Reject unknown keys so typos/unexpected payloads are never silently accepted.
        if !base_map.contains_key(k) {
            return Err(format!("Unknown AppSettings field in patch: '{k}'"));
        }
        base_map.insert(k.clone(), v.clone());
        if !matches!(
            k.as_str(),
            "theme"
                | "language"
                | "minimize_to_tray"
                | "auto_start"
                | "register_clash_scheme"
                | "auto_failover_enabled"
                | "failover_failure_threshold"
        ) {
            affects_core_config = true;
        }
    }

    let mut updated: AppSettings = serde_json::from_value(merged_val).map_err(|e| e.to_string())?;
    if updated.mixed_port == 0 {
        return Err("mixed_port must be between 1 and 65535".to_string());
    }
    if updated.clash_api_port == 0 {
        return Err("clash_api_port must be between 1 and 65535".to_string());
    }
    if updated.failover_failure_threshold == 0 {
        updated.failover_failure_threshold = 1;
    }
    // Enforce mutual exclusion when explicitly enabling TUN or System Proxy in patch
    if patch_map.get("tun_mode").and_then(|v| v.as_bool()) == Some(true)
        && patch_map.get("system_proxy").is_none()
    {
        updated.system_proxy = false;
    } else if patch_map.get("system_proxy").and_then(|v| v.as_bool()) == Some(true)
        && patch_map.get("tun_mode").is_none()
    {
        updated.tun_mode = false;
    }
    Ok((updated, affects_core_config))
}

/// Atomically merges a partial JSON patch into the latest persisted `AppSettings` (F-02),
/// preventing stale frontend snapshots from reverting `active_node_id` or concurrent edits.
#[tauri::command]
pub async fn patch_app_settings(
    state: State<'_, AppState>,
    patch: serde_json::Value,
) -> Result<AppSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let current = state.db.get_app_settings().map_err(|e| e.to_string())?;
        let (updated, affects_core_config) = merge_app_settings_patch(&current, &patch)?;
        state
            .db
            .save_app_settings(&updated)
            .map_err(|e| e.to_string())?;

        if patch
            .as_object()
            .is_some_and(|m| m.contains_key("routing_mode"))
        {
            if let Ok(mut routing_settings) = state.db.get_routing_settings() {
                if routing_settings.mode != updated.routing_mode {
                    routing_settings.mode = updated.routing_mode;
                    if let Err(e) = state.db.save_routing_settings(&routing_settings) {
                        tracing::warn!("Failed to sync routing_mode into routing_settings: {}", e);
                    }
                }
            }
        }
        if patch.as_object().is_some_and(|m| m.contains_key("ipv6")) {
            sync_dns_ipv6_from_app_settings(&state.db, updated.ipv6);
        }
        set_verbose_logging(updated.should_enable_verbose_logging());
        if affects_core_config {
            state.core_manager.mark_config_dirty();
        }
        Ok(updated)
    })
    .await
}
