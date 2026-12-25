use crate::model::settings::{normalize_android_per_app_packages, validate_allow_lan_settings};
use crate::model::{AppSettings, LogLevel};
use crate::monitor::{format_verbose_env_banner, set_verbose_logging, LogStream};
use tauri::State;

use super::{run_blocking, AppState};

fn emit_verbose_env_banner(state: &AppState, settings: &AppSettings) {
    let status = state.core_manager.status();
    let active_core = status.active_core;
    let node_summary = state.db.list_nodes().ok().and_then(|nodes| {
        super::core::find_target_node(&nodes, settings, status.runtime_active_node_id.as_deref())
            .map(|n| format!("{} {}:{}", n.protocol.as_str(), n.server, n.port))
    });
    let banner = format_verbose_env_banner(
        env!("CARGO_PKG_VERSION"),
        settings,
        active_core,
        node_summary.as_deref(),
    );
    state.core_manager.logs_buffer().push_detailed(
        active_core,
        LogStream::System,
        LogLevel::Info,
        Some("diagnostics".to_string()),
        None,
        banner,
    );
}

#[tauri::command]
pub async fn get_app_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let db = state.db.clone();
    run_blocking(move || db.get_app_settings().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn save_app_settings(
    state: State<'_, AppState>,
    mut settings: AppSettings,
) -> Result<AppSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        settings.android_per_app_packages =
            normalize_android_per_app_packages(&settings.android_per_app_packages);
        validate_allow_lan_settings(&settings)?;
        let prev_verbose = state
            .db
            .get_app_settings()
            .map(|s| s.verbose_diagnostics)
            .unwrap_or(false);
        state
            .db
            .save_app_settings_with_sync(&settings)
            .map_err(|e| e.to_string())?;
        set_verbose_logging(settings.should_enable_verbose_logging());
        if !prev_verbose && settings.verbose_diagnostics {
            emit_verbose_env_banner(&state, &settings);
        }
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
                | "ui_theme"
                | "language"
                | "minimize_to_tray"
                | "auto_start"
                | "register_clash_scheme"
                | "auto_failover_enabled"
                | "failover_failure_threshold"
                | "exit_check_enabled"
                | "rule_simulator_enabled"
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
    if updated.ui_theme.trim().is_empty() {
        updated.ui_theme = "architectural-sketch".to_string();
    }
    updated.android_per_app_packages =
        normalize_android_per_app_packages(&updated.android_per_app_packages);
    validate_allow_lan_settings(&updated)?;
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
        let sync_routing = patch
            .as_object()
            .is_some_and(|m| m.contains_key("routing_mode"));
        let sync_ipv6 = patch.as_object().is_some_and(|m| m.contains_key("ipv6"));

        let (updated, affects_core_config, prev_verbose) =
            state
                .db
                .modify_app_settings_atomic(sync_routing, sync_ipv6, |current| {
                    let was_verbose = current.verbose_diagnostics;
                    let (merged, affects_core) = merge_app_settings_patch(current, &patch)?;
                    *current = merged.clone();
                    Ok((true, (merged, affects_core, was_verbose)))
                })?;

        set_verbose_logging(updated.should_enable_verbose_logging());
        if !prev_verbose && updated.verbose_diagnostics {
            emit_verbose_env_banner(&state, &updated);
        }
        if affects_core_config {
            state.core_manager.mark_config_dirty();
        }
        Ok(updated)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_patch_ui_theme_does_not_mark_core_dirty_and_normalizes_empty() {
        let base = AppSettings::default();
        assert_eq!(base.ui_theme, "architectural-sketch");

        let (updated, affects_core) =
            merge_app_settings_patch(&base, &serde_json::json!({ "ui_theme": "soft-sketch" }))
                .expect("patch ui_theme");
        assert!(!affects_core);
        assert_eq!(updated.ui_theme, "soft-sketch");

        let (fallback, affects_core_empty) =
            merge_app_settings_patch(&updated, &serde_json::json!({ "ui_theme": "   " }))
                .expect("patch empty ui_theme");
        assert!(!affects_core_empty);
        assert_eq!(fallback.ui_theme, "architectural-sketch");
    }

    #[test]
    fn test_patch_opt_in_diagnostic_tools_do_not_mark_core_dirty() {
        let base = AppSettings::default();
        assert!(!base.exit_check_enabled);
        assert!(!base.rule_simulator_enabled);

        let (updated, affects_core) = merge_app_settings_patch(
            &base,
            &serde_json::json!({
                "exit_check_enabled": true,
                "rule_simulator_enabled": true
            }),
        )
        .expect("patch opt-in diagnostic tools");
        assert!(!affects_core);
        assert!(updated.exit_check_enabled);
        assert!(updated.rule_simulator_enabled);
    }

    #[test]
    fn test_patch_android_root_mode_marks_core_dirty() {
        let base = AppSettings::default();
        assert!(!base.android_root_mode);

        let (updated, affects_core) =
            merge_app_settings_patch(&base, &serde_json::json!({ "android_root_mode": true }))
                .expect("patch android_root_mode");
        assert!(affects_core);
        assert!(updated.android_root_mode);
    }

    #[test]
    fn test_patch_android_per_app_normalizes_and_marks_dirty() {
        let base = AppSettings::default();
        let (updated, affects_core) = merge_app_settings_patch(
            &base,
            &serde_json::json!({
                "android_per_app_mode": "bypass",
                "android_per_app_packages": ["com.tencent.mm", "com.novaproxy.app", " com.example.app ", "bad"]
            }),
        )
        .expect("patch per-app settings");
        assert!(affects_core);
        assert_eq!(
            updated.android_per_app_mode,
            crate::model::AndroidProxyAppMode::Bypass
        );
        assert_eq!(
            updated.android_per_app_packages,
            vec!["com.example.app".to_string(), "com.tencent.mm".to_string()]
        );
    }

    #[test]
    fn test_patch_allow_lan_requires_credentials() {
        let base = AppSettings::default();
        assert!(
            merge_app_settings_patch(&base, &serde_json::json!({ "allow_lan": true })).is_err()
        );
        let (updated, affects_core) = merge_app_settings_patch(
            &base,
            &serde_json::json!({
                "allow_lan": true,
                "allow_lan_username": "lan-user",
                "allow_lan_password": "lan-secret-value"
            }),
        )
        .expect("patch allow_lan with credentials");
        assert!(affects_core);
        assert!(updated.allow_lan);
        assert_eq!(updated.allow_lan_username, "lan-user");
        assert_eq!(updated.allow_lan_password, "lan-secret-value");

        assert!(merge_app_settings_patch(
            &updated,
            &serde_json::json!({ "allow_lan_password": "" })
        )
        .is_err());
        assert!(merge_app_settings_patch(
            &base,
            &serde_json::json!({ "allow_lan_username": "bad:colon" })
        )
        .is_err());
        assert!(merge_app_settings_patch(
            &base,
            &serde_json::json!({ "allow_lan_password": "line1\nline2" })
        )
        .is_err());
    }
}
