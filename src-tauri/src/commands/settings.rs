use crate::model::settings::{
    normalize_android_per_app_packages, normalize_ui_theme_for_platform,
    validate_allow_lan_settings,
};
use crate::model::AppSettings;
use crate::monitor::set_verbose_logging;
use tauri::State;

use super::{run_blocking, AppState};

pub use crate::service::settings::*;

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
        settings.ui_theme = normalize_ui_theme_for_platform(&settings.ui_theme);
        settings.android_per_app_packages =
            normalize_android_per_app_packages(&settings.android_per_app_packages);
        validate_allow_lan_settings(&settings)?;
        let prev_settings = state.db.get_app_settings().ok();
        let prev_verbose = prev_settings
            .as_ref()
            .is_some_and(|s| s.verbose_diagnostics);
        state
            .db
            .save_app_settings_with_sync(&settings)
            .map_err(|e| e.to_string())?;
        set_verbose_logging(settings.should_enable_verbose_logging());
        if !prev_verbose && settings.verbose_diagnostics {
            emit_verbose_env_banner(&state, &settings);
        }
        let active_core = state.core_manager.status().active_core;
        let affects_core = prev_settings
            .as_ref()
            .is_none_or(|prev| app_settings_core_config_changed(prev, &settings, active_core));
        if affects_core {
            state.core_manager.mark_config_dirty();
        }
        Ok(settings)
    })
    .await
}

/// Atomically merges a partial JSON patch into the latest persisted `AppSettings` (F-02),
/// preventing stale frontend snapshots from reverting `active_node_id` or concurrent edits.
#[tauri::command]
pub async fn patch_app_settings(
    state: State<'_, AppState>,
    patch: serde_json::Value,
) -> Result<AppSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || apply_app_settings_patch(&state, patch)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_patch_ui_theme_does_not_mark_core_dirty_and_normalizes_empty() {
        let base = AppSettings::default();
        let expected_default = crate::model::settings::default_ui_theme();
        assert_eq!(base.ui_theme, expected_default);

        let (updated, affects_core) =
            merge_app_settings_patch(&base, &serde_json::json!({ "ui_theme": "soft-sketch" }))
                .expect("patch ui_theme");
        assert!(!affects_core);
        assert_eq!(updated.ui_theme, "soft-sketch");

        let (fallback, affects_core_empty) =
            merge_app_settings_patch(&updated, &serde_json::json!({ "ui_theme": "   " }))
                .expect("patch empty ui_theme");
        assert!(!affects_core_empty);
        assert_eq!(fallback.ui_theme, expected_default);

        let (mist_result, affects_core_mist) = merge_app_settings_patch(
            &updated,
            &serde_json::json!({ "ui_theme": "translucent-mist" }),
        )
        .expect("patch mobile-only ui_theme");
        assert!(!affects_core_mist);
        assert_eq!(
            mist_result.ui_theme,
            normalize_ui_theme_for_platform("translucent-mist")
        );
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

    #[test]
    fn test_system_proxy_toggle_dirty_only_when_core_config_actually_changes() {
        let prev = AppSettings {
            system_proxy: false,
            tun_mode: false,
            allow_lan: false,
            ..Default::default()
        };
        let mut next = prev.clone();
        next.system_proxy = true;

        assert!(!app_settings_core_config_changed(
            &prev,
            &next,
            Some(crate::model::CoreType::SingBox)
        ));
        assert!(!app_settings_core_config_changed(
            &prev,
            &next,
            Some(crate::model::CoreType::Mihomo)
        ));
        assert!(app_settings_core_config_changed(
            &prev,
            &next,
            Some(crate::model::CoreType::Xray)
        ));

        let mut lan_prev = prev.clone();
        lan_prev.allow_lan = true;
        let mut lan_next = next.clone();
        lan_next.allow_lan = true;
        assert!(app_settings_core_config_changed(
            &lan_prev,
            &lan_next,
            Some(crate::model::CoreType::SingBox)
        ));

        let mut tun_next = prev.clone();
        tun_next.tun_mode = true;
        assert!(app_settings_core_config_changed(
            &prev,
            &tun_next,
            Some(crate::model::CoreType::SingBox)
        ));
    }
}
