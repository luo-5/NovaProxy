use crate::core::CoreLifecycleState;
use crate::system::{
    check_wintun_status_with_context, get_url_scheme_status as probe_url_scheme_status,
    inspect_helper_service, install_or_sync_helper_service, is_autostart_enabled, is_elevated,
    query_service_state, relaunch_as_admin, set_autostart,
    set_clash_url_scheme as apply_clash_url_scheme, uninstall_helper_service, HelperServiceInfo,
    ServiceState, SysProxySnapshot, SystemProxyManager, UrlSchemeStatus, WintunStatus,
};
use std::time::Duration;
use tauri::{AppHandle, State};
#[cfg(target_os = "android")]
use tauri_plugin_android_vpn::AndroidVpnExt;

use super::core::stop_android_vpn_if_active;
use super::{run_blocking, AppState};

#[tauri::command]
pub async fn get_sysproxy_status() -> Result<SysProxySnapshot, String> {
    run_blocking(|| SystemProxyManager::query_current().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn set_sysproxy(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<SysProxySnapshot, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
        let status = state.core_manager.status();
        let is_running = matches!(status.lifecycle, CoreLifecycleState::Running);

        // NP-P1-01: Apply OS proxy mutation FIRST before persisting preference; when disabling
        // without owning the active snapshot, NEVER clear an unrelated third-party/corporate proxy.
        let snap = if enabled {
            if is_running {
                let active_port = status
                    .local_sysproxy_port
                    .or(status.actual_mixed_port)
                    .unwrap_or(settings.mixed_port);
                let srv = format!("127.0.0.1:{}", active_port);
                state
                    .sysproxy_manager
                    .set_proxy(&srv, None)
                    .map_err(|e| e.to_string())?
            } else {
                // Core is stopped: persist preference without pointing OS proxy to a dead port.
                SystemProxyManager::query_current().map_err(|e| e.to_string())?
            }
        } else if state.sysproxy_manager.is_active() {
            state
                .sysproxy_manager
                .restore_original()
                .map_err(|e| e.to_string())?;
            SystemProxyManager::query_current().map_err(|e| e.to_string())?
        } else {
            // Clear orphaned loopback proxy ONLY if it actually points to our configured/active port.
            let cur = SystemProxyManager::query_current().map_err(|e| e.to_string())?;
            let points_to_local_mixed = cur.enabled
                && cur.server.as_deref().is_some_and(|srv| {
                    let s = srv.trim().to_ascii_lowercase();
                    let expected_port = status.actual_mixed_port.unwrap_or(settings.mixed_port);
                    let local_sp_match = status.local_sysproxy_port.is_some_and(|lp| {
                        s == format!("127.0.0.1:{lp}")
                            || s == format!("localhost:{lp}")
                            || s == format!("[::1]:{lp}")
                    });
                    local_sp_match
                        || s == format!("127.0.0.1:{expected_port}")
                        || s == format!("localhost:{expected_port}")
                        || s == format!("[::1]:{expected_port}")
                        || s == format!("127.0.0.1:{}", settings.mixed_port)
                        || s == format!("localhost:{}", settings.mixed_port)
                        || s == format!("[::1]:{}", settings.mixed_port)
                });
            if points_to_local_mixed {
                state
                    .sysproxy_manager
                    .clear_proxy()
                    .map_err(|e| e.to_string())?
            } else {
                cur
            }
        };

        if let Err(err) = crate::service::settings::apply_app_settings_patch(
            &state,
            serde_json::json!({"system_proxy":enabled}),
        ) {
            // Roll back OS proxy change if persisting preference failed.
            if enabled && state.sysproxy_manager.is_active() {
                let _ = state.sysproxy_manager.restore_original();
            }
            return Err(err);
        }

        Ok(snap)
    })
    .await
}

#[tauri::command]
pub async fn is_process_elevated() -> Result<bool, String> {
    run_blocking(|| Ok(is_elevated())).await
}

#[tauri::command]
pub async fn request_admin_relaunch(
    app: AppHandle,
    state: State<'_, AppState>,
    enable_tun: Option<bool>,
    auto_connect: Option<bool>,
) -> Result<(), String> {
    stop_android_vpn_if_active(&app);
    let _ = state.core_manager.stop().await;
    if state.sysproxy_manager.is_active() {
        let _ = state.sysproxy_manager.restore_original();
    }

    crate::release_single_instance_lock(&app);

    let data_dir_str = state.app_data_dir.to_string_lossy().to_string();
    let mut args = vec!["--elevated-relaunch", "--data-dir", data_dir_str.as_str()];
    if enable_tun.unwrap_or(false) {
        args.push("--enable-tun");
    }
    if auto_connect.unwrap_or(false) {
        args.push("--auto-connect");
    }

    if let Err(err) = relaunch_as_admin(&args) {
        crate::reacquire_single_instance_lock(&app);
        return Err(err.to_string());
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        app_handle.exit(0);
    });
    Ok(())
}

#[tauri::command]
pub async fn get_autostart_status() -> Result<bool, String> {
    run_blocking(|| is_autostart_enabled().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn set_autostart_status(enabled: bool) -> Result<bool, String> {
    run_blocking(move || set_autostart(enabled).map_err(|e| e.to_string())).await
}

pub(super) fn current_wintun_status(state: &AppState) -> WintunStatus {
    let bundled = state.core_manager.cores_dir();
    let override_dir = state.core_manager.effective_updater_cores_dir();
    check_wintun_status_with_context(
        &bundled,
        (override_dir != bundled).then_some(override_dir.as_path()),
        Some(state.core_manager.work_dir()),
    )
}

#[tauri::command]
pub async fn get_helper_service_info(
    state: State<'_, AppState>,
) -> Result<HelperServiceInfo, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let bundled = state.core_manager.cores_dir();
        let override_dir = state.core_manager.effective_updater_cores_dir();
        Ok(inspect_helper_service(
            &bundled,
            (override_dir != bundled).then_some(override_dir.as_path()),
            state.core_manager.work_dir(),
        ))
    })
    .await
}

async fn stop_running_tun_core_before_helper_op(state: &AppState) {
    let status = state.core_manager.status();
    let tun_in_db = state
        .db
        .get_app_settings()
        .map(|s| s.tun_mode)
        .unwrap_or(false);
    let runtime_tun_or_helper = state.core_manager.is_tun_or_helper_session_active().await;
    if runtime_tun_or_helper
        || (tun_in_db
            && matches!(
                status.lifecycle,
                CoreLifecycleState::Running | CoreLifecycleState::Starting
            ))
    {
        tracing::info!(
            "Stopping active TUN/helper core cleanly before NovaProxyHelper install/sync/uninstall to avoid crash/auto-heal race"
        );
        let _ = state.core_manager.stop().await;
        if state.sysproxy_manager.is_active() {
            let _ = state.sysproxy_manager.restore_original();
        }
    }
}

#[tauri::command]
pub async fn install_tun_service(state: State<'_, AppState>) -> Result<WintunStatus, String> {
    let state = state.inner().clone();
    stop_running_tun_core_before_helper_op(&state).await;
    run_blocking(move || {
        let bundled = state.core_manager.cores_dir();
        let override_dir = state.core_manager.effective_updater_cores_dir();
        let _ = install_or_sync_helper_service(
            &bundled,
            (override_dir != bundled).then_some(override_dir.as_path()),
            state.core_manager.work_dir(),
        )?;
        Ok(current_wintun_status(&state))
    })
    .await
}

#[tauri::command]
pub async fn uninstall_tun_service(state: State<'_, AppState>) -> Result<WintunStatus, String> {
    let state = state.inner().clone();
    stop_running_tun_core_before_helper_op(&state).await;
    run_blocking(move || {
        let bundled = state.core_manager.cores_dir();
        let override_dir = state.core_manager.effective_updater_cores_dir();
        let _ = uninstall_helper_service(
            &bundled,
            (override_dir != bundled).then_some(override_dir.as_path()),
            state.core_manager.work_dir(),
        )?;
        Ok(current_wintun_status(&state))
    })
    .await
}

#[tauri::command]
pub async fn get_service_status() -> Result<ServiceState, String> {
    run_blocking(|| query_service_state().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn check_wintun_status(state: State<'_, AppState>) -> Result<WintunStatus, String> {
    let state = state.inner().clone();
    run_blocking(move || Ok(current_wintun_status(&state))).await
}

#[tauri::command]
pub async fn grant_tun_capabilities(state: State<'_, AppState>) -> Result<WintunStatus, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        // B-09: Target only the actually effective core binaries (override takes precedence over bundled)
        // in a single pkexec prompt, avoiding AppImage read-only bundled paths blocking override binaries.
        let cores_dir = state.core_manager.cores_dir();
        let override_dir = state.core_manager.effective_updater_cores_dir();
        let mut target_bins = Vec::new();
        for bin_name in ["sing-box", "mihomo"] {
            let ov_bin = override_dir.join(bin_name);
            let bundled_bin = cores_dir.join(bin_name);
            if ov_bin.is_file() {
                target_bins.push(ov_bin);
            } else if bundled_bin.is_file() {
                target_bins.push(bundled_bin);
            }
        }
        crate::system::grant_linux_tun_capabilities_for_binaries(&target_bins)
            .map_err(|e| e.to_string())?;
        Ok(current_wintun_status(&state))
    })
    .await
}

#[tauri::command]
pub async fn get_url_scheme_status() -> Result<UrlSchemeStatus, String> {
    run_blocking(|| probe_url_scheme_status().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn set_clash_url_scheme(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<UrlSchemeStatus, String> {
    let db = state.db.clone();
    run_blocking(move || {
        let status = apply_clash_url_scheme(enabled).map_err(|e| e.to_string())?;
        db.modify_app_settings_atomic(false, false, |settings| {
            settings.register_clash_scheme = enabled;
            Ok((true, ()))
        })?;
        Ok(status)
    })
    .await
}

#[tauri::command]
pub async fn check_database_integrity(state: State<'_, AppState>) -> Result<bool, String> {
    let db = state.db.clone();
    run_blocking(move || db.check_integrity().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn backup_database(
    state: State<'_, AppState>,
    target_path: String,
) -> Result<(), String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let trimmed = target_path.trim();
        if trimmed.is_empty() {
            return Err("Backup target path cannot be empty".to_string());
        }
        let raw_path = std::path::Path::new(trimmed);
        if raw_path.is_absolute() || trimmed.contains('/') || trimmed.contains('\\') {
            return Err(
                "Backup target must be a relative filename inside the app backups directory"
                    .to_string(),
            );
        }
        let mut comps = raw_path.components();
        let safe_name = match (comps.next(), comps.next()) {
            (Some(std::path::Component::Normal(name)), None) => name
                .to_str()
                .filter(|n| !n.is_empty() && !n.chars().any(char::is_control))
                .ok_or_else(|| "Invalid backup file name".to_string())?,
            _ => {
                return Err(
                    "Backup path must be a single filename without directory traversal".to_string(),
                );
            }
        };

        let backups_dir = state.app_data_dir.join("backups");
        if let Ok(meta) = std::fs::symlink_metadata(&backups_dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(
                    "Refusing to write backup through symlink or non-directory backups path"
                        .to_string(),
                );
            }
        }
        std::fs::create_dir_all(&backups_dir).map_err(|e| e.to_string())?;
        let canonical_backups_dir =
            std::fs::canonicalize(&backups_dir).map_err(|e| e.to_string())?;
        let resolved_target = canonical_backups_dir.join(safe_name);
        if resolved_target.parent() != Some(canonical_backups_dir.as_path()) {
            return Err("Backup target escaped backups directory".to_string());
        }

        let valid_ext = resolved_target
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| {
                matches!(e.to_ascii_lowercase().as_str(), "db" | "sqlite" | "sqlite3")
            });
        if !valid_ext {
            return Err("Backup file must use a .db, .sqlite, or .sqlite3 extension".to_string());
        }

        if let Ok(meta) = std::fs::symlink_metadata(&resolved_target) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(
                    "Refusing to overwrite symlink or directory with database backup".to_string(),
                );
            }
        }

        state
            .db
            .backup_database(&resolved_target)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub async fn check_android_root_available(
    app: AppHandle,
    force_refresh: Option<bool>,
) -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        let force = force_refresh.unwrap_or(false);
        run_blocking(move || app.android_vpn().check_root_available(force)).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, force_refresh);
        Ok(false)
    }
}

#[tauri::command]
pub async fn cleanup_android_root_rules(app: AppHandle) -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        run_blocking(move || app.android_vpn().cleanup_root_rules()).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(true)
    }
}

#[tauri::command]
pub async fn list_android_installed_apps(
    app: AppHandle,
) -> Result<Vec<crate::model::AndroidInstalledApp>, String> {
    #[cfg(target_os = "android")]
    {
        run_blocking(move || {
            let apps = app.android_vpn().list_installed_apps()?;
            Ok(apps
                .into_iter()
                .map(|a| crate::model::AndroidInstalledApp {
                    package_name: a.package_name,
                    label: a.label,
                    is_system: a.is_system,
                    uid: a.uid,
                })
                .collect())
        })
        .await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(Vec::new())
    }
}

#[tauri::command]
pub async fn take_android_pending_tile_action(app: AppHandle) -> Result<Option<String>, String> {
    #[cfg(target_os = "android")]
    {
        run_blocking(move || app.android_vpn().take_pending_tile_action()).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(None)
    }
}
