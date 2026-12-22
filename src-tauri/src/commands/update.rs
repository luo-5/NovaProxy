use crate::core::{
    check_app_update_with_fallback as fetch_app_release_update_with_fallback,
    download_app_update_installer_with_fallback, download_wintun_dll, summarize_components_health,
    AppReleaseCheckResult, AppUpdateInstallResult, AppUpdateProgress, ComponentsHealth,
    CoreBinaryStatus, CoreLifecycleState, CoreUpdateCheckResult, CoreUpdateResult, CoreUpdater,
};
use crate::model::CoreType;
use crate::system::WintunStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(target_os = "windows")]
use std::time::Duration;
#[cfg(target_os = "android")]
use tauri::Manager;
use tauri::{AppHandle, Emitter, State};
#[cfg(target_os = "android")]
use tauri_plugin_android_vpn::AndroidVpnExt;

use super::core::{
    plan_core_request_with_auto_download, rollback_proxies_on_failure, stop_android_vpn_if_active,
    sync_android_vpn_after_start, sync_sysproxy_after_start,
};
use super::system::current_wintun_status;
use super::AppState;

const BUNDLED_CORES_LOCK_JSON: &str = include_str!("../../../cores.lock.json");

pub(super) fn build_core_updater(state: &AppState) -> CoreUpdater {
    let work_dir = state.core_manager.work_dir();
    let lock_path = work_dir
        .parent()
        .unwrap_or(work_dir)
        .join("cores.lock.json");

    if !lock_path.exists() {
        let _ = crate::storage::atomic::atomic_write_file(
            &lock_path,
            BUNDLED_CORES_LOCK_JSON.as_bytes(),
        );
    }

    CoreUpdater::new(state.core_manager.effective_updater_cores_dir(), lock_path)
        .with_bundled_dir(state.core_manager.cores_dir())
}

pub(super) fn resolve_updater_proxy_url(
    state: &AppState,
    use_proxy: Option<bool>,
) -> Option<String> {
    let status = state.core_manager.status();
    let running_port = if matches!(status.lifecycle, CoreLifecycleState::Running) {
        status.actual_mixed_port.or(status.requested_port)
    } else {
        None
    };
    let should_proxy = use_proxy.unwrap_or(running_port.is_some());
    if should_proxy {
        running_port.map(|p| format!("http://127.0.0.1:{p}"))
    } else {
        None
    }
}

#[tauri::command]
pub async fn get_components_health(state: State<'_, AppState>) -> Result<ComponentsHealth, String> {
    let updater = build_core_updater(&state);
    let cores = updater.get_installed_statuses().await;
    let wintun = current_wintun_status(&state);
    Ok(summarize_components_health(
        cores,
        wintun,
        std::env::consts::OS,
        std::env::consts::ARCH,
    ))
}

#[tauri::command]
pub async fn install_wintun_driver(
    app: AppHandle,
    state: State<'_, AppState>,
    use_proxy: Option<bool>,
) -> Result<WintunStatus, String> {
    let target_dir = state.core_manager.effective_updater_cores_dir();
    let proxy_url = resolve_updater_proxy_url(&state, use_proxy);
    let prev_status = state.core_manager.status();
    let app_settings = state.db.get_app_settings().unwrap_or_default();
    let tun_running = app_settings.tun_mode
        && matches!(
            prev_status.lifecycle,
            CoreLifecycleState::Running | CoreLifecycleState::Starting
        );

    // B-10 + NP-P1-04: Stop active TUN core cleanly (propagating stop error) and restore sysproxy
    // before replacing wintun.dll so Windows does not reject overwrite with sharing violation.
    if tun_running {
        state.core_manager.stop().await.map_err(|e| {
            format!("Failed to stop running TUN core before installing Wintun: {e}")
        })?;
        stop_android_vpn_if_active(&app);
        if state.sysproxy_manager.is_active() {
            let _ = state.sysproxy_manager.restore_original();
        }
    }

    let dl_res = download_wintun_dll(&target_dir, proxy_url.as_deref())
        .await
        .map_err(|e| e.to_string());

    if tun_running {
        if let Ok(req) = plan_core_request_with_auto_download(
            &state,
            None,
            prev_status.requested_port,
            None,
            None,
            None,
        )
        .await
        {
            if let Ok(new_status) = state.core_manager.start(req).await {
                sync_sysproxy_after_start(&state, &new_status);
                let _ = sync_android_vpn_after_start(&app, &state, &new_status);
            } else {
                rollback_proxies_on_failure(&app, &state);
            }
        }
    }

    dl_res?;
    Ok(current_wintun_status(&state))
}

fn resolve_updater_proxy_channels(
    state: &AppState,
    use_proxy: Option<bool>,
) -> (Option<String>, Option<String>) {
    let status = state.core_manager.status();
    let running_proxy = if matches!(status.lifecycle, CoreLifecycleState::Running) {
        status
            .actual_mixed_port
            .or(status.requested_port)
            .map(|p| format!("http://127.0.0.1:{p}"))
    } else {
        None
    };

    match use_proxy {
        Some(false) => (None, running_proxy),
        Some(true) | None => (running_proxy, None),
    }
}

#[tauri::command]
pub async fn check_app_update(
    state: State<'_, AppState>,
    use_proxy: Option<bool>,
) -> Result<AppReleaseCheckResult, String> {
    let (primary_proxy, fallback_proxy) = resolve_updater_proxy_channels(&state, use_proxy);
    fetch_app_release_update_with_fallback(primary_proxy.as_deref(), fallback_proxy.as_deref())
        .await
        .map_err(|e| e.to_string())
}

struct UpdateInProgressGuard(Arc<AtomicBool>);

impl Drop for UpdateInProgressGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub fn cancel_app_update_download(state: State<'_, AppState>) -> Result<(), String> {
    state.app_update_cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub async fn download_and_install_app_update(
    app: AppHandle,
    state: State<'_, AppState>,
    use_proxy: Option<bool>,
) -> Result<AppUpdateInstallResult, String> {
    if state
        .app_update_in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("An application update download is already in progress".to_string());
    }
    let _in_progress_guard = UpdateInProgressGuard(state.app_update_in_progress.clone());
    state.app_update_cancel.store(false, Ordering::SeqCst);

    // On Android, `app_cache_dir()` maps to `Context.getCacheDir()` (matching FileProvider
    // `<cache-path name="novaproxy_updates" path="updates/" />` and AndroidVpnPlugin),
    // whereas `cache_dir()` maps to `getExternalCacheDir()`.
    #[cfg(target_os = "android")]
    let updates_dir = app
        .path()
        .app_cache_dir()
        .or_else(|_| app.path().cache_dir())
        .unwrap_or_else(|_| state.app_data_dir.clone())
        .join("updates");
    #[cfg(not(target_os = "android"))]
    let updates_dir = state.app_data_dir.join("updates");

    let (primary_proxy, fallback_proxy) = resolve_updater_proxy_channels(&state, use_proxy);
    let cancel_flag = state.app_update_cancel.clone();
    let progress_app = app.clone();

    let downloaded = match download_app_update_installer_with_fallback(
        &updates_dir,
        primary_proxy.as_deref(),
        fallback_proxy.as_deref(),
        cancel_flag,
        move |progress| {
            let _ = progress_app.emit("app://update-progress", &progress);
        },
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let stage = if matches!(err, crate::core::UpdaterError::Cancelled) {
                "cancelled"
            } else {
                "failed"
            };
            let _ = app.emit(
                "app://update-progress",
                AppUpdateProgress {
                    stage: stage.to_string(),
                    downloaded_bytes: 0,
                    total_bytes: None,
                    percent: None,
                    message: Some(err.to_string()),
                },
            );
            return Err(err.to_string());
        }
    };

    let installer_path = downloaded.installer_path;
    let installer_path_str = installer_path.to_string_lossy().to_string();
    let sha256 = downloaded.sha256;

    #[cfg(target_os = "windows")]
    {
        let install_dir = crate::core::resolve_current_install_dir();
        tracing::info!(
            installer = %installer_path.display(),
            install_dir = ?install_dir,
            sha256 = %sha256,
            "Verified Windows installer; stopping core and launching interactive NSIS setup"
        );

        let _ = state.core_manager.stop().await;
        if state.sysproxy_manager.is_active() {
            if let Err(err) = state.sysproxy_manager.restore_original() {
                tracing::warn!("Failed to restore system proxy before app update: {}", err);
            }
        }
        state.core_manager.logs_buffer().flush_file_writer();
        crate::release_single_instance_lock(&app);

        let launched_dir = match crate::core::launch_windows_nsis_installer(
            &installer_path,
            install_dir.as_deref(),
        ) {
            Ok(dir) => dir,
            Err(err) => {
                crate::reacquire_single_instance_lock(&app);
                let _ = app.emit(
                    "app://update-progress",
                    AppUpdateProgress {
                        stage: "failed".to_string(),
                        downloaded_bytes: 0,
                        total_bytes: None,
                        percent: None,
                        message: Some(err.to_string()),
                    },
                );
                return Err(err.to_string());
            }
        };

        let _ = app.emit(
            "app://update-progress",
            AppUpdateProgress {
                stage: "launching".to_string(),
                downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                total_bytes: downloaded.release.asset_size,
                percent: Some(100),
                message: Some("Installer launched; closing NovaProxy for upgrade".to_string()),
            },
        );

        let exit_app = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(450)).await;
            exit_app.exit(0);
        });

        Ok(AppUpdateInstallResult {
            status: "installer_launched".to_string(),
            installer_path: installer_path_str,
            sha256,
            target_install_dir: launched_dir,
            will_exit: true,
            message: "Windows installer launched with previous installation path; exiting app..."
                .to_string(),
        })
    }

    #[cfg(target_os = "android")]
    {
        let can_install = app
            .android_vpn()
            .can_request_package_installs()
            .unwrap_or(false);
        if !can_install {
            let res = match app.android_vpn().install_apk(&installer_path_str) {
                Ok(r) => r,
                Err(err) => {
                    tracing::error!(
                        installer = %installer_path.display(),
                        error = %err,
                        "Failed to open Android unknown-sources settings for APK update"
                    );
                    let _ = app.emit(
                        "app://update-progress",
                        AppUpdateProgress {
                            stage: "failed".to_string(),
                            downloaded_bytes: 0,
                            total_bytes: None,
                            percent: None,
                            message: Some(err.clone()),
                        },
                    );
                    return Err(err);
                }
            };
            let _ = app.emit(
                "app://update-progress",
                AppUpdateProgress {
                    stage: "permission_required".to_string(),
                    downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                    total_bytes: downloaded.release.asset_size,
                    percent: Some(100),
                    message: Some(res.message.clone()),
                },
            );
            return Ok(AppUpdateInstallResult {
                status: "permission_required".to_string(),
                installer_path: installer_path_str,
                sha256,
                target_install_dir: None,
                will_exit: false,
                message: res.message,
            });
        }

        tracing::info!(
            installer = %installer_path.display(),
            sha256 = %sha256,
            "Verified Android APK; stopping VPN/core and opening Android PackageInstaller"
        );
        stop_android_vpn_if_active(&app);
        let _ = state.core_manager.stop().await;
        state.core_manager.logs_buffer().flush_file_writer();

        let res = match app.android_vpn().install_apk(&installer_path_str) {
            Ok(r) => r,
            Err(err) => {
                tracing::error!(
                    installer = %installer_path.display(),
                    error = %err,
                    "Failed to launch Android PackageInstaller"
                );
                let _ = app.emit(
                    "app://update-progress",
                    AppUpdateProgress {
                        stage: "failed".to_string(),
                        downloaded_bytes: 0,
                        total_bytes: None,
                        percent: None,
                        message: Some(err.clone()),
                    },
                );
                return Err(err);
            }
        };
        let stage = if res.status == "permission_required" {
            "permission_required"
        } else {
            "launching"
        };
        let _ = app.emit(
            "app://update-progress",
            AppUpdateProgress {
                stage: stage.to_string(),
                downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                total_bytes: downloaded.release.asset_size,
                percent: Some(100),
                message: Some(res.message.clone()),
            },
        );
        Ok(AppUpdateInstallResult {
            status: if res.status == "permission_required" {
                "permission_required".to_string()
            } else {
                "installer_launched".to_string()
            },
            installer_path: installer_path_str,
            sha256,
            target_install_dir: None,
            will_exit: false,
            message: res.message,
        })
    }

    #[cfg(target_os = "macos")]
    {
        tracing::info!(
            installer = %installer_path.display(),
            sha256 = %sha256,
            "Verified macOS DMG; stopping core and opening disk image"
        );
        let _ = state.core_manager.stop().await;
        if state.sysproxy_manager.is_active() {
            let _ = state.sysproxy_manager.restore_original();
        }
        state.core_manager.logs_buffer().flush_file_writer();

        std::process::Command::new("open")
            .arg(&installer_path)
            .spawn()
            .map_err(|e| format!("Failed to mount macOS DMG installer: {e}"))?;

        let _ = app.emit(
            "app://update-progress",
            AppUpdateProgress {
                stage: "launching".to_string(),
                downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                total_bytes: downloaded.release.asset_size,
                percent: Some(100),
                message: Some("Opened verified macOS DMG installer".to_string()),
            },
        );
        Ok(AppUpdateInstallResult {
            status: "opened_externally".to_string(),
            installer_path: installer_path_str,
            sha256,
            target_install_dir: None,
            will_exit: false,
            message:
                "Mounted verified macOS DMG; drag NovaProxy to Applications to finish updating."
                    .to_string(),
        })
    }

    #[cfg(target_os = "linux")]
    {
        let lower_name = installer_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_appimage = lower_name.ends_with(".appimage");
        if is_appimage {
            crate::core::process::ensure_executable(&installer_path);
        }

        let open_target = if is_appimage {
            updates_dir.clone()
        } else {
            installer_path.clone()
        };
        let open_res = std::process::Command::new("xdg-open")
            .arg(&open_target)
            .spawn();
        if open_res.is_err() && !is_appimage {
            let _ = std::process::Command::new("xdg-open")
                .arg(&updates_dir)
                .spawn();
        }

        let _ = app.emit(
            "app://update-progress",
            AppUpdateProgress {
                stage: "launching".to_string(),
                downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                total_bytes: downloaded.release.asset_size,
                percent: Some(100),
                message: Some(format!("Verified package ready at {installer_path_str}")),
            },
        );
        Ok(AppUpdateInstallResult {
            status: "opened_externally".to_string(),
            installer_path: installer_path_str.clone(),
            sha256,
            target_install_dir: Some(updates_dir.to_string_lossy().to_string()),
            will_exit: false,
            message: if is_appimage {
                format!("Verified AppImage saved and marked executable at {installer_path_str}")
            } else {
                format!("Opened verified Linux package at {installer_path_str}")
            },
        })
    }

    #[cfg(not(any(
        target_os = "windows",
        target_os = "android",
        target_os = "macos",
        target_os = "linux"
    )))]
    {
        Ok(AppUpdateInstallResult {
            status: "opened_externally".to_string(),
            installer_path: installer_path_str,
            sha256,
            target_install_dir: None,
            will_exit: false,
            message: "Verified installer downloaded.".to_string(),
        })
    }
}

#[tauri::command]
pub async fn get_core_versions(
    state: State<'_, AppState>,
) -> Result<Vec<CoreBinaryStatus>, String> {
    let updater = build_core_updater(&state);
    Ok(updater.get_installed_statuses().await)
}

#[tauri::command]
pub async fn check_core_update(
    state: State<'_, AppState>,
    core: CoreType,
    use_proxy: Option<bool>,
) -> Result<CoreUpdateCheckResult, String> {
    let updater = build_core_updater(&state);
    let proxy_url = resolve_updater_proxy_url(&state, use_proxy);
    updater
        .check_for_update(core, proxy_url.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn install_core_update(
    app: AppHandle,
    state: State<'_, AppState>,
    core: CoreType,
    use_proxy: Option<bool>,
) -> Result<CoreUpdateResult, String> {
    let updater = build_core_updater(&state);
    let proxy_url = resolve_updater_proxy_url(&state, use_proxy);

    // Download & verify official release SHA-256 via running proxy BEFORE stopping a locked binary
    let (check, candidate_path) = updater
        .download_core_candidate(core, proxy_url.as_deref())
        .await
        .map_err(|e| e.to_string())?;

    let prev_status = state.core_manager.status();
    let restart_needed = matches!(
        prev_status.lifecycle,
        CoreLifecycleState::Running | CoreLifecycleState::Starting
    ) && (prev_status.active_core == Some(core)
        || prev_status.upstream_core == Some(core));

    if restart_needed {
        stop_android_vpn_if_active(&app);
        state.core_manager.stop().await.map_err(|e| e.to_string())?;
    }

    let install_res = updater
        .finalize_candidate_update(core, check, &candidate_path, None)
        .await
        .map_err(|e| e.to_string());

    if restart_needed {
        let restart_err: Option<String> = match plan_core_request_with_auto_download(
            &state,
            None,
            prev_status.requested_port,
            None,
            None,
            None,
        )
        .await
        {
            Ok(req) => match state.core_manager.start(req).await {
                Ok(new_status) => {
                    sync_sysproxy_after_start(&state, &new_status);
                    if let Err(vpn_err) = sync_android_vpn_after_start(&app, &state, &new_status) {
                        let _ = state.core_manager.stop().await;
                        rollback_proxies_on_failure(&app, &state);
                        Some(format!("Android VPN sync failed after restart: {vpn_err}"))
                    } else {
                        None
                    }
                }
                Err(start_err) => {
                    rollback_proxies_on_failure(&app, &state);
                    Some(format!("Failed to restart core after update: {start_err}"))
                }
            },
            Err(plan_err) => {
                rollback_proxies_on_failure(&app, &state);
                Some(format!(
                    "Failed to plan core restart after update: {plan_err}"
                ))
            }
        };
        if let Some(err) = restart_err {
            return match install_res {
                Ok(res) => Err(format!(
                    "Core '{}' updated to {}, but failed to resume running state: {}",
                    res.core, res.new_version, err
                )),
                Err(install_err) => Err(format!("{install_err} (and restart failed: {err})")),
            };
        }
    }

    install_res
}
