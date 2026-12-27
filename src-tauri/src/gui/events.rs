//! Forward core events and synchronize platform proxy state on crash or recovery.
#[cfg(target_os = "android")]
use crate::commands;
use crate::commands::AppState;
use crate::core::{CoreEventSink, CoreLifecycleState, CoreStatusInfo};
use crate::monitor::CoreLogEntry;
use tauri::{AppHandle, Emitter, Manager};
#[cfg(target_os = "android")]
use tauri_plugin_android_vpn::AndroidVpnExt;

pub(super) struct TauriEventSink {
    pub(super) app_handle: AppHandle,
}

impl CoreEventSink for TauriEventSink {
    fn on_log(&self, entry: &CoreLogEntry) {
        // Avoid waking up a tray-hidden desktop WebView with live log events;
        // logs remain safely buffered in LogRingBuffer and disk files.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(win) = self.app_handle.get_webview_window("main") {
            if matches!(win.is_visible(), Ok(false)) {
                return;
            }
        }
        let _ = self.app_handle.emit("core://log", entry);
    }

    fn on_runtime_detail(&self, status: &CoreStatusInfo) {
        let _ = self.app_handle.emit("core://status", status);
    }

    fn on_status_change(&self, status: &CoreStatusInfo) {
        self.on_runtime_detail(status);
        // Automatically roll back system proxy / Android VPN on unexpected crash so the host
        // never gets stranded pointing at a dead loopback port, and re-sync system proxy if
        // auto-recovery reassigned the mixed inbound port.
        if let Some(state) = self.app_handle.try_state::<AppState>() {
            match status.lifecycle {
                CoreLifecycleState::Crashed { .. } => {
                    if state.sysproxy_manager.is_active() {
                        if let Err(err) = state.sysproxy_manager.restore_original() {
                            tracing::warn!(
                                "Failed to restore system proxy after core crash: {}",
                                err
                            );
                        }
                    }
                    #[cfg(target_os = "android")]
                    {
                        commands::stop_android_traffic_notifier();
                        if let Err(err) = self.app_handle.android_vpn().stop_vpn() {
                            tracing::warn!("Failed to stop Android VPN after core crash: {}", err);
                        }
                    }
                }
                CoreLifecycleState::Running => {
                    if let Ok(settings) = state.db.get_app_settings() {
                        if settings.system_proxy && !settings.tun_mode {
                            let port = status
                                .local_sysproxy_port
                                .or(status.actual_mixed_port)
                                .unwrap_or(settings.mixed_port);
                            let srv = format!("127.0.0.1:{}", port);
                            if let Err(err) = state.sysproxy_manager.set_proxy(&srv, None) {
                                tracing::warn!(
                                    "Failed to re-sync system proxy after core recovery: {}",
                                    err
                                );
                            }
                        }
                        #[cfg(target_os = "android")]
                        if settings.tun_mode {
                            if let Err(err) = commands::sync_android_vpn_after_start(
                                &self.app_handle,
                                &state,
                                status,
                            ) {
                                tracing::warn!(
                                    "Failed to re-sync Android VPN after core recovery: {}",
                                    err
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}
