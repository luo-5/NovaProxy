//! Forward core events and synchronize platform proxy state on crash or recovery.
#[cfg(target_os = "android")]
use crate::commands;
use crate::commands::AppState;
use crate::core::{CoreEventSink, CoreLifecycleState, CoreStatusInfo};
use crate::monitor::CoreLogEntry;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, Emitter, Manager};
#[cfg(target_os = "android")]
use tauri_plugin_android_vpn::AndroidVpnExt;

pub(super) struct TauriEventSink {
    pub(super) app_handle: AppHandle,
    pub(super) sysproxy_was_active_on_crash: AtomicBool,
}

impl CoreEventSink for TauriEventSink {
    fn on_log(&self, entry: &CoreLogEntry) {
        // Gate live `core://log` IPC events so WebView is never flooded while the user
        // is on other pages (Dashboard / Proxies / Settings) or when the window is hidden;
        // logs remain safely buffered in LogRingBuffer and persistent rolling log files.
        if !crate::monitor::is_live_log_stream_enabled() {
            return;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(win) = self.app_handle.get_webview_window("main") {
            if matches!(win.is_visible(), Ok(false)) || matches!(win.is_minimized(), Ok(true)) {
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
        // never gets stranded pointing at a dead loopback port. Foreground starts manage their
        // own single-shot OS proxy & Android VPN sync; background auto-recovery uses `on_auto_recovered`.
        if let Some(state) = self.app_handle.try_state::<AppState>() {
            match status.lifecycle {
                CoreLifecycleState::Stopped => {
                    self.sysproxy_was_active_on_crash
                        .store(false, Ordering::SeqCst);
                }
                CoreLifecycleState::Crashed { .. } => {
                    let was_active = state.sysproxy_manager.is_active();
                    self.sysproxy_was_active_on_crash
                        .store(was_active, Ordering::SeqCst);
                    if was_active {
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
                _ => {}
            }
        }
    }

    fn on_auto_recovered(&self, status: &CoreStatusInfo) {
        let Some(state) = self.app_handle.try_state::<AppState>() else {
            return;
        };
        let cur = state.core_manager.status();
        if cur.lifecycle != CoreLifecycleState::Running || cur.instance_id != status.instance_id {
            return;
        }
        let tun_session = state.core_manager.is_active_session_tun();
        if self
            .sysproxy_was_active_on_crash
            .swap(false, Ordering::SeqCst)
            && !tun_session
        {
            if let Some(port) = cur.local_sysproxy_port.or(cur.actual_mixed_port) {
                let srv = format!("127.0.0.1:{port}");
                if let Err(err) = state.sysproxy_manager.set_proxy(&srv, None) {
                    tracing::warn!(
                        "Failed to re-sync system proxy after core recovery: {}",
                        err
                    );
                }
            }
        }
        #[cfg(target_os = "android")]
        if tun_session {
            if let Err(err) = commands::sync_android_vpn_after_start(&self.app_handle, &state, &cur)
            {
                tracing::warn!("Failed to re-sync Android VPN after core recovery: {}", err);
            }
        }
    }
}
