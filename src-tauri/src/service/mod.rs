pub mod routing;
pub mod runtime;
pub mod settings;
pub mod subscription;

use crate::core::CoreManager;
use crate::monitor::TrafficStatsRecorder;
use crate::storage::Database;
use crate::system::SystemProxyManager;

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub core_manager: CoreManager,
    pub sysproxy_manager: SystemProxyManager,
    pub traffic_stats: TrafficStatsRecorder,
    pub app_data_dir: PathBuf,
    pub app_update_cancel: Arc<AtomicBool>,
    pub app_update_in_progress: Arc<AtomicBool>,
    pub exit_check_cancel: crate::monitor::ExitCheckCancelStore,
    #[cfg(feature = "gui")]
    pub deep_link_tickets: crate::commands::DeepLinkTicketStore,
}

/// Offloads blocking SQLite, filesystem, parsing, QR, or OS calls onto Tokio's blocking pool
/// so Tauri IPC commands never stall the UI / main event loop (especially on Android).
pub(crate) async fn run_blocking<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("Background task panicked: {e}"))?
}
