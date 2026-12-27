//! Client for the privileged TUN service on Windows and macOS.

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use crate::model::CoreType;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use crate::system::helper_protocol::{HelperPongData, HelperServiceInfo};
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use std::path::{Path, PathBuf};
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use std::time::Duration;

#[cfg(any(target_os = "windows", target_os = "macos", test))]
mod transport;

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
pub use windows::{
    inspect_helper_service, install_or_sync_helper_service, ping_helper, ping_helper_blocking,
    ping_helper_on, resolve_bundled_helper_exe, stop_helper_core_blocking, stop_helper_core_on,
    uninstall_helper_service, HelperProcessHandle,
};

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{
    inspect_helper_service, install_or_sync_helper_service, ping_helper, ping_helper_blocking,
    ping_helper_on, resolve_bundled_helper_exe, stop_helper_core_blocking, stop_helper_core_on,
    uninstall_helper_service, HelperProcessHandle,
};

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn resolve_bundled_helper_exe(
    _cores_dir: &Path,
    _override_cores_dir: Option<&Path>,
) -> Option<PathBuf> {
    None
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn ping_helper_blocking(_timeout: Duration) -> Result<HelperPongData, String> {
    Err("Independent TUN helper service is only supported on Windows and macOS".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn stop_helper_core_blocking(_timeout: Duration) -> Result<(), String> {
    Ok(())
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn inspect_helper_service(
    _cores_dir: &Path,
    _override_cores_dir: Option<&Path>,
    _work_dir: &Path,
) -> HelperServiceInfo {
    HelperServiceInfo {
        supported: false,
        service_state: crate::system::service::query_service_state()
            .unwrap_or(crate::system::service::ServiceState::NotInstalled),
        reachable: false,
        needs_sync: false,
        helper_version: None,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: None,
        installed_cores: Vec::new(),
        bundled_helper_present: false,
        active_core: None,
        active_pid: None,
        detail: "Independent TUN helper service is not applicable on this OS.".to_string(),
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn install_or_sync_helper_service(
    _cores_dir: &Path,
    _override_cores_dir: Option<&Path>,
    _work_dir: &Path,
) -> Result<HelperServiceInfo, String> {
    Err(
        "Independent TUN helper service installation is only supported on Windows and macOS"
            .to_string(),
    )
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn uninstall_helper_service(
    _cores_dir: &Path,
    _override_cores_dir: Option<&Path>,
    _work_dir: &Path,
) -> Result<HelperServiceInfo, String> {
    Err(
        "Independent TUN helper service uninstallation is only supported on Windows and macOS"
            .to_string(),
    )
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn _suppress_unused_core_type(_: CoreType) {}

#[cfg(all(test, target_os = "windows"))]
mod tests;
