//! Client for the privileged TUN service on Windows and macOS.

use crate::model::CoreType;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use crate::system::helper_protocol::compute_file_sha256_sync;
use crate::system::helper_protocol::HelperPongData;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use crate::system::helper_protocol::HelperServiceInfo;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use parking_lot::Mutex;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::sync::LazyLock;
use std::time::Duration;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::time::{Instant, UNIX_EPOCH};

#[cfg(any(target_os = "windows", target_os = "macos", test))]
mod transport;

#[cfg(any(target_os = "windows", target_os = "macos"))]
type FileHashCacheEntry = (u64, u128, String);

#[cfg(any(target_os = "windows", target_os = "macos"))]
static FILE_SHA256_CACHE: LazyLock<Mutex<HashMap<PathBuf, FileHashCacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(any(target_os = "windows", target_os = "macos"))]
static HELPER_PONG_CACHE: LazyLock<Mutex<Option<(Instant, HelperPongData)>>> =
    LazyLock::new(|| Mutex::new(None));

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(super) const HELPER_PONG_CACHE_TTL: Duration = Duration::from_secs(3);

#[cfg(any(target_os = "windows", target_os = "macos"))]
const HELPER_DIGEST_CACHE_TTL: Duration = Duration::from_secs(15);

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(super) fn compute_file_sha256_cached(path: &Path) -> std::io::Result<String> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to hash symlink or non-regular file",
        ));
    }
    let len = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    if mtime_ns != 0 {
        let cache = FILE_SHA256_CACHE.lock();
        if let Some((cached_len, cached_mtime, sha)) = cache.get(path) {
            if *cached_len == len && *cached_mtime == mtime_ns {
                return Ok(sha.clone());
            }
        }
    }
    let sha = compute_file_sha256_sync(path)?;
    if mtime_ns != 0 {
        let mut cache = FILE_SHA256_CACHE.lock();
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert(path.to_path_buf(), (len, mtime_ns, sha.clone()));
    }
    Ok(sha)
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(super) fn record_pong_cache(pong: &HelperPongData) {
    *HELPER_PONG_CACHE.lock() = Some((Instant::now(), pong.clone()));
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(super) fn get_cached_pong(max_age: Duration) -> Option<HelperPongData> {
    let guard = HELPER_PONG_CACHE.lock();
    let (at, pong) = guard.as_ref()?;
    (at.elapsed() <= max_age).then(|| pong.clone())
}

/// Clears cached helper ping and core hash state after helper install/sync/uninstall/core update.
pub fn invalidate_helper_cache() {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        *HELPER_PONG_CACHE.lock() = None;
        FILE_SHA256_CACHE.lock().clear();
    }
}

/// Returns the SHA-256 digest of `core` installed inside the running privileged helper,
/// using a short-lived cache or a fast async ping if needed.
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub async fn helper_core_digest(core: CoreType) -> Option<String> {
    let pong = match get_cached_pong(HELPER_DIGEST_CACHE_TTL) {
        Some(cached) => cached,
        None => ping_helper(Duration::from_millis(250)).await.ok()?,
    };
    pong.installed_cores
        .into_iter()
        .find(|item| item.core == core)
        .map(|item| item.sha256)
}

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
