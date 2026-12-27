mod asset;
mod core_update;
mod download;
mod installer;
pub(crate) mod release;
#[cfg(test)]
mod tests;
pub(crate) mod transaction;

pub use asset::{
    extract_semver_token, parse_github_asset_sha256_digest, parse_release_checksum_for_asset,
    summarize_components_health,
};
pub use core_update::{
    apply_binary_update_with_rollback, verify_core_binary_exec, verify_core_binary_exec_cached,
    CoreUpdater,
};
pub use download::{
    download_app_update_installer, download_app_update_installer_with_fallback, download_wintun_dll,
};
#[cfg(target_os = "windows")]
pub use installer::launch_windows_nsis_installer;
pub use installer::{
    build_windows_nsis_dir_arg, normalize_windows_install_dir, resolve_current_install_dir,
    verify_installer_file_magic,
};
pub use release::{check_app_update, check_app_update_with_fallback};

use crate::model::CoreType;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
#[cfg(test)]
use ts_rs::TS;

#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Invalid proxy URL '{0}': {1}")]
    InvalidProxy(String, String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Zip archive error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("No compatible release asset found for {core} in release {tag}")]
    AssetNotFound { core: CoreType, tag: String },
    #[error("Executable '{0}' not found inside downloaded archive")]
    BinaryMissingInArchive(String),
    #[error("SHA-256 checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("SHA-256 checksum verification unavailable: {0}")]
    ChecksumUnavailable(String),
    #[error("Archive error: {0}")]
    Archive(String),
    #[error("Unsupported operation on this platform: {0}")]
    UnsupportedOnPlatform(String),
    #[error("Verification failed and rolled back to previous binary for {core}: {reason}")]
    VerificationFailedRolledBack { core: CoreType, reason: String },
    #[error("No compatible installer asset found for {os}/{arch} in release {tag}")]
    AppAssetNotFound {
        os: String,
        arch: String,
        tag: String,
    },
    #[error("App update download was cancelled")]
    Cancelled,
    #[error("Downloaded installer failed validation: {0}")]
    InvalidInstaller(String),
    #[error("Failed to launch installer: {0}")]
    LaunchFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreLockEntry {
    pub version: String,
    pub sha256: String,
    pub url: String,
}

pub type CoresLockMap = BTreeMap<String, CoreLockEntry>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreUpdateCheckResult {
    pub core: CoreType,
    pub current_version: Option<String>,
    pub latest_version: String,
    pub has_update: bool,
    pub download_url: String,
    pub asset_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreUpdateResult {
    pub core: CoreType,
    pub previous_version: Option<String>,
    pub new_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreBinaryStatus {
    pub core: CoreType,
    pub installed: bool,
    pub installed_version: Option<String>,
    pub lock_version: Option<String>,
    pub sha256: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct AppReleaseCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    #[serde(default)]
    pub release_notes: Option<String>,
    #[serde(default)]
    pub asset_name: Option<String>,
    #[serde(default)]
    pub download_url: Option<String>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub asset_size: Option<u64>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub can_auto_install: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct AppUpdateProgress {
    pub stage: String,
    #[cfg_attr(test, ts(type = "number"))]
    pub downloaded_bytes: u64,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub total_bytes: Option<u64>,
    pub percent: Option<u8>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct AppUpdateInstallResult {
    pub status: String,
    pub installer_path: String,
    pub sha256: String,
    #[serde(default)]
    pub target_install_dir: Option<String>,
    pub will_exit: bool,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct DownloadedAppInstaller {
    pub release: AppReleaseCheckResult,
    pub installer_path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct ComponentsHealth {
    pub cores: Vec<CoreBinaryStatus>,
    pub wintun: crate::system::WintunStatus,
    pub missing_components: Vec<String>,
    pub all_ready: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GithubRelease {
    pub(super) tag_name: String,
    #[serde(default)]
    pub(super) html_url: Option<String>,
    #[serde(default)]
    pub(super) published_at: Option<String>,
    #[serde(default)]
    pub(super) body: Option<String>,
    #[serde(default)]
    pub(super) assets: Vec<GithubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GithubAsset {
    pub(super) name: String,
    pub(super) browser_download_url: String,
    #[serde(default)]
    pub(super) size: Option<u64>,
    #[serde(default)]
    pub(super) digest: Option<String>,
}

/// Masks credentials inside a proxy URL before surfacing it in error messages or logs.
pub(crate) fn redact_proxy_url(raw_proxy: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(raw_proxy) {
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("***"));
            return parsed.to_string();
        }
        return parsed.to_string();
    }
    if let Some((prefix, rest)) = raw_proxy.split_once("://") {
        if let Some((_, host_part)) = rest.rsplit_once('@') {
            return format!("{prefix}://***@{host_part}");
        }
    }
    if let Some((_, host_part)) = raw_proxy.rsplit_once('@') {
        return format!("***@{host_part}");
    }
    raw_proxy.to_string()
}

/// Builds a `reqwest::Client` optionally routed through the current local proxy (B-10):
/// splits connect/read timeouts so slow connections do not abort large binary downloads,
/// and explicitly calls `.no_proxy()` when `proxy_url` is `None`.
pub fn build_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client, UpdaterError> {
    build_http_client_with_timeouts(
        proxy_url,
        Duration::from_secs(15),
        Duration::from_secs(60),
        None,
    )
}

/// Builds a fast-failing `reqwest::Client` for small release metadata (`releases/latest`,
/// `SHA256SUMS.txt`, and `SHA256SUMS.txt.minisig`) so unreachable direct channels fail over
/// to proxy or Minisign-verified mirror fallbacks within seconds instead of stalling.
pub(super) fn build_metadata_http_client(
    proxy_url: Option<&str>,
) -> Result<reqwest::Client, UpdaterError> {
    build_http_client_with_timeouts(
        proxy_url,
        Duration::from_secs(5),
        Duration::from_secs(10),
        Some(Duration::from_secs(10)),
    )
}

fn build_http_client_with_timeouts(
    proxy_url: Option<&str>,
    connect_timeout: Duration,
    read_timeout: Duration,
    total_timeout: Option<Duration>,
) -> Result<reqwest::Client, UpdaterError> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("NovaProxy-CoreUpdater/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout);

    if let Some(total) = total_timeout {
        builder = builder.timeout(total);
    }

    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy = reqwest::Proxy::all(raw_proxy)
            .map_err(|e| UpdaterError::InvalidProxy(redact_proxy_url(raw_proxy), e.to_string()))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    Ok(builder.build()?)
}

/// Computes the uppercase hex SHA-256 digest of a file
pub fn compute_file_sha256(path: &Path) -> Result<String, UpdaterError> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode_upper(hasher.finalize()))
}

/// Async wrapper that offloads large-file SHA-256 hashing onto Tokio's blocking pool
/// so verifying multi-dozen-MB installers or core archives never stalls async worker threads.
pub(super) async fn compute_file_sha256_async(path: PathBuf) -> Result<String, UpdaterError> {
    tokio::task::spawn_blocking(move || compute_file_sha256(&path))
        .await
        .map_err(|err| UpdaterError::Io(std::io::Error::other(err)))?
}
