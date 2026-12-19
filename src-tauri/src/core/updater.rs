use crate::core::process::{configure_command_no_window, ensure_executable};
use crate::model::CoreType;
use flate2::read::GzDecoder;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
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
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: Option<u64>,
}

/// Builds a `reqwest::Client` optionally routed through the current local proxy (B-10):
/// splits connect/read timeouts so slow connections do not abort large binary downloads,
/// and explicitly calls `.no_proxy()` when `proxy_url` is `None`.
pub fn build_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client, UpdaterError> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("NovaProxy-CoreUpdater/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60));

    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy = reqwest::Proxy::all(raw_proxy)
            .map_err(|e| UpdaterError::InvalidProxy(raw_proxy.to_string(), e.to_string()))?;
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

/// Cached version output keyed by `(canonical_path, file_len, modified_secs)` to avoid
/// repeatedly spawning 3 Go binaries on every Dashboard mount.
type VersionCacheMap = HashMap<PathBuf, (u64, u64, String)>;
static VERSION_PROBE_CACHE: OnceLock<Mutex<VersionCacheMap>> = OnceLock::new();

fn version_cache() -> &'static Mutex<VersionCacheMap> {
    VERSION_PROBE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn binary_cache_key(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

/// Cached variant of `verify_core_binary_exec` for fast status/health probes.
pub async fn verify_core_binary_exec_cached(
    core: CoreType,
    binary_path: &Path,
) -> Result<String, String> {
    if let Some((len, mtime)) = binary_cache_key(binary_path) {
        if let Some((c_len, c_mtime, c_ver)) = version_cache().lock().get(binary_path) {
            if *c_len == len && *c_mtime == mtime {
                return Ok(c_ver.clone());
            }
        }
        let ver = verify_core_binary_exec(core, binary_path).await?;
        version_cache()
            .lock()
            .insert(binary_path.to_path_buf(), (len, mtime, ver.clone()));
        return Ok(ver);
    }
    verify_core_binary_exec(core, binary_path).await
}

/// Selects the most specific official SHA-256 checksum asset for `target_asset_name`,
/// strictly excluding detached signatures (`.sig`, `.asc`, `.minisig`, etc.) and
/// architecture-specific checksums belonging to other archives.
fn select_checksum_asset<'a>(
    assets: &'a [GithubAsset],
    target_asset_name: &str,
) -> Option<&'a GithubAsset> {
    let target_lower = target_asset_name.to_ascii_lowercase();
    let is_excluded = |lower: &str| {
        lower.ends_with(".sig")
            || lower.ends_with(".asc")
            || lower.ends_with(".minisig")
            || lower.ends_with(".pem")
            || lower.ends_with(".pub")
            || lower.ends_with(".sbom")
            || lower.ends_with(".json")
            || lower.ends_with(".zst")
            || lower.ends_with(".gz")
            || lower.ends_with(".zip")
            || lower.ends_with(".exe")
            || lower.ends_with(".deb")
            || lower.ends_with(".rpm")
    };

    for suffix in [".dgst", ".sha256", ".sha256sum", ".sha256.txt"] {
        let exact = format!("{target_lower}{suffix}");
        if let Some(found) = assets.iter().find(|a| a.name.to_ascii_lowercase() == exact) {
            return Some(found);
        }
    }

    assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        if is_excluded(&lower) {
            return false;
        }
        lower == "checksums.txt"
            || lower == "checksums"
            || lower == "sha256sums"
            || lower == "sha256sums.txt"
            || lower == "sha256sum.txt"
            || lower == "sha256.txt"
            || ((lower.contains("sha256") || lower.contains("checksum"))
                && !lower.contains(".tar.")
                && !lower.contains(".zip")
                && !lower.contains(".gz")
                && !lower.contains(".deb")
                && !lower.contains(".rpm")
                && !lower.contains("amd64")
                && !lower.contains("arm64")
                && !lower.contains("386")
                && !lower.contains("windows")
                && !lower.contains("linux")
                && !lower.contains("darwin"))
    })
}

/// Parses an official release checksum file (`.dgst` for Xray, `SHA256SUMS` / `checksums.txt` for sing-box/mihomo)
/// and extracts the expected 64-char hex SHA-256 digest for `asset_name`.
pub fn parse_release_checksum_for_asset(text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim().to_ascii_lowercase();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Xray `.dgst` format: `SHA2-256= <64-hex>` or `SHA256= <64-hex>`
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            let key = lhs.trim().to_ascii_uppercase();
            if key == "SHA2-256" || key == "SHA256" {
                let candidate = rhs.trim();
                if candidate.len() == 64 && candidate.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Some(candidate.to_ascii_uppercase());
                }
            }
        }
        // Standard sha256sum format: `<64-hex>  <filename>`
        let mut parts = trimmed.split_whitespace();
        if let (Some(hash), Some(fname)) = (parts.next(), parts.next()) {
            let cleaned_fname = fname.trim_start_matches('*').to_ascii_lowercase();
            if hash.len() == 64
                && hash.chars().all(|c| c.is_ascii_hexdigit())
                && (cleaned_fname == target || cleaned_fname.ends_with(&format!("/{target}")))
            {
                return Some(hash.to_ascii_uppercase());
            }
        }
    }
    None
}

/// Verifies that a core binary executes its version flag (`version` / `-v`) and returns the version output
pub async fn verify_core_binary_exec(core: CoreType, binary_path: &Path) -> Result<String, String> {
    if !binary_path.exists() {
        return Err(format!("Binary does not exist: {}", binary_path.display()));
    }
    ensure_executable(binary_path);

    let mut cmd = Command::new(binary_path);
    cmd.kill_on_drop(true);
    configure_command_no_window(&mut cmd);

    match core {
        CoreType::SingBox => {
            cmd.arg("version");
        }
        CoreType::Mihomo => {
            cmd.arg("-v");
        }
        CoreType::Xray => {
            cmd.arg("version");
        }
    }

    let output = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .map_err(|_| "Version command timed out".to_string())?
        .map_err(|e| format!("Failed to execute binary: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "Binary exited with status {}: {}",
            output.status,
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().unwrap_or("").trim().to_string();
    Ok(first_line)
}

/// Atomically installs `candidate_binary` to `target_binary`, verifies execution,
/// and automatically rolls back to the backup if verification fails.
pub async fn apply_binary_update_with_rollback(
    core: CoreType,
    target_binary: &Path,
    candidate_binary: &Path,
    expected_sha256: Option<&str>,
) -> Result<String, UpdaterError> {
    let actual_sha256 = compute_file_sha256(candidate_binary)?;
    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        if !actual_sha256.eq_ignore_ascii_case(expected) {
            return Err(UpdaterError::ChecksumMismatch {
                expected: expected.to_ascii_uppercase(),
                actual: actual_sha256,
            });
        }
    }

    if let Some(parent) = target_binary.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let backup_path = PathBuf::from(format!("{}.bak", target_binary.display()));
    let had_existing = target_binary.exists();

    if had_existing {
        if backup_path.exists() {
            let _ = std::fs::remove_file(&backup_path);
        }
        std::fs::rename(target_binary, &backup_path)?;
    }

    if let Err(copy_err) = std::fs::copy(candidate_binary, target_binary) {
        if had_existing && backup_path.exists() {
            let _ = std::fs::rename(&backup_path, target_binary);
        }
        return Err(UpdaterError::Io(copy_err));
    }

    match verify_core_binary_exec(core, target_binary).await {
        Ok(_version_line) => {
            if backup_path.exists() {
                let _ = std::fs::remove_file(&backup_path);
            }
            let _ = std::fs::remove_file(candidate_binary);
            Ok(actual_sha256)
        }
        Err(reason) => {
            // Rollback!
            let _ = std::fs::remove_file(target_binary);
            if had_existing && backup_path.exists() {
                let _ = std::fs::rename(&backup_path, target_binary);
            }
            let _ = std::fs::remove_file(candidate_binary);
            Err(UpdaterError::VerificationFailedRolledBack { core, reason })
        }
    }
}

fn github_repo_for_core(core: CoreType) -> &'static str {
    match core {
        CoreType::SingBox => "SagerNet/sing-box",
        CoreType::Mihomo => "MetaCubeX/mihomo",
        CoreType::Xray => "XTLS/Xray-core",
    }
}

fn select_platform_asset(core: CoreType, assets: &[GithubAsset]) -> Option<&GithubAsset> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;

    match (core, os, arch) {
        // ---- sing-box ----
        (CoreType::SingBox, "windows", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-windows-amd64.zip")),
        (CoreType::SingBox, "windows", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-windows-arm64.zip")),
        (CoreType::SingBox, "macos", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-darwin-arm64.tar.gz")),
        (CoreType::SingBox, "macos", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-darwin-amd64.tar.gz")),
        (CoreType::SingBox, "linux", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-linux-amd64.tar.gz")),
        (CoreType::SingBox, "linux", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-linux-arm64.tar.gz")),
        (CoreType::SingBox, "android", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-android-arm64.tar.gz")),
        (CoreType::SingBox, "android", "arm") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-android-arm.tar.gz")),
        (CoreType::SingBox, "android", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-android-amd64.tar.gz")),

        // ---- mihomo ----
        (CoreType::Mihomo, "windows", "x86_64") => assets
            .iter()
            .find(|a| {
                a.name.starts_with("mihomo-windows-amd64-compatible-") && a.name.ends_with(".zip")
            })
            .or_else(|| {
                assets.iter().find(|a| {
                    a.name.starts_with("mihomo-windows-amd64-") && a.name.ends_with(".zip")
                })
            }),
        (CoreType::Mihomo, "windows", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-windows-arm64-") && a.name.ends_with(".zip")),
        (CoreType::Mihomo, "macos", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-darwin-arm64-v") && a.name.ends_with(".gz"))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.starts_with("mihomo-darwin-arm64-") && a.name.ends_with(".gz"))
            }),
        (CoreType::Mihomo, "macos", "x86_64") => assets
            .iter()
            .find(|a| {
                a.name.starts_with("mihomo-darwin-amd64-compatible-") && a.name.ends_with(".gz")
            })
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.starts_with("mihomo-darwin-amd64-") && a.name.ends_with(".gz"))
            }),
        (CoreType::Mihomo, "linux", "x86_64") => assets
            .iter()
            .find(|a| {
                a.name.starts_with("mihomo-linux-amd64-compatible-") && a.name.ends_with(".gz")
            })
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.starts_with("mihomo-linux-amd64-") && a.name.ends_with(".gz"))
            }),
        (CoreType::Mihomo, "linux", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-linux-arm64-v") && a.name.ends_with(".gz"))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.starts_with("mihomo-linux-arm64-") && a.name.ends_with(".gz"))
            }),
        (CoreType::Mihomo, "android", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-android-arm64-v8-") && a.name.ends_with(".gz")),
        (CoreType::Mihomo, "android", "arm") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-android-armv7-") && a.name.ends_with(".gz")),
        (CoreType::Mihomo, "android", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-android-amd64-") && a.name.ends_with(".gz")),

        // ---- xray ----
        (CoreType::Xray, "windows", "x86_64") => {
            assets.iter().find(|a| a.name == "Xray-windows-64.zip")
        }
        (CoreType::Xray, "windows", "aarch64") => assets
            .iter()
            .find(|a| a.name == "Xray-windows-arm64-v8a.zip"),
        (CoreType::Xray, "macos", "aarch64") => {
            assets.iter().find(|a| a.name == "Xray-macos-arm64-v8a.zip")
        }
        (CoreType::Xray, "macos", "x86_64") => {
            assets.iter().find(|a| a.name == "Xray-macos-64.zip")
        }
        (CoreType::Xray, "linux", "x86_64") => {
            assets.iter().find(|a| a.name == "Xray-linux-64.zip")
        }
        (CoreType::Xray, "linux", "aarch64") => {
            assets.iter().find(|a| a.name == "Xray-linux-arm64-v8a.zip")
        }
        (CoreType::Xray, "android", "aarch64") => assets
            .iter()
            .find(|a| a.name == "Xray-android-arm64-v8a.zip"),
        (CoreType::Xray, "android", "x86_64") => {
            assets.iter().find(|a| a.name == "Xray-android-amd64.zip")
        }
        _ => None,
    }
}

fn normalize_version_tag(v: &str) -> String {
    v.trim().trim_start_matches('v').to_ascii_lowercase()
}

fn is_version_token(token: &str) -> bool {
    let body = token
        .strip_prefix('v')
        .or_else(|| token.strip_prefix('V'))
        .unwrap_or(token);
    let core_part = body.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core_part.split('.').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

/// Extracts a version token (e.g. `1.14.6`, `v1.19.34`, `26.11.9`) from `verify_core_binary_exec` output.
pub fn extract_semver_token(raw: &str) -> Option<String> {
    for raw_tok in raw.split_whitespace() {
        let cleaned = raw_tok.trim_matches(|c: char| {
            matches!(c, ',' | ';' | ')' | '(' | '[' | ']' | ':' | '"' | '\'')
        });
        if is_version_token(cleaned) {
            return Some(cleaned.to_string());
        }
    }
    None
}

/// Summarizes component readiness across installed core binaries and OS TUN prerequisites.
/// `sing-box` is the sole mandatory primary core across all platforms (`mihomo` and `xray`
/// are optional / on-demand cores so lean packages stay small without raising false missing-core alarms).
pub fn summarize_components_health(
    cores: Vec<CoreBinaryStatus>,
    wintun: crate::system::WintunStatus,
    os: &str,
    _arch: &str,
) -> ComponentsHealth {
    let mut missing_components = Vec::new();

    let singbox_installed = cores
        .iter()
        .any(|s| s.core == CoreType::SingBox && s.installed);
    if !singbox_installed {
        missing_components.push(CoreType::SingBox.as_str().to_string());
    }

    if os == "windows" && !wintun.wintun_present {
        missing_components.push("wintun.dll".to_string());
    }

    let all_ready = missing_components.is_empty();
    ComponentsHealth {
        cores,
        wintun,
        missing_components,
        all_ready,
    }
}

fn detect_linux_pkg_preference() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("APPIMAGE").is_some() {
            return Some("appimage");
        }
        if let Ok(os_release) = std::fs::read_to_string("/etc/os-release") {
            let lower = os_release.to_ascii_lowercase();
            if lower.contains("debian")
                || lower.contains("ubuntu")
                || lower.contains("linuxmint")
                || lower.contains("pop!_os")
                || lower.contains("kali")
                || lower.contains("raspbian")
            {
                return Some("deb");
            }
            if lower.contains("fedora")
                || lower.contains("rhel")
                || lower.contains("centos")
                || lower.contains("rocky")
                || lower.contains("almalinux")
                || lower.contains("opensuse")
                || lower.contains("suse")
            {
                return Some("rpm");
            }
        }
        Some("appimage")
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn is_candidate_release_installer(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !(lower.contains("novaproxy-debug")
        || lower.ends_with(".txt")
        || lower.ends_with(".sha256")
        || lower.ends_with(".sig")
        || lower.ends_with(".asc")
        || lower.ends_with("-portable.zip")
        || lower.ends_with("-portable.tar.gz")
        || lower.ends_with(".app.tar.gz"))
}

fn select_app_release_asset_for<'a>(
    os: &str,
    arch: &str,
    linux_pkg_hint: Option<&str>,
    assets: &'a [GithubAsset],
) -> Option<&'a GithubAsset> {
    let candidates: Vec<&GithubAsset> = assets
        .iter()
        .filter(|a| is_candidate_release_installer(&a.name))
        .collect();

    match (os, arch) {
        ("windows", "x86_64") => candidates
            .iter()
            .copied()
            .find(|a| {
                let l = a.name.to_ascii_lowercase();
                l.ends_with("_x64-setup.exe") || l.ends_with("-x64-setup.exe")
            })
            .or_else(|| {
                candidates.iter().copied().find(|a| {
                    let l = a.name.to_ascii_lowercase();
                    (l.contains("x64") || l.contains("amd64") || l.contains("x86_64"))
                        && l.ends_with("-setup.exe")
                })
            }),
        ("windows", "aarch64") => candidates
            .iter()
            .copied()
            .find(|a| {
                let l = a.name.to_ascii_lowercase();
                l.ends_with("_arm64-setup.exe") || l.ends_with("-arm64-setup.exe")
            })
            .or_else(|| {
                candidates.iter().copied().find(|a| {
                    let l = a.name.to_ascii_lowercase();
                    (l.contains("arm64") || l.contains("aarch64")) && l.ends_with("-setup.exe")
                })
            }),
        ("android", _) => candidates
            .iter()
            .copied()
            .find(|a| {
                a.name
                    .to_ascii_lowercase()
                    .ends_with("-android-universal.apk")
            })
            .or_else(|| {
                candidates
                    .iter()
                    .copied()
                    .find(|a| a.name.to_ascii_lowercase().ends_with(".apk"))
            }),
        ("macos", "aarch64") => candidates.iter().copied().find(|a| {
            let l = a.name.to_ascii_lowercase();
            (l.contains("aarch64") || l.contains("arm64")) && l.ends_with(".dmg")
        }),
        ("macos", "x86_64") => candidates.iter().copied().find(|a| {
            let l = a.name.to_ascii_lowercase();
            (l.contains("x64") || l.contains("x86_64") || l.contains("amd64"))
                && l.ends_with(".dmg")
        }),
        ("linux", "x86_64") => {
            let find_ext = |ext: &str| {
                candidates.iter().copied().find(|a| {
                    let l = a.name.to_ascii_lowercase();
                    (l.contains("amd64") || l.contains("x86_64")) && l.ends_with(ext)
                })
            };
            let order: [&str; 3] = match linux_pkg_hint {
                Some("deb") => [".deb", ".appimage", ".rpm"],
                Some("rpm") => [".rpm", ".appimage", ".deb"],
                _ => [".appimage", ".deb", ".rpm"],
            };
            order.into_iter().find_map(find_ext)
        }
        ("linux", "aarch64") => {
            let find_ext = |ext: &str| {
                candidates.iter().copied().find(|a| {
                    let l = a.name.to_ascii_lowercase();
                    (l.contains("arm64") || l.contains("aarch64")) && l.ends_with(ext)
                })
            };
            let order: [&str; 3] = match linux_pkg_hint {
                Some("rpm") => [".rpm", ".deb", ".appimage"],
                Some("appimage") => [".appimage", ".deb", ".rpm"],
                _ => [".deb", ".rpm", ".appimage"],
            };
            order.into_iter().find_map(find_ext)
        }
        _ => None,
    }
}

fn sanitize_asset_filename(asset_name: &str) -> Result<String, UpdaterError> {
    let fname = Path::new(asset_name)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty() && !s.contains('/') && !s.contains('\\') && *s != "." && *s != ".."
        })
        .ok_or_else(|| {
            UpdaterError::InvalidInstaller(format!(
                "Invalid release asset filename: '{asset_name}'"
            ))
        })?;
    Ok(fname.to_string())
}

/// Validates installer extension and leading/trailing file magic bytes to guard against
/// corrupted files, truncated transfers, or HTML error pages before invoking OS installers.
pub fn verify_installer_file_magic(path: &Path, asset_name: &str) -> Result<(), UpdaterError> {
    use std::io::{Seek, SeekFrom};

    let lower = asset_name.to_ascii_lowercase();
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len < 64 {
        return Err(UpdaterError::InvalidInstaller(format!(
            "Installer '{asset_name}' is unexpectedly small ({len} bytes)"
        )));
    }
    let mut head = [0u8; 64];
    file.read_exact(&mut head)?;

    if lower.ends_with(".exe") {
        if !head.starts_with(b"MZ") {
            return Err(UpdaterError::InvalidInstaller(
                "Windows installer does not start with valid PE 'MZ' magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".apk") {
        if !head.starts_with(b"PK\x03\x04") {
            return Err(UpdaterError::InvalidInstaller(
                "Android APK does not start with valid ZIP 'PK' magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".deb") {
        if !head.starts_with(b"!<arch>\n") {
            return Err(UpdaterError::InvalidInstaller(
                "Debian package does not start with valid ar archive magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".rpm") {
        if !head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
            return Err(UpdaterError::InvalidInstaller(
                "RPM package does not start with valid RPM magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".appimage") {
        if !head.starts_with(b"\x7FELF") {
            return Err(UpdaterError::InvalidInstaller(
                "AppImage does not start with valid ELF magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".dmg") {
        if len < 512 {
            return Err(UpdaterError::InvalidInstaller(
                "macOS DMG image is too small to contain a valid UDIF trailer".to_string(),
            ));
        }
        let head_str = String::from_utf8_lossy(&head).to_ascii_lowercase();
        if head_str.trim_start().starts_with("<html")
            || head_str.trim_start().starts_with("<!doctype")
        {
            return Err(UpdaterError::InvalidInstaller(
                "macOS DMG download returned an HTML error page instead of a disk image"
                    .to_string(),
            ));
        }
        let mut trailer = [0u8; 4];
        file.seek(SeekFrom::End(-512))?;
        file.read_exact(&mut trailer)?;
        let valid_dmg = &trailer == b"koly"
            || head.starts_with(b"BZh")
            || head.starts_with(b"\x78\x9C")
            || head.starts_with(b"\x78\x01")
            || head.starts_with(b"\xFD7zXZ\0")
            || head.starts_with(b"koly");
        if !valid_dmg {
            return Err(UpdaterError::InvalidInstaller(
                "macOS DMG image lacks a recognized UDIF/compressed header".to_string(),
            ));
        }
        return Ok(());
    }

    Err(UpdaterError::InvalidInstaller(format!(
        "Unsupported installer extension for '{asset_name}'"
    )))
}

/// Normalizes a Windows installation directory path for NSIS `/D=<path>`:
/// strips extended-length `\\?\` prefix and trailing path separators (preserving drive roots like `C:\`)
/// and rejects control characters or embedded double quotes.
pub fn normalize_windows_install_dir(raw_dir: &Path) -> Option<String> {
    let raw = raw_dir.to_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or_else(|| raw.to_string());
    let mut normalized = stripped.replace('/', "\\");
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    if normalized.is_empty() || normalized.chars().any(|c| c.is_control() || c == '"') {
        return None;
    }
    Some(normalized)
}

/// Constructs the NSIS `/D=<dir>` command-line token.
/// Per NSIS specification, `/D=` MUST be the final argument and MUST NOT be quoted even when the
/// path contains spaces or non-ASCII characters (use `CommandExt::raw_arg` on Windows).
pub fn build_windows_nsis_dir_arg(install_dir: &Path) -> Option<String> {
    normalize_windows_install_dir(install_dir).map(|dir| format!("/D={dir}"))
}

/// Resolves the directory containing the currently running NovaProxy executable.
pub fn resolve_current_install_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
}

/// Launches the downloaded Windows NSIS installer in interactive GUI mode (never `/S`),
/// passing `/D=<install_dir>` as the final unquoted raw argument so the wizard defaults
/// to the existing installation directory.
#[cfg(target_os = "windows")]
pub fn launch_windows_nsis_installer(
    installer_path: &Path,
    install_dir: Option<&Path>,
) -> Result<Option<String>, UpdaterError> {
    use std::os::windows::process::CommandExt;

    if !installer_path.exists() {
        return Err(UpdaterError::LaunchFailed(format!(
            "Installer not found at {}",
            installer_path.display()
        )));
    }
    let normalized_dir = install_dir.and_then(normalize_windows_install_dir);
    let mut cmd = std::process::Command::new(installer_path);
    if let Some(dir_arg) = install_dir.and_then(build_windows_nsis_dir_arg) {
        // NSIS requires /D=<path> as the last unquoted argument; raw_arg bypasses Rust's
        // automatic quoting when paths contain spaces.
        cmd.raw_arg(dir_arg);
    }
    cmd.spawn()
        .map_err(|e| UpdaterError::LaunchFailed(format!("Failed to launch NSIS setup: {e}")))?;
    Ok(normalized_dir)
}

async fn fetch_release_asset_sha256(
    client: &reqwest::Client,
    release: &GithubRelease,
    asset_name: &str,
) -> Result<String, UpdaterError> {
    let checksum_asset = select_checksum_asset(&release.assets, asset_name).ok_or_else(|| {
        UpdaterError::ChecksumUnavailable(format!(
            "Release '{}' does not publish SHA256SUMS.txt for '{}'",
            release.tag_name, asset_name
        ))
    })?;
    let txt = match client
        .get(&checksum_asset.browser_download_url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
    {
        Ok(resp) => resp.text().await.map_err(|e| {
            UpdaterError::ChecksumUnavailable(format!(
                "Failed to read checksum asset '{}': {}",
                checksum_asset.name, e
            ))
        })?,
        Err(primary_err) => {
            return Err(UpdaterError::ChecksumUnavailable(format!(
                "Failed to download checksum asset '{}': {}",
                checksum_asset.name, primary_err
            )));
        }
    };
    parse_release_checksum_for_asset(&txt, asset_name).ok_or_else(|| {
        UpdaterError::ChecksumUnavailable(format!(
            "Checksum asset '{}' does not contain a valid SHA-256 entry for '{}'",
            checksum_asset.name, asset_name
        ))
    })
}

fn build_app_release_check_result(
    release: &GithubRelease,
    matched_asset: Option<&GithubAsset>,
    expected_sha256: Option<String>,
) -> AppReleaseCheckResult {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let curr_norm = normalize_version_tag(&current_version);
    let latest_norm = normalize_version_tag(&release.tag_name);
    let has_update = match (
        semver::Version::parse(&curr_norm),
        semver::Version::parse(&latest_norm),
    ) {
        (Ok(curr), Ok(latest)) => latest > curr,
        _ => curr_norm != latest_norm,
    };

    let release_url = release.html_url.clone().unwrap_or_else(|| {
        format!(
            "https://github.com/luo-5/NovaProxy/releases/tag/{}",
            release.tag_name
        )
    });

    let can_auto_install = matched_asset.is_some();
    AppReleaseCheckResult {
        current_version,
        latest_version: release.tag_name.clone(),
        has_update,
        release_url,
        published_at: release.published_at.clone(),
        release_notes: release
            .body
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(4000).collect()),
        asset_name: matched_asset.map(|a| a.name.clone()),
        download_url: matched_asset.map(|a| a.browser_download_url.clone()),
        asset_size: matched_asset.and_then(|a| a.size),
        expected_sha256,
        can_auto_install,
    }
}

/// Checks GitHub Releases for a newer version of NovaProxy itself, resolving the matching
/// platform installer asset and official SHA-256 digest from `SHA256SUMS.txt`.
pub async fn check_app_update(
    proxy_url: Option<&str>,
) -> Result<AppReleaseCheckResult, UpdaterError> {
    let client = build_http_client(proxy_url)?;
    let url = "https://api.github.com/repos/luo-5/NovaProxy/releases/latest";
    let release: GithubRelease = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let linux_hint = detect_linux_pkg_preference();
    let matched_asset = select_app_release_asset_for(
        std::env::consts::OS,
        std::env::consts::ARCH,
        linux_hint,
        &release.assets,
    );

    let expected_sha256 = if let Some(asset) = matched_asset {
        match fetch_release_asset_sha256(&client, &release, &asset.name).await {
            Ok(hex_hash) => Some(hex_hash),
            Err(err) => {
                tracing::warn!(
                    asset = %asset.name,
                    error = %err,
                    "Failed to prefetch SHA256SUMS.txt during update check"
                );
                None
            }
        }
    } else {
        None
    };

    Ok(build_app_release_check_result(
        &release,
        matched_asset,
        expected_sha256,
    ))
}

async fn stream_download_to_part<F>(
    client: &reqwest::Client,
    url: &str,
    part_path: &Path,
    fallback_total: Option<u64>,
    cancel_flag: &AtomicBool,
    on_progress: &mut F,
) -> Result<(String, u64), UpdaterError>
where
    F: FnMut(AppUpdateProgress),
{
    let mut response = client.get(url).send().await?.error_for_status()?;
    let total_bytes = response.content_length().or(fallback_total);

    if part_path.exists() {
        let _ = std::fs::remove_file(part_path);
    }
    let mut file = tokio::fs::File::create(part_path).await?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    let mut last_percent: Option<u8> = None;

    on_progress(AppUpdateProgress {
        stage: "downloading".to_string(),
        downloaded_bytes: 0,
        total_bytes,
        percent: total_bytes.map(|_| 0),
        message: None,
    });

    while let Some(chunk) = response.chunk().await? {
        if cancel_flag.load(Ordering::Relaxed) {
            drop(file);
            let _ = std::fs::remove_file(part_path);
            on_progress(AppUpdateProgress {
                stage: "cancelled".to_string(),
                downloaded_bytes: downloaded,
                total_bytes,
                percent: total_bytes.and_then(|t| {
                    downloaded
                        .saturating_mul(100)
                        .checked_div(t)
                        .map(|p| p.min(100) as u8)
                }),
                message: Some("Download cancelled".to_string()),
            });
            return Err(UpdaterError::Cancelled);
        }
        file.write_all(&chunk).await?;
        hasher.update(&chunk);
        downloaded = downloaded.saturating_add(chunk.len() as u64);

        let pct = total_bytes.and_then(|t| {
            downloaded
                .saturating_mul(100)
                .checked_div(t)
                .map(|p| p.min(100) as u8)
        });
        let pct_advanced = pct.is_some() && pct != last_percent;
        if pct_advanced || last_emit.elapsed() >= Duration::from_millis(120) {
            last_emit = Instant::now();
            last_percent = pct;
            on_progress(AppUpdateProgress {
                stage: "downloading".to_string(),
                downloaded_bytes: downloaded,
                total_bytes,
                percent: pct,
                message: None,
            });
        }
    }

    file.flush().await?;
    drop(file);

    on_progress(AppUpdateProgress {
        stage: "downloading".to_string(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        percent: Some(100),
        message: None,
    });

    Ok((hex::encode_upper(hasher.finalize()), downloaded))
}

fn cleanup_stale_update_files(updates_dir: &Path, keep_file_name: &str) {
    let Ok(entries) = std::fs::read_dir(updates_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy() != keep_file_name {
            let path = entry.path();
            if path.is_file() {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// Downloads and strictly verifies (Fail-Closed SHA-256 + installer magic bytes) the latest
/// NovaProxy installer for the current OS/architecture into `updates_dir`.
/// Reuses an already-downloaded installer in `updates_dir` if its SHA-256 & magic bytes match
/// (avoiding duplicate downloads when retrying after Android permission grants).
pub async fn download_app_update_installer<F>(
    updates_dir: &Path,
    proxy_url: Option<&str>,
    cancel_flag: Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<DownloadedAppInstaller, UpdaterError>
where
    F: FnMut(AppUpdateProgress),
{
    on_progress(AppUpdateProgress {
        stage: "checking".to_string(),
        downloaded_bytes: 0,
        total_bytes: None,
        percent: None,
        message: None,
    });

    if cancel_flag.load(Ordering::Relaxed) {
        return Err(UpdaterError::Cancelled);
    }

    let client = build_http_client(proxy_url)?;
    let api_url = "https://api.github.com/repos/luo-5/NovaProxy/releases/latest";
    let release: GithubRelease = client
        .get(api_url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let linux_hint = detect_linux_pkg_preference();
    let asset = select_app_release_asset_for(
        std::env::consts::OS,
        std::env::consts::ARCH,
        linux_hint,
        &release.assets,
    )
    .ok_or_else(|| UpdaterError::AppAssetNotFound {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        tag: release.tag_name.clone(),
    })?;

    // Fail-Closed: official SHA-256 from SHA256SUMS.txt is strictly mandatory for app updates.
    let expected_sha256 = fetch_release_asset_sha256(&client, &release, &asset.name).await?;
    let safe_name = sanitize_asset_filename(&asset.name)?;
    std::fs::create_dir_all(updates_dir)?;

    let final_path = updates_dir.join(&safe_name);
    let check_result =
        build_app_release_check_result(&release, Some(asset), Some(expected_sha256.clone()));

    // Reuse previously verified installer if intact (e.g. Android retry after enabling unknown sources)
    if final_path.is_file() {
        if let Ok(existing_sha) = compute_file_sha256(&final_path) {
            if existing_sha.eq_ignore_ascii_case(&expected_sha256)
                && verify_installer_file_magic(&final_path, &safe_name).is_ok()
            {
                let size = std::fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);
                on_progress(AppUpdateProgress {
                    stage: "verifying".to_string(),
                    downloaded_bytes: size,
                    total_bytes: Some(size),
                    percent: Some(100),
                    message: Some("Verified cached installer".to_string()),
                });
                return Ok(DownloadedAppInstaller {
                    release: check_result,
                    installer_path: final_path,
                    sha256: existing_sha,
                });
            }
        }
        let _ = std::fs::remove_file(&final_path);
    }

    let part_path = updates_dir.join(format!("{safe_name}.part"));
    let (actual_sha256, downloaded_bytes) = match stream_download_to_part(
        &client,
        &asset.browser_download_url,
        &part_path,
        asset.size,
        &cancel_flag,
        &mut on_progress,
    )
    .await
    {
        Ok(res) => res,
        Err(UpdaterError::Cancelled) => return Err(UpdaterError::Cancelled),
        Err(primary_err) => {
            if cancel_flag.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&part_path);
                return Err(UpdaterError::Cancelled);
            }
            // Safe mirror fallback because integrity is cryptographically pinned to official SHA256SUMS.txt
            let mirror_url = format!("https://ghfast.top/{}", asset.browser_download_url);
            tracing::warn!(
                asset = %safe_name,
                error = %primary_err,
                "Direct GitHub installer download failed; falling back to verified mirror"
            );
            stream_download_to_part(
                &client,
                &mirror_url,
                &part_path,
                asset.size,
                &cancel_flag,
                &mut on_progress,
            )
            .await
            .map_err(|mirror_err| match mirror_err {
                UpdaterError::Cancelled => UpdaterError::Cancelled,
                _ => primary_err,
            })?
        }
    };

    on_progress(AppUpdateProgress {
        stage: "verifying".to_string(),
        downloaded_bytes,
        total_bytes: asset.size.or(Some(downloaded_bytes)),
        percent: Some(100),
        message: None,
    });

    if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
        let _ = std::fs::remove_file(&part_path);
        return Err(UpdaterError::ChecksumMismatch {
            expected: expected_sha256,
            actual: actual_sha256,
        });
    }

    if let Err(err) = verify_installer_file_magic(&part_path, &safe_name) {
        let _ = std::fs::remove_file(&part_path);
        return Err(err);
    }

    if final_path.exists() {
        let _ = std::fs::remove_file(&final_path);
    }
    std::fs::rename(&part_path, &final_path)?;
    cleanup_stale_update_files(updates_dir, &safe_name);

    Ok(DownloadedAppInstaller {
        release: check_result,
        installer_path: final_path,
        sha256: actual_sha256,
    })
}

/// Downloads and atomically installs `wintun.dll` into `target_dir` on Windows.
pub async fn download_wintun_dll(
    target_dir: &Path,
    proxy_url: Option<&str>,
) -> Result<PathBuf, UpdaterError> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (target_dir, proxy_url);
        Err(UpdaterError::UnsupportedOnPlatform(
            "wintun.dll download is only supported on Windows".to_string(),
        ))
    }

    #[cfg(target_os = "windows")]
    {
        let arch_sub = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => {
                return Err(UpdaterError::UnsupportedOnPlatform(format!(
                    "Unsupported Windows architecture for wintun.dll: {other}"
                )));
            }
        };
        let expected_entry = format!("wintun/bin/{arch_sub}/wintun.dll");

        const WINTUN_0_14_1_ZIP_SHA256: &str =
            "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51";

        let client = build_http_client(proxy_url)?;
        let bytes = client
            .get("https://www.wintun.net/builds/wintun-0.14.1.zip")
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;

        let actual_zip_sha256 = hex::encode_upper(Sha256::digest(&bytes));
        if !actual_zip_sha256.eq_ignore_ascii_case(WINTUN_0_14_1_ZIP_SHA256) {
            return Err(UpdaterError::ChecksumMismatch {
                expected: WINTUN_0_14_1_ZIP_SHA256.to_string(),
                actual: actual_zip_sha256,
            });
        }

        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
        let mut dll_bytes: Option<Vec<u8>> = None;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            if entry.is_dir() {
                continue;
            }
            let normalized = entry.name().replace('\\', "/");
            if normalized.eq_ignore_ascii_case(&expected_entry) {
                let mut buf = Vec::with_capacity(entry.size() as usize);
                entry.read_to_end(&mut buf)?;
                dll_bytes = Some(buf);
                break;
            }
        }

        let dll_bytes = dll_bytes
            .ok_or_else(|| UpdaterError::BinaryMissingInArchive("wintun.dll".to_string()))?;
        if !dll_bytes.starts_with(b"MZ") {
            return Err(UpdaterError::Archive(
                "Downloaded wintun.dll is not a valid PE binary".to_string(),
            ));
        }

        std::fs::create_dir_all(target_dir)?;
        let dest_path = target_dir.join("wintun.dll");
        crate::storage::atomic_write_file(&dest_path, &dll_bytes)?;

        Ok(dest_path)
    }
}

/// Manages checking and updating core binaries with lockfile persistence
pub struct CoreUpdater {
    cores_dir: PathBuf,
    lock_file_path: PathBuf,
    bundled_cores_dir: Option<PathBuf>,
}

impl CoreUpdater {
    pub fn new(cores_dir: impl Into<PathBuf>, lock_file_path: impl Into<PathBuf>) -> Self {
        Self {
            cores_dir: cores_dir.into(),
            lock_file_path: lock_file_path.into(),
            bundled_cores_dir: None,
        }
    }

    pub fn with_bundled_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.bundled_cores_dir = Some(dir.into());
        self
    }

    pub fn read_lock_file(&self) -> CoresLockMap {
        if !self.lock_file_path.exists() {
            return BTreeMap::new();
        }
        match std::fs::read_to_string(&self.lock_file_path) {
            Ok(s) => match serde_json::from_str(s.trim_start_matches('\u{feff}')) {
                Ok(map) => map,
                Err(err) => {
                    tracing::warn!(
                        path = %self.lock_file_path.display(),
                        error = %err,
                        "Corrupted cores.lock.json detected; ignoring invalid contents"
                    );
                    BTreeMap::new()
                }
            },
            Err(err) => {
                tracing::warn!(
                    path = %self.lock_file_path.display(),
                    error = %err,
                    "Failed to read cores.lock.json"
                );
                BTreeMap::new()
            }
        }
    }

    pub fn write_lock_file(&self, map: &CoresLockMap) -> Result<(), UpdaterError> {
        let json = serde_json::to_string_pretty(map)?;
        crate::storage::atomic::atomic_write_file(&self.lock_file_path, json.as_bytes())?;
        Ok(())
    }

    pub async fn check_for_update(
        &self,
        core: CoreType,
        proxy_url: Option<&str>,
    ) -> Result<CoreUpdateCheckResult, UpdaterError> {
        let client = build_http_client(proxy_url)?;
        let url = format!(
            "https://api.github.com/repos/{}/releases/latest",
            github_repo_for_core(core)
        );
        let release: GithubRelease = client
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let asset = select_platform_asset(core, &release.assets).ok_or_else(|| {
            UpdaterError::AssetNotFound {
                core,
                tag: release.tag_name.clone(),
            }
        })?;

        let lock_map = self.read_lock_file();
        let mut current_version = lock_map.get(core.as_str()).map(|e| e.version.clone());
        if current_version.is_none() {
            let user_bin = self.cores_dir.join(core.binary_name());
            let fallback_bin = if user_bin.exists() {
                Some(user_bin)
            } else {
                self.bundled_cores_dir
                    .as_ref()
                    .map(|d| d.join(core.binary_name()))
                    .filter(|p| p.exists())
            };
            if let Some(bin) = fallback_bin {
                if let Ok(output) = verify_core_binary_exec(core, &bin).await {
                    current_version = extract_semver_token(&output);
                }
            }
        }

        let has_update = match &current_version {
            Some(curr) => is_newer_version_tag(curr, &release.tag_name),
            None => true,
        };

        Ok(CoreUpdateCheckResult {
            core,
            current_version,
            latest_version: release.tag_name,
            has_update,
            download_url: asset.browser_download_url.clone(),
            asset_name: asset.name.clone(),
        })
    }

    pub fn cores_dir(&self) -> &Path {
        &self.cores_dir
    }

    /// Queries actual executable versions on disk alongside `cores.lock.json` metadata.
    /// Probes all 3 cores concurrently using the metadata-keyed version cache so Dashboard
    /// cold start avoids spawning sequential Go subprocesses.
    pub async fn get_installed_statuses(&self) -> Vec<CoreBinaryStatus> {
        let lock_map = self.read_lock_file();

        let probe_one = |core: CoreType| {
            let user_bin = self.cores_dir.join(core.binary_name());
            let bundled_bin = self
                .bundled_cores_dir
                .as_ref()
                .map(|d| d.join(core.binary_name()));
            let lock_entry = lock_map.get(core.as_str()).cloned();
            async move {
                let (bin_opt, source) = if user_bin.exists() {
                    (Some(user_bin), Some("user".to_string()))
                } else if let Some(b) = bundled_bin.filter(|p| p.exists()) {
                    (Some(b), Some("bundled".to_string()))
                } else {
                    (None, None)
                };

                let installed = bin_opt.is_some();
                let binary_path = bin_opt.as_ref().map(|p| p.to_string_lossy().to_string());
                let installed_version = if let Some(bin) = &bin_opt {
                    verify_core_binary_exec_cached(core, bin).await.ok()
                } else {
                    None
                };

                CoreBinaryStatus {
                    core,
                    installed,
                    installed_version,
                    lock_version: lock_entry.as_ref().map(|e| e.version.clone()),
                    sha256: lock_entry.as_ref().map(|e| e.sha256.clone()),
                    source,
                    binary_path,
                }
            }
        };

        let (sb, mi, xr) = tokio::join!(
            probe_one(CoreType::SingBox),
            probe_one(CoreType::Mihomo),
            probe_one(CoreType::Xray)
        );
        vec![sb, mi, xr]
    }

    /// Downloads & extracts a candidate binary update to temp staging BEFORE stopping the live core
    /// (allowing the download itself to traverse the currently running local proxy).
    /// When the upstream GitHub Release publishes an official checksum asset (`.dgst` / `SHA256SUMS`),
    /// the downloaded archive is strictly verified against that SHA-256 digest before extraction.
    pub async fn download_core_candidate(
        &self,
        core: CoreType,
        proxy_url: Option<&str>,
    ) -> Result<(CoreUpdateCheckResult, PathBuf), UpdaterError> {
        #[cfg(target_os = "android")]
        {
            let _ = (core, proxy_url);
            Err(UpdaterError::UnsupportedOnPlatform(
                "In-app binary replacement on Android is restricted by W^X; update via APK release"
                    .to_string(),
            ))
        }

        #[cfg(not(target_os = "android"))]
        {
            let client = build_http_client(proxy_url)?;
            let api_url = format!(
                "https://api.github.com/repos/{}/releases/latest",
                github_repo_for_core(core)
            );
            let release: GithubRelease = client
                .get(&api_url)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;

            let asset = select_platform_asset(core, &release.assets).ok_or_else(|| {
                UpdaterError::AssetNotFound {
                    core,
                    tag: release.tag_name.clone(),
                }
            })?;

            // Fail closed: require an official SHA-256 checksum asset in the GitHub Release.
            let cs_asset = select_checksum_asset(&release.assets, &asset.name).ok_or_else(|| {
                UpdaterError::ChecksumUnavailable(format!(
                    "Release '{}' for {} does not publish an official SHA-256 checksum asset for '{}'",
                    release.tag_name, core, asset.name
                ))
            })?;

            let resp = client
                .get(&cs_asset.browser_download_url)
                .send()
                .await
                .and_then(|r| r.error_for_status())
                .map_err(|e| {
                    UpdaterError::ChecksumUnavailable(format!(
                        "Failed to download checksum asset '{}': {}",
                        cs_asset.name, e
                    ))
                })?;
            let txt = resp.text().await.map_err(|e| {
                UpdaterError::ChecksumUnavailable(format!(
                    "Failed to read checksum asset '{}': {}",
                    cs_asset.name, e
                ))
            })?;
            let expected_archive_sha256 = parse_release_checksum_for_asset(&txt, &asset.name)
                .ok_or_else(|| {
                    UpdaterError::ChecksumUnavailable(format!(
                        "Checksum asset '{}' does not contain a valid SHA-256 entry for '{}'",
                        cs_asset.name, asset.name
                    ))
                })?;

            let temp_dir =
                std::env::temp_dir().join(format!("novaproxy_updater_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&temp_dir)?;
            let archive_path = temp_dir.join(&asset.name);

            // Download official asset with bounded streaming size; third-party mirror fallback is
            // disabled by default unless explicitly opted in via `NOVAPROXY_ALLOW_MIRROR_FALLBACK=1`.
            let allow_mirror = std::env::var("NOVAPROXY_ALLOW_MIRROR_FALLBACK")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let mut download_resp = match client
                .get(&asset.browser_download_url)
                .send()
                .await
                .and_then(|r| r.error_for_status())
            {
                Ok(resp) => resp,
                Err(primary_err) => {
                    if allow_mirror {
                        let mirror_url =
                            format!("https://ghfast.top/{}", asset.browser_download_url);
                        match client
                            .get(&mirror_url)
                            .send()
                            .await
                            .and_then(|r| r.error_for_status())
                        {
                            Ok(r) => r,
                            Err(_) => {
                                let _ = std::fs::remove_dir_all(&temp_dir);
                                return Err(UpdaterError::Http(primary_err));
                            }
                        }
                    } else {
                        let _ = std::fs::remove_dir_all(&temp_dir);
                        return Err(UpdaterError::Http(primary_err));
                    }
                }
            };

            const MAX_CORE_ARCHIVE_BYTES: u64 = 150 * 1024 * 1024;
            let mut out_file = tokio::fs::File::create(&archive_path).await?;
            let mut written: u64 = 0;
            while let Some(chunk) = download_resp.chunk().await? {
                written = written.saturating_add(chunk.len() as u64);
                if written > MAX_CORE_ARCHIVE_BYTES {
                    drop(out_file);
                    let _ = std::fs::remove_dir_all(&temp_dir);
                    return Err(UpdaterError::Archive(format!(
                        "Core archive exceeds maximum allowed size of {} MiB",
                        MAX_CORE_ARCHIVE_BYTES / (1024 * 1024)
                    )));
                }
                out_file.write_all(&chunk).await?;
            }
            out_file.flush().await?;
            drop(out_file);

            let actual_hex = compute_file_sha256(&archive_path)?;
            if !actual_hex.eq_ignore_ascii_case(&expected_archive_sha256) {
                let _ = std::fs::remove_dir_all(&temp_dir);
                return Err(UpdaterError::ChecksumMismatch {
                    expected: expected_archive_sha256,
                    actual: actual_hex,
                });
            }

            let ext_suffix = if cfg!(target_os = "windows") {
                ".exe"
            } else {
                ""
            };
            let candidate_path =
                temp_dir.join(format!("{}.candidate{}", core.as_str(), ext_suffix));
            if let Err(err) = extract_binary_from_archive(&archive_path, core, &candidate_path) {
                let _ = std::fs::remove_dir_all(&temp_dir);
                return Err(err);
            }
            ensure_executable(&candidate_path);
            let _ = std::fs::remove_file(&archive_path);

            let lock_map = self.read_lock_file();
            let current_version = lock_map.get(core.as_str()).map(|e| e.version.clone());
            let has_update = match &current_version {
                Some(curr) => is_newer_version_tag(curr, &release.tag_name),
                None => true,
            };
            let check = CoreUpdateCheckResult {
                core,
                current_version,
                latest_version: release.tag_name,
                has_update,
                download_url: asset.browser_download_url.clone(),
                asset_name: asset.name.clone(),
            };
            Ok((check, candidate_path))
        }
    }

    /// Installs a previously staged candidate binary, verifies it, and updates `cores.lock.json`.
    pub async fn finalize_candidate_update(
        &self,
        core: CoreType,
        check: CoreUpdateCheckResult,
        candidate_path: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<CoreUpdateResult, UpdaterError> {
        let target_binary = self.cores_dir.join(core.binary_name());
        let apply_res = apply_binary_update_with_rollback(
            core,
            &target_binary,
            candidate_path,
            expected_sha256,
        )
        .await;
        if let Some(parent) = candidate_path.parent() {
            if parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("novaproxy_updater_"))
            {
                let _ = std::fs::remove_dir_all(parent);
            }
        }
        let sha256 = apply_res?;

        let mut lock_map = self.read_lock_file();
        lock_map.insert(
            core.as_str().to_string(),
            CoreLockEntry {
                version: check.latest_version.clone(),
                sha256: sha256.clone(),
                url: check.download_url,
            },
        );
        self.write_lock_file(&lock_map)?;

        Ok(CoreUpdateResult {
            core,
            previous_version: check.current_version,
            new_version: check.latest_version,
            sha256,
        })
    }

    /// Downloads, extracts, verifies, and atomically installs a core update with rollback on failure
    pub async fn update_core(
        &self,
        core: CoreType,
        proxy_url: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<CoreUpdateResult, UpdaterError> {
        let (check, candidate_path) = self.download_core_candidate(core, proxy_url).await?;
        self.finalize_candidate_update(core, check, &candidate_path, expected_sha256)
            .await
    }
}

#[cfg_attr(target_os = "android", allow(dead_code))]
fn is_newer_version_tag(current: &str, latest: &str) -> bool {
    let curr_norm = normalize_version_tag(current);
    let latest_norm = normalize_version_tag(latest);
    if curr_norm == latest_norm {
        return false;
    }
    if let (Ok(c), Ok(l)) = (
        semver::Version::parse(&curr_norm),
        semver::Version::parse(&latest_norm),
    ) {
        return l > c;
    }
    let parse_tuple = |s: &str| -> Option<Vec<u64>> {
        let base = s.split('-').next().unwrap_or(s);
        let nums: Option<Vec<u64>> = base.split('.').map(|p| p.parse::<u64>().ok()).collect();
        nums.filter(|v| !v.is_empty())
    };
    if let (Some(c), Some(l)) = (parse_tuple(&curr_norm), parse_tuple(&latest_norm)) {
        return l > c;
    }
    curr_norm != latest_norm
}

#[cfg_attr(target_os = "android", allow(dead_code))]
fn copy_bounded<R: Read, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    max_bytes: u64,
) -> Result<u64, UpdaterError> {
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let written = std::io::copy(&mut limited, writer)?;
    if written > max_bytes {
        return Err(UpdaterError::Archive(format!(
            "Extracted binary exceeds maximum allowed size of {} MiB",
            max_bytes / (1024 * 1024)
        )));
    }
    Ok(written)
}

#[cfg_attr(target_os = "android", allow(dead_code))]
fn is_allowed_windows_core_exe(fname: &str, expected_name: &str, expected_stem: &str) -> bool {
    fname == expected_name
        || fname == expected_stem
        || (fname.starts_with(&format!("{expected_stem}-")) && fname.ends_with(".exe"))
}

#[cfg_attr(target_os = "android", allow(dead_code))]
fn extract_binary_from_archive(
    archive_path: &Path,
    core: CoreType,
    dest_bin: &Path,
) -> Result<(), UpdaterError> {
    const MAX_EXTRACTED_BINARY_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_ARCHIVE_ENTRIES: usize = 512;

    let lower_name = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if lower_name.ends_with(".tar.gz") || lower_name.ends_with(".tgz") {
        let file = std::fs::File::open(archive_path)?;
        let gz = GzDecoder::new(file);
        let mut tar_arch = tar::Archive::new(gz);
        let expected_stem = core.as_str().to_ascii_lowercase();
        let entries = tar_arch
            .entries()
            .map_err(|e| UpdaterError::Archive(e.to_string()))?;
        for (idx, entry_res) in entries.enumerate() {
            if idx >= MAX_ARCHIVE_ENTRIES {
                return Err(UpdaterError::Archive(
                    "Archive contains too many entries".to_string(),
                ));
            }
            let mut entry = entry_res.map_err(|e| UpdaterError::Archive(e.to_string()))?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = entry
                .path()
                .map_err(|e| UpdaterError::Archive(e.to_string()))?;
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if fname == expected_stem || fname == core.binary_name().to_ascii_lowercase() {
                let mut out = std::fs::File::create(dest_bin)?;
                copy_bounded(&mut entry, &mut out, MAX_EXTRACTED_BINARY_BYTES)?;
                ensure_executable(dest_bin);
                return Ok(());
            }
        }
        return Err(UpdaterError::BinaryMissingInArchive(
            core.binary_name().to_string(),
        ));
    }

    if lower_name.ends_with(".gz") {
        let file = std::fs::File::open(archive_path)?;
        let mut gz = GzDecoder::new(file);
        let mut out = std::fs::File::create(dest_bin)?;
        copy_bounded(&mut gz, &mut out, MAX_EXTRACTED_BINARY_BYTES)?;
        ensure_executable(dest_bin);
        return Ok(());
    }

    let file = std::fs::File::open(archive_path)?;
    let mut archive = zip::ZipArchive::new(file)?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(UpdaterError::Archive(
            "Zip archive contains too many entries".to_string(),
        ));
    }
    let expected_name = core.binary_name().to_ascii_lowercase();
    let expected_stem = core.as_str().to_ascii_lowercase();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let fname = Path::new(entry.name())
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let matched = if cfg!(target_os = "windows") {
            is_allowed_windows_core_exe(&fname, &expected_name, &expected_stem)
        } else {
            fname == expected_name || fname == expected_stem
        };
        if matched {
            let mut out = std::fs::File::create(dest_bin)?;
            copy_bounded(&mut entry, &mut out, MAX_EXTRACTED_BINARY_BYTES)?;
            ensure_executable(dest_bin);
            return Ok(());
        }
    }

    Err(UpdaterError::BinaryMissingInArchive(
        core.binary_name().to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_rollback_when_candidate_binary_is_corrupted() {
        let temp_dir = std::env::temp_dir().join("novaproxy_test_updater_rollback");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let target_bin = temp_dir.join("sing-box.exe");
        let original_bytes = b"ORIGINAL_WORKING_BINARY_PLACEHOLDER";
        std::fs::write(&target_bin, original_bytes).unwrap();

        // Write an invalid/corrupted executable as the update candidate
        let corrupted_candidate = temp_dir.join("sing-box.candidate.exe");
        std::fs::write(&corrupted_candidate, b"NOT_A_VALID_PE_EXECUTABLE").unwrap();

        let res = apply_binary_update_with_rollback(
            CoreType::SingBox,
            &target_bin,
            &corrupted_candidate,
            None,
        )
        .await;

        assert!(matches!(
            res,
            Err(UpdaterError::VerificationFailedRolledBack {
                core: CoreType::SingBox,
                ..
            })
        ));

        // Verify original binary was restored intact and backup/candidate were cleaned up
        let restored_bytes = std::fs::read(&target_bin).unwrap();
        assert_eq!(restored_bytes, original_bytes);
        assert!(!corrupted_candidate.exists());
        assert!(!PathBuf::from(format!("{}.bak", target_bin.display())).exists());
    }

    #[tokio::test]
    async fn test_checksum_mismatch_aborts_before_touching_target() {
        let temp_dir = std::env::temp_dir().join("novaproxy_test_updater_hash");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let target_bin = temp_dir.join("xray.exe");
        std::fs::write(&target_bin, b"ORIGINAL").unwrap();

        let candidate = temp_dir.join("xray.candidate.exe");
        std::fs::write(&candidate, b"CANDIDATE").unwrap();

        let res = apply_binary_update_with_rollback(
            CoreType::Xray,
            &target_bin,
            &candidate,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .await;

        assert!(matches!(res, Err(UpdaterError::ChecksumMismatch { .. })));
        assert_eq!(std::fs::read(&target_bin).unwrap(), b"ORIGINAL");
    }

    #[test]
    fn test_proxy_http_client_builder() {
        assert!(build_http_client(None).is_ok());
        assert!(build_http_client(Some("http://127.0.0.1:7890")).is_ok());
        assert!(build_http_client(Some("socks5h://127.0.0.1:7890")).is_ok());
    }

    #[tokio::test]
    async fn test_with_bundled_dir_fallback_detection() {
        let base = std::env::temp_dir().join(format!(
            "novaproxy_bundled_fallback_{}",
            uuid::Uuid::new_v4()
        ));
        let user_dir = base.join("user");
        let bundled_dir = base.join("bundled");
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::create_dir_all(&bundled_dir).unwrap();

        std::fs::write(user_dir.join(CoreType::SingBox.binary_name()), b"user-sb").unwrap();
        std::fs::write(
            bundled_dir.join(CoreType::SingBox.binary_name()),
            b"bundled-sb",
        )
        .unwrap();
        std::fs::write(
            bundled_dir.join(CoreType::Mihomo.binary_name()),
            b"bundled-mihomo",
        )
        .unwrap();

        let updater = CoreUpdater::new(&user_dir, base.join("cores.lock.json"))
            .with_bundled_dir(&bundled_dir);
        let statuses = updater.get_installed_statuses().await;

        let sb = statuses
            .iter()
            .find(|s| s.core == CoreType::SingBox)
            .expect("sing-box status");
        assert!(sb.installed);
        assert_eq!(sb.source.as_deref(), Some("user"));
        assert_eq!(
            sb.binary_path.as_deref(),
            Some(
                user_dir
                    .join(CoreType::SingBox.binary_name())
                    .to_string_lossy()
                    .as_ref()
            )
        );

        let mihomo = statuses
            .iter()
            .find(|s| s.core == CoreType::Mihomo)
            .expect("mihomo status");
        assert!(mihomo.installed);
        assert_eq!(mihomo.source.as_deref(), Some("bundled"));
        assert_eq!(
            mihomo.binary_path.as_deref(),
            Some(
                bundled_dir
                    .join(CoreType::Mihomo.binary_name())
                    .to_string_lossy()
                    .as_ref()
            )
        );

        let xray = statuses
            .iter()
            .find(|s| s.core == CoreType::Xray)
            .expect("xray status");
        assert!(!xray.installed);
        assert!(xray.source.is_none());
        assert!(xray.binary_path.is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_extract_semver_token() {
        assert_eq!(
            extract_semver_token("sing-box version 1.14.6"),
            Some("1.14.6".to_string())
        );
        assert_eq!(
            extract_semver_token("Mihomo Meta v1.19.34 linux amd64 with go1.23.4"),
            Some("v1.19.34".to_string())
        );
        assert_eq!(
            extract_semver_token("Xray 26.11.9 (Xray, Penetrates Everything.)"),
            Some("26.11.9".to_string())
        );
        assert_eq!(extract_semver_token("no version token"), None);
    }

    #[test]
    fn test_summarize_components_health() {
        let make_core = |core: CoreType, installed: bool| CoreBinaryStatus {
            core,
            installed,
            installed_version: None,
            lock_version: None,
            sha256: None,
            source: None,
            binary_path: None,
        };
        let make_wintun = |wintun_present: bool| crate::system::WintunStatus {
            elevated: false,
            wintun_present,
            wintun_path: None,
            service_state: crate::system::ServiceState::NotInstalled,
            ready: false,
            message: String::new(),
            forwarding_interfaces: Vec::new(),
        };

        // On lean Windows installs, missing optional xray does NOT fail readiness; missing wintun.dll does.
        let win_health = summarize_components_health(
            vec![
                make_core(CoreType::SingBox, true),
                make_core(CoreType::Mihomo, false),
                make_core(CoreType::Xray, false),
            ],
            make_wintun(false),
            "windows",
            "x86_64",
        );
        assert!(!win_health.all_ready);
        assert_eq!(win_health.missing_components, vec!["wintun.dll"]);

        let win_lean_ready = summarize_components_health(
            vec![
                make_core(CoreType::SingBox, true),
                make_core(CoreType::Mihomo, false),
                make_core(CoreType::Xray, false),
            ],
            make_wintun(true),
            "windows",
            "x86_64",
        );
        assert!(win_lean_ready.all_ready);
        assert!(win_lean_ready.missing_components.is_empty());

        let android_arm_health = summarize_components_health(
            vec![
                make_core(CoreType::SingBox, true),
                make_core(CoreType::Mihomo, false),
                make_core(CoreType::Xray, false),
            ],
            make_wintun(false),
            "android",
            "arm",
        );
        assert!(android_arm_health.all_ready);
        assert!(android_arm_health.missing_components.is_empty());

        let missing_primary = summarize_components_health(
            vec![
                make_core(CoreType::SingBox, false),
                make_core(CoreType::Mihomo, true),
                make_core(CoreType::Xray, true),
            ],
            make_wintun(false),
            "linux",
            "aarch64",
        );
        assert!(!missing_primary.all_ready);
        assert_eq!(missing_primary.missing_components, vec!["sing-box"]);
    }

    #[test]
    fn test_parse_release_checksum_for_asset() {
        let dgst = "MD5= 0000\nSHA1= 1111\nSHA2-256= aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899\n";
        assert_eq!(
            parse_release_checksum_for_asset(dgst, "Xray-windows-64.zip"),
            Some("AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899".to_string())
        );

        let sums = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  sing-box-1.14.4-linux-arm64.tar.gz\n";
        assert_eq!(
            parse_release_checksum_for_asset(sums, "sing-box-1.14.4-linux-arm64.tar.gz"),
            Some("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF".to_string())
        );
        assert_eq!(parse_release_checksum_for_asset(sums, "other.tar.gz"), None);
    }

    #[test]
    fn test_select_checksum_asset_excludes_sig_and_wrong_arch() {
        let mk = |name: &str| GithubAsset {
            name: name.to_string(),
            browser_download_url: format!("https://example.invalid/{name}"),
            size: Some(1024),
        };
        let assets = vec![
            mk("sing-box-1.14.4-linux-arm64.tar.gz.sha256"),
            mk("checksums.txt.sig"),
            mk("checksums.txt.asc"),
            mk("checksums.txt"),
        ];
        let picked = select_checksum_asset(&assets, "sing-box-1.14.4-windows-amd64.zip")
            .expect("should pick checksums.txt");
        assert_eq!(picked.name, "checksums.txt");

        let xray_assets = vec![
            mk("Xray-windows-64.zip.dgst.sig"),
            mk("Xray-linux-64.zip.dgst"),
            mk("Xray-windows-64.zip.dgst"),
        ];
        let picked_xray =
            select_checksum_asset(&xray_assets, "Xray-windows-64.zip").expect("pick exact dgst");
        assert_eq!(picked_xray.name, "Xray-windows-64.zip.dgst");
    }

    #[test]
    fn test_select_app_release_asset_all_platforms_excludes_debug_and_portable() {
        let mk = |name: &str| GithubAsset {
            name: name.to_string(),
            browser_download_url: format!(
                "https://github.com/luo-5/NovaProxy/releases/download/v0.0.9/{name}"
            ),
            size: Some(25_000_000),
        };
        let assets = vec![
            mk("NovaProxy-Debug_0.0.9_x64-setup.exe"),
            mk("NovaProxy-Debug_0.0.9_arm64-setup.exe"),
            mk("NovaProxy-Debug-0.0.9-android-universal.apk"),
            mk("NovaProxy-Debug_0.0.9_aarch64.dmg"),
            mk("NovaProxy-Debug_0.0.9_amd64.AppImage"),
            mk("NovaProxy-0.0.9-windows-x64-portable.zip"),
            mk("NovaProxy-0.0.9-windows-arm64-portable.zip"),
            mk("NovaProxy-0.0.9-macos-arm64.app.tar.gz"),
            mk("NovaProxy-0.0.9-linux-amd64-portable.tar.gz"),
            mk("NovaProxy_0.0.9_x64-setup.exe"),
            mk("NovaProxy_0.0.9_arm64-setup.exe"),
            mk("NovaProxy-0.0.9-android-universal.apk"),
            mk("NovaProxy_0.0.9_aarch64.dmg"),
            mk("NovaProxy_0.0.9_x64.dmg"),
            mk("NovaProxy_0.0.9_amd64.AppImage"),
            mk("NovaProxy_0.0.9_amd64.deb"),
            mk("NovaProxy-0.0.9-1.x86_64.rpm"),
            mk("NovaProxy_0.0.9_arm64.deb"),
            mk("NovaProxy-0.0.9-1.aarch64.rpm"),
            mk("SHA256SUMS.txt"),
        ];

        assert_eq!(
            select_app_release_asset_for("windows", "x86_64", None, &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy_0.0.9_x64-setup.exe")
        );
        assert_eq!(
            select_app_release_asset_for("windows", "aarch64", None, &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy_0.0.9_arm64-setup.exe")
        );
        assert_eq!(
            select_app_release_asset_for("android", "aarch64", None, &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy-0.0.9-android-universal.apk")
        );
        assert_eq!(
            select_app_release_asset_for("macos", "aarch64", None, &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy_0.0.9_aarch64.dmg")
        );
        assert_eq!(
            select_app_release_asset_for("macos", "x86_64", None, &assets).map(|a| a.name.as_str()),
            Some("NovaProxy_0.0.9_x64.dmg")
        );
        assert_eq!(
            select_app_release_asset_for("linux", "x86_64", Some("appimage"), &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy_0.0.9_amd64.AppImage")
        );
        assert_eq!(
            select_app_release_asset_for("linux", "x86_64", Some("deb"), &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy_0.0.9_amd64.deb")
        );
        assert_eq!(
            select_app_release_asset_for("linux", "x86_64", Some("rpm"), &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy-0.0.9-1.x86_64.rpm")
        );
        assert_eq!(
            select_app_release_asset_for("linux", "aarch64", Some("deb"), &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy_0.0.9_arm64.deb")
        );
        assert_eq!(
            select_app_release_asset_for("linux", "aarch64", Some("rpm"), &assets)
                .map(|a| a.name.as_str()),
            Some("NovaProxy-0.0.9-1.aarch64.rpm")
        );

        let sums = select_checksum_asset(&assets, "NovaProxy_0.0.9_x64-setup.exe")
            .expect("should select SHA256SUMS.txt");
        assert_eq!(sums.name, "SHA256SUMS.txt");
    }

    #[test]
    fn test_windows_nsis_dir_arg_with_spaces_and_chinese() {
        let spaced = Path::new(r"C:\Program Files\NovaProxy Client\");
        assert_eq!(
            build_windows_nsis_dir_arg(spaced).as_deref(),
            Some(r"/D=C:\Program Files\NovaProxy Client")
        );

        let chinese = Path::new(r"\\?\D:\工具软件\NovaProxy 客户端\");
        assert_eq!(
            build_windows_nsis_dir_arg(chinese).as_deref(),
            Some(r"/D=D:\工具软件\NovaProxy 客户端")
        );

        let drive_root = Path::new(r"C:\");
        assert_eq!(
            build_windows_nsis_dir_arg(drive_root).as_deref(),
            Some(r"/D=C:\")
        );

        // Must never contain quotes or control chars
        assert!(build_windows_nsis_dir_arg(Path::new(r#"C:\Bad"Dir"#)).is_none());
        assert!(build_windows_nsis_dir_arg(Path::new("C:\\Bad\nDir")).is_none());
    }

    #[test]
    fn test_verify_installer_file_magic_and_fail_closed() {
        let dir =
            std::env::temp_dir().join(format!("novaproxy_magic_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let exe = dir.join("NovaProxy_0.0.9_x64-setup.exe");
        let mut pe = vec![0u8; 128];
        pe[0] = b'M';
        pe[1] = b'Z';
        std::fs::write(&exe, &pe).unwrap();
        assert!(verify_installer_file_magic(&exe, "NovaProxy_0.0.9_x64-setup.exe").is_ok());

        let html_fake_exe = dir.join("fake_setup.exe");
        std::fs::write(
            &html_fake_exe,
            format!("<!DOCTYPE html><html>{}</html>", "x".repeat(120)),
        )
        .unwrap();
        assert!(
            verify_installer_file_magic(&html_fake_exe, "NovaProxy_0.0.9_x64-setup.exe").is_err()
        );

        let apk = dir.join("NovaProxy-0.0.9-android-universal.apk");
        let mut zip_bytes = vec![0u8; 128];
        zip_bytes[0..4].copy_from_slice(b"PK\x03\x04");
        std::fs::write(&apk, &zip_bytes).unwrap();
        assert!(verify_installer_file_magic(&apk, "NovaProxy-0.0.9-android-universal.apk").is_ok());
        assert!(
            verify_installer_file_magic(&exe, "NovaProxy-0.0.9-android-universal.apk").is_err()
        );

        let dmg = dir.join("NovaProxy_0.0.9_aarch64.dmg");
        let mut dmg_bytes = vec![0u8; 1024];
        dmg_bytes[512..516].copy_from_slice(b"koly");
        std::fs::write(&dmg, &dmg_bytes).unwrap();
        assert!(verify_installer_file_magic(&dmg, "NovaProxy_0.0.9_aarch64.dmg").is_ok());

        let deb = dir.join("NovaProxy_0.0.9_amd64.deb");
        let mut deb_bytes = vec![0u8; 128];
        deb_bytes[0..8].copy_from_slice(b"!<arch>\n");
        std::fs::write(&deb, &deb_bytes).unwrap();
        assert!(verify_installer_file_magic(&deb, "NovaProxy_0.0.9_amd64.deb").is_ok());

        let rpm = dir.join("NovaProxy-0.0.9-1.x86_64.rpm");
        let mut rpm_bytes = vec![0u8; 128];
        rpm_bytes[0..4].copy_from_slice(&[0xED, 0xAB, 0xEE, 0xDB]);
        std::fs::write(&rpm, &rpm_bytes).unwrap();
        assert!(verify_installer_file_magic(&rpm, "NovaProxy-0.0.9-1.x86_64.rpm").is_ok());

        let appimage = dir.join("NovaProxy_0.0.9_amd64.AppImage");
        let mut elf_bytes = vec![0u8; 128];
        elf_bytes[0..4].copy_from_slice(b"\x7FELF");
        std::fs::write(&appimage, &elf_bytes).unwrap();
        assert!(verify_installer_file_magic(&appimage, "NovaProxy_0.0.9_amd64.AppImage").is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_stream_download_progress_and_cancel_cleans_part_file() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut payload = vec![b'A'; 4096];
        payload[0] = b'M';
        payload[1] = b'Z';
        let expected_sha = hex::encode_upper(Sha256::digest(&payload));
        let payload_clone = payload.clone();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf).await;
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload_clone.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&payload_clone[..1024]).await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = stream.write_all(&payload_clone[1024..]).await;
                    let _ = stream.shutdown().await;
                }
            }
        });

        let dir =
            std::env::temp_dir().join(format!("novaproxy_stream_dl_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let part_ok = dir.join("setup.exe.part");
        let client = build_http_client(None).unwrap();
        let url = format!("http://{addr}/NovaProxy_0.0.9_x64-setup.exe");

        // 1. Successful streaming download computes matching SHA-256 and emits progress
        let cancel_false = AtomicBool::new(false);
        let mut events: Vec<AppUpdateProgress> = Vec::new();
        let (actual_sha, bytes) =
            stream_download_to_part(&client, &url, &part_ok, None, &cancel_false, &mut |p| {
                events.push(p)
            })
            .await
            .expect("stream download succeeds");
        assert_eq!(bytes, 4096);
        assert_eq!(actual_sha, expected_sha);
        assert!(events.iter().any(|e| e.stage == "downloading"));
        assert_eq!(events.last().and_then(|e| e.percent), Some(100));
        assert!(verify_installer_file_magic(&part_ok, "NovaProxy_0.0.9_x64-setup.exe").is_ok());

        // 2. Cancelled download aborts and removes partial file
        let part_cancel = dir.join("cancel.exe.part");
        let cancel_true = AtomicBool::new(true);
        let mut cancel_events: Vec<AppUpdateProgress> = Vec::new();
        let err =
            stream_download_to_part(&client, &url, &part_cancel, None, &cancel_true, &mut |p| {
                cancel_events.push(p)
            })
            .await
            .expect_err("cancelled download should return Err");
        assert!(matches!(err, UpdaterError::Cancelled));
        assert!(!part_cancel.exists());
        assert!(cancel_events.iter().any(|e| e.stage == "cancelled"));

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_np_p0_03_version_order_and_windows_exe_whitelist() {
        assert!(is_newer_version_tag("v1.14.4", "v1.14.5"));
        assert!(!is_newer_version_tag("v1.14.5", "v1.14.4"));
        assert!(!is_newer_version_tag("v1.14.4", "1.14.4"));
        assert!(is_newer_version_tag("v26.10.31", "v26.11.9"));
        assert!(!is_newer_version_tag("v26.11.9", "v26.10.31"));

        assert!(is_allowed_windows_core_exe(
            "mihomo-windows-amd64-compatible.exe",
            "mihomo.exe",
            "mihomo"
        ));
        assert!(is_allowed_windows_core_exe(
            "sing-box.exe",
            "sing-box.exe",
            "sing-box"
        ));
        assert!(!is_allowed_windows_core_exe(
            "evil-helper.exe",
            "sing-box.exe",
            "sing-box"
        ));

        let temp_dir =
            std::env::temp_dir().join(format!("novaproxy_lock_atomic_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let lock_path = temp_dir.join("cores.lock.json");
        let updater = CoreUpdater::new(&temp_dir, &lock_path);
        let mut map = CoresLockMap::new();
        map.insert(
            "sing-box".to_string(),
            CoreLockEntry {
                version: "v1.14.4".to_string(),
                sha256: "ABCD".to_string(),
                url: "https://example.invalid/sb.zip".to_string(),
            },
        );
        updater.write_lock_file(&map).expect("atomic lock write");
        let loaded = updater.read_lock_file();
        assert_eq!(
            loaded.get("sing-box").map(|e| e.version.as_str()),
            Some("v1.14.4")
        );
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
