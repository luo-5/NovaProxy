use crate::core::process::{configure_command_no_window, ensure_executable};
use crate::model::CoreType;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use flate2::read::GzDecoder;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;

use super::asset::{
    extract_semver_token, github_repo_for_core, is_newer_version_tag, select_platform_asset,
};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::asset::{
    parse_github_asset_sha256_digest, parse_release_checksum_for_asset, sanitize_asset_filename,
    select_checksum_asset,
};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::compute_file_sha256_async;
use super::{
    build_http_client, CoreBinaryStatus, CoreLockEntry, CoreUpdateCheckResult, CoreUpdateResult,
    CoresLockMap, GithubRelease, UpdaterError,
};

/// Cached version output keyed by `(canonical_path, file_len, modified_nanos)` to avoid
/// repeatedly spawning 3 Go binaries on every Dashboard mount.
type VersionCacheMap = HashMap<PathBuf, (u64, u128, String)>;
static VERSION_PROBE_CACHE: OnceLock<Mutex<VersionCacheMap>> = OnceLock::new();
static VERSION_PROBE_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<AsyncMutex<()>>>>> =
    OnceLock::new();

fn version_cache() -> &'static Mutex<VersionCacheMap> {
    VERSION_PROBE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn version_probe_lock(path: &Path) -> Arc<AsyncMutex<()>> {
    let locks = VERSION_PROBE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = locks.lock();
    if guard.len() >= 32 && !guard.contains_key(path) {
        guard.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    guard
        .entry(path.to_path_buf())
        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
        .clone()
}

pub(super) fn invalidate_version_cache(path: &Path) {
    version_cache().lock().remove(path);
}

fn binary_cache_key(path: &Path) -> Option<(u64, u128)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

/// Cached variant of `verify_core_binary_exec` for fast status/health probes.
/// Serializes concurrent probes for the same binary path so overlapping `get_components_health`
/// / `get_core_versions` calls spawn at most one Go version subprocess.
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
        let lock = version_probe_lock(binary_path);
        let _guard = lock.lock().await;
        // Re-check cache after acquiring single-flight lock: another caller may have filled it.
        if let Some((fresh_len, fresh_mtime)) = binary_cache_key(binary_path) {
            if let Some((c_len, c_mtime, c_ver)) = version_cache().lock().get(binary_path) {
                if *c_len == fresh_len && *c_mtime == fresh_mtime {
                    return Ok(c_ver.clone());
                }
            }
            let ver = verify_core_binary_exec(core, binary_path).await?;
            version_cache().lock().insert(
                binary_path.to_path_buf(),
                (fresh_len, fresh_mtime, ver.clone()),
            );
            return Ok(ver);
        }
    }
    verify_core_binary_exec(core, binary_path).await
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

/// Verify a same-directory staged copy and publish it atomically. The runtime
/// upgrade service additionally checks the actual plan and owns restart recovery.
pub async fn apply_binary_update_with_rollback(
    core: CoreType,
    target_binary: &Path,
    candidate_binary: &Path,
    expected_sha256: Option<&str>,
) -> Result<String, UpdaterError> {
    let candidate = super::transaction::StagedBinary::prepare(
        core,
        target_binary,
        candidate_binary,
        expected_sha256,
    )
    .await?;
    let mut swap = candidate.protect_previous(None).await?;
    swap.publish()?;
    Ok(swap.digest().to_owned())
}

/// Manages checking and updating core binaries with lockfile persistence
#[derive(Clone)]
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

        let current_version = self.resolve_current_version(core).await;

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

    /// Resolves the active installed version of `core` by probing the binary that will
    /// actually run (`cores_dir` first, then `bundled_cores_dir`), falling back to
    /// `cores.lock.json` only when no binary exists on disk or version probing fails.
    pub(crate) async fn resolve_current_version(&self, core: CoreType) -> Option<String> {
        self.resolve_current_version_with(core, |c, bin| async move {
            verify_core_binary_exec(c, &bin).await
        })
        .await
    }

    async fn resolve_current_version_with<F, Fut>(&self, core: CoreType, probe: F) -> Option<String>
    where
        F: FnOnce(CoreType, PathBuf) -> Fut,
        Fut: std::future::Future<Output = Result<String, String>>,
    {
        let user_bin = self.cores_dir.join(core.binary_name());
        let active_bin = if user_bin.exists() {
            Some(user_bin)
        } else {
            self.bundled_cores_dir
                .as_ref()
                .map(|d| d.join(core.binary_name()))
                .filter(|p| p.exists())
        };
        if let Some(bin) = active_bin {
            if let Ok(output) = probe(core, bin).await {
                if let Some(ver) = extract_semver_token(&output) {
                    return Some(ver);
                }
            }
        }
        self.read_lock_file()
            .get(core.as_str())
            .map(|e| e.version.clone())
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
    /// Fails closed on integrity: uses an official release checksum asset (`.dgst` / `SHA256SUMS`)
    /// when published (cross-checked against GitHub API `asset.digest` if present), and falls back
    /// to the official GitHub Release API `asset.digest` (`sha256:<64-hex>`) when the upstream
    /// release omits standalone checksum files (e.g. Mihomo / newer sing-box).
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

        #[cfg(target_os = "ios")]
        {
            let _ = (core, proxy_url);
            Err(UpdaterError::UnsupportedOnPlatform(
                "In-app binary replacement is unavailable on iOS".to_owned(),
            ))
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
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

            // Fail closed: prefer an official standalone checksum asset (cross-checked against
            // GitHub API `asset.digest` when both exist), and fall back to the authoritative
            // GitHub API `asset.digest` when upstream omits standalone checksum files.
            let cs_downloaded =
                if let Some(cs_asset) = select_checksum_asset(&release.assets, &asset.name) {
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
                    Some((cs_asset.name.clone(), txt))
                } else {
                    None
                };
            let expected_archive_sha256 = resolve_core_archive_expected_sha256(
                core,
                &release.tag_name,
                &asset.name,
                cs_downloaded
                    .as_ref()
                    .map(|(name, txt)| (name.as_str(), txt.as_str())),
                asset.digest.as_deref(),
            )?;

            let safe_asset_name = sanitize_asset_filename(&asset.name)?;
            let temp_dir =
                std::env::temp_dir().join(format!("novaproxy_updater_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&temp_dir)?;
            struct TempDirGuard(Option<PathBuf>);
            impl TempDirGuard {
                fn disarm(&mut self) {
                    self.0 = None;
                }
            }
            impl Drop for TempDirGuard {
                fn drop(&mut self) {
                    if let Some(ref d) = self.0 {
                        let _ = std::fs::remove_dir_all(d);
                    }
                }
            }
            let mut temp_guard = TempDirGuard(Some(temp_dir.clone()));

            crate::storage::atomic::set_owner_only_dir_perms(&temp_dir);
            let archive_path = temp_dir.join(&safe_asset_name);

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
                            Err(_) => return Err(UpdaterError::Http(primary_err)),
                        }
                    } else {
                        return Err(UpdaterError::Http(primary_err));
                    }
                }
            };

            const MAX_CORE_ARCHIVE_BYTES: u64 = 150 * 1024 * 1024;
            let raw_out_file = tokio::fs::File::create(&archive_path).await?;
            let mut out_file = tokio::io::BufWriter::with_capacity(64 * 1024, raw_out_file);
            let mut written: u64 = 0;
            while let Some(chunk) = download_resp.chunk().await? {
                written = written.saturating_add(chunk.len() as u64);
                if written > MAX_CORE_ARCHIVE_BYTES {
                    drop(out_file);
                    return Err(UpdaterError::Archive(format!(
                        "Core archive exceeds maximum allowed size of {} MiB",
                        MAX_CORE_ARCHIVE_BYTES / (1024 * 1024)
                    )));
                }
                out_file.write_all(&chunk).await?;
            }
            out_file.flush().await?;
            drop(out_file);

            let actual_hex = compute_file_sha256_async(archive_path.clone()).await?;
            if !actual_hex.eq_ignore_ascii_case(&expected_archive_sha256) {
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
            extract_binary_from_archive(&archive_path, core, &candidate_path)?;
            ensure_executable(&candidate_path);
            let _ = std::fs::remove_file(&archive_path);
            // Hand ownership of the candidate to the staging transaction.
            temp_guard.disarm();

            let current_version = self.resolve_current_version(core).await;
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

    pub(crate) async fn stage_candidate(
        &self,
        core: CoreType,
        candidate_path: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<super::transaction::StagedBinary, UpdaterError> {
        super::transaction::StagedBinary::prepare(
            core,
            &self.cores_dir.join(core.binary_name()),
            candidate_path,
            expected_sha256,
        )
        .await
    }

    pub(crate) fn record_install(
        &self,
        check: &CoreUpdateCheckResult,
        digest: &str,
    ) -> Result<CoreUpdateResult, UpdaterError> {
        let core = check.core;
        let sha256 = digest.to_owned();
        let mut lock_map = self.read_lock_file();
        lock_map.insert(
            core.as_str().to_string(),
            CoreLockEntry {
                version: check.latest_version.clone(),
                sha256: sha256.clone(),
                url: check.download_url.clone(),
            },
        );
        self.write_lock_file(&lock_map)?;
        Ok(CoreUpdateResult {
            core,
            previous_version: check.current_version.clone(),
            new_version: check.latest_version.clone(),
            sha256,
        })
    }

    /// Low-level installer used when bootstrapping a missing core. Live changes
    /// are coordinated by service::runtime with the manager's lifecycle lock.
    pub async fn finalize_candidate_update(
        &self,
        core: CoreType,
        check: CoreUpdateCheckResult,
        candidate_path: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<CoreUpdateResult, UpdaterError> {
        let staged = self
            .stage_candidate(core, candidate_path, expected_sha256)
            .await?;
        let mut swap = staged.protect_previous(None).await?;
        // The automatic download started when this core was missing. A
        // concurrent installation must not turn it into a live replacement.
        if swap.has_previous() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "内核已安装，请重新选择节点",
            )
            .into());
        }
        swap.publish()?;
        let result = self.record_install(&check, swap.digest());
        if result.is_err() {
            swap.restore().await?;
        }
        result
    }

    /// Install a missing core on demand. All replacements require runtime preflight.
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

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn copy_bounded<R: Read, W: std::io::Write>(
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

#[cfg(any(test, not(any(target_os = "android", target_os = "ios"))))]
pub(super) fn resolve_core_archive_expected_sha256(
    core: CoreType,
    tag_name: &str,
    asset_name: &str,
    checksum_asset_result: Option<(&str, &str)>,
    api_digest_raw: Option<&str>,
) -> Result<String, UpdaterError> {
    let api_sha256 = parse_github_asset_sha256_digest(api_digest_raw);
    if let Some((cs_name, txt)) = checksum_asset_result {
        let file_sha256 = parse_release_checksum_for_asset(txt, asset_name).ok_or_else(|| {
            UpdaterError::ChecksumUnavailable(format!(
                "Checksum asset '{cs_name}' does not contain a valid SHA-256 entry for '{asset_name}'"
            ))
        })?;
        if let Some(api_sha) = api_sha256 {
            if !file_sha256.eq_ignore_ascii_case(&api_sha) {
                return Err(UpdaterError::ChecksumMismatch {
                    expected: file_sha256,
                    actual: api_sha,
                });
            }
        }
        return Ok(file_sha256);
    }
    if let Some(api_sha) = api_sha256 {
        return Ok(api_sha);
    }
    Err(UpdaterError::ChecksumUnavailable(format!(
        "Release '{tag_name}' for {core} does not publish an official SHA-256 checksum asset or GitHub API sha256 digest for '{asset_name}'"
    )))
}

#[cfg(any(test, not(any(target_os = "android", target_os = "ios"))))]
pub(super) fn is_allowed_windows_core_exe(
    fname: &str,
    expected_name: &str,
    expected_stem: &str,
) -> bool {
    fname == expected_name
        || fname == expected_stem
        || (fname.starts_with(&format!("{expected_stem}-")) && fname.ends_with(".exe"))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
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
        let normalized_entry = entry.name().replace('\\', "/");
        let fname = Path::new(&normalized_entry)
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

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("novaproxy-updater-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("create temp test dir");
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_lock(dir: &Path, core: CoreType, version: &str) {
        let mut map = CoresLockMap::new();
        map.insert(
            core.as_str().to_string(),
            CoreLockEntry {
                version: version.to_string(),
                sha256: "0".repeat(64),
                url: "https://example.invalid/core.zip".to_string(),
            },
        );
        std::fs::write(
            dir.join("cores.lock.json"),
            serde_json::to_string_pretty(&map).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn resolve_current_version_prefers_installed_binary_over_stale_lock() {
        let user_dir = TestDir::new();
        let bundled_dir = TestDir::new();
        let user_bin = user_dir.path().join(CoreType::SingBox.binary_name());
        std::fs::write(&user_bin, b"placeholder").unwrap();
        // Lock file claims v1.15.0, while the actual binary on disk is 1.14.0.
        write_lock(user_dir.path(), CoreType::SingBox, "v1.15.0");

        let updater = CoreUpdater::new(
            user_dir.path().to_path_buf(),
            user_dir.path().join("cores.lock.json"),
        )
        .with_bundled_dir(bundled_dir.path().to_path_buf());
        let resolved = updater
            .resolve_current_version_with(CoreType::SingBox, |_, path| async move {
                assert_eq!(path, user_bin);
                Ok("sing-box version 1.14.0".to_string())
            })
            .await;

        assert_eq!(resolved.as_deref(), Some("1.14.0"));
        assert!(is_newer_version_tag(
            resolved.as_deref().unwrap(),
            "v1.15.0"
        ));
    }

    #[tokio::test]
    async fn resolve_current_version_handles_missing_lock_bundled_binary_and_fallback() {
        let user_dir = TestDir::new();
        let bundled_dir = TestDir::new();
        let bundled_bin = bundled_dir.path().join(CoreType::Mihomo.binary_name());
        std::fs::write(&bundled_bin, b"placeholder").unwrap();

        let updater = CoreUpdater::new(
            user_dir.path().to_path_buf(),
            user_dir.path().join("cores.lock.json"),
        )
        .with_bundled_dir(bundled_dir.path().to_path_buf());

        // Lock file missing -> probes bundled binary.
        let missing_lock = updater
            .resolve_current_version_with(CoreType::Mihomo, |_, path| async move {
                assert_eq!(path, bundled_bin);
                Ok("Mihomo Meta v1.19.33 linux amd64".to_string())
            })
            .await;
        assert_eq!(missing_lock.as_deref(), Some("v1.19.33"));

        // Lock matches binary -> same effective result (no update against v1.19.33).
        write_lock(user_dir.path(), CoreType::Mihomo, "v1.19.33");
        let matching = updater
            .resolve_current_version_with(CoreType::Mihomo, |_, _| async {
                Ok("Mihomo Meta v1.19.33 linux amd64".to_string())
            })
            .await;
        assert_eq!(matching.as_deref(), Some("v1.19.33"));
        assert!(!is_newer_version_tag(
            matching.as_deref().unwrap(),
            "v1.19.33"
        ));

        // Probe fails -> falls back to lock file version.
        let fallback = updater
            .resolve_current_version_with(CoreType::Mihomo, |_, _| async {
                Err("probe failed".to_string())
            })
            .await;
        assert_eq!(fallback.as_deref(), Some("v1.19.33"));
    }
}
