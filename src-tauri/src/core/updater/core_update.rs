use crate::core::process::{configure_command_no_window, ensure_executable};
use crate::model::CoreType;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use flate2::read::GzDecoder;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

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

fn version_cache() -> &'static Mutex<VersionCacheMap> {
    VERSION_PROBE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn invalidate_version_cache(path: &Path) {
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

/// Atomically installs `candidate_binary` to `target_binary` without TOCTOU between hashing
/// and execution: copies once into a same-directory staging file while hashing, verifies the
/// digest and binary execution on the staging file, and only then atomically replaces the target.
pub async fn apply_binary_update_with_rollback(
    core: CoreType,
    target_binary: &Path,
    candidate_binary: &Path,
    expected_sha256: Option<&str>,
) -> Result<String, UpdaterError> {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    if let Some(parent) = target_binary.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let parent_dir = target_binary
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = target_binary
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("core");
    let ext = if cfg!(target_os = "windows") {
        ".exe"
    } else {
        ""
    };
    let staged_path = parent_dir.join(format!(".{stem}.{}.staging{ext}", uuid::Uuid::new_v4()));

    struct StagedCleanupGuard(Option<PathBuf>);
    impl StagedCleanupGuard {
        fn disarm(&mut self) {
            self.0 = None;
        }
    }
    impl Drop for StagedCleanupGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let mut staged_guard = StagedCleanupGuard(Some(staged_path.clone()));

    let src = candidate_binary.to_path_buf();
    let dst = staged_path.clone();
    let actual_sha256 = tokio::task::spawn_blocking(move || -> Result<String, std::io::Error> {
        let mut reader = std::fs::File::open(&src)?;
        let mut writer = std::fs::File::create(&dst)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            writer.write_all(&buf[..n])?;
        }
        writer.sync_all()?;
        Ok(hex::encode_upper(hasher.finalize()))
    })
    .await
    .map_err(|e| UpdaterError::Io(std::io::Error::other(e.to_string())))??;

    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        if !actual_sha256.eq_ignore_ascii_case(expected) {
            return Err(UpdaterError::ChecksumMismatch {
                expected: expected.to_ascii_uppercase(),
                actual: actual_sha256,
            });
        }
    }

    ensure_executable(&staged_path);

    match verify_core_binary_exec(core, &staged_path).await {
        Ok(_version_line) => {
            crate::storage::atomic::replace_file_safely(&staged_path, target_binary)?;
            staged_guard.disarm();
            invalidate_version_cache(target_binary);
            let _ = std::fs::remove_file(candidate_binary);
            Ok(actual_sha256)
        }
        Err(reason) => {
            // Original target_binary was never touched.
            let _ = std::fs::remove_file(candidate_binary);
            Err(UpdaterError::VerificationFailedRolledBack { core, reason })
        }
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
            std::fs::create_dir_all(&temp_dir)?;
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
            // Hand ownership of temp_dir to finalize_candidate_update on success
            temp_guard.disarm();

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
        invalidate_version_cache(&target_binary);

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
