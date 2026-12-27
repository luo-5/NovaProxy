#[cfg(target_os = "windows")]
use sha2::{Digest, Sha256};
#[cfg(target_os = "windows")]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

use super::asset::{
    detect_linux_pkg_preference, sanitize_asset_filename, select_app_release_asset_for,
};
use super::installer::verify_installer_file_magic;
use super::release::{
    build_app_release_check_result, fetch_latest_github_release,
    fetch_release_asset_sha256_from_clients,
};
use super::{
    build_http_client, build_metadata_http_client, compute_file_sha256_async, AppUpdateProgress,
    DownloadedAppInstaller, UpdaterError,
};

fn parse_content_range_start_and_total(header_val: &str) -> Option<(u64, Option<u64>)> {
    // Format: `bytes <start>-<end>/<total>` or `bytes <start>-<end>/*`
    let rest = header_val.trim().strip_prefix("bytes ")?.trim();
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_str, _end_str) = range_part.split_once('-')?;
    let start = start_str.trim().parse::<u64>().ok()?;
    let total = if total_part.trim() == "*" {
        None
    } else {
        total_part.trim().parse::<u64>().ok()
    };
    Some((start, total))
}

fn is_unexpected_text_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let lower = ct.trim().to_ascii_lowercase();
    lower.starts_with("text/html")
        || lower.starts_with("text/plain")
        || lower.starts_with("application/json")
        || lower.starts_with("application/xml")
        || lower.starts_with("text/xml")
}

const MAX_APP_INSTALLER_BYTES: u64 = 300 * 1024 * 1024;

async fn wait_until_cancelled(cancel_flag: &AtomicBool) {
    while !cancel_flag.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn remove_part_file_with_retry(part_path: &Path) {
    for attempt in 0..5u32 {
        match std::fs::remove_file(part_path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt < 4 => {
                std::thread::sleep(Duration::from_millis(25 * (attempt + 1) as u64));
            }
            Err(_) => return,
        }
    }
}

pub(super) async fn stream_download_to_part<F>(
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
    if cancel_flag.load(Ordering::Relaxed) {
        remove_part_file_with_retry(part_path);
        on_progress(AppUpdateProgress {
            stage: "cancelled".to_string(),
            downloaded_bytes: 0,
            total_bytes: fallback_total,
            percent: None,
            message: Some("Download cancelled".to_string()),
        });
        return Err(UpdaterError::Cancelled);
    }

    let mut resume_offset = std::fs::metadata(part_path)
        .ok()
        .map(|m| m.len())
        .filter(|&len| {
            len > 0 && len < MAX_APP_INSTALLER_BYTES && fallback_total.is_none_or(|t| len < t)
        })
        .unwrap_or(0);

    let send_request = |offset: u64| {
        let mut req = client.get(url);
        if offset > 0 {
            req = req.header(reqwest::header::RANGE, format!("bytes={offset}-"));
        }
        req.send()
    };

    let mut response = tokio::select! {
        biased;
        _ = wait_until_cancelled(cancel_flag) => {
            return Err(UpdaterError::Cancelled);
        }
        res = send_request(resume_offset) => res?,
    };
    if response.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE && resume_offset > 0 {
        drop(response);
        remove_part_file_with_retry(part_path);
        resume_offset = 0;
        response = tokio::select! {
            biased;
            _ = wait_until_cancelled(cancel_flag) => {
                return Err(UpdaterError::Cancelled);
            }
            res = send_request(0) => res?,
        };
    }

    // M-07: If server replied 206 Partial Content without a matching `Content-Range: bytes <offset>-...`,
    // discard the partial response completely and restart cleanly from byte 0 via a non-Range GET.
    if resume_offset > 0 && response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
        let valid_range = response
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_range_start_and_total)
            .is_some_and(|(start, _)| start == resume_offset);
        if !valid_range {
            drop(response);
            remove_part_file_with_retry(part_path);
            resume_offset = 0;
            response = tokio::select! {
                biased;
                _ = wait_until_cancelled(cancel_flag) => {
                    return Err(UpdaterError::Cancelled);
                }
                res = send_request(0) => res?,
            };
        }
    }

    let response = response.error_for_status()?;

    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if is_unexpected_text_content_type(content_type.as_deref()) {
        return Err(UpdaterError::InvalidInstaller(format!(
            "Download endpoint returned non-binary content type '{}'",
            content_type.unwrap_or_default()
        )));
    }

    let (raw_file, mut downloaded, total_bytes) =
        if resume_offset > 0 && response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
            let range_total = response
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_start_and_total)
                .and_then(|(_, t)| t);
            let f = tokio::fs::OpenOptions::new()
                .append(true)
                .open(part_path)
                .await?;
            let total = range_total
                .or_else(|| {
                    response
                        .content_length()
                        .map(|rem| resume_offset.saturating_add(rem))
                })
                .or(fallback_total);
            (f, resume_offset, total)
        } else {
            if part_path.exists() {
                remove_part_file_with_retry(part_path);
            }
            let f = tokio::fs::File::create(part_path).await?;
            let total = response.content_length().or(fallback_total);
            (f, 0u64, total)
        };

    // M-07: Enforce hard maximum download ceiling (and expected asset size if known)
    if let Some(t) = total_bytes {
        if t > MAX_APP_INSTALLER_BYTES {
            drop(raw_file);
            remove_part_file_with_retry(part_path);
            return Err(UpdaterError::InvalidInstaller(format!(
                "Installer exceeds maximum allowed size of {} MiB (reported {} bytes)",
                MAX_APP_INSTALLER_BYTES / (1024 * 1024),
                t
            )));
        }
    }
    let hard_byte_limit = fallback_total
        .filter(|&s| s > 0 && s <= MAX_APP_INSTALLER_BYTES)
        .unwrap_or(MAX_APP_INSTALLER_BYTES);

    let mut file = tokio::io::BufWriter::with_capacity(64 * 1024, raw_file);

    let mut response = response;
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    let initial_pct = total_bytes.and_then(|t| {
        downloaded
            .saturating_mul(100)
            .checked_div(t)
            .map(|p| p.min(100) as u8)
    });
    let mut last_percent: Option<u8> = initial_pct;

    on_progress(AppUpdateProgress {
        stage: "downloading".to_string(),
        downloaded_bytes: downloaded,
        total_bytes,
        percent: initial_pct.or_else(|| total_bytes.map(|_| 0)),
        message: None,
    });

    loop {
        let next_chunk = tokio::select! {
            biased;
            _ = wait_until_cancelled(cancel_flag) => {
                drop(file);
                remove_part_file_with_retry(part_path);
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
            res = response.chunk() => res?,
        };
        let Some(chunk) = next_chunk else {
            break;
        };

        let next_downloaded = downloaded.saturating_add(chunk.len() as u64);
        if next_downloaded > hard_byte_limit {
            drop(file);
            remove_part_file_with_retry(part_path);
            return Err(UpdaterError::InvalidInstaller(format!(
                "Installer download exceeded allowed limit of {} bytes",
                hard_byte_limit
            )));
        }

        file.write_all(&chunk).await?;
        downloaded = next_downloaded;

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

    if cancel_flag.load(Ordering::Relaxed) {
        remove_part_file_with_retry(part_path);
        return Err(UpdaterError::Cancelled);
    }

    if let Some(expected_total) = total_bytes {
        if downloaded < expected_total {
            return Err(UpdaterError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("Truncated download: received {downloaded} of {expected_total} bytes"),
            )));
        }
    }

    on_progress(AppUpdateProgress {
        stage: "downloading".to_string(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        percent: Some(100),
        message: None,
    });

    let actual_sha256 = compute_file_sha256_async(part_path.to_path_buf()).await?;
    if cancel_flag.load(Ordering::Relaxed) {
        remove_part_file_with_retry(part_path);
        return Err(UpdaterError::Cancelled);
    }
    Ok((actual_sha256, downloaded))
}

pub(super) struct DownloadCandidate<'a> {
    pub(super) label: &'static str,
    pub(super) url: String,
    pub(super) client: &'a reqwest::Client,
    pub(super) max_attempts: usize,
    pub(super) clear_part_before_start: bool,
}

pub(super) async fn download_verified_installer_from_candidates<F>(
    candidates: &[DownloadCandidate<'_>],
    part_path: &Path,
    safe_name: &str,
    expected_size: Option<u64>,
    expected_sha256: &str,
    cancel_flag: &AtomicBool,
    on_progress: &mut F,
) -> Result<(String, u64), UpdaterError>
where
    F: FnMut(AppUpdateProgress),
{
    let mut last_err: Option<UpdaterError> = None;

    for candidate in candidates {
        if cancel_flag.load(Ordering::Relaxed) {
            let _ = std::fs::remove_file(part_path);
            return Err(UpdaterError::Cancelled);
        }
        if candidate.clear_part_before_start && part_path.exists() {
            let _ = std::fs::remove_file(part_path);
        }

        for attempt in 1..=candidate.max_attempts {
            if cancel_flag.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(part_path);
                return Err(UpdaterError::Cancelled);
            }
            match stream_download_to_part(
                candidate.client,
                &candidate.url,
                part_path,
                expected_size,
                cancel_flag,
                on_progress,
            )
            .await
            {
                Ok((actual_sha256, downloaded_bytes)) => {
                    on_progress(AppUpdateProgress {
                        stage: "verifying".to_string(),
                        downloaded_bytes,
                        total_bytes: expected_size.or(Some(downloaded_bytes)),
                        percent: Some(100),
                        message: None,
                    });

                    if cancel_flag.load(Ordering::Relaxed) {
                        remove_part_file_with_retry(part_path);
                        return Err(UpdaterError::Cancelled);
                    }
                    if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
                        let _ = std::fs::remove_file(part_path);
                        let err = UpdaterError::ChecksumMismatch {
                            expected: expected_sha256.to_string(),
                            actual: actual_sha256,
                        };
                        tracing::warn!(
                            source = candidate.label,
                            attempt,
                            asset = %safe_name,
                            error = %err,
                            "Downloaded installer failed SHA-256 verification; discarding partial file"
                        );
                        last_err = Some(err);
                        // If a resumed partial was corrupted, retry cleanly once on the same source;
                        // otherwise try next candidate.
                        if attempt < candidate.max_attempts {
                            continue;
                        }
                        break;
                    }

                    if let Err(magic_err) = verify_installer_file_magic(part_path, safe_name) {
                        let _ = std::fs::remove_file(part_path);
                        tracing::warn!(
                            source = candidate.label,
                            attempt,
                            asset = %safe_name,
                            error = %magic_err,
                            "Downloaded installer failed magic-byte validation"
                        );
                        last_err = Some(magic_err);
                        break;
                    }

                    return Ok((actual_sha256, downloaded_bytes));
                }
                Err(UpdaterError::Cancelled) => return Err(UpdaterError::Cancelled),
                Err(err) => {
                    tracing::warn!(
                        source = candidate.label,
                        attempt,
                        max_attempts = candidate.max_attempts,
                        asset = %safe_name,
                        error = %err,
                        "App update download attempt failed"
                    );
                    if matches!(err, UpdaterError::InvalidInstaller(_)) {
                        let _ = std::fs::remove_file(part_path);
                        last_err = Some(err);
                        break;
                    }
                    last_err = Some(err);
                    if attempt < candidate.max_attempts {
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(400 * attempt as u64)) => {}
                            _ = wait_until_cancelled(cancel_flag) => {
                                remove_part_file_with_retry(part_path);
                                return Err(UpdaterError::Cancelled);
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(part_path);
    Err(last_err.unwrap_or_else(|| {
        UpdaterError::InvalidInstaller(format!(
            "All download sources failed for installer '{safe_name}'"
        ))
    }))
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
    on_progress: F,
) -> Result<DownloadedAppInstaller, UpdaterError>
where
    F: FnMut(AppUpdateProgress),
{
    download_app_update_installer_with_fallback(
        updates_dir,
        proxy_url,
        None,
        cancel_flag,
        on_progress,
    )
    .await
}

/// Same as `download_app_update_installer`, additionally accepting an alternate channel
/// (`fallback_proxy_url`) and performing resumable multi-source downloads with strict
/// Fail-Closed SHA-256 + magic-byte verification.
pub async fn download_app_update_installer_with_fallback<F>(
    updates_dir: &Path,
    proxy_url: Option<&str>,
    fallback_proxy_url: Option<&str>,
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
        on_progress(AppUpdateProgress {
            stage: "cancelled".to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            percent: None,
            message: Some("Download cancelled".to_string()),
        });
        return Err(UpdaterError::Cancelled);
    }

    let primary_client = build_http_client(proxy_url)?;
    let direct_client = if proxy_url.is_some() {
        build_http_client(None)?
    } else {
        primary_client.clone()
    };
    let alternate_client = match (proxy_url, fallback_proxy_url) {
        (Some(_), None) => Some(direct_client.clone()),
        (None, Some(fb)) => build_http_client(Some(fb)).ok(),
        (Some(p), Some(fb)) if p != fb => build_http_client(Some(fb)).ok(),
        _ => None,
    };

    let meta_primary = build_metadata_http_client(proxy_url)?;
    let meta_alternate = match (proxy_url, fallback_proxy_url) {
        (Some(_), None) => build_metadata_http_client(None).ok(),
        (None, Some(fb)) => build_metadata_http_client(Some(fb)).ok(),
        (Some(p), Some(fb)) if p != fb => build_metadata_http_client(Some(fb)).ok(),
        _ => None,
    };

    let api_url = "https://api.github.com/repos/luo-5/NovaProxy/releases/latest";
    let release =
        fetch_latest_github_release(&meta_primary, meta_alternate.as_ref(), api_url).await?;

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

    // Fail-Closed: official SHA-256 from Minisign-verified SHA256SUMS.txt + SHA256SUMS.txt.minisig
    // is strictly mandatory before any installer can be launched.
    let expected_sha256 = fetch_release_asset_sha256_from_clients(
        &meta_primary,
        meta_alternate.as_ref(),
        &release,
        asset,
    )
    .await?;
    let safe_name = sanitize_asset_filename(&asset.name)?;
    std::fs::create_dir_all(updates_dir)?;

    let final_path = updates_dir.join(&safe_name);
    let check_result =
        build_app_release_check_result(&release, Some(asset), Some(expected_sha256.clone()));

    // Reuse previously verified installer if intact (e.g. Android retry after enabling unknown sources)
    if final_path.is_file() {
        if let Ok(existing_sha) = compute_file_sha256_async(final_path.clone()).await {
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
                if cancel_flag.load(Ordering::Relaxed) {
                    return Err(UpdaterError::Cancelled);
                }
                return Ok(DownloadedAppInstaller {
                    release: check_result,
                    installer_path: final_path,
                    sha256: existing_sha,
                });
            }
        }
    }

    let part_path = updates_dir.join(format!("{safe_name}.part"));
    let mut candidates: Vec<DownloadCandidate<'_>> = Vec::with_capacity(4);
    candidates.push(DownloadCandidate {
        label: if proxy_url.is_some() {
            "github-via-proxy"
        } else {
            "github-direct"
        },
        url: asset.browser_download_url.clone(),
        client: &primary_client,
        max_attempts: 3,
        clear_part_before_start: false,
    });
    if let Some(ref alt) = alternate_client {
        candidates.push(DownloadCandidate {
            label: if proxy_url.is_some() {
                "github-direct-fallback"
            } else {
                "github-proxy-fallback"
            },
            url: asset.browser_download_url.clone(),
            client: alt,
            max_attempts: 2,
            clear_part_before_start: false,
        });
    }
    // Safe SHA-256-pinned public mirrors always accessed directly so overseas proxies don't
    // trigger anti-bot HTML pages on mainland CDN mirrors.
    candidates.push(DownloadCandidate {
        label: "mirror-gh-proxy",
        url: format!("https://gh-proxy.com/{}", asset.browser_download_url),
        client: &direct_client,
        max_attempts: 2,
        clear_part_before_start: true,
    });
    candidates.push(DownloadCandidate {
        label: "mirror-ghfast",
        url: format!("https://ghfast.top/{}", asset.browser_download_url),
        client: &direct_client,
        max_attempts: 2,
        clear_part_before_start: true,
    });

    let (actual_sha256, _downloaded_bytes) = download_verified_installer_from_candidates(
        &candidates,
        &part_path,
        &safe_name,
        asset.size,
        &expected_sha256,
        &cancel_flag,
        &mut on_progress,
    )
    .await?;

    if cancel_flag.load(Ordering::Relaxed) {
        remove_part_file_with_retry(&part_path);
        return Err(UpdaterError::Cancelled);
    }
    crate::storage::atomic::replace_file_safely(&part_path, &final_path)?;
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
