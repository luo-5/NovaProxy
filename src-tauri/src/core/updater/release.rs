use std::time::Duration;

use super::asset::{
    detect_linux_pkg_preference, normalize_version_tag, parse_github_asset_sha256_digest,
    parse_release_checksum_for_asset, select_app_release_asset_for, select_checksum_asset,
    select_checksum_signature_asset,
};
use super::{build_http_client, AppReleaseCheckResult, GithubAsset, GithubRelease, UpdaterError};

/// Classic Minisign 0.12 Ed25519 public key (Key ID: `2F3195656FAA2F03`) used to verify
/// detached `SHA256SUMS.txt.minisig` signatures independently of GitHub API or mirror state.
pub const UPDATER_MINISIGN_PUBLIC_KEY: &str =
    "RWQDL6pvZZUxLxuPVqO5zNg/0OdFs1hHN1Pyw2Pdq+2C0yzHnEYlI1Mr";

/// Verifies `sums_bytes` against `sig_text` using classic Minisign Ed25519 verification before
/// parsing and returning the uppercase SHA-256 digest for `asset_name`.
pub(super) fn verify_signed_checksums_for_asset(
    sums_bytes: &[u8],
    sig_text: &str,
    public_key_b64: &str,
    asset_name: &str,
) -> Result<String, UpdaterError> {
    let public_key = minisign_verify::PublicKey::from_base64(public_key_b64).map_err(|e| {
        UpdaterError::ChecksumUnavailable(format!("Invalid embedded Minisign public key: {e}"))
    })?;
    let signature = minisign_verify::Signature::decode(sig_text).map_err(|e| {
        UpdaterError::ChecksumUnavailable(format!(
            "Invalid Minisign signature in SHA256SUMS.txt.minisig: {e}"
        ))
    })?;
    public_key
        .verify(sums_bytes, &signature, false)
        .map_err(|e| {
            UpdaterError::ChecksumUnavailable(format!(
                "Minisign verification failed for SHA256SUMS.txt: {e}"
            ))
        })?;
    let sums_text = std::str::from_utf8(sums_bytes).map_err(|e| {
        UpdaterError::ChecksumUnavailable(format!("SHA256SUMS.txt is not valid UTF-8: {e}"))
    })?;
    parse_release_checksum_for_asset(sums_text, asset_name).ok_or_else(|| {
        UpdaterError::ChecksumUnavailable(format!(
            "Verified SHA256SUMS.txt does not contain a valid SHA-256 entry for '{asset_name}'"
        ))
    })
}

pub(super) async fn fetch_latest_github_release(
    primary_client: &reqwest::Client,
    fallback_client: Option<&reqwest::Client>,
    api_url: &str,
) -> Result<GithubRelease, UpdaterError> {
    async fn fetch_one(c: &reqwest::Client, api_url: &str) -> Result<GithubRelease, UpdaterError> {
        let release: GithubRelease = c
            .get(api_url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(release)
    }

    match fetch_one(primary_client, api_url).await {
        Ok(release) => Ok(release),
        Err(primary_err) => {
            if let Some(fb) = fallback_client {
                tracing::warn!(
                    error = %primary_err,
                    "Primary channel failed fetching latest release metadata; retrying via alternate channel"
                );
                if let Ok(release) = fetch_one(fb, api_url).await {
                    return Ok(release);
                }
            }
            Err(primary_err)
        }
    }
}

/// Safe public GitHub release mirrors used ONLY as transport fallback for downloading
/// `SHA256SUMS.txt` + `SHA256SUMS.txt.minisig` pairs. Mirrors are NEVER trusted: every
/// downloaded manifest must still pass Ed25519 Minisign verification against
/// [`UPDATER_MINISIGN_PUBLIC_KEY`] before any hash is accepted.
const CHECKSUM_MIRROR_PREFIXES: &[&str] = &["https://gh-proxy.com/", "https://ghfast.top/"];

pub(super) async fn fetch_release_asset_sha256_from_sources(
    sources: &[(&reqwest::Client, Option<&str>)],
    release: &GithubRelease,
    asset: &GithubAsset,
    public_key_b64: &str,
) -> Result<String, UpdaterError> {
    let api_digest = parse_github_asset_sha256_digest(asset.digest.as_deref());

    let checksum_asset = select_checksum_asset(&release.assets, &asset.name).ok_or_else(|| {
        UpdaterError::ChecksumUnavailable(format!(
            "Release '{}' does not publish SHA256SUMS.txt for '{}'",
            release.tag_name, asset.name
        ))
    })?;
    let signature_asset = select_checksum_signature_asset(&release.assets).ok_or_else(|| {
        UpdaterError::ChecksumUnavailable(format!(
            "Release '{}' does not publish SHA256SUMS.txt.minisig for '{}'",
            release.tag_name, asset.name
        ))
    })?;

    let mut verified_hash: Option<String> = None;
    let mut last_err: Option<UpdaterError> = None;

    for (idx, (client, mirror_prefix)) in sources.iter().enumerate() {
        let prefix = mirror_prefix.unwrap_or("");
        let sums_url = format!("{prefix}{}", checksum_asset.browser_download_url);
        let sig_url = format!("{prefix}{}", signature_asset.browser_download_url);

        let sums_res = client
            .get(&sums_url)
            .send()
            .await
            .and_then(|r| r.error_for_status());
        let sums_bytes = match sums_res {
            Ok(resp) => match resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    last_err = Some(UpdaterError::ChecksumUnavailable(format!(
                        "Failed to read checksum asset '{}': {e}",
                        checksum_asset.name
                    )));
                    continue;
                }
            },
            Err(e) => {
                last_err = Some(UpdaterError::ChecksumUnavailable(format!(
                    "Failed to download checksum asset '{}': {e}",
                    checksum_asset.name
                )));
                continue;
            }
        };

        let sig_res = client
            .get(&sig_url)
            .send()
            .await
            .and_then(|r| r.error_for_status());
        let sig_text = match sig_res {
            Ok(resp) => match resp.text().await {
                Ok(t) => t,
                Err(e) => {
                    last_err = Some(UpdaterError::ChecksumUnavailable(format!(
                        "Failed to read signature asset '{}': {e}",
                        signature_asset.name
                    )));
                    continue;
                }
            },
            Err(e) => {
                last_err = Some(UpdaterError::ChecksumUnavailable(format!(
                    "Failed to download signature asset '{}': {e}",
                    signature_asset.name
                )));
                continue;
            }
        };

        match verify_signed_checksums_for_asset(&sums_bytes, &sig_text, public_key_b64, &asset.name)
        {
            Ok(hash) => {
                if !prefix.is_empty() {
                    tracing::info!(
                        asset = %asset.name,
                        mirror = %prefix,
                        "Verified Minisign-signed SHA256SUMS.txt via fallback mirror"
                    );
                }
                verified_hash = Some(hash);
                break;
            }
            Err(err) => {
                tracing::warn!(
                    asset = %asset.name,
                    source_index = idx,
                    mirror = %if prefix.is_empty() { "official" } else { prefix },
                    error = %err,
                    "Rejected checksum manifest candidate; trying next source"
                );
                last_err = Some(err);
            }
        }
    }

    let from_sums = verified_hash.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            UpdaterError::ChecksumUnavailable(format!(
                "No Minisign-verified SHA-256 checksum available for '{}'",
                asset.name
            ))
        })
    })?;

    // Cross-check GitHub API digest when present, but never accept it without a verified signature.
    if let Some(from_api) = api_digest {
        if !from_sums.eq_ignore_ascii_case(&from_api) {
            return Err(UpdaterError::ChecksumMismatch {
                expected: from_sums,
                actual: from_api,
            });
        }
    }

    Ok(from_sums)
}

pub(super) async fn fetch_release_asset_sha256_from_clients(
    primary_client: &reqwest::Client,
    fallback_client: Option<&reqwest::Client>,
    release: &GithubRelease,
    asset: &GithubAsset,
) -> Result<String, UpdaterError> {
    // First try official GitHub endpoints (primary + optional alternate channel).
    let mut official_sources: Vec<(&reqwest::Client, Option<&str>)> = vec![(primary_client, None)];
    if let Some(fb) = fallback_client {
        official_sources.push((fb, None));
    }

    match fetch_release_asset_sha256_from_sources(
        &official_sources,
        release,
        asset,
        UPDATER_MINISIGN_PUBLIC_KEY,
    )
    .await
    {
        Ok(hash) => return Ok(hash),
        Err(err @ UpdaterError::ChecksumMismatch { .. }) => return Err(err),
        Err(_) => {}
    }

    // Retry official endpoints once after a brief pause for transient disconnects,
    // before falling back to direct Minisign-verified mirrors.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let retry_err = match fetch_release_asset_sha256_from_sources(
        &official_sources,
        release,
        asset,
        UPDATER_MINISIGN_PUBLIC_KEY,
    )
    .await
    {
        Ok(hash) => return Ok(hash),
        Err(err @ UpdaterError::ChecksumMismatch { .. }) => return Err(err),
        Err(err) => err,
    };

    // Always use a direct (no-proxy) client for mainland mirrors so overseas proxies do not trigger
    // anti-bot HTML pages; every mirror response still requires a valid Minisign Ed25519 signature.
    let Ok(direct_client) = build_http_client(None) else {
        return Err(retry_err);
    };
    let mirror_sources: Vec<(&reqwest::Client, Option<&str>)> = CHECKSUM_MIRROR_PREFIXES
        .iter()
        .map(|prefix| (&direct_client, Some(*prefix)))
        .collect();

    match fetch_release_asset_sha256_from_sources(
        &mirror_sources,
        release,
        asset,
        UPDATER_MINISIGN_PUBLIC_KEY,
    )
    .await
    {
        Ok(hash) => Ok(hash),
        Err(err @ UpdaterError::ChecksumMismatch { .. }) => Err(err),
        Err(_) => Err(retry_err),
    }
}

pub(super) fn build_app_release_check_result(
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

    let can_auto_install = matched_asset.is_some() && expected_sha256.is_some();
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
/// platform installer asset and its Minisign-verified SHA-256 digest from `SHA256SUMS.txt`
/// and `SHA256SUMS.txt.minisig` (strict Fail-Closed; unsigned API digests are never trusted).
pub async fn check_app_update(
    proxy_url: Option<&str>,
) -> Result<AppReleaseCheckResult, UpdaterError> {
    check_app_update_with_fallback(proxy_url, None).await
}

/// Checks GitHub Releases for a newer version of NovaProxy with optional alternate channel
/// fallback (e.g., proxy -> direct or direct -> proxy).
pub async fn check_app_update_with_fallback(
    proxy_url: Option<&str>,
    fallback_proxy_url: Option<&str>,
) -> Result<AppReleaseCheckResult, UpdaterError> {
    let primary_client = build_http_client(proxy_url)?;
    let fallback_client = match (proxy_url, fallback_proxy_url) {
        (Some(_), None) => build_http_client(None).ok(),
        (None, Some(fb)) => build_http_client(Some(fb)).ok(),
        (Some(p), Some(fb)) if p != fb => build_http_client(Some(fb)).ok(),
        _ => None,
    };

    let url = "https://api.github.com/repos/luo-5/NovaProxy/releases/latest";
    let release =
        fetch_latest_github_release(&primary_client, fallback_client.as_ref(), url).await?;

    let linux_hint = detect_linux_pkg_preference();
    let matched_asset = select_app_release_asset_for(
        std::env::consts::OS,
        std::env::consts::ARCH,
        linux_hint,
        &release.assets,
    );

    let expected_sha256 = if let Some(asset) = matched_asset {
        match fetch_release_asset_sha256_from_clients(
            &primary_client,
            fallback_client.as_ref(),
            &release,
            asset,
        )
        .await
        {
            Ok(hex_hash) => Some(hex_hash),
            Err(err @ UpdaterError::ChecksumMismatch { .. }) => {
                return Err(err);
            }
            Err(err) => {
                tracing::warn!(
                    asset = %asset.name,
                    error = %err,
                    "Failed to prefetch SHA-256 checksum during update check"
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
