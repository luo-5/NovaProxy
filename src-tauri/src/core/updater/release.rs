use std::time::Duration;

use super::asset::{
    detect_linux_pkg_preference, normalize_version_tag, parse_github_asset_sha256_digest,
    parse_release_checksum_for_asset, select_app_release_asset_for, select_checksum_asset,
};
use super::{build_http_client, AppReleaseCheckResult, GithubAsset, GithubRelease, UpdaterError};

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

pub(super) async fn fetch_release_asset_sha256_from_clients(
    primary_client: &reqwest::Client,
    fallback_client: Option<&reqwest::Client>,
    release: &GithubRelease,
    asset: &GithubAsset,
) -> Result<String, UpdaterError> {
    let api_digest = parse_github_asset_sha256_digest(asset.digest.as_deref());

    let mut sums_hash: Option<String> = None;
    let mut last_sums_err: Option<UpdaterError> = None;

    if let Some(checksum_asset) = select_checksum_asset(&release.assets, &asset.name) {
        let mut clients: Vec<&reqwest::Client> = vec![primary_client];
        if let Some(fb) = fallback_client {
            clients.push(fb);
        }
        'outer: for attempt in 0..2 {
            for c in &clients {
                match c
                    .get(&checksum_asset.browser_download_url)
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                {
                    Ok(resp) => match resp.text().await {
                        Ok(txt) => {
                            if let Some(parsed) =
                                parse_release_checksum_for_asset(&txt, &asset.name)
                            {
                                sums_hash = Some(parsed);
                                break 'outer;
                            }
                            last_sums_err = Some(UpdaterError::ChecksumUnavailable(format!(
                                "Checksum asset '{}' does not contain a valid SHA-256 entry for '{}'",
                                checksum_asset.name, asset.name
                            )));
                        }
                        Err(e) => {
                            last_sums_err = Some(UpdaterError::ChecksumUnavailable(format!(
                                "Failed to read checksum asset '{}': {}",
                                checksum_asset.name, e
                            )));
                        }
                    },
                    Err(e) => {
                        last_sums_err = Some(UpdaterError::ChecksumUnavailable(format!(
                            "Failed to download checksum asset '{}': {}",
                            checksum_asset.name, e
                        )));
                    }
                }
            }
            if attempt == 0 {
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
        }
    } else {
        last_sums_err = Some(UpdaterError::ChecksumUnavailable(format!(
            "Release '{}' does not publish SHA256SUMS.txt for '{}'",
            release.tag_name, asset.name
        )));
    }

    match (sums_hash, api_digest) {
        (Some(from_sums), Some(from_api)) => {
            if !from_sums.eq_ignore_ascii_case(&from_api) {
                return Err(UpdaterError::ChecksumMismatch {
                    expected: from_sums,
                    actual: from_api,
                });
            }
            Ok(from_sums)
        }
        (Some(from_sums), None) => Ok(from_sums),
        (None, Some(from_api)) => {
            tracing::info!(
                asset = %asset.name,
                error = ?last_sums_err,
                "SHA256SUMS.txt fetch unavailable; using authoritative GitHub API asset SHA-256 digest"
            );
            Ok(from_api)
        }
        (None, None) => Err(last_sums_err.unwrap_or_else(|| {
            UpdaterError::ChecksumUnavailable(format!(
                "No official SHA-256 checksum available for '{}'",
                asset.name
            ))
        })),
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
/// platform installer asset and official SHA-256 digest from `SHA256SUMS.txt` / GitHub API.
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
