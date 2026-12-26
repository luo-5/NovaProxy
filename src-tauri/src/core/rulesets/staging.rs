use super::*;

fn stage_verified_file(cached_path: &Path, dest_path: &Path) -> Result<(), String> {
    if cached_path == dest_path {
        return Ok(());
    }
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory {}: {e}", parent.display()))?;
        }
    }
    if dest_path.exists() {
        let _ = std::fs::remove_file(dest_path);
    }
    if std::fs::hard_link(cached_path, dest_path).is_ok() {
        crate::storage::atomic::set_owner_only_file_perms(dest_path);
        return Ok(());
    }
    let temp_name = format!(
        "{}.tmp.{}",
        dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ruleset"),
        uuid::Uuid::new_v4()
    );
    let temp_path = dest_path.with_file_name(temp_name);
    if let Err(e) = std::fs::copy(cached_path, &temp_path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!(
            "Failed to stage verified ruleset to {}: {e}",
            dest_path.display()
        ));
    }
    if dest_path.exists() {
        let _ = std::fs::remove_file(dest_path);
    }
    if let Err(e) = std::fs::rename(&temp_path, dest_path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!(
            "Failed to finalize staged ruleset at {}: {e}",
            dest_path.display()
        ));
    }
    crate::storage::atomic::set_owner_only_file_perms(dest_path);
    Ok(())
}

pub(super) fn sanitize_custom_ruleset_key(tag: &str) -> Result<String, String> {
    let trimmed = tag.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Invalid custom ruleset tag '{tag}'"));
    }
    Ok(format!("custom-{trimmed}"))
}

pub(super) fn ruleset_url_extension(url: &str) -> String {
    let path = url::Url::parse(url)
        .ok()
        .map(|parsed| parsed.path().to_string())
        .unwrap_or_else(|| url.split(['?', '#']).next().unwrap_or(url).to_string());
    path.rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.').map(|(_, ext)| ext))
        .filter(|e| !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or("bin")
        .to_string()
}

pub(super) fn custom_cache_paths(
    cache_dir: &Path,
    key: &str,
    url: &str,
) -> Result<(PathBuf, PathBuf), String> {
    let ext = ruleset_url_extension(url);
    let data_path = cache_dir.join(format!("{key}.{ext}"));
    // Include the data extension so sing-box `.srs` and Mihomo `.yaml` caches for the
    // same tag cannot share or clobber one sidecar.
    let sidecar_path = cache_dir.join(format!("{key}.{ext}.sha256"));
    Ok((data_path, sidecar_path))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn resolve_custom_ruleset_cache_path(
    cache_dir: &Path,
    key: &str,
    url: &str,
) -> Option<PathBuf> {
    let (data_path, sidecar_path) = custom_cache_paths(cache_dir, key, url).ok()?;
    if !data_path.is_file() || !sidecar_path.is_file() {
        return None;
    }
    let bytes = match std::fs::read(&data_path) {
        Ok(b) => b,
        Err(_) => {
            let _ = std::fs::remove_file(&data_path);
            let _ = std::fs::remove_file(&sidecar_path);
            return None;
        }
    };
    let expected = match std::fs::read_to_string(&sidecar_path) {
        Ok(s) => s.trim().to_ascii_lowercase(),
        Err(_) => {
            let _ = std::fs::remove_file(&data_path);
            let _ = std::fs::remove_file(&sidecar_path);
            return None;
        }
    };
    if expected.len() != 64 || sha256_hex(&bytes) != expected {
        tracing::warn!(
            target: "novaproxy::rulesets",
            key = key,
            "Cached custom ruleset failed SHA-256 sidecar verification; deleting tampered file"
        );
        let _ = std::fs::remove_file(&data_path);
        let _ = std::fs::remove_file(&sidecar_path);
        return None;
    }
    crate::storage::atomic::set_owner_only_file_perms(&data_path);
    crate::storage::atomic::set_owner_only_file_perms(&sidecar_path);
    Some(data_path)
}

fn looks_like_html_error_page(bytes: &[u8]) -> bool {
    let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_ascii_lowercase();
    let trimmed = preview.trim_start();
    trimmed.starts_with("<!doctype html")
        || trimmed.starts_with("<html")
        || trimmed.starts_with("<head")
        || trimmed.contains("<html")
}

pub(super) fn save_custom_ruleset(
    cache_dir: &Path,
    key: &str,
    url: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    if bytes.is_empty() {
        return Err(format!("Custom ruleset '{key}' download was empty"));
    }
    if looks_like_html_error_page(bytes) {
        return Err(format!(
            "Custom ruleset '{key}' download looked like an HTML error page (fail-closed)"
        ));
    }
    if bytes.len() as u64 > MAX_RULESET_DOWNLOAD_BYTES {
        return Err(format!(
            "Custom ruleset '{key}' exceeds maximum allowed ceiling ({MAX_RULESET_DOWNLOAD_BYTES} bytes)"
        ));
    }
    let (data_path, sidecar_path) = custom_cache_paths(cache_dir, key, url)?;
    crate::storage::atomic::atomic_write_private_file(&data_path, bytes)
        .map_err(|e| format!("Failed to write custom ruleset '{key}': {e}"))?;
    let digest = sha256_hex(bytes);
    crate::storage::atomic::atomic_write_private_file(&sidecar_path, digest.as_bytes())
        .map_err(|e| format!("Failed to write custom ruleset hash sidecar '{key}': {e}"))?;
    crate::storage::atomic::set_owner_only_file_perms(&data_path);
    crate::storage::atomic::set_owner_only_file_perms(&sidecar_path);

    // Recheck the written cache against its sidecar before treating the download as valid.
    match resolve_custom_ruleset_cache_path(cache_dir, key, url) {
        Some(path) => Ok(path),
        None => Err(format!(
            "Custom ruleset '{key}' failed SHA-256 sidecar recheck after download"
        )),
    }
}

pub(super) fn expected_custom_singbox_url(tag: &str) -> Option<String> {
    if let Some(name) = tag.strip_prefix("geosite-") {
        return Some(format!(
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_SING_COMMIT}/geo/geosite/{name}.srs"
        ));
    }
    if let Some(name) = tag.strip_prefix("geoip-") {
        return Some(format!(
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_SING_COMMIT}/geo/geoip/{name}.srs"
        ));
    }
    None
}

pub(super) fn expected_custom_mihomo_url(tag: &str) -> Option<String> {
    if let Some(name) = tag.strip_prefix("geosite-") {
        let file_name = if tag == "geosite-ads" {
            "category-ads-all"
        } else {
            name
        };
        return Some(format!(
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_META_COMMIT}/geo/geosite/{file_name}.yaml"
        ));
    }
    if let Some(name) = tag.strip_prefix("geoip-") {
        return Some(format!(
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_META_COMMIT}/geo/geoip/{name}.yaml"
        ));
    }
    None
}

fn validate_custom_ruleset_url(
    tag: &str,
    url: &str,
    expected: Option<String>,
    allow_http_loopback: bool,
) -> Result<(), String> {
    validate_ruleset_download_url(url, allow_http_loopback)?;
    if allow_http_loopback {
        return Ok(());
    }
    let Some(expected_url) = expected else {
        return Err(format!(
            "Custom ruleset tag '{tag}' is not a GeoSite/GeoIP tag"
        ));
    };
    if url.trim() != expected_url {
        return Err(format!(
            "Custom ruleset '{tag}' URL is not the commit-pinned source (fail-closed)"
        ));
    }
    Ok(())
}

pub(super) async fn ensure_custom_ruleset(
    cache_dir: &Path,
    tag: &str,
    url: &str,
    expected_url: Option<String>,
    allow_http_loopback: bool,
) -> Result<PathBuf, String> {
    validate_custom_ruleset_url(tag, url, expected_url, allow_http_loopback)?;
    let key = sanitize_custom_ruleset_key(tag)?;
    if let Some(cached) = resolve_custom_ruleset_cache_path(cache_dir, &key, url) {
        return Ok(cached);
    }
    let bytes = download_ruleset_bytes_with_limit(
        None,
        &key,
        url,
        MAX_RULESET_DOWNLOAD_BYTES,
        allow_http_loopback,
    )
    .await?;
    save_custom_ruleset(cache_dir, &key, url, &bytes)
}

pub(super) async fn ensure_staged_geox_file(
    cache_dir: &Path,
    work_dir: &Path,
    key: &str,
    dest_name: &str,
    override_url: Option<&str>,
    lock: &RulesetLock,
    allow_http_loopback: bool,
) -> Result<PathBuf, String> {
    let entry = lock
        .rulesets
        .get(key)
        .ok_or_else(|| format!("Unknown ruleset key '{key}' in rulesets.lock.json"))?;
    let dest_path = work_dir.join(dest_name);

    if dest_path.is_file() {
        let key_owned = key.to_string();
        let entry_owned = entry.clone();
        let dest_check = dest_path.clone();
        let check_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
            let bytes = std::fs::read(&dest_check).map_err(|e| {
                format!(
                    "Failed to read staged ruleset {}: {e}",
                    dest_check.display()
                )
            })?;
            verify_ruleset_bytes_for_entry(&key_owned, &entry_owned, &bytes)
        })
        .await
        .map_err(|e| format!("Failed to join ruleset verification task: {e}"))?;

        match check_res {
            Ok(()) => return Ok(dest_path),
            Err(err) => {
                tracing::warn!(
                    target: "novaproxy::rulesets",
                    key = key,
                    path = %dest_path.display(),
                    error = %err,
                    "Staged Mihomo geo file failed SHA-256 verification; deleting tampered file"
                );
                let _ = std::fs::remove_file(&dest_path);
            }
        }
    }

    let cached_path =
        ensure_verified_ruleset_with_lock(cache_dir, key, override_url, lock, allow_http_loopback)
            .await?;
    let dest_stage = dest_path.clone();
    tokio::task::spawn_blocking(move || stage_verified_file(&cached_path, &dest_stage))
        .await
        .map_err(|e| format!("Failed to join ruleset staging task: {e}"))??;
    Ok(dest_path)
}
