use super::*;

static CACHED_LOCK: OnceLock<Result<RulesetLock, String>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetEntry {
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetLock {
    pub version: u32,
    pub commits: BTreeMap<String, String>,
    pub rulesets: BTreeMap<String, RulesetEntry>,
}

/// Parses and returns the embedded `rulesets.lock.json` manifest.
pub fn load_ruleset_lock() -> Result<RulesetLock, String> {
    serde_json::from_str(RULESETS_LOCK_JSON)
        .map_err(|e| format!("Failed to parse embedded rulesets.lock.json: {e}"))
}

pub(super) fn cached_lock() -> Result<&'static RulesetLock, String> {
    match CACHED_LOCK.get_or_init(load_ruleset_lock) {
        Ok(lock) => Ok(lock),
        Err(err) => Err(err.clone()),
    }
}

/// Returns the commit-pinned URL for `key` from `rulesets.lock.json`, if present.
pub fn pinned_url(key: &str) -> Option<&'static str> {
    cached_lock()
        .ok()
        .and_then(|lock| lock.rulesets.get(key))
        .map(|entry| entry.url.as_str())
}

/// Maps a default sing-box rule-set tag to its `rulesets.lock.json` key.
pub fn singbox_lock_key_for_tag(tag: &str) -> Option<&'static str> {
    match tag {
        "geosite-ads" => Some("sing-geosite-ads"),
        "geosite-cn" => Some("sing-geosite-cn"),
        "geoip-cn" => Some("sing-geoip-cn"),
        _ => None,
    }
}

/// Maps a default Mihomo rule-provider name to its `rulesets.lock.json` key.
pub fn mihomo_lock_key_for_provider(provider: &str) -> Option<&'static str> {
    match provider {
        "ads-domain" => Some("clash-reject-txt"),
        "cn-domain" => Some("clash-direct-txt"),
        "cn-ip" => Some("clash-cncidr-txt"),
        _ => None,
    }
}

pub(super) fn verify_ruleset_bytes_for_entry(
    key: &str,
    entry: &RulesetEntry,
    bytes: &[u8],
) -> Result<(), String> {
    let actual_size = bytes.len() as u64;
    if actual_size != entry.size {
        return Err(format!(
            "Ruleset '{key}' size mismatch: expected {} bytes, got {actual_size} bytes",
            entry.size
        ));
    }

    let expected_sha = entry.sha256.trim().to_ascii_lowercase();
    let actual_sha = hex::encode(Sha256::digest(bytes));
    if actual_sha != expected_sha {
        return Err(format!(
            "Ruleset '{key}' SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
        ));
    }
    Ok(())
}

/// Verifies that `bytes` exactly match the locked byte size and lowercase SHA-256 digest for `key`.
/// Fails closed if `key` is unknown or either size or digest differs.
pub fn verify_ruleset_bytes(key: &str, bytes: &[u8]) -> Result<(), String> {
    let lock = cached_lock()?;
    let entry = lock
        .rulesets
        .get(key)
        .ok_or_else(|| format!("Unknown ruleset key '{key}' in rulesets.lock.json"))?;
    verify_ruleset_bytes_for_entry(key, entry, bytes)
}

pub(crate) fn cache_path_for_entry(
    cache_dir: &Path,
    key: &str,
    entry: &RulesetEntry,
) -> Result<PathBuf, String> {
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Invalid ruleset cache key '{key}'"));
    }
    let ext = ruleset_url_extension(&entry.url);
    Ok(cache_dir.join(format!("{key}.{ext}")))
}

pub(super) fn resolve_verified_ruleset_cache_path_for_entry(
    cache_dir: &Path,
    key: &str,
    entry: &RulesetEntry,
    access: CacheAccess,
) -> Option<PathBuf> {
    let path = cache_path_for_entry(cache_dir, key, entry).ok()?;
    if !path.is_file() {
        return None;
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) if access == CacheAccess::Preview => return None,
        Err(err) => {
            tracing::warn!(
                target: "novaproxy::rulesets",
                key = key,
                error = %err,
                "无法读取规则集缓存，已保留原文件"
            );
            return None;
        }
    };
    if let Err(err) = verify_ruleset_bytes_for_entry(key, entry, &bytes) {
        if access == CacheAccess::Preview {
            return None;
        }
        tracing::warn!(
            target: "novaproxy::rulesets",
            key = key,
            path = %path.display(),
            error = %err,
            "规则集缓存校验失败，尝试隔离"
        );
        let _ = quarantine(&path);
        return None;
    }
    Some(path)
}

/// Returns the cached path for `key` strictly when the file exists and matches its pinned
/// size and SHA-256 digest. If the cached file is tampered or corrupted, quarantines it and returns `None`.
pub fn resolve_verified_ruleset_cache_path(cache_dir: &Path, key: &str) -> Option<PathBuf> {
    let lock = cached_lock().ok()?;
    let entry = lock.rulesets.get(key)?;
    resolve_verified_ruleset_cache_path_for_entry(cache_dir, key, entry, CacheAccess::Maintain)
}

pub(super) fn save_verified_ruleset_for_entry(
    cache_dir: &Path,
    key: &str,
    entry: &RulesetEntry,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    verify_ruleset_bytes_for_entry(key, entry, bytes)?;
    let path = cache_path_for_entry(cache_dir, key, entry)?;
    if path.is_file() {
        if std::fs::read(&path).is_ok_and(|existing| existing == bytes) {
            crate::storage::atomic::set_owner_only_file_perms(&path);
            return Ok(path);
        }
        quarantine(&path)?;
    }
    crate::storage::atomic::atomic_write_private_file(&path, bytes)
        .map_err(|e| format!("Failed to write verified ruleset '{key}': {e}"))?;
    crate::storage::atomic::set_owner_only_file_perms(&path);
    Ok(path)
}

/// Verifies `bytes` against `rulesets.lock.json` before atomically writing them into `cache_dir`.
/// Fails closed without creating or modifying any file when verification fails.
pub fn save_verified_ruleset(cache_dir: &Path, key: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let lock = cached_lock()?;
    let entry = lock
        .rulesets
        .get(key)
        .ok_or_else(|| format!("Unknown ruleset key '{key}' in rulesets.lock.json"))?;
    save_verified_ruleset_for_entry(cache_dir, key, entry, bytes)
}
