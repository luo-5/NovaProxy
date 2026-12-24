//! Commit-pinned ruleset lockfile and fail-closed SHA-256 verification helpers (WP-12).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Pinned commit SHA for `MetaCubeX/meta-rules-dat@sing`.
pub const META_RULES_SING_COMMIT: &str = "ad7082396dd63ecd61c7c2c33e2372a34b3589cc";
/// Pinned commit SHA for `MetaCubeX/meta-rules-dat@meta`.
pub const META_RULES_META_COMMIT: &str = "7ba6e2385fa809f4405b7ac8d3dbd5948d799f79";
/// Pinned commit SHA for `MetaCubeX/meta-rules-dat@release`.
pub const META_RULES_RELEASE_COMMIT: &str = "c901718ee805682b71574efb09e8114cfe955801";
/// Pinned commit SHA for `Loyalsoldier/clash-rules@release`.
pub const CLASH_RULES_RELEASE_COMMIT: &str = "30fbf8585645132258e97196428d88d73ec7d87e";

const RULESETS_LOCK_JSON: &str = include_str!("../../resources/rulesets.lock.json");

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

fn cached_lock() -> Result<&'static RulesetLock, String> {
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

/// Verifies that `bytes` exactly match the locked byte size and lowercase SHA-256 digest for `key`.
/// Fails closed if `key` is unknown or either size or digest differs.
pub fn verify_ruleset_bytes(key: &str, bytes: &[u8]) -> Result<(), String> {
    let lock = cached_lock()?;
    let entry = lock
        .rulesets
        .get(key)
        .ok_or_else(|| format!("Unknown ruleset key '{key}' in rulesets.lock.json"))?;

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

fn cache_path_for_key(cache_dir: &Path, key: &str) -> Result<PathBuf, String> {
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Invalid ruleset cache key '{key}'"));
    }
    let lock = cached_lock()?;
    let entry = lock
        .rulesets
        .get(key)
        .ok_or_else(|| format!("Unknown ruleset key '{key}' in rulesets.lock.json"))?;
    let ext = entry
        .url
        .rsplit('.')
        .next()
        .filter(|e| {
            !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .unwrap_or("bin");
    Ok(cache_dir.join(format!("{key}.{ext}")))
}

/// Returns the cached path for `key` strictly when the file exists and matches its pinned
/// size and SHA-256 digest. If the cached file is tampered or corrupted, deletes it and returns `None`.
pub fn resolve_verified_ruleset_cache_path(cache_dir: &Path, key: &str) -> Option<PathBuf> {
    let path = cache_path_for_key(cache_dir, key).ok()?;
    if !path.is_file() {
        return None;
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(err) => {
            tracing::warn!(
                target: "novaproxy::rulesets",
                key = key,
                error = %err,
                "Failed to read cached ruleset; removing entry"
            );
            let _ = std::fs::remove_file(&path);
            return None;
        }
    };
    if let Err(err) = verify_ruleset_bytes(key, &bytes) {
        tracing::warn!(
            target: "novaproxy::rulesets",
            key = key,
            path = %path.display(),
            error = %err,
            "Cached ruleset failed SHA-256 verification; deleting tampered file"
        );
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(path)
}

/// Verifies `bytes` against `rulesets.lock.json` before atomically writing them into `cache_dir`.
/// Fails closed without creating or modifying any file when verification fails.
pub fn save_verified_ruleset(cache_dir: &Path, key: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    verify_ruleset_bytes(key, bytes)?;
    let path = cache_path_for_key(cache_dir, key)?;
    crate::storage::atomic_write_file(&path, bytes)
        .map_err(|e| format!("Failed to write verified ruleset '{key}': {e}"))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ruleset_lock_parses_with_nine_pinned_entries() {
        let lock = load_ruleset_lock().expect("parse embedded rulesets.lock.json");
        assert_eq!(lock.version, 1);
        assert_eq!(lock.rulesets.len(), 9);
        assert_eq!(
            lock.commits.get("meta-rules-dat-sing").map(String::as_str),
            Some(META_RULES_SING_COMMIT)
        );
        assert_eq!(
            lock.commits.get("meta-rules-dat-meta").map(String::as_str),
            Some(META_RULES_META_COMMIT)
        );
        assert_eq!(
            lock.commits
                .get("meta-rules-dat-release")
                .map(String::as_str),
            Some(META_RULES_RELEASE_COMMIT)
        );
        assert_eq!(
            lock.commits.get("clash-rules-release").map(String::as_str),
            Some(CLASH_RULES_RELEASE_COMMIT)
        );

        for (key, entry) in &lock.rulesets {
            assert_eq!(entry.sha256.len(), 64, "invalid sha256 length for {key}");
            assert!(
                entry
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "sha256 must be lowercase hex for {key}"
            );
            assert!(
                !entry.url.contains("@sing/")
                    && !entry.url.contains("@meta/")
                    && !entry.url.contains("@release/"),
                "mutable ref found in lockfile URL for {key}: {}",
                entry.url
            );
            assert_eq!(pinned_url(key), Some(entry.url.as_str()));
        }
    }

    #[test]
    fn test_verify_save_and_resolve_reject_tampered_bytes() {
        let dir = std::env::temp_dir().join(format!("novaproxy_ruleset_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // Unknown key and tampered bytes are rejected before touching disk
        assert!(verify_ruleset_bytes("unknown-key", b"data").is_err());
        assert!(verify_ruleset_bytes("sing-geosite-ads", b"tampered").is_err());
        assert!(save_verified_ruleset(&dir, "sing-geosite-ads", b"tampered").is_err());
        assert!(!dir.join("sing-geosite-ads.srs").exists());

        // Pre-existing tampered cache file is deleted and returns None
        let tampered_path = dir.join("sing-geosite-ads.srs");
        std::fs::write(&tampered_path, b"corrupt-ruleset-bytes").unwrap();
        assert!(resolve_verified_ruleset_cache_path(&dir, "sing-geosite-ads").is_none());
        assert!(!tampered_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
