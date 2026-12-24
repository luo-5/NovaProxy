//! Commit-pinned ruleset lockfile and fail-closed SHA-256 verification helpers (WP-12 / WP-06).
//!
//! Fail-closed policy (WP-06 / WP-09 docs):
//! - Default locked rulesets (`rulesets.lock.json`) are downloaded by NovaProxy before core
//!   startup, verified against their locked byte size and SHA-256 digest, and referenced as
//!   local files (`type: "local"` in sing-box, `type: file` in Mihomo) so cores never download
//!   unverified default rulesets themselves.
//! - Custom `ruleset_mirror_base` downloads are also verified against `rulesets.lock.json`;
//!   any size or SHA-256 mismatch (including stale mirrors or unpinned formats such as `.mrs`)
//!   fails closed with an error without writing unverified bytes to disk.
//! - On cache hit, `resolve_verified_ruleset_cache_path` re-verifies size and SHA-256 against
//!   the lockfile before returning a path, deleting any tampered or corrupted cached file.

use crate::model::CoreType;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

/// Pinned commit SHA for `MetaCubeX/meta-rules-dat@sing`.
pub const META_RULES_SING_COMMIT: &str = "ad7082396dd63ecd61c7c2c33e2372a34b3589cc";
/// Pinned commit SHA for `MetaCubeX/meta-rules-dat@meta`.
pub const META_RULES_META_COMMIT: &str = "7ba6e2385fa809f4405b7ac8d3dbd5948d799f79";
/// Pinned commit SHA for `MetaCubeX/meta-rules-dat@release`.
pub const META_RULES_RELEASE_COMMIT: &str = "c901718ee805682b71574efb09e8114cfe955801";
/// Pinned commit SHA for `Loyalsoldier/clash-rules@release`.
pub const CLASH_RULES_RELEASE_COMMIT: &str = "30fbf8585645132258e97196428d88d73ec7d87e";

const RULESETS_LOCK_JSON: &str = include_str!("../../resources/rulesets.lock.json");
const RULESET_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const RULESET_READ_TIMEOUT: Duration = Duration::from_secs(60);
const RULESET_TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RULESET_REDIRECTS: usize = 5;
const MAX_RULESET_DOWNLOAD_BYTES: u64 = 32 * 1024 * 1024;

const MIHOMO_GEOX_FILES: &[(&str, &str, &str)] = &[
    ("geoip", "mihomo-geoip-dat", "geoip.dat"),
    ("geosite", "mihomo-geosite-dat", "geosite.dat"),
    ("mmdb", "mihomo-country-mmdb", "country.mmdb"),
];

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

fn verify_ruleset_bytes_for_entry(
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

fn cache_path_for_entry(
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
    let ext = entry
        .url
        .rsplit('.')
        .next()
        .filter(|e| !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or("bin");
    Ok(cache_dir.join(format!("{key}.{ext}")))
}

fn resolve_verified_ruleset_cache_path_for_entry(
    cache_dir: &Path,
    key: &str,
    entry: &RulesetEntry,
) -> Option<PathBuf> {
    let path = cache_path_for_entry(cache_dir, key, entry).ok()?;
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
    if let Err(err) = verify_ruleset_bytes_for_entry(key, entry, &bytes) {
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

/// Returns the cached path for `key` strictly when the file exists and matches its pinned
/// size and SHA-256 digest. If the cached file is tampered or corrupted, deletes it and returns `None`.
pub fn resolve_verified_ruleset_cache_path(cache_dir: &Path, key: &str) -> Option<PathBuf> {
    let lock = cached_lock().ok()?;
    let entry = lock.rulesets.get(key)?;
    resolve_verified_ruleset_cache_path_for_entry(cache_dir, key, entry)
}

fn save_verified_ruleset_for_entry(
    cache_dir: &Path,
    key: &str,
    entry: &RulesetEntry,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    verify_ruleset_bytes_for_entry(key, entry, bytes)?;
    let path = cache_path_for_entry(cache_dir, key, entry)?;
    crate::storage::atomic_write_file(&path, bytes)
        .map_err(|e| format!("Failed to write verified ruleset '{key}': {e}"))?;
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

fn redact_url_for_error(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            if parsed.query().is_some() {
                parsed.set_query(None);
            }
            if parsed.fragment().is_some() {
                parsed.set_fragment(None);
            }
            if !parsed.username().is_empty() {
                let _ = parsed.set_username("");
            }
            if parsed.password().is_some() {
                let _ = parsed.set_password(None);
            }
            parsed.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

fn validate_ruleset_download_url(raw: &str, allow_http_loopback: bool) -> Result<url::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "Ruleset download URL is empty or contains invalid whitespace/control characters"
                .to_string(),
        );
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|e| format!("Invalid ruleset download URL: {e}"))?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("Ruleset download URL is missing host".to_string());
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_http_loopback => {
            let is_loopback = parsed.host_str().is_some_and(|host| {
                let bare = host.trim_start_matches('[').trim_end_matches(']');
                bare.eq_ignore_ascii_case("localhost")
                    || bare
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if is_loopback {
                Ok(parsed)
            } else {
                Err("Ruleset download URL must use HTTPS".to_string())
            }
        }
        scheme => Err(format!(
            "Ruleset download URL must use HTTPS (got '{scheme}')"
        )),
    }
}

fn is_redirect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn build_ruleset_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(concat!("NovaProxy-Rulesets/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(RULESET_CONNECT_TIMEOUT)
        .read_timeout(RULESET_READ_TIMEOUT)
        .timeout(RULESET_TOTAL_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| format!("Failed to build ruleset HTTP client: {e}"))
}

async fn download_ruleset_bytes_for_entry(
    key: &str,
    entry: &RulesetEntry,
    url: &str,
    allow_http_loopback: bool,
) -> Result<Vec<u8>, String> {
    if entry.size > MAX_RULESET_DOWNLOAD_BYTES {
        return Err(format!(
            "Ruleset '{key}' locked size ({} bytes) exceeds maximum allowed ceiling ({MAX_RULESET_DOWNLOAD_BYTES} bytes)",
            entry.size
        ));
    }
    let max_bytes = entry.size;
    let mut current_url = validate_ruleset_download_url(url, allow_http_loopback)?;
    let client = build_ruleset_http_client()?;
    let mut hop_count = 0usize;

    let mut resp = loop {
        match client.get(current_url.clone()).send().await {
            Ok(resp) if is_redirect_status(resp.status()) => {
                if hop_count >= MAX_RULESET_REDIRECTS {
                    return Err(format!(
                        "Ruleset '{key}' exceeded maximum redirects ({MAX_RULESET_REDIRECTS})"
                    ));
                }
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .ok_or_else(|| {
                        format!(
                            "Ruleset '{key}' redirect {} from {} is missing Location header",
                            resp.status(),
                            redact_url_for_error(current_url.as_str())
                        )
                    })?
                    .to_str()
                    .map_err(|_| {
                        format!("Ruleset '{key}' redirect Location header contains invalid UTF-8")
                    })?;
                let next_raw = current_url
                    .join(location.trim())
                    .map_err(|e| format!("Invalid ruleset redirect Location URL: {e}"))?;
                current_url =
                    validate_ruleset_download_url(next_raw.as_str(), allow_http_loopback)?;
                hop_count += 1;
            }
            Ok(resp) => break resp,
            Err(err) => {
                return Err(format!(
                    "Failed to download ruleset '{key}' from {}: {err}",
                    redact_url_for_error(current_url.as_str())
                ));
            }
        }
    };

    if !resp.status().is_success() {
        return Err(format!(
            "Ruleset '{key}' download failed with HTTP status {} from {}",
            resp.status(),
            redact_url_for_error(current_url.as_str())
        ));
    }

    if let Some(cl) = resp.content_length() {
        if cl > max_bytes {
            return Err(format!(
                "Ruleset '{key}' response Content-Length ({cl} bytes) exceeds locked size ({max_bytes} bytes)"
            ));
        }
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed while reading ruleset '{key}' response: {e}"))?
    {
        if (bytes.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Err(format!(
                "Ruleset '{key}' response exceeded locked size ({max_bytes} bytes)"
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    Ok(bytes)
}

async fn ensure_verified_ruleset_with_lock(
    cache_dir: &Path,
    key: &str,
    override_url: Option<&str>,
    lock: &RulesetLock,
    allow_http_loopback: bool,
) -> Result<PathBuf, String> {
    let entry = lock
        .rulesets
        .get(key)
        .ok_or_else(|| format!("Unknown ruleset key '{key}' in rulesets.lock.json"))?;

    if let Some(cached) = resolve_verified_ruleset_cache_path_for_entry(cache_dir, key, entry) {
        return Ok(cached);
    }

    let is_custom_mirror = override_url.is_some_and(|u| u != entry.url.as_str());
    let target_url = override_url.unwrap_or(entry.url.as_str());
    let safe_url = redact_url_for_error(target_url);

    let bytes = download_ruleset_bytes_for_entry(key, entry, target_url, allow_http_loopback)
        .await
        .map_err(|err| {
            if is_custom_mirror {
                format!(
                    "Custom mirror ruleset '{key}' from {safe_url} failed download (fail-closed): {err}"
                )
            } else {
                err
            }
        })?;

    save_verified_ruleset_for_entry(cache_dir, key, entry, &bytes).map_err(|err| {
        if is_custom_mirror {
            format!(
                "Custom mirror ruleset '{key}' from {safe_url} failed SHA-256 verification against rulesets.lock.json (fail-closed): {err}"
            )
        } else {
            err
        }
    })
}

/// Ensures the default locked ruleset `key` is present in `cache_dir` and verified against
/// `rulesets.lock.json`. Checks the verified local cache first; on miss or hash mismatch,
/// downloads from `override_url` (for custom mirrors) or the commit-pinned lockfile URL,
/// verifies size and SHA-256 via [`save_verified_ruleset`], and fails closed on mismatch.
pub async fn ensure_verified_ruleset(
    cache_dir: &Path,
    key: &str,
    override_url: Option<&str>,
) -> Result<PathBuf, String> {
    ensure_verified_ruleset_with_lock(cache_dir, key, override_url, cached_lock()?, false).await
}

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
    Ok(())
}

async fn ensure_staged_geox_file(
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

fn yaml_str(s: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(s.to_string())
}

async fn verify_and_rewrite_singbox_json(
    config_content: &str,
    cache_dir: &Path,
    lock: &RulesetLock,
    allow_http_loopback: bool,
) -> Result<String, String> {
    let mut root: serde_json::Value = serde_json::from_str(config_content).map_err(|e| {
        format!("Failed to parse sing-box config JSON for ruleset verification: {e}")
    })?;

    let has_rule_sets = root
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    if !has_rule_sets {
        return Ok(config_content.to_string());
    }

    let mut targets: Vec<(usize, &'static str, String, Option<String>)> = Vec::new();
    let mut has_remote_rule_set = false;
    if let Some(rule_sets) = root
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(serde_json::Value::as_array)
    {
        for (idx, rs) in rule_sets.iter().enumerate() {
            let Some(tag) = rs.get("tag").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if let Some(lock_key) = singbox_lock_key_for_tag(tag) {
                let is_remote =
                    rs.get("type").and_then(serde_json::Value::as_str) == Some("remote");
                let override_url = if is_remote {
                    rs.get("url")
                        .and_then(serde_json::Value::as_str)
                        .filter(|u| lock.rulesets.get(lock_key).is_none_or(|e| e.url != *u))
                        .map(str::to_string)
                } else {
                    None
                };
                targets.push((idx, lock_key, tag.to_string(), override_url));
            } else if rs.get("type").and_then(serde_json::Value::as_str) == Some("remote") {
                has_remote_rule_set = true;
            }
        }
    }

    if targets.is_empty() {
        return Ok(config_content.to_string());
    }

    let mut verified: Vec<(usize, String, PathBuf)> = Vec::with_capacity(targets.len());
    for (idx, lock_key, tag, override_url) in targets {
        let verified_path = ensure_verified_ruleset_with_lock(
            cache_dir,
            lock_key,
            override_url.as_deref(),
            lock,
            allow_http_loopback,
        )
        .await?;
        verified.push((idx, tag, verified_path));
    }

    if let Some(rule_sets) = root
        .get_mut("route")
        .and_then(|r| r.get_mut("rule_set"))
        .and_then(serde_json::Value::as_array_mut)
    {
        for (idx, tag, verified_path) in verified {
            if let Some(slot) = rule_sets.get_mut(idx) {
                *slot = serde_json::json!({
                    "type": "local",
                    "tag": tag,
                    "format": "binary",
                    "path": verified_path.to_string_lossy().as_ref()
                });
            }
        }
    }

    if !has_remote_rule_set {
        let direct_tag = crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG;
        if let Some(route_obj) = root
            .get_mut("route")
            .and_then(serde_json::Value::as_object_mut)
        {
            if route_obj
                .get("default_http_client")
                .and_then(serde_json::Value::as_str)
                == Some(direct_tag)
            {
                route_obj.remove("default_http_client");
            }
        }
        if let Some(root_obj) = root.as_object_mut() {
            let remove_http_clients = root_obj
                .get("http_clients")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|clients| {
                    clients.len() == 1
                        && clients[0].get("tag").and_then(serde_json::Value::as_str)
                            == Some(direct_tag)
                });
            if remove_http_clients {
                root_obj.remove("http_clients");
            }
        }
    }

    serde_json::to_string_pretty(&root)
        .map_err(|e| format!("Failed to serialize verified sing-box config JSON: {e}"))
}

async fn verify_and_rewrite_mihomo_yaml(
    config_content: &str,
    cache_dir: &Path,
    work_dir: &Path,
    lock: &RulesetLock,
    allow_http_loopback: bool,
) -> Result<String, String> {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(config_content)
        .map_err(|e| format!("Failed to parse Mihomo config YAML for ruleset verification: {e}"))?;
    let Some(map) = doc.as_mapping_mut() else {
        return Err("Mihomo config YAML root must be a mapping".to_string());
    };

    let mut modified = false;
    let rp_key = yaml_str("rule-providers");
    let mut locked_providers: Vec<(serde_yaml::Value, &'static str, String, Option<String>)> =
        Vec::new();
    if let Some(serde_yaml::Value::Mapping(providers)) = map.get(&rp_key) {
        for (name_val, entry_val) in providers {
            let Some(name) = name_val.as_str() else {
                continue;
            };
            let Some(lock_key) = mihomo_lock_key_for_provider(name) else {
                continue;
            };
            let default_behavior = if name == "cn-ip" { "ipcidr" } else { "domain" };
            let (behavior, override_url) = if let Some(entry_map) = entry_val.as_mapping() {
                let behavior = entry_map
                    .get(yaml_str("behavior"))
                    .and_then(serde_yaml::Value::as_str)
                    .unwrap_or(default_behavior)
                    .to_string();
                let is_http = entry_map
                    .get(yaml_str("type"))
                    .and_then(serde_yaml::Value::as_str)
                    == Some("http");
                let url = if is_http {
                    entry_map
                        .get(yaml_str("url"))
                        .and_then(serde_yaml::Value::as_str)
                        .filter(|u| lock.rulesets.get(lock_key).is_none_or(|e| e.url != *u))
                        .map(str::to_string)
                } else {
                    None
                };
                (behavior, url)
            } else {
                (default_behavior.to_string(), None)
            };
            locked_providers.push((name_val.clone(), lock_key, behavior, override_url));
        }
    }

    let geox_key = yaml_str("geox-url");
    let geox_targets: Option<Vec<(&'static str, &'static str, Option<String>)>> =
        map.get(&geox_key).map(|geox_val| {
            let geox_map = geox_val.as_mapping();
            MIHOMO_GEOX_FILES
                .iter()
                .map(|&(field, lock_key, dest_name)| {
                    let override_url = geox_map
                        .and_then(|m| m.get(yaml_str(field)))
                        .and_then(serde_yaml::Value::as_str)
                        .filter(|u| lock.rulesets.get(lock_key).is_none_or(|e| e.url != *u))
                        .map(str::to_string);
                    (lock_key, dest_name, override_url)
                })
                .collect()
        });

    let mut verified_providers: Vec<(serde_yaml::Value, String, PathBuf)> =
        Vec::with_capacity(locked_providers.len());
    for (name_val, lock_key, behavior, override_url) in locked_providers {
        let verified_path = ensure_verified_ruleset_with_lock(
            cache_dir,
            lock_key,
            override_url.as_deref(),
            lock,
            allow_http_loopback,
        )
        .await?;
        verified_providers.push((name_val, behavior, verified_path));
    }

    if !verified_providers.is_empty() {
        if let Some(serde_yaml::Value::Mapping(providers)) = map.get_mut(&rp_key) {
            for (name_val, behavior, verified_path) in verified_providers {
                let mut new_entry = serde_yaml::Mapping::new();
                new_entry.insert(yaml_str("type"), yaml_str("file"));
                new_entry.insert(yaml_str("behavior"), yaml_str(&behavior));
                new_entry.insert(yaml_str("format"), yaml_str("yaml"));
                new_entry.insert(yaml_str("path"), yaml_str(&verified_path.to_string_lossy()));
                providers.insert(name_val, serde_yaml::Value::Mapping(new_entry));
            }
            modified = true;
        }
    }

    if let Some(targets) = geox_targets {
        for (lock_key, dest_name, override_url) in targets {
            ensure_staged_geox_file(
                cache_dir,
                work_dir,
                lock_key,
                dest_name,
                override_url.as_deref(),
                lock,
                allow_http_loopback,
            )
            .await?;
        }
        map.remove(&geox_key);
        modified = true;
    }

    let geo_auto_key = yaml_str("geo-auto-update");
    if map.get(&geo_auto_key).and_then(serde_yaml::Value::as_bool) != Some(false) {
        map.insert(geo_auto_key, serde_yaml::Value::Bool(false));
        modified = true;
    }

    if !modified {
        return Ok(config_content.to_string());
    }

    serde_yaml::to_string(&doc)
        .map_err(|e| format!("Failed to serialize verified Mihomo config YAML: {e}"))
}

async fn verify_and_rewrite_core_rulesets_with_lock(
    core: CoreType,
    config_content: &str,
    cache_dir: &Path,
    work_dir: &Path,
    lock: &RulesetLock,
    allow_http_loopback: bool,
) -> Result<String, String> {
    match core {
        CoreType::SingBox => {
            verify_and_rewrite_singbox_json(config_content, cache_dir, lock, allow_http_loopback)
                .await
        }
        CoreType::Mihomo => {
            verify_and_rewrite_mihomo_yaml(
                config_content,
                cache_dir,
                work_dir,
                lock,
                allow_http_loopback,
            )
            .await
        }
        CoreType::Xray => Ok(config_content.to_string()),
    }
}

/// Verifies every default locked ruleset required by `config_content` against
/// `rulesets.lock.json` (downloading missing/tampered entries client-side) and rewrites
/// the config to reference verified local files (`type: "local"` for sing-box, `type: file`
/// plus staged `geoip.dat`/`geosite.dat`/`country.mmdb` and `geo-auto-update: false` for Mihomo).
pub async fn verify_and_rewrite_core_rulesets(
    core: CoreType,
    config_content: &str,
    cache_dir: &Path,
    work_dir: &Path,
) -> Result<String, String> {
    verify_and_rewrite_core_rulesets_with_lock(
        core,
        config_content,
        cache_dir,
        work_dir,
        cached_lock()?,
        false,
    )
    .await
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
        let dir =
            std::env::temp_dir().join(format!("novaproxy_ruleset_test_{}", uuid::Uuid::new_v4()));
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

    fn make_entry(url: String, payload: &[u8]) -> RulesetEntry {
        RulesetEntry {
            url,
            size: payload.len() as u64,
            sha256: hex::encode(Sha256::digest(payload)),
        }
    }

    #[test]
    fn test_matching_sha256_saves_and_resolves_verified_local_path() {
        let dir =
            std::env::temp_dir().join(format!("novaproxy_ruleset_ok_{}", uuid::Uuid::new_v4()));
        let payload = b"synthetic-verified-srs-bytes";
        let entry = make_entry("https://example.invalid/ok.srs".to_string(), payload);

        let saved = save_verified_ruleset_for_entry(&dir, "sing-geosite-ads", &entry, payload)
            .expect("matching sha256 must save");
        assert_eq!(saved, dir.join("sing-geosite-ads.srs"));
        assert_eq!(
            resolve_verified_ruleset_cache_path_for_entry(&dir, "sing-geosite-ads", &entry),
            Some(saved.clone())
        );

        // Mutating the cached file invalidates it and removes it from disk
        std::fs::write(&saved, b"synthetic-tampered-srs-bytes").unwrap();
        assert!(
            resolve_verified_ruleset_cache_path_for_entry(&dir, "sing-geosite-ads", &entry)
                .is_none()
        );
        assert!(!saved.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn spawn_mock_ruleset_server(
        routes: BTreeMap<String, (&'static str, Vec<u8>, Option<String>)>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock server");
        let addr = listener.local_addr().expect("mock server addr");
        let base_url = format!("http://{addr}");

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let routes = routes.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = match socket.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req_line = String::from_utf8_lossy(&buf[..n]);
                    let path = req_line
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body, location) =
                        routes
                            .get(path)
                            .cloned()
                            .unwrap_or(("404 Not Found", Vec::new(), None));
                    let extra = location
                        .map(|loc| format!("Location: {loc}\r\n"))
                        .unwrap_or_default();
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    if !body.is_empty() {
                        let _ = socket.write_all(&body).await;
                    }
                    let _ = socket.flush().await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        (base_url, handle)
    }

    #[tokio::test]
    async fn test_download_and_verify_matching_and_custom_mirror_mismatch_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("novaproxy_ruleset_dl_{}", uuid::Uuid::new_v4()));
        let good = b"verified-payload-0123456789".to_vec();
        let mut bad = good.clone();
        bad[0] ^= 0xFF;
        let mut oversize = good.clone();
        oversize.push(b'!');

        let mut routes: BTreeMap<String, (&'static str, Vec<u8>, Option<String>)> = BTreeMap::new();
        routes.insert("/ok.srs".to_string(), ("200 OK", good.clone(), None));
        routes.insert("/bad.srs".to_string(), ("200 OK", bad, None));
        routes.insert("/oversize.srs".to_string(), ("200 OK", oversize, None));
        routes.insert(
            "/downgrade".to_string(),
            (
                "302 Found",
                Vec::new(),
                Some("http://example.invalid/bad.srs".to_string()),
            ),
        );
        for hop in 0..=6u8 {
            routes.insert(
                format!("/redir/{hop}"),
                ("302 Found", Vec::new(), Some(format!("/redir/{}", hop + 1))),
            );
        }

        let (base, server) = spawn_mock_ruleset_server(routes).await;
        let mut rulesets = BTreeMap::new();
        rulesets.insert(
            "sing-geosite-ads".to_string(),
            make_entry(format!("{base}/ok.srs"), &good),
        );
        let lock = RulesetLock {
            version: 1,
            commits: BTreeMap::new(),
            rulesets,
        };

        // 1. Custom mirror returning mismatched SHA-256 fails closed without writing cache file
        let bad_url = format!("{base}/bad.srs?token=secret");
        let err = ensure_verified_ruleset_with_lock(
            &dir,
            "sing-geosite-ads",
            Some(&bad_url),
            &lock,
            true,
        )
        .await
        .expect_err("custom mirror mismatch must fail closed");
        assert!(err.contains("fail-closed"));
        assert!(
            !err.contains("token=secret"),
            "query secret must be redacted"
        );
        assert!(!dir.join("sing-geosite-ads.srs").exists());

        // 2. Oversized response, redirect loop, and HTTPS downgrade all fail closed
        let over_url = format!("{base}/oversize.srs");
        assert!(ensure_verified_ruleset_with_lock(
            &dir,
            "sing-geosite-ads",
            Some(&over_url),
            &lock,
            true,
        )
        .await
        .is_err());
        let redir_url = format!("{base}/redir/0");
        assert!(ensure_verified_ruleset_with_lock(
            &dir,
            "sing-geosite-ads",
            Some(&redir_url),
            &lock,
            true,
        )
        .await
        .is_err());
        let downgrade_url = format!("{base}/downgrade");
        assert!(ensure_verified_ruleset_with_lock(
            &dir,
            "sing-geosite-ads",
            Some(&downgrade_url),
            &lock,
            true,
        )
        .await
        .is_err());

        // 3. Non-loopback plaintext HTTP is always rejected in production mode
        assert!(ensure_verified_ruleset(
            &dir,
            "sing-geosite-ads",
            Some("http://example.invalid/a.srs")
        )
        .await
        .is_err());

        // 4. Matching pinned payload downloads, verifies, saves, and resolves locally
        let path = ensure_verified_ruleset_with_lock(&dir, "sing-geosite-ads", None, &lock, true)
            .await
            .expect("matching payload must download and verify");
        assert_eq!(std::fs::read(&path).unwrap(), good);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_verify_and_rewrite_core_rulesets_for_singbox_and_mihomo() {
        let root_dir =
            std::env::temp_dir().join(format!("novaproxy_ruleset_rw_{}", uuid::Uuid::new_v4()));
        let cache_dir = root_dir.join("rulesets");
        std::fs::create_dir_all(&root_dir).unwrap();

        let ads_srs = b"ads-srs-ok".to_vec();
        let cn_srs = b"cn-srs-ok".to_vec();
        let ip_srs = b"ip-srs-ok".to_vec();
        let geoip_dat = b"geoip-dat-ok".to_vec();
        let geosite_dat = b"geosite-dat-ok".to_vec();
        let country_mmdb = b"country-mmdb-ok".to_vec();
        let reject_txt = b"payload:\n  - '+.ads.example'\n".to_vec();
        let direct_txt = b"payload:\n  - '+.cn'\n".to_vec();
        let cncidr_txt = b"payload:\n  - '1.0.1.0/24'\n".to_vec();

        let mut routes: BTreeMap<String, (&'static str, Vec<u8>, Option<String>)> = BTreeMap::new();
        routes.insert(
            "/category-ads-all.srs".to_string(),
            ("200 OK", ads_srs.clone(), None),
        );
        routes.insert(
            "/geosite-cn.srs".to_string(),
            ("200 OK", cn_srs.clone(), None),
        );
        routes.insert(
            "/geoip-cn.srs".to_string(),
            ("200 OK", ip_srs.clone(), None),
        );
        routes.insert(
            "/geoip.dat".to_string(),
            ("200 OK", geoip_dat.clone(), None),
        );
        routes.insert(
            "/geosite.dat".to_string(),
            ("200 OK", geosite_dat.clone(), None),
        );
        routes.insert(
            "/country.mmdb".to_string(),
            ("200 OK", country_mmdb.clone(), None),
        );
        routes.insert(
            "/reject.txt".to_string(),
            ("200 OK", reject_txt.clone(), None),
        );
        routes.insert(
            "/direct.txt".to_string(),
            ("200 OK", direct_txt.clone(), None),
        );
        routes.insert(
            "/cncidr.txt".to_string(),
            ("200 OK", cncidr_txt.clone(), None),
        );
        routes.insert(
            "/mirror/geosite-cn.mrs".to_string(),
            ("200 OK", b"unpinned-mrs-bytes".to_vec(), None),
        );

        let (base, server) = spawn_mock_ruleset_server(routes).await;
        let mut rulesets = BTreeMap::new();
        for (key, path, payload) in [
            ("sing-geosite-ads", "/category-ads-all.srs", &ads_srs),
            ("sing-geosite-cn", "/geosite-cn.srs", &cn_srs),
            ("sing-geoip-cn", "/geoip-cn.srs", &ip_srs),
            ("mihomo-geoip-dat", "/geoip.dat", &geoip_dat),
            ("mihomo-geosite-dat", "/geosite.dat", &geosite_dat),
            ("mihomo-country-mmdb", "/country.mmdb", &country_mmdb),
            ("clash-reject-txt", "/reject.txt", &reject_txt),
            ("clash-direct-txt", "/direct.txt", &direct_txt),
            ("clash-cncidr-txt", "/cncidr.txt", &cncidr_txt),
        ] {
            rulesets.insert(
                key.to_string(),
                make_entry(format!("{base}{path}"), payload),
            );
        }
        let lock = RulesetLock {
            version: 1,
            commits: BTreeMap::new(),
            rulesets,
        };

        // 1. sing-box: rewrites locked remote + untrusted local entries and drops unused client
        let evil_local = root_dir.join("evil.srs");
        std::fs::write(&evil_local, b"evil-bytes").unwrap();
        let sb_input = serde_json::json!({
            "http_clients": [{ "tag": crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG }],
            "route": {
                "default_http_client": crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG,
                "rule_set": [
                    {
                        "type": "local",
                        "tag": "geosite-ads",
                        "format": "binary",
                        "path": evil_local.to_string_lossy()
                    },
                    {
                        "type": "remote",
                        "tag": "geosite-cn",
                        "format": "binary",
                        "url": format!("{base}/geosite-cn.srs"),
                        "update_interval": "24h"
                    },
                    {
                        "type": "remote",
                        "tag": "geoip-cn",
                        "format": "binary",
                        "url": format!("{base}/geoip-cn.srs"),
                        "update_interval": "24h"
                    }
                ]
            }
        })
        .to_string();

        let sb_out = verify_and_rewrite_core_rulesets_with_lock(
            CoreType::SingBox,
            &sb_input,
            &cache_dir,
            &root_dir,
            &lock,
            true,
        )
        .await
        .expect("rewrite sing-box config");
        let sb_val: serde_json::Value = serde_json::from_str(&sb_out).unwrap();
        assert!(sb_val.get("http_clients").is_none());
        assert!(sb_val["route"].get("default_http_client").is_none());
        for rs in sb_val["route"]["rule_set"].as_array().unwrap() {
            assert_eq!(rs["type"], "local");
            assert!(rs.get("url").is_none());
            assert!(rs.get("update_interval").is_none());
            assert_ne!(
                rs["path"].as_str(),
                Some(evil_local.to_string_lossy().as_ref())
            );
        }
        assert_eq!(
            std::fs::read(cache_dir.join("sing-geosite-ads.srs")).unwrap(),
            ads_srs
        );

        // 2. sing-box: preserves http_clients when a non-locked custom remote rule-set exists
        let sb_mixed_input = serde_json::json!({
            "http_clients": [{ "tag": crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG }],
            "route": {
                "default_http_client": crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG,
                "rule_set": [
                    {
                        "type": "remote",
                        "tag": "geosite-cn",
                        "format": "binary",
                        "url": format!("{base}/geosite-cn.srs")
                    },
                    {
                        "type": "remote",
                        "tag": "geosite-google",
                        "format": "binary",
                        "url": "https://example.invalid/google.srs"
                    }
                ]
            }
        })
        .to_string();
        let sb_mixed_out = verify_and_rewrite_core_rulesets_with_lock(
            CoreType::SingBox,
            &sb_mixed_input,
            &cache_dir,
            &root_dir,
            &lock,
            true,
        )
        .await
        .expect("rewrite mixed sing-box config");
        let sb_mixed_val: serde_json::Value = serde_json::from_str(&sb_mixed_out).unwrap();
        assert!(sb_mixed_val.get("http_clients").is_some());
        assert_eq!(
            sb_mixed_val["route"]["default_http_client"],
            crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG
        );
        assert_eq!(sb_mixed_val["route"]["rule_set"][0]["type"], "local");
        assert_eq!(sb_mixed_val["route"]["rule_set"][1]["type"], "remote");

        // 3. mihomo: custom mirror mismatch (.mrs) fails closed before caching
        let fresh_cache = root_dir.join("fresh_rulesets");
        let mh_bad_mirror = format!(
            concat!(
                "external-controller: 127.0.0.1:9090\n",
                "rule-providers:\n",
                "  cn-domain:\n",
                "    type: http\n",
                "    behavior: domain\n",
                "    format: mrs\n",
                "    url: \"{base}/mirror/geosite-cn.mrs\"\n",
                "    path: ./ruleset/cn-domain.mrs\n",
                "    interval: 86400\n",
            ),
            base = base
        );
        assert!(verify_and_rewrite_core_rulesets_with_lock(
            CoreType::Mihomo,
            &mh_bad_mirror,
            &fresh_cache,
            &root_dir,
            &lock,
            true,
        )
        .await
        .is_err());
        assert!(!fresh_cache.join("clash-direct-txt.txt").exists());

        // 4. mihomo: rewrites locked providers to type=file, stages geo files, removes geox-url
        let mh_input = format!(
            concat!(
                "external-controller: 127.0.0.1:9090\n",
                "geox-url:\n",
                "  geoip: \"{base}/geoip.dat\"\n",
                "  geosite: \"{base}/geosite.dat\"\n",
                "  mmdb: \"{base}/country.mmdb\"\n",
                "rule-providers:\n",
                "  ads-domain:\n",
                "    type: http\n",
                "    behavior: domain\n",
                "    format: yaml\n",
                "    url: {base}/reject.txt\n",
                "    path: ./ruleset/ads-domain.yaml\n",
                "    interval: 86400\n",
                "  cn-domain:\n",
                "    type: http\n",
                "    behavior: domain\n",
                "    format: yaml\n",
                "    url: {base}/direct.txt\n",
                "    path: ./ruleset/cn-domain.yaml\n",
                "    interval: 86400\n",
                "  cn-ip:\n",
                "    type: http\n",
                "    behavior: ipcidr\n",
                "    format: yaml\n",
                "    url: {base}/cncidr.txt\n",
                "    path: ./ruleset/cn-ip.yaml\n",
                "    interval: 86400\n",
            ),
            base = base
        );
        let mh_out = verify_and_rewrite_core_rulesets_with_lock(
            CoreType::Mihomo,
            &mh_input,
            &cache_dir,
            &root_dir,
            &lock,
            true,
        )
        .await
        .expect("rewrite mihomo config");
        let mh_val: serde_yaml::Value = serde_yaml::from_str(&mh_out).unwrap();
        assert_eq!(
            mh_val["external-controller"].as_str(),
            Some("127.0.0.1:9090")
        );
        assert_eq!(mh_val["geo-auto-update"].as_bool(), Some(false));
        assert!(mh_val["geox-url"].is_null());
        for provider in ["ads-domain", "cn-domain", "cn-ip"] {
            let entry = &mh_val["rule-providers"][provider];
            assert_eq!(entry["type"].as_str(), Some("file"));
            assert_eq!(entry["format"].as_str(), Some("yaml"));
            assert!(entry["url"].is_null());
            assert!(entry["interval"].is_null());
            assert!(entry["path"]
                .as_str()
                .is_some_and(|p| Path::new(p).is_file()));
        }
        assert_eq!(
            std::fs::read(root_dir.join("geoip.dat")).unwrap(),
            geoip_dat
        );
        assert_eq!(
            std::fs::read(root_dir.join("geosite.dat")).unwrap(),
            geosite_dat
        );
        assert_eq!(
            std::fs::read(root_dir.join("country.mmdb")).unwrap(),
            country_mmdb
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&root_dir);
    }
}
