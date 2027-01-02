//! Fail-closed content-addressed cache for pre-flight core configuration checks
//! (`sing-box check`, `mihomo -t`, `xray run -test`).
//!
//! Only stores opaque SHA-256 digests on disk (`config_check_cache.json`) — never node
//! credentials, config text, or file paths. Any change to the core binary (path, length,
//! modification time, or head/tail bytes), working directory, or rendered config bytes
//! produces a new fingerprint and forces a full validator execution.

use crate::model::CoreType;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const CACHE_VERSION: u32 = 2;
const MAX_CACHE_ENTRIES: usize = 16;
const BINARY_SAMPLE_BYTES: usize = 4096;
const CACHE_FILE_NAME: &str = "config_check_cache.json";

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedCheckCache {
    version: u32,
    digests: Vec<String>,
}

/// Thread-safe LRU cache of previously validated `(core, binary, work_dir, config)` fingerprints.
pub(super) struct ConfigCheckCache {
    cache_path: PathBuf,
    entries: Mutex<VecDeque<String>>,
}

impl ConfigCheckCache {
    pub(super) fn new(work_dir: &Path) -> Self {
        let cache_path = work_dir.join(CACHE_FILE_NAME);
        let entries = load_persisted(&cache_path);
        Self {
            cache_path,
            entries: Mutex::new(entries),
        }
    }

    /// Computes a fail-closed SHA-256 fingerprint for `(core, binary_path, work_dir, config_bytes)`
    /// plus any referenced external local ruleset files and optional helper binary identity.
    /// Returns `None` if `binary_path` or any referenced local ruleset file cannot be inspected,
    /// forcing a real validator execution.
    pub(super) fn fingerprint(
        core: CoreType,
        binary_path: &Path,
        work_dir: &Path,
        config_bytes: &[u8],
        extra_identity: Option<&str>,
    ) -> Option<String> {
        let meta = std::fs::metadata(binary_path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let len = meta.len();
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())?;

        let mut file = File::open(binary_path).ok()?;
        let mut head = [0u8; BINARY_SAMPLE_BYTES];
        let head_len = read_up_to(&mut file, &mut head)?;
        let mut tail = [0u8; BINARY_SAMPLE_BYTES];
        let tail_len = if len > BINARY_SAMPLE_BYTES as u64 {
            let offset = len.saturating_sub(BINARY_SAMPLE_BYTES as u64);
            file.seek(SeekFrom::Start(offset)).ok()?;
            read_up_to(&mut file, &mut tail)?
        } else {
            0
        };

        let (normalized_config, external_files) =
            normalize_config_and_collect_externals(core, config_bytes, work_dir);

        let mut hasher = Sha256::new();
        hasher.update(CACHE_VERSION.to_le_bytes());
        hasher.update(core.as_str().as_bytes());
        hasher.update([0u8]);
        hasher.update(binary_path.to_string_lossy().as_bytes());
        hasher.update([0u8]);
        if let Some(identity) = extra_identity {
            hasher.update(identity.as_bytes());
        }
        hasher.update([0u8]);
        hasher.update(work_dir.to_string_lossy().as_bytes());
        hasher.update([0u8]);
        hasher.update(len.to_le_bytes());
        hasher.update(mtime_ns.to_le_bytes());
        hasher.update(&head[..head_len]);
        hasher.update(&tail[..tail_len]);
        hasher.update([0u8]);
        // Fold every referenced local ruleset file's metadata (length + mtime) so modifying
        // or replacing any custom ruleset file at an unchanged path always invalidates the cache.
        hasher.update((external_files.len() as u64).to_le_bytes());
        for ext_path in &external_files {
            let ext_meta = std::fs::metadata(ext_path).ok()?;
            if !ext_meta.is_file() {
                return None;
            }
            let ext_mtime = ext_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())?;
            hasher.update(ext_path.to_string_lossy().as_bytes());
            hasher.update([0u8]);
            hasher.update(ext_meta.len().to_le_bytes());
            hasher.update(ext_mtime.to_le_bytes());
        }
        hasher.update([0u8]);
        hasher.update((normalized_config.len() as u64).to_le_bytes());
        hasher.update(&normalized_config);
        Some(hex::encode(hasher.finalize()))
    }

    pub(super) fn contains(&self, fingerprint: &str) -> bool {
        let mut guard = self.entries.lock();
        if let Some(pos) = guard.iter().position(|d| d == fingerprint) {
            if pos != 0 {
                if let Some(item) = guard.remove(pos) {
                    guard.push_front(item);
                }
            }
            true
        } else {
            false
        }
    }

    pub(super) fn record(&self, fingerprint: String) {
        let snapshot = {
            let mut guard = self.entries.lock();
            if let Some(pos) = guard.iter().position(|d| d == &fingerprint) {
                guard.remove(pos);
            }
            guard.push_front(fingerprint);
            while guard.len() > MAX_CACHE_ENTRIES {
                guard.pop_back();
            }
            guard.iter().cloned().collect::<Vec<_>>()
        };
        persist_nonblocking(self.cache_path.clone(), snapshot);
    }

    pub(super) fn invalidate(&self, fingerprint: &str) {
        let snapshot = {
            let mut guard = self.entries.lock();
            let before = guard.len();
            guard.retain(|d| d != fingerprint);
            if guard.len() == before {
                return;
            }
            guard.iter().cloned().collect::<Vec<_>>()
        };
        persist_nonblocking(self.cache_path.clone(), snapshot);
    }
}

/// Normalizes strictly schema-invariant ephemeral runtime fields (`clash_api.secret` and
/// `novaproxy-<gen>` `cache_id`) and extracts referenced external local ruleset paths so
/// per-session tokens do not defeat the cache while local ruleset file updates always invalidate it.
fn normalize_config_and_collect_externals(
    core: CoreType,
    config_bytes: &[u8],
    work_dir: &Path,
) -> (Vec<u8>, Vec<PathBuf>) {
    match core {
        CoreType::SingBox => {
            let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(config_bytes) else {
                return (config_bytes.to_vec(), Vec::new());
            };
            let mut externals = Vec::new();
            if let Some(rule_sets) = val
                .get("route")
                .and_then(serde_json::Value::as_object)
                .and_then(|r| r.get("rule_set"))
                .and_then(serde_json::Value::as_array)
            {
                for item in rule_sets {
                    if item.get("type").and_then(serde_json::Value::as_str) == Some("local") {
                        if let Some(raw_path) = item.get("path").and_then(serde_json::Value::as_str)
                        {
                            externals.push(resolve_external_path(work_dir, raw_path));
                        }
                    }
                }
            }
            externals.sort();
            externals.dedup();
            if let Some(exp) = val
                .get_mut("experimental")
                .and_then(serde_json::Value::as_object_mut)
            {
                if let Some(secret) = exp
                    .get_mut("clash_api")
                    .and_then(serde_json::Value::as_object_mut)
                    .and_then(|c| c.get_mut("secret"))
                {
                    if secret.as_str().is_some_and(is_safe_ephemeral_token) {
                        *secret = serde_json::Value::String("<ephemeral-secret>".to_string());
                    }
                }
                if let Some(cache_id) = exp
                    .get_mut("cache_file")
                    .and_then(serde_json::Value::as_object_mut)
                    .and_then(|c| c.get_mut("cache_id"))
                {
                    if cache_id
                        .as_str()
                        .and_then(|s| s.strip_prefix("novaproxy-"))
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                    {
                        *cache_id = serde_json::Value::String("novaproxy-<gen>".to_string());
                    }
                }
            }
            (
                serde_json::to_vec(&val).unwrap_or_else(|_| config_bytes.to_vec()),
                externals,
            )
        }
        CoreType::Mihomo => {
            let Ok(text) = std::str::from_utf8(config_bytes) else {
                return (config_bytes.to_vec(), Vec::new());
            };
            let mut out = String::with_capacity(text.len());
            let mut externals = Vec::new();
            let mut in_rule_providers = false;
            let mut in_file_provider = false;
            for line in text.split_inclusive('\n') {
                let raw = line.trim_end_matches(['\r', '\n']);
                // Track top-level YAML sections (0-indent keys) to harvest `rule-providers.*.path`.
                if !raw.is_empty() && !raw.starts_with([' ', '\t', '#']) {
                    in_rule_providers = raw == "rule-providers:";
                    in_file_provider = false;
                } else if in_rule_providers {
                    let trimmed = raw.trim_start();
                    let indent = raw.len() - trimmed.len();
                    if indent == 2 && trimmed.ends_with(':') {
                        in_file_provider = false;
                    } else if indent >= 4 {
                        if let Some(v) = trimmed.strip_prefix("type:") {
                            let val = strip_optional_yaml_quotes(v.trim());
                            in_file_provider = val == "file";
                        } else if in_file_provider {
                            if let Some(v) = trimmed.strip_prefix("path:") {
                                let raw_path = strip_optional_yaml_quotes(v.trim());
                                if !raw_path.is_empty() {
                                    externals.push(resolve_external_path(work_dir, raw_path));
                                }
                            }
                        }
                    }
                }

                // Match top-level `secret:` across all valid YAML scalar forms:
                // double-quoted (`secret: "..."`), single-quoted (`secret: '...'`), and
                // unquoted (`secret: <hex>`, emitted by `serde_yaml::to_string` in ruleset rewrite).
                if let Some(rest) = raw.strip_prefix("secret:") {
                    let value = rest.trim();
                    let token = strip_optional_yaml_quotes(value);
                    if is_safe_ephemeral_token(token) {
                        out.push_str("secret: \"<ephemeral-secret>\"\n");
                        continue;
                    }
                }
                out.push_str(line);
            }
            externals.sort();
            externals.dedup();
            (out.into_bytes(), externals)
        }
        CoreType::Xray => (config_bytes.to_vec(), Vec::new()),
    }
}

fn strip_optional_yaml_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn resolve_external_path(work_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        work_dir.join(p)
    }
}

fn is_safe_ephemeral_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> Option<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(total)
}

fn load_persisted(path: &Path) -> VecDeque<String> {
    let Ok(bytes) = std::fs::read(path) else {
        return VecDeque::new();
    };
    let Ok(parsed) = serde_json::from_slice::<PersistedCheckCache>(&bytes) else {
        return VecDeque::new();
    };
    if parsed.version != CACHE_VERSION {
        return VecDeque::new();
    }
    parsed
        .digests
        .into_iter()
        .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
        .take(MAX_CACHE_ENTRIES)
        .collect()
}

fn persist(path: &Path, digests: Vec<String>) {
    let payload = PersistedCheckCache {
        version: CACHE_VERSION,
        digests,
    };
    if let Ok(bytes) = serde_json::to_vec(&payload) {
        let _ = crate::storage::atomic::atomic_write_file(path, &bytes);
    }
}

fn persist_nonblocking(path: PathBuf, digests: Vec<String>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || persist(&path, digests));
    } else {
        persist(&path, digests);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_persists_opaque_digests_and_invalidates_on_binary_or_config_change() {
        let work = crate::test_support::WorkDir::new();
        let bin = work.0.join("fake-sing-box.bin");
        std::fs::write(&bin, b"binary-v1").unwrap();
        let cfg = br#"{"password":"super-secret-value","inbounds":[]}"#;

        let cache = ConfigCheckCache::new(&work.0);
        let fp1 =
            ConfigCheckCache::fingerprint(CoreType::SingBox, &bin, &work.0, cfg, None).unwrap();
        assert!(!cache.contains(&fp1));
        cache.record(fp1.clone());
        assert!(cache.contains(&fp1));

        // Persisted file contains only hex SHA-256 digests, never secrets or paths.
        let disk = std::fs::read_to_string(work.0.join(CACHE_FILE_NAME)).unwrap();
        assert!(!disk.contains("super-secret-value"));
        assert!(!disk.contains("fake-sing-box"));
        assert!(disk.contains(&fp1));

        // Reloading simulates a cold app launch and hits the cache immediately.
        let reloaded = ConfigCheckCache::new(&work.0);
        assert!(reloaded.contains(&fp1));

        // Changing config bytes produces a miss.
        let fp_cfg2 = ConfigCheckCache::fingerprint(
            CoreType::SingBox,
            &bin,
            &work.0,
            br#"{"password":"other","inbounds":[]}"#,
            None,
        )
        .unwrap();
        assert_ne!(fp1, fp_cfg2);
        assert!(!reloaded.contains(&fp_cfg2));

        // Changing extra helper identity produces a miss.
        let fp_helper = ConfigCheckCache::fingerprint(
            CoreType::SingBox,
            &bin,
            &work.0,
            cfg,
            Some("helper-sha256-v2"),
        )
        .unwrap();
        assert_ne!(fp1, fp_helper);

        // Replacing binary even with identical byte length produces a miss.
        std::fs::write(&bin, b"binary-v2").unwrap();
        let fp_bin2 =
            ConfigCheckCache::fingerprint(CoreType::SingBox, &bin, &work.0, cfg, None).unwrap();
        assert_ne!(fp1, fp_bin2);
        assert!(!reloaded.contains(&fp_bin2));

        // Explicit invalidation clears both memory and disk.
        reloaded.invalidate(&fp1);
        assert!(!reloaded.contains(&fp1));
        let reloaded_again = ConfigCheckCache::new(&work.0);
        assert!(!reloaded_again.contains(&fp1));
    }

    #[test]
    fn fingerprint_ignores_ephemeral_clash_secret_and_cache_id_only() {
        let work = crate::test_support::WorkDir::new();
        let bin = work.0.join("fake-core.bin");
        std::fs::write(&bin, b"binary-v1").unwrap();

        let sb1 = br#"{
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
                "cache_file": { "enabled": true, "cache_id": "novaproxy-44" }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }"#;
        let sb2 = br#"{
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
                "cache_file": { "enabled": true, "cache_id": "novaproxy-45" }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }"#;
        let sb_weird_secret = br#"{
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "has space or $pecial!" },
                "cache_file": { "enabled": true, "cache_id": "novaproxy-45" }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }"#;
        let fp1 =
            ConfigCheckCache::fingerprint(CoreType::SingBox, &bin, &work.0, sb1, None).unwrap();
        let fp2 =
            ConfigCheckCache::fingerprint(CoreType::SingBox, &bin, &work.0, sb2, None).unwrap();
        let fp3 =
            ConfigCheckCache::fingerprint(CoreType::SingBox, &bin, &work.0, sb_weird_secret, None)
                .unwrap();
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);

        // Mihomo: double-quoted, single-quoted, and unquoted YAML scalars (emitted by serde_yaml::to_string)
        // must all normalize to the exact same fingerprint.
        let mh_double = b"mixed-port: 7890\nsecret: \"4a1b2c3d4e5f6a7b\"\nmode: rule\n";
        let mh_unquoted = b"mixed-port: 7890\nsecret: 9f8e7d6c5b4a3210\nmode: rule\n";
        let mh_single = b"mixed-port: 7890\nsecret: '1234567890123456'\nmode: rule\n";
        let mh_port_changed = b"mixed-port: 7891\nsecret: 9f8e7d6c5b4a3210\nmode: rule\n";
        let fp_mh1 =
            ConfigCheckCache::fingerprint(CoreType::Mihomo, &bin, &work.0, mh_double, None)
                .unwrap();
        let fp_mh2 =
            ConfigCheckCache::fingerprint(CoreType::Mihomo, &bin, &work.0, mh_unquoted, None)
                .unwrap();
        let fp_mh3 =
            ConfigCheckCache::fingerprint(CoreType::Mihomo, &bin, &work.0, mh_single, None)
                .unwrap();
        let fp_mh4 =
            ConfigCheckCache::fingerprint(CoreType::Mihomo, &bin, &work.0, mh_port_changed, None)
                .unwrap();
        assert_eq!(fp_mh1, fp_mh2);
        assert_eq!(fp_mh1, fp_mh3);
        assert_ne!(fp_mh1, fp_mh4);
    }

    #[test]
    fn fingerprint_invalidates_when_local_ruleset_file_changes() {
        let work = crate::test_support::WorkDir::new();
        let bin = work.0.join("fake-core.bin");
        std::fs::write(&bin, b"binary-v1").unwrap();
        let rs_sb = work.0.join("custom-1.srs");
        std::fs::write(&rs_sb, b"ruleset-v1").unwrap();

        let sb_cfg = serde_json::json!({
            "route": {
                "rule_set": [
                    { "tag": "custom-1", "type": "local", "format": "binary", "path": rs_sb.to_string_lossy() }
                ]
            }
        });
        let sb_bytes = serde_json::to_vec(&sb_cfg).unwrap();
        let fp_before =
            ConfigCheckCache::fingerprint(CoreType::SingBox, &bin, &work.0, &sb_bytes, None)
                .unwrap();
        std::fs::write(&rs_sb, b"ruleset-v2-longer").unwrap();
        let fp_after =
            ConfigCheckCache::fingerprint(CoreType::SingBox, &bin, &work.0, &sb_bytes, None)
                .unwrap();
        assert_ne!(fp_before, fp_after);

        // Missing referenced local file fails closed (returns None).
        std::fs::remove_file(&rs_sb).unwrap();
        assert!(
            ConfigCheckCache::fingerprint(CoreType::SingBox, &bin, &work.0, &sb_bytes, None)
                .is_none()
        );

        // Mihomo file rule-provider also tracked and invalidated on change.
        let rs_mh = work.0.join("custom-1.yaml");
        std::fs::write(&rs_mh, b"payload:\n  - DOMAIN,a.test\n").unwrap();
        let mh_cfg = format!(
            "mode: rule\nsecret: abcd1234\nrule-providers:\n  custom:\n    type: file\n    path: \"{}\"\n",
            rs_mh.to_string_lossy().replace('\\', "\\\\")
        );
        // Use a relative path (as rewrite.rs emits) so path parsing stays platform-neutral.
        let mh_rel = "mode: rule\nsecret: abcd1234\nrule-providers:\n  custom:\n    type: file\n    path: custom-1.yaml\n";
        let _ = mh_cfg;
        let fp_mh_before =
            ConfigCheckCache::fingerprint(CoreType::Mihomo, &bin, &work.0, mh_rel.as_bytes(), None)
                .unwrap();
        std::fs::write(&rs_mh, b"payload:\n  - DOMAIN,a.test\n  - DOMAIN,b.test\n").unwrap();
        let fp_mh_after =
            ConfigCheckCache::fingerprint(CoreType::Mihomo, &bin, &work.0, mh_rel.as_bytes(), None)
                .unwrap();
        assert_ne!(fp_mh_before, fp_mh_after);
    }
}
