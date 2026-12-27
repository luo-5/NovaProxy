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
//! - Custom GeoSite / GeoIP tags that are not in `rulesets.lock.json` are still downloaded by
//!   the client from commit-pinned URLs, rewritten to local files, and cache-checked with a
//!   SHA-256 sidecar so cores never fetch those rulesets themselves.
//! - Ruleset downloads reuse the subscription path's private-IP / DNS guards and pin resolved
//!   public addresses. Verified cache files are written owner-only.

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

const RULESETS_LOCK_JSON: &str = include_str!("../../../resources/rulesets.lock.json");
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

// Preview must leave diagnostic evidence and file permissions untouched.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CacheAccess {
    Preview,
    Maintain,
}

mod lock;
#[cfg(feature = "cli")]
pub(crate) use lock::cache_path_for_entry;
use lock::{
    cached_lock, resolve_verified_ruleset_cache_path_for_entry, save_verified_ruleset_for_entry,
    verify_ruleset_bytes_for_entry,
};
pub use lock::{
    load_ruleset_lock, mihomo_lock_key_for_provider, pinned_url,
    resolve_verified_ruleset_cache_path, save_verified_ruleset, singbox_lock_key_for_tag,
    verify_ruleset_bytes, RulesetEntry, RulesetLock,
};
mod fetch;
pub(crate) use fetch::download_ruleset_bytes_with_limit;
pub use fetch::ensure_verified_ruleset;
use fetch::{ensure_verified_ruleset_with_lock, validate_ruleset_download_url};
mod staging;
use staging::{
    ensure_custom_ruleset, ensure_staged_geox_file, expected_custom_mihomo_url,
    expected_custom_singbox_url, resolve_custom_ruleset_cache_path, ruleset_url_extension,
    sanitize_custom_ruleset_key,
};
mod rewrite;
#[cfg(test)]
use rewrite::verify_and_rewrite_core_rulesets_with_lock;
pub use rewrite::{rewrite_core_rulesets_from_cache, verify_and_rewrite_core_rulesets};
#[cfg(test)]
use staging::{custom_cache_paths, save_custom_ruleset};
#[cfg(test)]
mod tests;
