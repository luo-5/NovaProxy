//! Routing rules configuration generators for sing-box, mihomo, and Xray-core

use crate::core::rulesets::{
    mihomo_lock_key_for_provider, pinned_url, singbox_lock_key_for_tag, META_RULES_META_COMMIT,
    META_RULES_SING_COMMIT,
};
use crate::model::routing::{RoutingSettings, RuleAction, RuleItem, RuleType};
use crate::model::settings::RoutingMode;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const SINGBOX_DIRECT_HTTP_CLIENT_TAG: &str = "rule-set-direct";

/// Only scenes and explicitly named actions consult the outbound index.
/// Keep filtering the emitted targets whenever either feature is in use.
pub(super) fn needs_target_index(routing: &RoutingSettings) -> bool {
    routing.mode == RoutingMode::Rule
        && (routing.scene_routing_enabled
            || routing
                .custom_rules
                .iter()
                .any(|r| r.enabled && matches!(r.action, RuleAction::Tag(_))))
}

// The planning API has no local file lookup and cannot fail. A verified
// resolver must return a local path or an error for each requested tag.
type RulesetSource<'a, E> = dyn Fn(&str) -> Result<Option<&'a Path>, E> + 'a;

fn remote_ruleset(_: &str) -> Result<Option<&'static Path>, std::convert::Infallible> {
    Ok(None)
}

/// Normalizes a bare IP (`1.2.3.4`, `2001:db8::1`) or CIDR (`1.2.3.0/24`) into a valid CIDR string,
/// returning `None` if malformed so invalid user input never breaks core config validation.
fn normalize_ip_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part.trim().parse().ok()?;
        let prefix: u8 = prefix_part.trim().parse().ok()?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix <= max_prefix {
            Some(format!("{ip}/{prefix}"))
        } else {
            None
        }
    } else {
        let ip: IpAddr = trimmed.parse().ok()?;
        match ip {
            IpAddr::V4(_) => Some(format!("{ip}/32")),
            IpAddr::V6(_) => Some(format!("{ip}/128")),
        }
    }
}

/// Validates and normalizes an optional custom rule-set mirror base URL.
/// Accepts only `http://` or `https://` URLs with a non-empty host and no whitespace,
/// control characters, query string, or fragment; returns the scheme-normalized URL
/// without trailing slashes.
pub fn normalize_ruleset_mirror_base(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if parsed.host_str().is_none_or(|h| h.is_empty()) {
        return None;
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    Some(parsed.as_str().trim_end_matches('/').to_string())
}

fn resolve_rule_mode_final(
    routing: &RoutingSettings,
    proxy_tag: &str,
    direct_label: &str,
    block_label: &str,
) -> String {
    match routing
        .default_outbound
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "direct" => direct_label.to_string(),
        "block" | "reject" => block_label.to_string(),
        _ => proxy_tag.to_string(),
    }
}

fn tun_bypass_processes() -> &'static [&'static str] {
    #[cfg(target_os = "windows")]
    {
        &[
            "NovaProxy.exe",
            "novaproxy.exe",
            "sing-box.exe",
            "mihomo.exe",
            "xray.exe",
        ]
    }
    #[cfg(not(target_os = "windows"))]
    {
        &["NovaProxy", "novaproxy", "sing-box", "mihomo", "xray"]
    }
}

fn sorted_custom_rules(rules: &[RuleItem]) -> Vec<&RuleItem> {
    let mut sorted: Vec<&RuleItem> = rules.iter().collect();
    sorted.sort_by_key(|r| r.sort_order);
    sorted
}

fn normalize_geosite_tag(pattern: &str) -> String {
    let normalized = pattern.trim().to_ascii_lowercase();
    let cleaned = normalized
        .trim_start_matches("geosite:")
        .trim_start_matches("geosite-");
    format!("geosite-{cleaned}")
}

fn normalize_geoip_tag(pattern: &str) -> String {
    let normalized = pattern.trim().to_ascii_lowercase();
    let cleaned = normalized
        .trim_start_matches("geoip:")
        .trim_start_matches("geoip-");
    format!("geoip-{cleaned}")
}

mod singbox;
#[cfg(test)]
pub(crate) use singbox::android_virtual_dns_dot_reject_rule;
pub use singbox::{
    generate_singbox_route, generate_singbox_route_with_egress,
    generate_singbox_route_with_options, generate_singbox_route_with_targets,
    generate_singbox_route_with_verified_rulesets,
};
mod mihomo;
pub use mihomo::{
    generate_mihomo_rules_yaml, generate_mihomo_rules_yaml_with_egress,
    generate_mihomo_rules_yaml_with_options, generate_mihomo_rules_yaml_with_targets,
    generate_mihomo_rules_yaml_with_verified_rulesets,
};
pub(crate) mod xray;
pub use xray::{generate_xray_routing, generate_xray_routing_with_targets};
#[cfg(test)]
mod tests;
