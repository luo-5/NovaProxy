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
use std::path::PathBuf;

pub const SINGBOX_DIRECT_HTTP_CLIENT_TAG: &str = "rule-set-direct";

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

fn escape_yaml_rule_scalar(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], " ")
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
    let cleaned = pattern
        .trim()
        .trim_start_matches("geosite:")
        .trim_start_matches("geosite-")
        .to_ascii_lowercase();
    format!("geosite-{cleaned}")
}

fn normalize_geoip_tag(pattern: &str) -> String {
    let cleaned = pattern
        .trim()
        .trim_start_matches("geoip:")
        .trim_start_matches("geoip-")
        .to_ascii_lowercase();
    format!("geoip-{cleaned}")
}

/// Generates sing-box 1.14 route configuration block without TUN process exclusions.
pub fn generate_singbox_route(routing: &RoutingSettings, proxy_tag: &str) -> Value {
    generate_singbox_route_with_targets(routing, proxy_tag, false, None)
}

/// Generates sing-box 1.14 route configuration block with optional TUN process exclusions.
pub fn generate_singbox_route_with_options(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
) -> Value {
    generate_singbox_route_with_targets(routing, proxy_tag, tun_mode, None)
}

/// Generates sing-box 1.14 route configuration block with optional TUN bypass and valid outbound tag validation.
pub fn generate_singbox_route_with_targets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    valid_tags: Option<&HashSet<String>>,
) -> Value {
    generate_singbox_route_with_egress(routing, proxy_tag, tun_mode, valid_tags, false)
}

fn push_singbox_rule_set(
    rule_sets: &mut Vec<Value>,
    has_remote_rule_set: &mut bool,
    tag: &str,
    remote_url: String,
    verified_rulesets: Option<&BTreeMap<String, PathBuf>>,
) -> Result<(), String> {
    // When verified local paths are supplied, default locked tags MUST reference local files
    // and never fall back to remote URLs (fail closed if a required key is missing).
    if let Some(paths) = verified_rulesets {
        let lookup_key = singbox_lock_key_for_tag(tag).unwrap_or(tag);
        let verified_path = paths.get(lookup_key).ok_or_else(|| {
            format!("Missing verified local ruleset '{lookup_key}' required for tag '{tag}'")
        })?;
        rule_sets.push(json!({
            "type": "local",
            "tag": tag,
            "format": "binary",
            "path": verified_path.to_string_lossy().as_ref()
        }));
    } else {
        *has_remote_rule_set = true;
        rule_sets.push(json!({
            "type": "remote",
            "tag": tag,
            "format": "binary",
            "url": remote_url,
            "update_interval": "24h"
        }));
    }
    Ok(())
}

/// Generates sing-box 1.14 route configuration block with optional TUN bypass, valid outbound tag
/// validation, and IPv4-only egress IPv6 rejection.
///
/// Calling without a verified ruleset map produces commit-pinned remote URLs only as an
/// intermediate plan; `CoreManager::start` verifies every locked ruleset against
/// `rulesets.lock.json` and rewrites it to `type: "local"` before writing or starting sing-box.
pub fn generate_singbox_route_with_egress(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    valid_tags: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
) -> Value {
    generate_singbox_route_with_verified_rulesets(
        routing,
        proxy_tag,
        tun_mode,
        valid_tags,
        ipv4_only_egress,
        None,
    )
    .expect("sing-box route planning without verified map is infallible")
}

/// Builds the Android virtual-TUN-DNS DoT rejection rule so Android 9+ Opportunistic Private DNS
/// probes to `172.19.0.2:853` / `fdfe:dcba:9876::2:853` receive an immediate RST and fall back
/// to port 53 (`hijack-dns`) in <1ms.
pub(crate) fn android_virtual_dns_dot_reject_rule(is_android: bool) -> Option<Value> {
    if !is_android {
        return None;
    }
    Some(json!({
        "ip_cidr": ["172.19.0.2/32", "fdfe:dcba:9876::2/128"],
        "port": [853],
        "action": "reject"
    }))
}

/// Generates sing-box 1.14 route configuration block using verified local file paths for default
/// locked rulesets when `verified_rulesets` is `Some`. Fails closed if any required locked key
/// is absent from `verified_rulesets`.
pub fn generate_singbox_route_with_verified_rulesets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    valid_tags: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
    verified_rulesets: Option<&BTreeMap<String, PathBuf>>,
) -> Result<Value, String> {
    let mut rules = Vec::new();

    // 1. Sniff and hijack DNS
    rules.push(json!({ "action": "sniff" }));
    rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
    if let Some(dot_reject) = android_virtual_dns_dot_reject_rule(cfg!(target_os = "android")) {
        rules.push(dot_reject);
    }

    if tun_mode && routing.mode != RoutingMode::Direct {
        // Scope self/core bypass strictly to packets arriving from the TUN adapter so
        // explicit probes or client traffic routed via `mixed-in` still enter the proxy.
        rules.push(json!({
            "inbound": ["tun-in"],
            "process_name": tun_bypass_processes(),
            "outbound": "direct"
        }));
    }

    let mut rule_sets = Vec::new();
    let mut has_remote_rule_set = false;
    let mut registered_tags = BTreeSet::new();
    let mut extra_geosite_tags = BTreeSet::new();
    let mut extra_geoip_tags = BTreeSet::new();

    match routing.mode {
        RoutingMode::Direct => {
            rules.push(json!({ "outbound": "direct" }));
        }
        RoutingMode::Global => {
            if ipv4_only_egress {
                rules.push(json!({ "ip_version": 6, "action": "reject" }));
            }
            rules.push(json!({ "outbound": proxy_tag }));
        }
        RoutingMode::Rule => {
            // Private network direct
            if routing.private_direct {
                rules.push(json!({
                    "ip_is_private": true,
                    "outbound": "direct"
                }));
            }

            // Custom user-defined rules
            let active_scenes: Vec<&crate::model::routing::SceneGroup> =
                if routing.scene_routing_enabled {
                    routing.scene_groups.iter().filter(|g| g.enabled).collect()
                } else {
                    Vec::new()
                };
            for item in sorted_custom_rules(&routing.custom_rules) {
                if !item.enabled || item.pattern.trim().is_empty() {
                    continue;
                }
                let clean_pat = item.pattern.trim();
                match item.rule_type {
                    RuleType::GeoSite => {
                        extra_geosite_tags.insert(normalize_geosite_tag(clean_pat));
                    }
                    RuleType::GeoIp => {
                        extra_geoip_tags.insert(normalize_geoip_tag(clean_pat));
                    }
                    _ => {}
                }
                if let Some(rule_val) =
                    compile_singbox_rule_item(item, proxy_tag, valid_tags, &active_scenes)
                {
                    rules.push(rule_val);
                }
            }

            // Opt-in scene-based policy groups (placed after custom rules, before preset CN/Ads)
            for scene in &active_scenes {
                let domains: Vec<String> = scene
                    .builtin_domains
                    .iter()
                    .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect();
                if domains.is_empty() {
                    continue;
                }
                if scene.target_mode == crate::model::routing::SceneTargetMode::Block {
                    rules.push(json!({
                        "domain_suffix": domains,
                        "action": "reject"
                    }));
                } else {
                    let target = match valid_tags {
                        Some(allowed) if !allowed.contains(scene.id.as_str()) => proxy_tag,
                        _ => scene.id.as_str(),
                    };
                    rules.push(json!({
                        "domain_suffix": domains,
                        "outbound": target
                    }));
                }
            }

            // Preset: Ads block
            // NOTE: Omit `download_detour` and `"detour": "direct"` on remote rule-sets;
            // sing-box 1.14 treats an omitted HTTP client as the default outbound (`outbounds[0]` = `proxy`)
            // and logs a deprecation warning, so remote rule-sets bind to the top-level direct
            // `http_clients` entry (`SINGBOX_DIRECT_HTTP_CLIENT_TAG`, no `detour` field) via `route.default_http_client`.
            if routing.ads_block {
                rules.push(json!({
                    "rule_set": ["geosite-ads"],
                    "action": "reject"
                }));
                registered_tags.insert("geosite-ads".to_string());
                let ads_url = pinned_url("sing-geosite-ads")
                    .unwrap_or("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc/geo/geosite/category-ads-all.srs")
                    .to_string();
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    "geosite-ads",
                    ads_url,
                    verified_rulesets,
                )?;
            }

            // Preset: CN Direct (Domains + IPs)
            // Fail-closed policy (WP-06 / WP-09 docs): custom `ruleset_mirror_base` URLs are
            // still SHA-256 verified against `rulesets.lock.json` by `CoreManager::start` before
            // being rewritten to `type: "local"`; mismatches reject startup.
            let custom_mirror =
                normalize_ruleset_mirror_base(routing.ruleset_mirror_base.as_deref());
            if routing.cn_direct {
                rules.push(json!({
                    "rule_set": ["geosite-cn", "geoip-cn"],
                    "outbound": "direct"
                }));
                let geosite_cn_url = custom_mirror
                    .as_deref()
                    .map(|base| format!("{base}/geosite-cn.srs"))
                    .unwrap_or_else(|| {
                        pinned_url("sing-geosite-cn")
                            .unwrap_or("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc/geo/geosite/cn.srs")
                            .to_string()
                    });
                let geoip_cn_url = custom_mirror
                    .as_deref()
                    .map(|base| format!("{base}/geoip-cn.srs"))
                    .unwrap_or_else(|| {
                        pinned_url("sing-geoip-cn")
                            .unwrap_or("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc/geo/geoip/cn.srs")
                            .to_string()
                    });
                registered_tags.insert("geosite-cn".to_string());
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    "geosite-cn",
                    geosite_cn_url,
                    verified_rulesets,
                )?;
                registered_tags.insert("geoip-cn".to_string());
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    "geoip-cn",
                    geoip_cn_url,
                    verified_rulesets,
                )?;
            }

            for tag in extra_geosite_tags {
                if !registered_tags.insert(tag.clone()) {
                    continue;
                }
                let url = singbox_lock_key_for_tag(&tag)
                    .and_then(pinned_url)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        let name = tag.strip_prefix("geosite-").unwrap_or(&tag);
                        format!("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_SING_COMMIT}/geo/geosite/{name}.srs")
                    });
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    &tag,
                    url,
                    verified_rulesets,
                )?;
            }
            for tag in extra_geoip_tags {
                if !registered_tags.insert(tag.clone()) {
                    continue;
                }
                let url = singbox_lock_key_for_tag(&tag)
                    .and_then(pinned_url)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        let name = tag.strip_prefix("geoip-").unwrap_or(&tag);
                        format!("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_SING_COMMIT}/geo/geoip/{name}.srs")
                    });
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    &tag,
                    url,
                    verified_rulesets,
                )?;
            }

            // Reject remaining IPv6 traffic destined for the proxy when IPv4-only egress is active
            if ipv4_only_egress {
                rules.push(json!({ "ip_version": 6, "action": "reject" }));
            }
        }
    }

    let final_outbound = match routing.mode {
        RoutingMode::Direct => "direct".to_string(),
        RoutingMode::Global => proxy_tag.to_string(),
        RoutingMode::Rule => resolve_rule_mode_final(routing, proxy_tag, "direct", "block"),
    };

    let mut route_obj = json!({
        "default_domain_resolver": "dns-direct",
        "rules": rules,
        "final": final_outbound,
        "auto_detect_interface": !cfg!(target_os = "android")
    });

    if !rule_sets.is_empty() {
        route_obj["rule_set"] = Value::Array(rule_sets);
    }
    if has_remote_rule_set {
        route_obj["default_http_client"] = json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG);
    }

    Ok(route_obj)
}

fn compile_singbox_rule_item(
    item: &RuleItem,
    default_proxy_tag: &str,
    valid_tags: Option<&HashSet<String>>,
    active_scenes: &[&crate::model::routing::SceneGroup],
) -> Option<Value> {
    let clean_pat = item.pattern.trim();
    if clean_pat.is_empty() {
        return None;
    }

    let mut map = serde_json::Map::new();

    let scene_is_block = match &item.action {
        RuleAction::Tag(tag) => active_scenes
            .iter()
            .find(|s| s.id == *tag)
            .is_some_and(|s| s.target_mode == crate::model::routing::SceneTargetMode::Block),
        _ => false,
    };

    if item.action == RuleAction::Block || scene_is_block {
        map.insert("action".to_string(), json!("reject"));
    } else {
        let raw_target = item.action.target_tag(default_proxy_tag);
        let resolved_target = match (&item.action, valid_tags) {
            (RuleAction::Tag(_), Some(allowed))
                if !allowed.contains(raw_target)
                    && !matches!(raw_target, "direct" | "block" | "proxy" | "auto") =>
            {
                default_proxy_tag
            }
            _ => raw_target,
        };
        map.insert("outbound".to_string(), json!(resolved_target));
    }

    match item.rule_type {
        RuleType::Domain => {
            map.insert(
                "domain".to_string(),
                json!([clean_pat.to_ascii_lowercase()]),
            );
        }
        RuleType::DomainSuffix => {
            let pat = clean_pat.trim_start_matches('.').to_ascii_lowercase();
            map.insert("domain_suffix".to_string(), json!([pat]));
        }
        RuleType::DomainKeyword => {
            map.insert(
                "domain_keyword".to_string(),
                json!([clean_pat.to_ascii_lowercase()]),
            );
        }
        RuleType::DomainRegex => {
            map.insert("domain_regex".to_string(), json!([clean_pat]));
        }
        RuleType::IpCidr => {
            let cidr = normalize_ip_cidr(clean_pat)?;
            map.insert("ip_cidr".to_string(), json!([cidr]));
        }
        RuleType::ProcessName => {
            map.insert("process_name".to_string(), json!([clean_pat]));
        }
        RuleType::Port => {
            let mut single_ports: Vec<u16> = Vec::new();
            let mut port_ranges: Vec<String> = Vec::new();
            for part in clean_pat
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok(p) = part.parse::<u16>() {
                    if p > 0 {
                        single_ports.push(p);
                    }
                } else {
                    let normalized = part.replace('-', ":");
                    if let Some((a, b)) = normalized.split_once(':') {
                        if let (Ok(start), Ok(end)) =
                            (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                        {
                            if start > 0 && start <= end {
                                port_ranges.push(format!("{start}:{end}"));
                            }
                        }
                    }
                }
            }
            // sing-box ANDs `port` and `port_range` when both appear on the same rule,
            // making mixed rules mathematically unsatisfiable. Merge single ports as `p:p`
            // into `port_range` whenever any range is present.
            if !port_ranges.is_empty() {
                for p in single_ports {
                    port_ranges.push(format!("{p}:{p}"));
                }
                map.insert("port_range".to_string(), json!(port_ranges));
            } else if !single_ports.is_empty() {
                map.insert("port".to_string(), json!(single_ports));
            } else {
                return None;
            }
        }
        RuleType::GeoSite => {
            map.insert(
                "rule_set".to_string(),
                json!([normalize_geosite_tag(clean_pat)]),
            );
        }
        RuleType::GeoIp => {
            map.insert(
                "rule_set".to_string(),
                json!([normalize_geoip_tag(clean_pat)]),
            );
        }
    }

    Some(Value::Object(map))
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules without TUN process exclusions.
pub fn generate_mihomo_rules_yaml(routing: &RoutingSettings, proxy_tag: &str) -> String {
    generate_mihomo_rules_yaml_with_targets(routing, proxy_tag, false, None, None)
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules with optional TUN process exclusions.
pub fn generate_mihomo_rules_yaml_with_options(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
) -> String {
    generate_mihomo_rules_yaml_with_targets(routing, proxy_tag, tun_mode, None, None)
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules with TUN scoping and valid target mapping.
pub fn generate_mihomo_rules_yaml_with_targets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    id_to_yaml_name: Option<&HashMap<String, String>>,
    valid_targets: Option<&HashSet<String>>,
) -> String {
    generate_mihomo_rules_yaml_with_egress(
        routing,
        proxy_tag,
        tun_mode,
        id_to_yaml_name,
        valid_targets,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn push_mihomo_provider(
    out: &mut String,
    provider_name: &str,
    behavior: &str,
    format: &str,
    remote_url: &str,
    relative_path: &str,
    quote_url: bool,
    verified_rulesets: Option<&BTreeMap<String, PathBuf>>,
) -> Result<(), String> {
    out.push_str(&format!("  {provider_name}:\n"));
    // When verified local paths are supplied, default locked providers MUST use `type: file`
    // and never fall back to `type: http` (fail closed if a required key is missing).
    if let Some(paths) = verified_rulesets {
        let lookup_key = mihomo_lock_key_for_provider(provider_name).unwrap_or(provider_name);
        let verified_path = paths.get(lookup_key).ok_or_else(|| {
            format!(
                "Missing verified local ruleset '{lookup_key}' required for provider '{provider_name}'"
            )
        })?;
        let path_str = verified_path.to_string_lossy();
        out.push_str("    type: file\n");
        out.push_str(&format!("    behavior: {behavior}\n"));
        out.push_str("    format: yaml\n");
        out.push_str(&format!(
            "    path: \"{}\"\n",
            escape_yaml_rule_scalar(&path_str)
        ));
    } else {
        out.push_str("    type: http\n");
        out.push_str(&format!("    behavior: {behavior}\n"));
        out.push_str(&format!("    format: {format}\n"));
        if quote_url {
            out.push_str(&format!(
                "    url: \"{}\"\n",
                escape_yaml_rule_scalar(remote_url)
            ));
        } else {
            out.push_str(&format!("    url: {remote_url}\n"));
        }
        out.push_str(&format!("    path: {relative_path}\n"));
        out.push_str("    interval: 86400\n");
    }
    Ok(())
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules with TUN scoping, valid target
/// mapping, and optional IPv4-only egress IPv6 rejection.
///
/// Calling without a verified ruleset map produces commit-pinned HTTP URLs only as an
/// intermediate plan; `CoreManager::start` verifies every locked ruleset against
/// `rulesets.lock.json` and rewrites it to `type: file` before writing or starting mihomo.
pub fn generate_mihomo_rules_yaml_with_egress(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    id_to_yaml_name: Option<&HashMap<String, String>>,
    valid_targets: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
) -> String {
    generate_mihomo_rules_yaml_with_verified_rulesets(
        routing,
        proxy_tag,
        tun_mode,
        id_to_yaml_name,
        valid_targets,
        ipv4_only_egress,
        None,
    )
    .expect("mihomo rules planning without verified map is infallible")
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules using verified local file paths
/// for default locked providers when `verified_rulesets` is `Some`. Fails closed if any required
/// locked key is absent from `verified_rulesets`.
pub fn generate_mihomo_rules_yaml_with_verified_rulesets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    id_to_yaml_name: Option<&HashMap<String, String>>,
    valid_targets: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
    verified_rulesets: Option<&BTreeMap<String, PathBuf>>,
) -> Result<String, String> {
    let mut out = String::new();

    let mut extra_geosite_tags = BTreeSet::new();
    let mut extra_geoip_tags = BTreeSet::new();
    let ordered_custom_rules = sorted_custom_rules(&routing.custom_rules);
    if routing.mode == RoutingMode::Rule {
        for item in &ordered_custom_rules {
            let clean_pat = item.pattern.trim();
            if !item.enabled || clean_pat.is_empty() {
                continue;
            }
            match item.rule_type {
                RuleType::GeoSite => {
                    extra_geosite_tags.insert(normalize_geosite_tag(clean_pat));
                }
                RuleType::GeoIp => {
                    extra_geoip_tags.insert(normalize_geoip_tag(clean_pat));
                }
                _ => {}
            }
        }
    }

    // 1. rule-providers (when in Rule mode)
    if routing.mode == RoutingMode::Rule
        && (routing.ads_block
            || routing.cn_direct
            || !extra_geosite_tags.is_empty()
            || !extra_geoip_tags.is_empty())
    {
        out.push_str("rule-providers:\n");
        let mut emitted_providers = BTreeSet::new();
        if routing.ads_block {
            emitted_providers.insert("ads-domain".to_string());
            let ads_url = pinned_url("clash-reject-txt").unwrap_or(
                "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/reject.txt",
            );
            push_mihomo_provider(
                &mut out,
                "ads-domain",
                "domain",
                "yaml",
                ads_url,
                "./ruleset/ads-domain.yaml",
                false,
                verified_rulesets,
            )?;
        }
        if routing.cn_direct {
            // Fail-closed policy (WP-06 / WP-09 docs): custom `ruleset_mirror_base` URLs are
            // still SHA-256 verified against `rulesets.lock.json` by `CoreManager::start` before
            // being rewritten to `type: file`; mismatches (including unpinned `.mrs`) reject startup.
            let custom_mirror =
                normalize_ruleset_mirror_base(routing.ruleset_mirror_base.as_deref());
            emitted_providers.insert("cn-domain".to_string());
            if let Some(ref base) = custom_mirror {
                let mirror_url = format!("{base}/geosite-cn.mrs");
                push_mihomo_provider(
                    &mut out,
                    "cn-domain",
                    "domain",
                    "mrs",
                    &mirror_url,
                    "./ruleset/cn-domain.mrs",
                    true,
                    verified_rulesets,
                )?;
            } else {
                let cn_domain_url = pinned_url("clash-direct-txt").unwrap_or(
                    "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/direct.txt",
                );
                push_mihomo_provider(
                    &mut out,
                    "cn-domain",
                    "domain",
                    "yaml",
                    cn_domain_url,
                    "./ruleset/cn-domain.yaml",
                    false,
                    verified_rulesets,
                )?;
            }
            emitted_providers.insert("cn-ip".to_string());
            if let Some(ref base) = custom_mirror {
                let mirror_url = format!("{base}/geoip-cn.mrs");
                push_mihomo_provider(
                    &mut out,
                    "cn-ip",
                    "ipcidr",
                    "mrs",
                    &mirror_url,
                    "./ruleset/cn-ip.mrs",
                    true,
                    verified_rulesets,
                )?;
            } else {
                let cn_ip_url = pinned_url("clash-cncidr-txt").unwrap_or(
                    "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/cncidr.txt",
                );
                push_mihomo_provider(
                    &mut out,
                    "cn-ip",
                    "ipcidr",
                    "yaml",
                    cn_ip_url,
                    "./ruleset/cn-ip.yaml",
                    false,
                    verified_rulesets,
                )?;
            }
        }
        for tag in &extra_geosite_tags {
            let valid_tag = !tag.is_empty()
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if !valid_tag || !emitted_providers.insert(tag.clone()) {
                continue;
            }
            let name = tag.strip_prefix("geosite-").unwrap_or(tag);
            let file_name = if tag == "geosite-ads" {
                "category-ads-all"
            } else {
                name
            };
            let url = format!(
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_META_COMMIT}/geo/geosite/{file_name}.yaml"
            );
            let rel_path = format!("./ruleset/{tag}.yaml");
            push_mihomo_provider(
                &mut out,
                tag,
                "domain",
                "yaml",
                &url,
                &rel_path,
                false,
                verified_rulesets,
            )?;
        }
        for tag in &extra_geoip_tags {
            let valid_tag = !tag.is_empty()
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if !valid_tag || !emitted_providers.insert(tag.clone()) {
                continue;
            }
            let name = tag.strip_prefix("geoip-").unwrap_or(tag);
            let url = format!(
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_META_COMMIT}/geo/geoip/{name}.yaml"
            );
            let rel_path = format!("./ruleset/{tag}.yaml");
            push_mihomo_provider(
                &mut out,
                tag,
                "ipcidr",
                "yaml",
                &url,
                &rel_path,
                false,
                verified_rulesets,
            )?;
        }
    }

    // 2. rules
    out.push_str("rules:\n");
    if tun_mode && routing.mode != RoutingMode::Direct {
        // Scope self/core process bypass strictly to TUN inbound so explicit mixed-in
        // latency probes and proxied subscription refreshes still traverse the proxy.
        for proc_name in tun_bypass_processes() {
            out.push_str(&format!(
                "  - \"AND,((IN-TYPE,TUN),(PROCESS-NAME,{})),DIRECT\"\n",
                escape_yaml_rule_scalar(proc_name)
            ));
        }
    }
    match routing.mode {
        RoutingMode::Direct => {
            out.push_str("  - MATCH,DIRECT\n");
        }
        RoutingMode::Global => {
            if ipv4_only_egress {
                out.push_str("  - IP-CIDR6,::/0,REJECT,no-resolve\n");
            }
            out.push_str(&format!("  - MATCH,{}\n", proxy_tag));
        }
        RoutingMode::Rule => {
            if routing.private_direct {
                out.push_str("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n");
                out.push_str("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n");
                out.push_str("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n");
                out.push_str("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n");
                out.push_str("  - IP-CIDR,::1/128,DIRECT,no-resolve\n");
                out.push_str("  - IP-CIDR,fc00::/7,DIRECT,no-resolve\n");
                out.push_str("  - IP-CIDR,fe80::/10,DIRECT,no-resolve\n");
            }

            for item in &ordered_custom_rules {
                let clean_pat = item.pattern.trim();
                if !item.enabled || clean_pat.is_empty() {
                    continue;
                }
                let target_owned: String = match &item.action {
                    RuleAction::Proxy => proxy_tag.to_string(),
                    RuleAction::Direct => "DIRECT".to_string(),
                    RuleAction::Block => "REJECT".to_string(),
                    RuleAction::Tag(t) => {
                        let mapped = id_to_yaml_name
                            .and_then(|m| m.get(t.as_str()).cloned())
                            .unwrap_or_else(|| t.clone());
                        if let Some(allowed) = valid_targets {
                            if allowed.contains(&mapped)
                                || matches!(
                                    mapped.as_str(),
                                    "DIRECT" | "REJECT" | "PROXY" | "AUTO" | "FALLBACK"
                                )
                            {
                                mapped
                            } else {
                                proxy_tag.to_string()
                            }
                        } else {
                            mapped
                        }
                    }
                };
                let target = if target_owned.contains([',', '\r', '\n']) {
                    proxy_tag
                } else {
                    target_owned.as_str()
                };

                let clean_pat_single = clean_pat.replace(['\r', '\n'], "").trim().to_string();
                let clean_pat = clean_pat_single.as_str();
                if clean_pat.is_empty() {
                    continue;
                }
                let line = match item.rule_type {
                    RuleType::Domain => {
                        if clean_pat.contains(',') {
                            continue;
                        }
                        format!(
                            "  - \"DOMAIN,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::DomainSuffix => {
                        if clean_pat.contains(',') {
                            continue;
                        }
                        format!(
                            "  - \"DOMAIN-SUFFIX,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat.trim_start_matches('.')),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::DomainKeyword => {
                        if clean_pat.contains(',') {
                            continue;
                        }
                        format!(
                            "  - \"DOMAIN-KEYWORD,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::DomainRegex => {
                        // Quote YAML rule so regex quantifiers like `{1,3}` never break YAML parsing
                        format!(
                            "  - \"DOMAIN-REGEX,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::IpCidr => {
                        let Some(cidr) = normalize_ip_cidr(clean_pat) else {
                            continue;
                        };
                        let rule_kw = if cidr.contains(':') {
                            "IP-CIDR6"
                        } else {
                            "IP-CIDR"
                        };
                        format!(
                            "  - \"{rule_kw},{cidr},{},no-resolve\"\n",
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::ProcessName => {
                        if clean_pat.contains(',') {
                            continue;
                        }
                        format!(
                            "  - \"PROCESS-NAME,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::Port => {
                        let mut lines = String::new();
                        for part in clean_pat
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let normalized = part.replace(':', "-");
                            let valid = if let Ok(p) = normalized.parse::<u16>() {
                                p > 0
                            } else if let Some((a, b)) = normalized.split_once('-') {
                                matches!(
                                    (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
                                    (Ok(s), Ok(e)) if s > 0 && s <= e
                                )
                            } else {
                                false
                            };
                            if valid {
                                lines.push_str(&format!(
                                    "  - \"DST-PORT,{},{}\"\n",
                                    normalized,
                                    escape_yaml_rule_scalar(target)
                                ));
                            }
                        }
                        lines
                    }
                    RuleType::GeoSite => {
                        let tag = normalize_geosite_tag(clean_pat);
                        if !tag
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        {
                            continue;
                        }
                        format!(
                            "  - \"RULE-SET,{tag},{}\"\n",
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::GeoIp => {
                        let tag = normalize_geoip_tag(clean_pat);
                        if !tag
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        {
                            continue;
                        }
                        format!(
                            "  - \"RULE-SET,{tag},{},no-resolve\"\n",
                            escape_yaml_rule_scalar(target)
                        )
                    }
                };
                out.push_str(&line);
            }

            if routing.scene_routing_enabled {
                for scene in routing.scene_groups.iter().filter(|g| g.enabled) {
                    // Always route through the Mihomo `select` scene group whenever it exists in
                    // `proxy-groups` (including initial Direct/Block scenes) so runtime Clash API
                    // hot-switching between Direct/Block/Auto/Node takes effect immediately.
                    let target = if valid_targets.is_some_and(|vt| !vt.contains(scene.id.as_str()))
                    {
                        match scene.target_mode {
                            crate::model::routing::SceneTargetMode::Direct => "DIRECT",
                            crate::model::routing::SceneTargetMode::Block => "REJECT",
                            crate::model::routing::SceneTargetMode::Auto
                            | crate::model::routing::SceneTargetMode::Node => proxy_tag,
                        }
                    } else {
                        scene.id.as_str()
                    };
                    for d in &scene.builtin_domains {
                        let cleaned = d
                            .trim()
                            .trim_start_matches('.')
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if cleaned.is_empty()
                            || cleaned
                                .chars()
                                .any(|c| c.is_whitespace() || c.is_control() || c == ',')
                        {
                            continue;
                        }
                        out.push_str(&format!(
                            "  - \"DOMAIN-SUFFIX,{},{}\"\n",
                            escape_yaml_rule_scalar(&cleaned),
                            escape_yaml_rule_scalar(target)
                        ));
                    }
                }
            }

            if routing.ads_block {
                out.push_str("  - RULE-SET,ads-domain,REJECT\n");
            }
            if routing.cn_direct {
                out.push_str("  - RULE-SET,cn-domain,DIRECT\n");
                out.push_str("  - RULE-SET,cn-ip,DIRECT,no-resolve\n");
            }
            if ipv4_only_egress {
                out.push_str("  - IP-CIDR6,::/0,REJECT,no-resolve\n");
            }

            let final_target = resolve_rule_mode_final(routing, proxy_tag, "DIRECT", "REJECT");
            out.push_str(&format!("  - MATCH,{}\n", final_target));
        }
    }

    Ok(out)
}

fn resolve_xray_scene_target<'a>(
    scene: &'a crate::model::routing::SceneGroup,
    proxy_tag: &'a str,
    valid_tags: Option<&HashSet<String>>,
) -> &'a str {
    match scene.target_mode {
        crate::model::routing::SceneTargetMode::Direct => "direct",
        crate::model::routing::SceneTargetMode::Block => "block",
        crate::model::routing::SceneTargetMode::Auto => proxy_tag,
        crate::model::routing::SceneTargetMode::Node => {
            if let Some(nid) = scene.target_node_id.as_deref() {
                if valid_tags.is_none_or(|vt| vt.contains(nid)) {
                    return nid;
                }
            }
            proxy_tag
        }
    }
}

/// Generates Xray-core routing configuration block
pub fn generate_xray_routing(routing: &RoutingSettings, proxy_tag: &str) -> Value {
    generate_xray_routing_with_targets(routing, proxy_tag, None)
}

/// Generates Xray-core routing configuration block with valid outbound tag verification
/// and built-in zero-dependency `cn_direct`/`ads_block` domain rules.
pub fn generate_xray_routing_with_targets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    valid_tags: Option<&HashSet<String>>,
) -> Value {
    let mut rules = Vec::new();

    match routing.mode {
        RoutingMode::Direct => {
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "direct"
            }));
        }
        RoutingMode::Global => {
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": proxy_tag
            }));
        }
        RoutingMode::Rule => {
            // Private network direct using explicit CIDRs (does not depend on geoip.dat)
            if routing.private_direct {
                rules.push(json!({
                    "type": "field",
                    "ip": [
                        "127.0.0.0/8",
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "::1/128",
                        "fc00::/7",
                        "fe80::/10"
                    ],
                    "outboundTag": "direct"
                }));
            }

            for item in sorted_custom_rules(&routing.custom_rules) {
                let clean_pat = item.pattern.trim();
                if !item.enabled || clean_pat.is_empty() {
                    continue;
                }
                let target = match &item.action {
                    RuleAction::Proxy => proxy_tag,
                    RuleAction::Direct => "direct",
                    RuleAction::Block => "block",
                    RuleAction::Tag(t) => {
                        if routing.scene_routing_enabled {
                            if let Some(scene) = routing
                                .scene_groups
                                .iter()
                                .find(|g| g.enabled && g.id == *t)
                            {
                                resolve_xray_scene_target(scene, proxy_tag, valid_tags)
                            } else {
                                match valid_tags {
                                    Some(allowed)
                                        if !allowed.contains(t.as_str())
                                            && !matches!(t.as_str(), "direct" | "block") =>
                                    {
                                        proxy_tag
                                    }
                                    _ => t.as_str(),
                                }
                            }
                        } else {
                            match valid_tags {
                                Some(allowed)
                                    if !allowed.contains(t.as_str())
                                        && !matches!(t.as_str(), "direct" | "block") =>
                                {
                                    proxy_tag
                                }
                                _ => t.as_str(),
                            }
                        }
                    }
                };

                match item.rule_type {
                    RuleType::Domain => {
                        rules.push(json!({
                            "type": "field",
                            "domain": [format!("full:{}", clean_pat)],
                            "outboundTag": target
                        }));
                    }
                    RuleType::DomainSuffix => {
                        rules.push(json!({
                            "type": "field",
                            "domain": [format!("domain:{}", clean_pat.trim_start_matches('.'))],
                            "outboundTag": target
                        }));
                    }
                    RuleType::DomainKeyword => {
                        rules.push(json!({
                            "type": "field",
                            "domain": [format!("keyword:{}", clean_pat)],
                            "outboundTag": target
                        }));
                    }
                    RuleType::DomainRegex => {
                        rules.push(json!({
                            "type": "field",
                            "domain": [format!("regexp:{}", clean_pat)],
                            "outboundTag": target
                        }));
                    }
                    RuleType::IpCidr => {
                        if let Some(cidr) = normalize_ip_cidr(clean_pat) {
                            rules.push(json!({
                                "type": "field",
                                "ip": [cidr],
                                "outboundTag": target
                            }));
                        }
                    }
                    RuleType::Port => {
                        let cleaned: Vec<String> = clean_pat
                            .split(',')
                            .map(|s| s.trim().replace(':', "-"))
                            .filter(|normalized| {
                                if let Ok(p) = normalized.parse::<u16>() {
                                    p > 0
                                } else if let Some((a, b)) = normalized.split_once('-') {
                                    matches!(
                                        (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
                                        (Ok(s), Ok(e)) if s > 0 && s <= e
                                    )
                                } else {
                                    false
                                }
                            })
                            .collect();
                        if !cleaned.is_empty() {
                            rules.push(json!({
                                "type": "field",
                                "port": cleaned.join(","),
                                "outboundTag": target
                            }));
                        }
                    }
                    _ => {}
                }
            }

            // Built-in scene groups statically resolved for standalone Xray
            if routing.scene_routing_enabled {
                for scene in routing.scene_groups.iter().filter(|g| g.enabled) {
                    let resolved_target = resolve_xray_scene_target(scene, proxy_tag, valid_tags);
                    let domains: Vec<String> = scene
                        .builtin_domains
                        .iter()
                        .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
                        .filter(|d| !d.is_empty())
                        .map(|d| format!("domain:{d}"))
                        .collect();
                    if !domains.is_empty() {
                        rules.push(json!({
                            "type": "field",
                            "domain": domains,
                            "outboundTag": resolved_target
                        }));
                    }
                }
            }

            // Built-in zero-external-dat ads block & China Mainland direct domains for standalone Xray
            if routing.ads_block {
                rules.push(json!({
                    "type": "field",
                    "domain": [
                        "domain:doubleclick.net",
                        "domain:googlesyndication.com",
                        "domain:googleadservices.com",
                        "domain:adservice.google.com",
                        "domain:umeng.com"
                    ],
                    "outboundTag": "block"
                }));
            }
            if routing.cn_direct {
                rules.push(json!({
                    "type": "field",
                    "domain": [
                        "domain:cn",
                        "domain:qq.com",
                        "domain:weixin.qq.com",
                        "domain:wechat.com",
                        "domain:baidu.com",
                        "domain:taobao.com",
                        "domain:tmall.com",
                        "domain:alipay.com",
                        "domain:alicdn.com",
                        "domain:aliyun.com",
                        "domain:jd.com",
                        "domain:bilibili.com",
                        "domain:163.com",
                        "domain:zhihu.com",
                        "domain:douyin.com",
                        "domain:bytedance.com",
                        "domain:miui.com",
                        "domain:xiaomi.com",
                        "domain:huawei.com",
                        "domain:tencent.com",
                        "domain:weibo.com"
                    ],
                    "outboundTag": "direct"
                }));
            }

            // Default catch-all respecting `routing.default_outbound`
            let final_tag = resolve_rule_mode_final(routing, proxy_tag, "direct", "block");
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": final_tag
            }));
        }
    }

    json!({
        "domainStrategy": "IPIfNonMatch",
        "rules": rules
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_routing_generators() {
        let mut routing = RoutingSettings::default();
        routing.custom_rules.push(RuleItem {
            id: "1".to_string(),
            enabled: true,
            rule_type: RuleType::DomainSuffix,
            pattern: "google.com".to_string(),
            action: RuleAction::Proxy,
            description: None,
            sort_order: 0,
        });

        let sb = generate_singbox_route(&routing, "proxy");
        assert!(sb.get("rules").is_some());
        assert_eq!(sb["final"], "proxy");
        assert_eq!(
            sb["default_http_client"],
            json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG)
        );
        assert_eq!(
            sb["auto_detect_interface"],
            json!(!cfg!(target_os = "android"))
        );
        let sb_str = sb.to_string();
        assert!(!sb_str.contains("download_detour"));
        assert!(!sb_str.contains("\"detour\":\"direct\""));

        let mihomo = generate_mihomo_rules_yaml(&routing, "PROXY");
        assert!(mihomo.contains("DOMAIN-SUFFIX,google.com,PROXY"));
        assert!(mihomo.contains("MATCH,PROXY"));

        let xray = generate_xray_routing(&routing, "proxy-out");
        assert!(xray.get("rules").is_some());

        // Verify Global and Direct modes produce distinct final outbounds without CN direct bypass
        let global_routing = RoutingSettings {
            mode: RoutingMode::Global,
            ..Default::default()
        };
        let sb_global = generate_singbox_route(&global_routing, "proxy");
        assert_eq!(sb_global["final"], "proxy");
        assert!(sb_global.get("rule_set").is_none());
        assert!(sb_global.get("default_http_client").is_none());

        let direct_routing = RoutingSettings {
            mode: RoutingMode::Direct,
            ..Default::default()
        };
        let sb_direct = generate_singbox_route(&direct_routing, "proxy");
        assert_eq!(sb_direct["final"], "direct");
        assert!(sb_direct.get("rule_set").is_none());
        assert!(sb_direct.get("default_http_client").is_none());
    }

    #[test]
    fn test_tun_bypass_processes_include_app_and_core_binaries() {
        let procs = tun_bypass_processes();
        #[cfg(target_os = "windows")]
        {
            assert!(procs.contains(&"NovaProxy.exe"));
            assert!(procs.contains(&"novaproxy.exe"));
            assert!(procs.contains(&"sing-box.exe"));
        }
        #[cfg(not(target_os = "windows"))]
        {
            assert!(procs.contains(&"NovaProxy"));
            assert!(procs.contains(&"novaproxy"));
            assert!(procs.contains(&"sing-box"));
        }

        let sb_tun =
            generate_singbox_route_with_options(&RoutingSettings::default(), "proxy", true);
        let bypass_rule = sb_tun["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r.get("process_name").is_some())
            .expect("TUN route should contain process bypass rule");
        assert_eq!(bypass_rule["inbound"], json!(["tun-in"]));
        assert_eq!(bypass_rule["outbound"], "direct");
    }

    #[test]
    fn test_normalize_ruleset_mirror_base_validation_and_yaml_quoting() {
        assert_eq!(
            normalize_ruleset_mirror_base(Some("  HTTPS://Panel.Example.Invalid/rulesets///  "))
                .as_deref(),
            Some("https://panel.example.invalid/rulesets")
        );
        assert_eq!(
            normalize_ruleset_mirror_base(Some("http://192.168.1.2:8080/rules/")).as_deref(),
            Some("http://192.168.1.2:8080/rules")
        );
        // Reject newline/whitespace/query/fragment/unsupported schemes
        assert_eq!(
            normalize_ruleset_mirror_base(Some("https://example.invalid/r\n  evil: true")),
            None
        );
        assert_eq!(
            normalize_ruleset_mirror_base(Some("https://example.invalid/r with space")),
            None
        );
        assert_eq!(
            normalize_ruleset_mirror_base(Some("https://example.invalid/r?token=1")),
            None
        );
        assert_eq!(
            normalize_ruleset_mirror_base(Some("ftp://example.invalid/rules")),
            None
        );

        let routing = RoutingSettings {
            ruleset_mirror_base: Some("HTTPS://Mirror.Example.Invalid/rs/".to_string()),
            ..Default::default()
        };
        let sb = generate_singbox_route(&routing, "proxy");
        assert!(sb
            .to_string()
            .contains("https://mirror.example.invalid/rs/geosite-cn.srs"));
        let mh = generate_mihomo_rules_yaml(&routing, "PROXY");
        assert!(mh.contains("url: \"https://mirror.example.invalid/rs/geosite-cn.mrs\""));
        assert!(mh.contains("url: \"https://mirror.example.invalid/rs/geoip-cn.mrs\""));
    }

    #[test]
    fn test_routing_security_guards_mihomo_injection_and_xray_port_validation() {
        let mut routing = RoutingSettings::default();
        routing.custom_rules.push(RuleItem {
            id: "bad-geosite".to_string(),
            enabled: true,
            rule_type: RuleType::GeoSite,
            pattern: "cn,DIRECT\n  - MATCH,REJECT".to_string(),
            action: RuleAction::Proxy,
            description: None,
            sort_order: 0,
        });
        routing.custom_rules.push(RuleItem {
            id: "bad-port".to_string(),
            enabled: true,
            rule_type: RuleType::Port,
            pattern: "abc,70000,0,80-70,443,8000-8080".to_string(),
            action: RuleAction::Direct,
            description: None,
            sort_order: 1,
        });
        routing.custom_rules.push(RuleItem {
            id: "bad-cidr".to_string(),
            enabled: true,
            rule_type: RuleType::IpCidr,
            pattern: "1.2.3.4/24\n  - MATCH,REJECT".to_string(),
            action: RuleAction::Block,
            description: None,
            sort_order: 2,
        });

        let mh = generate_mihomo_rules_yaml(&routing, "PROXY");
        assert!(!mh.contains("MATCH,REJECT"));
        assert!(serde_yaml::from_str::<serde_yaml::Value>(&mh).is_ok());

        let xray = generate_xray_routing(&routing, "proxy-out");
        let port_rule = xray["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r.get("port").is_some())
            .expect("valid ports should remain after filtering invalid tokens");
        assert_eq!(port_rule["port"], json!("443,8000-8080"));
    }

    #[test]
    fn test_routing_drops_process_name_with_comma_injection() {
        let mut routing = RoutingSettings::default();
        routing.custom_rules.push(RuleItem {
            id: "proc-comma".to_string(),
            enabled: true,
            rule_type: RuleType::ProcessName,
            pattern: "foo.exe,DIRECT".to_string(),
            action: RuleAction::Proxy,
            description: None,
            sort_order: 0,
        });
        routing.custom_rules.push(RuleItem {
            id: "proc-ok".to_string(),
            enabled: true,
            rule_type: RuleType::ProcessName,
            pattern: "curl.exe".to_string(),
            action: RuleAction::Proxy,
            description: None,
            sort_order: 1,
        });

        let mh = generate_mihomo_rules_yaml(&routing, "PROXY");
        assert!(
            !mh.contains("PROCESS-NAME,foo.exe,DIRECT"),
            "comma-injected ProcessName rule must be dropped"
        );
        assert!(mh.contains("PROCESS-NAME,curl.exe,PROXY"));
    }

    #[test]
    fn test_default_ruleset_urls_are_commit_pinned() {
        let mut routing = RoutingSettings::default();
        routing.custom_rules.push(RuleItem {
            id: "gs-google".to_string(),
            enabled: true,
            rule_type: RuleType::GeoSite,
            pattern: "google".to_string(),
            action: RuleAction::Proxy,
            description: None,
            sort_order: 0,
        });
        routing.custom_rules.push(RuleItem {
            id: "gi-us".to_string(),
            enabled: true,
            rule_type: RuleType::GeoIp,
            pattern: "us".to_string(),
            action: RuleAction::Proxy,
            description: None,
            sort_order: 1,
        });

        let sb = generate_singbox_route(&routing, "proxy").to_string();
        assert!(!sb.contains("@sing/"));
        assert!(!sb.contains("@meta/"));
        assert!(!sb.contains("@release/"));
        assert!(sb.contains(META_RULES_SING_COMMIT));

        let mh = generate_mihomo_rules_yaml(&routing, "PROXY");
        assert!(!mh.contains("@sing/"));
        assert!(!mh.contains("@meta/"));
        assert!(!mh.contains("@release/"));
        assert!(mh.contains(crate::core::rulesets::CLASH_RULES_RELEASE_COMMIT));
        assert!(mh.contains(META_RULES_META_COMMIT));
    }

    #[test]
    fn test_generators_emit_local_verified_rulesets_without_remote_downloads() {
        let mut verified = BTreeMap::new();
        verified.insert(
            "sing-geosite-ads".to_string(),
            PathBuf::from("/var/lib/novaproxy/rulesets/sing-geosite-ads.srs"),
        );
        verified.insert(
            "sing-geosite-cn".to_string(),
            PathBuf::from("/var/lib/novaproxy/rulesets/sing-geosite-cn.srs"),
        );
        verified.insert(
            "sing-geoip-cn".to_string(),
            PathBuf::from("/var/lib/novaproxy/rulesets/sing-geoip-cn.srs"),
        );
        verified.insert(
            "clash-reject-txt".to_string(),
            PathBuf::from(r"C:\NovaProxy\rulesets\clash-reject-txt.txt"),
        );
        verified.insert(
            "clash-direct-txt".to_string(),
            PathBuf::from(r"C:\NovaProxy\rulesets\clash-direct-txt.txt"),
        );
        verified.insert(
            "clash-cncidr-txt".to_string(),
            PathBuf::from(r"C:\NovaProxy\rulesets\clash-cncidr-txt.txt"),
        );

        let routing = RoutingSettings {
            ruleset_mirror_base: Some("https://mirror.example.invalid/rs".to_string()),
            ..Default::default()
        };

        // sing-box: default locked rulesets emit type=local and omit remote http client
        let sb = generate_singbox_route_with_verified_rulesets(
            &routing,
            "proxy",
            false,
            None,
            false,
            Some(&verified),
        )
        .expect("sing-box route with verified paths");
        assert!(sb.get("default_http_client").is_none());
        let sb_sets = sb["rule_set"].as_array().expect("rule_set array");
        assert_eq!(sb_sets.len(), 3);
        for rs in sb_sets {
            assert_eq!(rs["type"], json!("local"));
            assert_eq!(rs["format"], json!("binary"));
            assert!(rs.get("url").is_none());
            assert!(rs.get("update_interval").is_none());
        }
        assert_eq!(
            sb_sets[0]["path"],
            json!("/var/lib/novaproxy/rulesets/sing-geosite-ads.srs")
        );

        // sing-box: custom geosite uses a verified local path when the map is supplied
        let mut custom_routing = RoutingSettings {
            ads_block: false,
            cn_direct: false,
            ..Default::default()
        };
        custom_routing.custom_rules.push(RuleItem {
            id: "ads-custom".to_string(),
            enabled: true,
            rule_type: RuleType::GeoSite,
            pattern: "ads".to_string(),
            action: RuleAction::Block,
            description: None,
            sort_order: 0,
        });
        custom_routing.custom_rules.push(RuleItem {
            id: "google-custom".to_string(),
            enabled: true,
            rule_type: RuleType::GeoSite,
            pattern: "google".to_string(),
            action: RuleAction::Proxy,
            description: None,
            sort_order: 1,
        });
        verified.insert(
            "geosite-google".to_string(),
            PathBuf::from("/var/lib/novaproxy/rulesets/custom-geosite-google.srs"),
        );
        let sb_mixed = generate_singbox_route_with_verified_rulesets(
            &custom_routing,
            "proxy",
            false,
            None,
            false,
            Some(&verified),
        )
        .expect("sing-box mixed route");
        assert!(sb_mixed.get("default_http_client").is_none());
        let mixed_sets = sb_mixed["rule_set"].as_array().expect("rule_set array");
        let ads_entry = mixed_sets
            .iter()
            .find(|rs| rs["tag"] == "geosite-ads")
            .unwrap();
        let google_entry = mixed_sets
            .iter()
            .find(|rs| rs["tag"] == "geosite-google")
            .unwrap();
        assert_eq!(ads_entry["type"], json!("local"));
        assert_eq!(google_entry["type"], json!("local"));
        assert_eq!(
            google_entry["path"],
            json!("/var/lib/novaproxy/rulesets/custom-geosite-google.srs")
        );

        // Missing verified key fails closed for both cores
        let partial = BTreeMap::new();
        assert!(generate_singbox_route_with_verified_rulesets(
            &routing,
            "proxy",
            false,
            None,
            false,
            Some(&partial),
        )
        .is_err());
        assert!(generate_mihomo_rules_yaml_with_verified_rulesets(
            &routing,
            "PROXY",
            false,
            None,
            None,
            false,
            Some(&partial),
        )
        .is_err());

        // mihomo: default locked providers emit type=file, escape Windows paths, and omit URLs
        let mh = generate_mihomo_rules_yaml_with_verified_rulesets(
            &routing,
            "PROXY",
            false,
            None,
            None,
            false,
            Some(&verified),
        )
        .expect("mihomo rules with verified paths");
        assert!(!mh.contains("mirror.example.invalid"));
        let parsed: serde_yaml::Value = serde_yaml::from_str(&mh).expect("valid mihomo YAML");
        for (provider, key) in [
            ("ads-domain", "clash-reject-txt"),
            ("cn-domain", "clash-direct-txt"),
            ("cn-ip", "clash-cncidr-txt"),
        ] {
            let entry = &parsed["rule-providers"][provider];
            assert_eq!(entry["type"].as_str(), Some("file"));
            assert_eq!(entry["format"].as_str(), Some("yaml"));
            assert!(entry["url"].is_null());
            assert!(entry["interval"].is_null());
            assert_eq!(
                entry["path"].as_str(),
                Some(verified[key].to_string_lossy().as_ref())
            );
        }
    }

    #[test]
    fn test_scene_routing_default_off_and_enabled_across_cores() {
        use crate::model::routing::{
            default_scene_groups, normalize_scene_groups, SceneGroup, SceneTargetMode,
        };

        let mut routing = RoutingSettings::default();
        assert!(!routing.scene_routing_enabled);
        assert!(routing.scene_groups.is_empty());

        // Disabled state emits zero scene rules
        let sb_off = generate_singbox_route(&routing, "proxy");
        assert!(!sb_off.to_string().contains("scene-ai"));
        let mh_off = generate_mihomo_rules_yaml(&routing, "PROXY");
        assert!(!mh_off.contains("scene-ai"));
        let xr_off = generate_xray_routing(&routing, "proxy");
        assert!(!xr_off.to_string().contains("openai.com"));

        // Sanitizer strips invalid chars, leading dots, duplicates, and enforces scene- prefix
        let cleaned = normalize_scene_groups(&[SceneGroup {
            id: "AI;Evil!".to_string(),
            name: "AI\nTest".to_string(),
            enabled: true,
            preset: false,
            target_mode: SceneTargetMode::Auto,
            target_node_id: None,
            target_group_id: None,
            builtin_domains: vec![
                ".OpenAI.COM.".to_string(),
                "openai.com".to_string(),
                "bad,domain.com".to_string(),
            ],
        }]);
        assert_eq!(cleaned.len(), 1);
        assert_eq!(cleaned[0].id, "scene-aievil");
        assert_eq!(cleaned[0].name, "AITest");
        assert_eq!(cleaned[0].builtin_domains, vec!["openai.com".to_string()]);

        // Enabled state: AI -> node-us, Streaming -> Block (sing-box must use action: reject)
        let mut scenes = default_scene_groups();
        scenes[0].target_mode = SceneTargetMode::Node;
        scenes[0].target_node_id = Some("node-us".to_string());
        scenes[1].target_mode = SceneTargetMode::Block;
        routing.scene_routing_enabled = true;
        routing.scene_groups = scenes;
        routing.custom_rules.push(RuleItem {
            id: "r-scene".to_string(),
            enabled: true,
            rule_type: RuleType::DomainSuffix,
            pattern: "my-ai.example.com".to_string(),
            action: RuleAction::Tag("scene-streaming".to_string()),
            description: None,
            sort_order: 0,
        });

        let mut valid_tags = HashSet::new();
        valid_tags.insert("scene-ai".to_string());
        valid_tags.insert("scene-general".to_string());
        valid_tags.insert("node-us".to_string());
        valid_tags.insert("direct".to_string());
        valid_tags.insert("proxy".to_string());

        let sb_on =
            generate_singbox_route_with_targets(&routing, "proxy", false, Some(&valid_tags));
        let sb_rules = sb_on["rules"].as_array().unwrap();
        assert!(sb_rules.iter().any(|r| {
            r["domain_suffix"] == json!(["my-ai.example.com"]) && r["action"] == "reject"
        }));
        assert!(sb_rules.iter().any(|r| {
            r["outbound"] == "scene-ai"
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|d| d == "openai.com"))
        }));
        assert!(sb_rules.iter().any(|r| {
            r["action"] == "reject"
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|d| d == "netflix.com"))
        }));

        let mh_on = generate_mihomo_rules_yaml_with_targets(
            &routing,
            "PROXY",
            false,
            None,
            Some(&valid_tags),
        );
        assert!(mh_on.contains("DOMAIN-SUFFIX,openai.com,scene-ai"));
        // When scene-streaming is absent from valid_tags, falls back statically to REJECT
        assert!(mh_on.contains("DOMAIN-SUFFIX,netflix.com,REJECT"));

        // When Mihomo emits all scene select groups (including initial Direct/Block scenes),
        // rules must point to the scene group ID so runtime Clash API hot-switching works.
        let mut mh_valid_tags = valid_tags.clone();
        mh_valid_tags.insert("scene-streaming".to_string());
        routing.scene_groups[2].target_mode = SceneTargetMode::Direct;
        let mh_hot = generate_mihomo_rules_yaml_with_targets(
            &routing,
            "PROXY",
            false,
            None,
            Some(&mh_valid_tags),
        );
        assert!(mh_hot.contains("DOMAIN-SUFFIX,netflix.com,scene-streaming"));
        assert!(mh_hot.contains("DOMAIN-SUFFIX,github.com,scene-general"));

        // Custom rules must honor sort_order consistently across sing-box, mihomo, and xray
        let unordered_routing = RoutingSettings {
            custom_rules: vec![
                RuleItem {
                    id: "later".to_string(),
                    enabled: true,
                    rule_type: RuleType::Domain,
                    pattern: "order-test.example.com".to_string(),
                    action: RuleAction::Direct,
                    description: None,
                    sort_order: 20,
                },
                RuleItem {
                    id: "earlier".to_string(),
                    enabled: true,
                    rule_type: RuleType::Domain,
                    pattern: "order-test.example.com".to_string(),
                    action: RuleAction::Block,
                    description: None,
                    sort_order: 5,
                },
            ],
            ..Default::default()
        };
        let mh_sorted = generate_mihomo_rules_yaml(&unordered_routing, "PROXY");
        let idx_reject = mh_sorted
            .find("DOMAIN,order-test.example.com,REJECT")
            .unwrap();
        let idx_direct = mh_sorted
            .find("DOMAIN,order-test.example.com,DIRECT")
            .unwrap();
        assert!(idx_reject < idx_direct);

        let sb_sorted = generate_singbox_route(&unordered_routing, "proxy");
        let sb_rules_sorted = sb_sorted["rules"].as_array().unwrap();
        let sb_pos_reject = sb_rules_sorted
            .iter()
            .position(|r| {
                r.get("domain") == Some(&json!(["order-test.example.com"]))
                    && r.get("action") == Some(&json!("reject"))
            })
            .unwrap();
        let sb_pos_direct = sb_rules_sorted
            .iter()
            .position(|r| {
                r.get("domain") == Some(&json!(["order-test.example.com"]))
                    && r.get("outbound") == Some(&json!("direct"))
            })
            .unwrap();
        assert!(sb_pos_reject < sb_pos_direct);

        let xr_on = generate_xray_routing_with_targets(&routing, "proxy", Some(&valid_tags));
        let xr_rules = xr_on["rules"].as_array().unwrap();
        assert!(xr_rules.iter().any(|r| {
            r["outboundTag"] == "node-us"
                && r["domain"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|d| d == "domain:openai.com"))
        }));
        assert!(xr_rules.iter().any(|r| {
            r["outboundTag"] == "block"
                && r["domain"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|d| d == "domain:netflix.com"))
        }));
    }

    #[test]
    fn test_android_virtual_dns_dot_reject_rule() {
        assert!(android_virtual_dns_dot_reject_rule(false).is_none());
        let rule = android_virtual_dns_dot_reject_rule(true).expect("android DoT reject rule");
        assert_eq!(rule["action"], json!("reject"));
        assert_eq!(rule["port"], json!([853]));
        assert_eq!(
            rule["ip_cidr"],
            json!(["172.19.0.2/32", "fdfe:dcba:9876::2/128"])
        );
    }
}
