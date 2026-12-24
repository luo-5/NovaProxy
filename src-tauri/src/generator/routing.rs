//! Routing rules configuration generators for sing-box, mihomo, and Xray-core

use crate::core::rulesets::{
    pinned_url, META_RULES_META_COMMIT, META_RULES_SING_COMMIT,
};
use crate::model::routing::{RoutingSettings, RuleAction, RuleItem, RuleType};
use crate::model::settings::RoutingMode;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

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

/// Generates sing-box 1.14 route configuration block with optional TUN bypass, valid outbound tag
/// validation, and IPv4-only egress IPv6 rejection.
pub fn generate_singbox_route_with_egress(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    valid_tags: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
) -> Value {
    let mut rules = Vec::new();

    // 1. Sniff and hijack DNS
    rules.push(json!({ "action": "sniff" }));
    rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));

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
            for item in &routing.custom_rules {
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
                if let Some(rule_val) = compile_singbox_rule_item(item, proxy_tag, valid_tags) {
                    rules.push(rule_val);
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
                rule_sets.push(json!({
                    "type": "remote",
                    "tag": "geosite-ads",
                    "format": "binary",
                    "url": pinned_url("sing-geosite-ads").unwrap_or("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc/geo/geosite/category-ads-all.srs"),
                    "update_interval": "24h"
                }));
            }

            // Preset: CN Direct (Domains + IPs)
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
                rule_sets.push(json!({
                    "type": "remote",
                    "tag": "geosite-cn",
                    "format": "binary",
                    "url": geosite_cn_url,
                    "update_interval": "24h"
                }));
                registered_tags.insert("geoip-cn".to_string());
                rule_sets.push(json!({
                    "type": "remote",
                    "tag": "geoip-cn",
                    "format": "binary",
                    "url": geoip_cn_url,
                    "update_interval": "24h"
                }));
            }

            for tag in extra_geosite_tags {
                if !registered_tags.insert(tag.clone()) {
                    continue;
                }
                let url = if tag == "geosite-ads" {
                    pinned_url("sing-geosite-ads")
                        .unwrap_or("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc/geo/geosite/category-ads-all.srs")
                        .to_string()
                } else {
                    let name = tag.strip_prefix("geosite-").unwrap_or(&tag);
                    format!("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_SING_COMMIT}/geo/geosite/{name}.srs")
                };
                rule_sets.push(json!({
                    "type": "remote",
                    "tag": tag,
                    "format": "binary",
                    "url": url,
                    "update_interval": "24h"
                }));
            }
            for tag in extra_geoip_tags {
                if !registered_tags.insert(tag.clone()) {
                    continue;
                }
                let name = tag.strip_prefix("geoip-").unwrap_or(&tag);
                rule_sets.push(json!({
                    "type": "remote",
                    "tag": tag,
                    "format": "binary",
                    "url": format!("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_SING_COMMIT}/geo/geoip/{name}.srs"),
                    "update_interval": "24h"
                }));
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
        route_obj["default_http_client"] = json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG);
    }

    route_obj
}

fn compile_singbox_rule_item(
    item: &RuleItem,
    default_proxy_tag: &str,
    valid_tags: Option<&HashSet<String>>,
) -> Option<Value> {
    let clean_pat = item.pattern.trim();
    if clean_pat.is_empty() {
        return None;
    }

    let mut map = serde_json::Map::new();

    if item.action == RuleAction::Block {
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
            map.insert("domain".to_string(), json!([clean_pat]));
        }
        RuleType::DomainSuffix => {
            let pat = clean_pat.trim_start_matches('.');
            map.insert("domain_suffix".to_string(), json!([pat]));
        }
        RuleType::DomainKeyword => {
            map.insert("domain_keyword".to_string(), json!([clean_pat]));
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

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules with TUN scoping, valid target
/// mapping, and optional IPv4-only egress IPv6 rejection.
pub fn generate_mihomo_rules_yaml_with_egress(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    id_to_yaml_name: Option<&HashMap<String, String>>,
    valid_targets: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
) -> String {
    let mut out = String::new();

    let mut extra_geosite_tags = BTreeSet::new();
    let mut extra_geoip_tags = BTreeSet::new();
    if routing.mode == RoutingMode::Rule {
        for item in &routing.custom_rules {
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
            out.push_str("  ads-domain:\n");
            out.push_str("    type: http\n");
            out.push_str("    behavior: domain\n");
            out.push_str("    format: yaml\n");
            out.push_str(&format!(
                "    url: {}\n",
                pinned_url("clash-reject-txt").unwrap_or(
                    "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/reject.txt"
                )
            ));
            out.push_str("    path: ./ruleset/ads-domain.yaml\n");
            out.push_str("    interval: 86400\n");
        }
        if routing.cn_direct {
            let custom_mirror =
                normalize_ruleset_mirror_base(routing.ruleset_mirror_base.as_deref());
            emitted_providers.insert("cn-domain".to_string());
            out.push_str("  cn-domain:\n");
            out.push_str("    type: http\n");
            out.push_str("    behavior: domain\n");
            if let Some(ref base) = custom_mirror {
                out.push_str("    format: mrs\n");
                out.push_str(&format!(
                    "    url: \"{}/geosite-cn.mrs\"\n",
                    escape_yaml_rule_scalar(base)
                ));
                out.push_str("    path: ./ruleset/cn-domain.mrs\n");
            } else {
                out.push_str("    format: yaml\n");
                out.push_str(&format!(
                    "    url: {}\n",
                    pinned_url("clash-direct-txt").unwrap_or(
                        "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/direct.txt"
                    )
                ));
                out.push_str("    path: ./ruleset/cn-domain.yaml\n");
            }
            out.push_str("    interval: 86400\n");
            emitted_providers.insert("cn-ip".to_string());
            out.push_str("  cn-ip:\n");
            out.push_str("    type: http\n");
            out.push_str("    behavior: ipcidr\n");
            if let Some(ref base) = custom_mirror {
                out.push_str("    format: mrs\n");
                out.push_str(&format!(
                    "    url: \"{}/geoip-cn.mrs\"\n",
                    escape_yaml_rule_scalar(base)
                ));
                out.push_str("    path: ./ruleset/cn-ip.mrs\n");
            } else {
                out.push_str("    format: yaml\n");
                out.push_str(&format!(
                    "    url: {}\n",
                    pinned_url("clash-cncidr-txt").unwrap_or(
                        "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/cncidr.txt"
                    )
                ));
                out.push_str("    path: ./ruleset/cn-ip.yaml\n");
            }
            out.push_str("    interval: 86400\n");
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
            out.push_str(&format!("  {tag}:\n"));
            out.push_str("    type: http\n");
            out.push_str("    behavior: domain\n");
            out.push_str("    format: yaml\n");
            out.push_str(&format!(
                "    url: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_META_COMMIT}/geo/geosite/{file_name}.yaml\n"
            ));
            out.push_str(&format!("    path: ./ruleset/{tag}.yaml\n"));
            out.push_str("    interval: 86400\n");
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
            out.push_str(&format!("  {tag}:\n"));
            out.push_str("    type: http\n");
            out.push_str("    behavior: ipcidr\n");
            out.push_str("    format: yaml\n");
            out.push_str(&format!(
                "    url: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_META_COMMIT}/geo/geoip/{name}.yaml\n"
            ));
            out.push_str(&format!("    path: ./ruleset/{tag}.yaml\n"));
            out.push_str("    interval: 86400\n");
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

            for item in &routing.custom_rules {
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

    out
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

            for item in &routing.custom_rules {
                let clean_pat = item.pattern.trim();
                if !item.enabled || clean_pat.is_empty() {
                    continue;
                }
                let target = match &item.action {
                    RuleAction::Proxy => proxy_tag,
                    RuleAction::Direct => "direct",
                    RuleAction::Block => "block",
                    RuleAction::Tag(t) => match valid_tags {
                        Some(allowed)
                            if !allowed.contains(t.as_str())
                                && !matches!(t.as_str(), "direct" | "block") =>
                        {
                            proxy_tag
                        }
                        _ => t.as_str(),
                    },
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
}
