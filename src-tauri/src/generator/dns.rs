//! DNS configuration generators for sing-box, mihomo, and Xray-core

use crate::generator::cn_ip::{is_cn_ip, is_non_public_ip};
use crate::model::node::ProxyNode;
use crate::model::routing::{DnsSettings, RoutingSettings};
use crate::model::settings::RoutingMode;
use serde_json::{json, Value};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRegion {
    ChinaMainland,
    Overseas,
    Unknown,
}

const OVERSEAS_REMOTE_DNS_DEFAULTS: [&str; 2] =
    ["https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"];
const DOMESTIC_REMOTE_DNS_DEFAULTS: [&str; 2] = [
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
];
const DOMESTIC_FALLBACK_DNS_DEFAULTS: [&str; 2] = ["223.5.5.5", "119.29.29.29"];

/// Detects whether an outbound proxy node host resides in China Mainland or overseas.
/// Local/private/unresolved non-CN domain hosts return `NodeRegion::Unknown` to avoid overriding manual DNS.
pub fn detect_node_region(server: &str, resolved_ips: &[IpAddr]) -> NodeRegion {
    let host = server.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return NodeRegion::Unknown;
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return NodeRegion::Unknown;
        }
        return if is_cn_ip(ip) {
            NodeRegion::ChinaMainland
        } else {
            NodeRegion::Overseas
        };
    }

    let mut saw_public_ip = false;
    for &ip in resolved_ips {
        if is_non_public_ip(ip) {
            continue;
        }
        saw_public_ip = true;
        if is_cn_ip(ip) {
            return NodeRegion::ChinaMainland;
        }
    }
    if saw_public_ip {
        return NodeRegion::Overseas;
    }

    let lower = host.to_ascii_lowercase();
    if lower == "cn" || lower.ends_with(".cn") {
        NodeRegion::ChinaMainland
    } else {
        NodeRegion::Unknown
    }
}

/// Checks whether a configured DNS endpoint points to a known China Mainland resolver.
pub fn is_domestic_dns_entry(entry: &str) -> bool {
    let host = extract_server_host(entry)
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_cn_ip(ip)
            || matches!(
                host.as_str(),
                "223.5.5.5"
                    | "223.6.6.6"
                    | "119.29.29.29"
                    | "119.28.28.28"
                    | "1.12.12.12"
                    | "120.53.53.53"
                    | "114.114.114.114"
                    | "114.114.115.115"
                    | "180.76.76.76"
            );
    }

    host.ends_with(".cn")
        || [
            "alidns.com",
            "doh.pub",
            "dns.pub",
            "dot.pub",
            "360.cn",
            "rubyfish.cn",
        ]
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

fn has_encrypted_scheme(entry: &str) -> bool {
    let lower = entry.trim().to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("tls://")
        || lower.starts_with("quic://")
        || lower.starts_with("h3://")
}

/// Adapts effective DNS settings for the detected exit node region when `auto_adapt_node_dns` is enabled.
/// Returns `(effective_dns, changed)`.
pub fn adapt_dns_for_node_region(dns: &DnsSettings, region: NodeRegion) -> (DnsSettings, bool) {
    if !dns.auto_adapt_node_dns || !dns.enabled || region == NodeRegion::Unknown {
        return (dns.clone(), false);
    }

    let mut effective = dns.clone();
    let mut changed = false;

    match region {
        NodeRegion::ChinaMainland => {
            let primary_is_domestic = effective
                .remote_dns
                .first()
                .map(|s| is_domestic_dns_entry(s))
                .unwrap_or(false);
            if !primary_is_domestic {
                let mut candidates: Vec<String> = effective
                    .domestic_dns
                    .iter()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty() && has_encrypted_scheme(s))
                    .map(ToString::to_string)
                    .collect();
                if candidates.is_empty() {
                    candidates = DOMESTIC_REMOTE_DNS_DEFAULTS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect();
                } else if candidates.len() == 1 && !candidates[0].contains("1.12.12.12") {
                    candidates.push("https://1.12.12.12/dns-query".to_string());
                }
                effective.remote_dns = candidates;
                changed = true;
            }

            let bootstrap_is_domestic = effective
                .fallback_dns
                .first()
                .map(|s| is_domestic_dns_entry(s))
                .unwrap_or(false);
            if !bootstrap_is_domestic {
                effective.fallback_dns = DOMESTIC_FALLBACK_DNS_DEFAULTS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                changed = true;
            }
        }
        NodeRegion::Overseas => {
            let primary_is_domestic = effective
                .remote_dns
                .first()
                .map(|s| is_domestic_dns_entry(s))
                .unwrap_or(false);
            if primary_is_domestic {
                effective.remote_dns = OVERSEAS_REMOTE_DNS_DEFAULTS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                changed = true;
            }
        }
        NodeRegion::Unknown => {}
    }

    (effective, changed)
}

/// Resolves effective DNS settings for an optional active proxy node and its pre-resolved IPs.
pub fn resolve_effective_dns_for_node(
    dns: &DnsSettings,
    node: Option<&ProxyNode>,
    resolved_ips: &[IpAddr],
) -> (DnsSettings, NodeRegion, bool) {
    let Some(node) = node else {
        return (dns.clone(), NodeRegion::Unknown, false);
    };
    let region = detect_node_region(&node.server, resolved_ips);
    let (effective, changed) = adapt_dns_for_node_region(dns, region);
    (effective, region, changed)
}

/// Generates the `dns` section for sing-box 1.14 configuration using default Rule routing assumptions.
pub fn generate_singbox_dns(dns: &DnsSettings) -> Value {
    generate_singbox_dns_for_routing(dns, &RoutingSettings::default())
}

/// Generates the `dns` section for sing-box 1.14 aligned with active routing settings.
pub fn generate_singbox_dns_for_routing(dns: &DnsSettings, routing: &RoutingSettings) -> Value {
    let mut servers = Vec::new();
    let is_direct_mode = routing.mode == RoutingMode::Direct;
    let has_cn_ruleset = routing.mode == RoutingMode::Rule && routing.cn_direct;

    // 1. Domestic direct DNS (also resolves non-IP remote DoH domains without circular dependency)
    let domestic_server = dns
        .domestic_dns
        .first()
        .cloned()
        .unwrap_or_else(|| "https://223.5.5.5/dns-query".to_string());
    let mut direct_dns_obj = compile_singbox_dns_server("dns-direct", &domestic_server, None);
    if let Some(srv) = direct_dns_obj.get("server").and_then(Value::as_str) {
        if srv.parse::<std::net::IpAddr>().is_err() {
            direct_dns_obj["domain_resolver"] = json!("dns-bootstrap");
            let bootstrap_ip = dns
                .fallback_dns
                .first()
                .map(|s| extract_server_host(s))
                .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
                .unwrap_or_else(|| "223.5.5.5".to_string());
            servers.push(json!({
                "type": "udp",
                "tag": "dns-bootstrap",
                "server": bootstrap_ip
            }));
        }
    }
    servers.push(direct_dns_obj);

    // 2. Remote encrypted DNS (detoured through proxy unless Direct mode)
    let remote_server = dns
        .remote_dns
        .first()
        .cloned()
        .unwrap_or_else(|| "https://8.8.8.8/dns-query".to_string());
    let mut remote_dns_obj = compile_singbox_dns_server(
        "dns-remote",
        &remote_server,
        if is_direct_mode { None } else { Some("proxy") },
    );
    if let Some(srv) = remote_dns_obj.get("server").and_then(Value::as_str) {
        if srv.parse::<std::net::IpAddr>().is_err() {
            remote_dns_obj["domain_resolver"] = json!("dns-direct");
        }
    }
    servers.push(remote_dns_obj);

    // 3. Fake-IP DNS server if enabled (disabled in Direct mode)
    let use_fake_ip = dns.fake_ip && !is_direct_mode;
    if use_fake_ip {
        servers.push(json!({
            "type": "fakeip",
            "tag": "dns-fakeip",
            "inet4_range": dns.fake_ip_range
        }));
    }

    let mut rules = Vec::new();
    // Direct CN domains to domestic DNS BEFORE fake-ip rule so domestic domains get real direct IPs
    if has_cn_ruleset {
        rules.push(json!({
            "rule_set": ["geosite-cn"],
            "server": "dns-direct"
        }));
    }

    // Inbound dns hijacking & fakeip query matching
    if use_fake_ip {
        rules.push(json!({
            "query_type": ["A", "AAAA"],
            "server": "dns-fakeip"
        }));
    }

    let final_dns = if is_direct_mode {
        "dns-direct"
    } else {
        "dns-remote"
    };

    json!({
        "servers": servers,
        "rules": rules,
        "final": final_dns,
        "strategy": dns.strategy.as_singbox_str()
    })
}

fn compile_singbox_dns_server(tag: &str, raw: &str, detour: Option<&str>) -> Value {
    let trimmed = raw.trim();
    let host = extract_server_host(trimmed);
    let dns_type = if trimmed.starts_with("https://") {
        "https"
    } else if trimmed.starts_with("h3://") {
        "h3"
    } else if trimmed.starts_with("tls://") {
        "tls"
    } else if trimmed.starts_with("quic://") {
        "quic"
    } else {
        "udp"
    };
    let mut obj = json!({
        "type": dns_type,
        "tag": tag,
        "server": host
    });
    // sing-box 1.12+ forbids `"detour": "direct"` on DNS servers (empty direct outbound)
    if let Some(d) = detour.filter(|d| !d.is_empty() && *d != "direct") {
        obj["detour"] = json!(d);
    }
    obj
}

/// Generates the `dns` section for Mihomo (Clash.Meta) YAML using default Rule routing assumptions.
pub fn generate_mihomo_dns_yaml(dns: &DnsSettings) -> String {
    generate_mihomo_dns_yaml_for_routing(dns, &RoutingSettings::default())
}

/// Generates the `dns` section for Mihomo (Clash.Meta) YAML aligned with active routing settings.
pub fn generate_mihomo_dns_yaml_for_routing(
    dns: &DnsSettings,
    routing: &RoutingSettings,
) -> String {
    let mut out = String::new();
    out.push_str("dns:\n");
    out.push_str(&format!("  enable: {}\n", dns.enabled));
    out.push_str(&format!("  ipv6: {}\n", !dns.disable_ipv6));
    if dns.fake_ip && routing.mode != RoutingMode::Direct {
        out.push_str("  enhanced-mode: fake-ip\n");
        out.push_str(&format!("  fake-ip-range: {}\n", dns.fake_ip_range));
        out.push_str("  fake-ip-filter:\n");
        out.push_str("    - '*.lan'\n");
        out.push_str("    - '*.local'\n");
        out.push_str("    - 'localhost.ptlogin2.qq.com'\n");
        out.push_str("    - 'time.*.com'\n");
        out.push_str("    - 'ntp.*.com'\n");
        out.push_str("    - 'stun.*.*'\n");
    } else {
        out.push_str("  enhanced-mode: redir-host\n");
    }

    out.push_str("  default-nameserver:\n");
    for ns in &dns.fallback_dns {
        out.push_str(&format!("    - {}\n", ns));
    }

    out.push_str("  nameserver:\n");
    if routing.mode == RoutingMode::Direct {
        for ns in &dns.domestic_dns {
            out.push_str(&format!("    - {}\n", ns));
        }
    } else {
        for ns in &dns.remote_dns {
            out.push_str(&format!("    - {}\n", ns));
        }
    }

    out.push_str("  nameserver-policy:\n");
    let domestic = dns
        .domestic_dns
        .first()
        .map(|s| s.as_str())
        .unwrap_or("https://223.5.5.5/dns-query");
    out.push_str(&format!("    '+.cn': {}\n", domestic));
    if routing.mode == RoutingMode::Rule && routing.cn_direct {
        out.push_str(&format!("    'rule-set:cn-domain': {}\n", domestic));
    }

    out
}

/// Generates the `dns` section for Xray-core configuration
pub fn generate_xray_dns(dns: &DnsSettings) -> Value {
    let mut servers: Vec<Value> = Vec::new();

    for remote in &dns.remote_dns {
        servers.push(Value::String(remote.clone()));
    }

    let domestic = dns
        .domestic_dns
        .first()
        .cloned()
        .unwrap_or_else(|| "223.5.5.5".to_string());

    servers.push(json!({
        "address": domestic,
        "domains": ["geosite:cn", "domain:cn"]
    }));

    json!({
        "servers": servers
    })
}

fn extract_server_host(uri_or_host: &str) -> String {
    let trimmed = uri_or_host.trim();
    for scheme in [
        "https://", "http://", "tls://", "quic://", "udp://", "h3://",
    ] {
        if let Some(stripped) = trimmed.strip_prefix(scheme) {
            if let Some(authority) = stripped.split('/').next() {
                if let Some(host_only) = authority.split(':').next() {
                    if !authority.starts_with('[') {
                        return host_only.to_string();
                    }
                }
                return authority.to_string();
            }
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_generators() {
        let dns = DnsSettings::default();

        let sb_dns = generate_singbox_dns(&dns);
        assert!(sb_dns.get("servers").is_some());
        assert_eq!(sb_dns["final"], "dns-remote");

        let mihomo_dns = generate_mihomo_dns_yaml(&dns);
        assert!(mihomo_dns.contains("enhanced-mode: fake-ip"));
        assert!(mihomo_dns.contains("nameserver:"));

        let xray_dns = generate_xray_dns(&dns);
        assert!(xray_dns.get("servers").is_some());
    }

    #[test]
    fn test_auto_adapt_dns_for_cn_and_overseas_nodes() {
        let default_dns = DnsSettings::default();
        assert!(default_dns.auto_adapt_node_dns);

        let cn_region = detect_node_region("8.163.94.138", &[]);
        assert_eq!(cn_region, NodeRegion::ChinaMainland);
        let (cn_dns, changed) = adapt_dns_for_node_region(&default_dns, cn_region);
        assert!(changed);
        assert_eq!(cn_dns.remote_dns[0], "https://223.5.5.5/dns-query");
        assert_eq!(cn_dns.fallback_dns[0], "223.5.5.5");

        let overseas_region = detect_node_region("103.226.153.1", &[]);
        assert_eq!(overseas_region, NodeRegion::Overseas);
        let preset_cn_dns = DnsSettings {
            remote_dns: vec![
                "https://223.5.5.5/dns-query".to_string(),
                "https://1.12.12.12/dns-query".to_string(),
            ],
            ..Default::default()
        };
        let (restored_dns, restored) = adapt_dns_for_node_region(&preset_cn_dns, overseas_region);
        assert!(restored);
        assert_eq!(restored_dns.remote_dns[0], "https://8.8.8.8/dns-query");

        let mixed_cn_first = DnsSettings {
            remote_dns: vec![
                "https://223.5.5.5/dns-query".to_string(),
                "https://8.8.8.8/dns-query".to_string(),
            ],
            ..Default::default()
        };
        let (restored_mixed, mixed_changed) =
            adapt_dns_for_node_region(&mixed_cn_first, overseas_region);
        assert!(mixed_changed);
        assert_eq!(restored_mixed.remote_dns[0], "https://8.8.8.8/dns-query");

        let custom_overseas = DnsSettings {
            remote_dns: vec!["https://dns.quad9.net/dns-query".to_string()],
            ..Default::default()
        };
        let (kept_dns, kept_changed) = adapt_dns_for_node_region(&custom_overseas, overseas_region);
        assert!(!kept_changed);
        assert_eq!(kept_dns.remote_dns[0], "https://dns.quad9.net/dns-query");

        let resolved_cn = detect_node_region(
            "gz.example.com",
            &["8.163.94.138".parse::<IpAddr>().unwrap()],
        );
        assert_eq!(resolved_cn, NodeRegion::ChinaMainland);
        assert_eq!(
            detect_node_region("example.invalid", &[]),
            NodeRegion::Unknown
        );

        let disabled = DnsSettings {
            auto_adapt_node_dns: false,
            ..Default::default()
        };
        let (unchanged, did_change) = adapt_dns_for_node_region(&disabled, cn_region);
        assert!(!did_change);
        assert_eq!(unchanged.remote_dns[0], "https://8.8.8.8/dns-query");
    }
}
