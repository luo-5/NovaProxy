//! DNS configuration generators for sing-box, mihomo, and Xray-core

use crate::generator::cn_ip::{is_cn_ip, is_non_public_ip};
use crate::model::node::{ProtocolConfig, ProxyNode};
use crate::model::routing::{DnsSettings, DnsStrategy, RoutingSettings};
use crate::model::settings::RoutingMode;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;

pub const DEFAULT_CN_LATENCY_TEST_URL: &str = "https://connect.rom.miui.com/generate_204";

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

/// Resolves the target proxy node by active ID, falling back to the first node.
pub fn resolve_target_node<'a>(
    nodes: &'a [ProxyNode],
    active_node_id: Option<&str>,
) -> Option<&'a ProxyNode> {
    active_node_id
        .and_then(|id| nodes.iter().find(|n| n.id == id))
        .or_else(|| nodes.first())
}

/// Returns `true` when the node is a WireGuard/AmneziaWG endpoint configured with IPv4-only local addresses.
pub fn node_lacks_ipv6(node: &ProxyNode) -> bool {
    let addrs = match &node.settings {
        ProtocolConfig::WireGuard(wg) => &wg.local_address,
        ProtocolConfig::AmneziaWg(awg) => &awg.local_address,
        _ => return false,
    };
    !addrs.is_empty() && addrs.iter().all(|a| !a.contains(':'))
}

/// Forces IPv4-only DNS resolution when an IPv4-only WireGuard tunnel cannot forward IPv6 packets.
pub fn adapt_dns_for_tun_ipv4_only(
    dns: &DnsSettings,
    active_node: Option<&ProxyNode>,
) -> DnsSettings {
    if active_node.map(node_lacks_ipv6).unwrap_or(false) {
        let mut adjusted = dns.clone();
        adjusted.strategy = DnsStrategy::Ipv4Only;
        adjusted.disable_ipv6 = true;
        adjusted
    } else {
        dns.clone()
    }
}

/// Selects a China Mainland 204 endpoint when probing a CN node with the default overseas probe URL.
pub fn resolve_latency_probe_url<'a>(
    region: NodeRegion,
    requested_url: &'a str,
    default_url: &str,
) -> &'a str {
    if region == NodeRegion::ChinaMainland && requested_url.trim() == default_url {
        DEFAULT_CN_LATENCY_TEST_URL
    } else {
        requested_url
    }
}

fn format_host_cidr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

fn parse_host_ip(raw: &str) -> Option<IpAddr> {
    let host = extract_server_host(raw);
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    clean.parse::<IpAddr>().ok()
}

/// Collects public proxy server IPs and direct DNS IPs to exclude from TUN routes.
/// Excluding these `/32` (`/128`) host routes prevents Windows `IPv4 forwarding` (Mobile Hotspot / ICS)
/// from looping outbound tunnel traffic and direct DoH packets back into the TUN adapter.
pub fn collect_tun_route_exclude_addresses(
    nodes: &[ProxyNode],
    active_node_id: Option<&str>,
    resolved_node_ips: &[IpAddr],
    dns: &DnsSettings,
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut push_ip = |ip: IpAddr| {
        if is_non_public_ip(ip) {
            return;
        }
        let cidr = format_host_cidr(ip);
        if seen.insert(cidr.clone()) {
            out.push(cidr);
        }
    };

    for &ip in resolved_node_ips {
        push_ip(ip);
    }

    if let Some(active) = resolve_target_node(nodes, active_node_id) {
        if let Some(ip) = parse_host_ip(&active.server) {
            push_ip(ip);
        }
    }
    for node in nodes {
        if let Some(ip) = parse_host_ip(&node.server) {
            push_ip(ip);
        }
    }

    let remote_ips: BTreeSet<IpAddr> = dns
        .remote_dns
        .iter()
        .filter_map(|e| parse_host_ip(e))
        .collect();

    for entry in dns.domestic_dns.iter().chain(dns.fallback_dns.iter()) {
        if let Some(ip) = parse_host_ip(entry) {
            if is_cn_ip(ip) || !remote_ips.contains(&ip) {
                push_ip(ip);
            }
        }
    }

    out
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

    // 2. Remote encrypted DNS: route overseas resolvers through proxy to avoid GFW poisoning,
    // but keep domestic encrypted DoH direct so CN nodes never stall DNS inside an unready tunnel.
    let remote_server = dns
        .remote_dns
        .first()
        .cloned()
        .unwrap_or_else(|| "https://8.8.8.8/dns-query".to_string());
    let remote_detour = if is_direct_mode
        || (is_domestic_dns_entry(&remote_server) && has_encrypted_scheme(&remote_server))
    {
        None
    } else {
        Some("proxy")
    };
    let mut remote_dns_obj =
        compile_singbox_dns_server("dns-remote", &remote_server, remote_detour);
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

        assert_eq!(
            resolve_latency_probe_url(
                NodeRegion::ChinaMainland,
                "https://www.gstatic.com/generate_204",
                "https://www.gstatic.com/generate_204"
            ),
            DEFAULT_CN_LATENCY_TEST_URL
        );
        assert_eq!(
            resolve_latency_probe_url(
                NodeRegion::Overseas,
                "https://www.gstatic.com/generate_204",
                "https://www.gstatic.com/generate_204"
            ),
            "https://www.gstatic.com/generate_204"
        );
    }

    #[test]
    fn test_collect_tun_route_excludes_and_wg_ipv4_only() {
        use crate::model::node::{ProtocolType, WireGuardConfig};

        let wg_node = ProxyNode {
            id: "wg-cn".to_string(),
            name: "GZ WG".to_string(),
            server: "8.163.94.138".to_string(),
            port: 41820,
            protocol: ProtocolType::WireGuard,
            tls: None,
            transport: None,
            settings: ProtocolConfig::WireGuard(WireGuardConfig {
                private_key: "priv".to_string(),
                public_key: "pub".to_string(),
                preshared_key: None,
                local_address: vec!["10.66.66.2/32".to_string()],
                reserved: None,
                mtu: Some(1380),
                workers: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
        };
        assert!(node_lacks_ipv6(&wg_node));

        let dns = DnsSettings::default();
        let excludes = collect_tun_route_exclude_addresses(&[wg_node], Some("wg-cn"), &[], &dns);
        assert!(excludes.contains(&"8.163.94.138/32".to_string()));
        assert!(excludes.contains(&"223.5.5.5/32".to_string()));
        assert!(!excludes.contains(&"8.8.8.8/32".to_string()));
        assert!(!excludes.contains(&"1.1.1.1/32".to_string()));

        let cn_sb_dns = generate_singbox_dns_for_routing(
            &adapt_dns_for_node_region(&dns, NodeRegion::ChinaMainland).0,
            &RoutingSettings::default(),
        );
        let cn_remote = cn_sb_dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-remote")
            .unwrap();
        assert_eq!(cn_remote["server"], "223.5.5.5");
        assert!(cn_remote.get("detour").is_none());

        let os_sb_dns = generate_singbox_dns_for_routing(&dns, &RoutingSettings::default());
        let os_remote = os_sb_dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-remote")
            .unwrap();
        assert_eq!(os_remote["server"], "8.8.8.8");
        assert_eq!(os_remote["detour"], "proxy");
    }
}
