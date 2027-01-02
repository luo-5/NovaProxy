//! DNS configuration generators for sing-box, mihomo, and Xray-core

use crate::generator::cn_ip::{is_cn_ip, is_non_public_ip};
use crate::model::node::{ProtocolConfig, ProxyNode};
use crate::model::routing::{DnsSettings, DnsStrategy, RoutingSettings};
use crate::model::settings::{AppSettings, RoutingMode};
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

/// Returns `true` when the node is in China Mainland or is a manually added private/LAN endpoint
/// (which must be isolated from the global overseas `auto` urltest group).
pub fn is_domestic_or_lan_node(node: &ProxyNode, resolved_ips: &[IpAddr]) -> bool {
    if detect_node_region(&node.server, resolved_ips) == NodeRegion::ChinaMainland {
        return true;
    }
    if node.subscription_id.is_none() {
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            return is_non_public_ip(ip);
        }
    }
    false
}

/// Returns `true` when the node explicitly declares IPv4-only egress (`ipv4_only_egress: Some(true)`)
/// or is a WireGuard/AmneziaWG endpoint configured with IPv4-only local addresses.
pub fn node_lacks_ipv6(node: &ProxyNode) -> bool {
    if node.ipv4_only_egress == Some(true) {
        return true;
    }
    let addrs = match &node.settings {
        ProtocolConfig::WireGuard(wg) => &wg.local_address,
        ProtocolConfig::AmneziaWg(awg) => &awg.local_address,
        _ => return false,
    };
    !addrs.is_empty() && addrs.iter().all(|a| !a.contains(':'))
}

/// Computes effective DNS & IPv4-only egress flag by combining user settings (`settings.ipv6`,
/// `dns.disable_ipv6`, `dns.strategy == Ipv4Only`) and IPv4-only WireGuard/AmneziaWG constraints.
pub fn resolve_effective_ipv4_only_dns(
    settings: &AppSettings,
    dns: &DnsSettings,
    active_node: Option<&ProxyNode>,
) -> (DnsSettings, bool) {
    let ipv4_only = !settings.ipv6
        || dns.disable_ipv6
        || dns.strategy == DnsStrategy::Ipv4Only
        || active_node.map(node_lacks_ipv6).unwrap_or(false);
    if ipv4_only {
        let mut adjusted = dns.clone();
        adjusted.strategy = DnsStrategy::Ipv4Only;
        adjusted.disable_ipv6 = true;
        (adjusted, true)
    } else {
        (dns.clone(), false)
    }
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

fn is_default_overseas_probe_url(url: &str, default_url: &str) -> bool {
    let trimmed = url.trim();
    trimmed == default_url.trim()
        || trimmed.eq_ignore_ascii_case("http://www.gstatic.com/generate_204")
        || trimmed.eq_ignore_ascii_case("https://www.gstatic.com/generate_204")
}

/// Selects a China Mainland 204 endpoint when probing a CN node with the default overseas probe URL.
pub fn resolve_latency_probe_url<'a>(
    region: NodeRegion,
    requested_url: &'a str,
    default_url: &str,
) -> &'a str {
    if region == NodeRegion::ChinaMainland
        && is_default_overseas_probe_url(requested_url, default_url)
    {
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
    let mut push_ip = |ip: IpAddr| {
        if is_non_public_ip(ip) {
            return;
        }
        seen.insert(format_host_cidr(ip));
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

    // Exclude only domestic / direct DNS IPs from TUN routes (never exclude overseas IPs like
    // 1.1.1.1/8.8.8.8 from fallback_dns when remote_dns uses a domain DoH endpoint, which would
    // otherwise bypass TUN and leak overseas DNS traffic).
    for entry in dns.domestic_dns.iter().chain(dns.fallback_dns.iter()) {
        if let Some(ip) = parse_host_ip(entry) {
            if is_cn_ip(ip) {
                push_ip(ip);
            }
        }
    }

    // Return deterministically sorted CIDRs so DNS round-robin order never churns configs.
    seen.into_iter().collect()
}

mod singbox;
struct ParsedDnsEndpoint {
    dns_type: &'static str,
    host: String,
    port: Option<u16>,
    path: Option<String>,
}

fn parse_dns_endpoint(raw: &str) -> ParsedDnsEndpoint {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let dns_type = if lower.starts_with("https://") {
        "https"
    } else if lower.starts_with("h3://") {
        "h3"
    } else if lower.starts_with("tls://") {
        "tls"
    } else if lower.starts_with("quic://") {
        "quic"
    } else if lower.starts_with("tcp://") {
        "tcp"
    } else {
        "udp"
    };

    if trimmed.contains("://") {
        if let Ok(parsed) = url::Url::parse(trimmed) {
            let host = parsed
                .host_str()
                .map(|h| h.trim_matches(['[', ']']).to_string())
                .unwrap_or_else(|| extract_server_host(trimmed));
            let port = parsed.port();
            let path = if matches!(dns_type, "https" | "h3") {
                let p = parsed.path();
                if !p.is_empty() && p != "/" && p != "/dns-query" {
                    Some(p.to_string())
                } else {
                    None
                }
            } else {
                None
            };
            return ParsedDnsEndpoint {
                dns_type,
                host,
                port,
                path,
            };
        }
    }

    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return ParsedDnsEndpoint {
            dns_type,
            host: sa.ip().to_string(),
            port: Some(sa.port()),
            path: None,
        };
    }

    if let Ok(ip) = trimmed.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        return ParsedDnsEndpoint {
            dns_type,
            host: ip.to_string(),
            port: None,
            path: None,
        };
    }

    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                return ParsedDnsEndpoint {
                    dns_type,
                    host: h.trim().to_string(),
                    port: Some(port),
                    path: None,
                };
            }
        }
    }

    ParsedDnsEndpoint {
        dns_type,
        host: extract_server_host(trimmed),
        port: None,
        path: None,
    }
}

pub use singbox::{generate_singbox_dns, generate_singbox_dns_for_routing};
mod mihomo;
pub use mihomo::{
    generate_mihomo_dns_yaml, generate_mihomo_dns_yaml_for_routing,
    generate_mihomo_dns_yaml_with_options,
};
mod xray;
pub use xray::{extract_server_host, generate_xray_dns, generate_xray_dns_for_routing};
#[cfg(test)]
mod tests;
