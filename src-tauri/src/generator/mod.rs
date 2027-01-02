//! Configuration generators for sing-box, mihomo, and Xray-core
//! Orchestrates full core configurations, routing rules, DNS, and multi-core relays.

pub mod cn_ip;
pub mod dns;
pub mod mihomo;
pub mod routing;
pub mod rule_simulator;
pub mod singbox;
pub mod xray;

use crate::model::node::{CoreType, ProxyNode};
use crate::model::routing::{DnsSettings, RoutingSettings};
use crate::model::settings::{AppSettings, RoutingMode};
use crate::model::subscription::NodeGroup;
use std::collections::BTreeMap;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeneratorError {
    #[error("sing-box generation error: {0}")]
    SingBox(#[from] singbox::SingBoxGeneratorError),
    #[error("mihomo generation error: {0}")]
    Mihomo(#[from] mihomo::MihomoGeneratorError),
    #[error("Xray generation error: {0}")]
    Xray(#[from] xray::XrayGeneratorError),
    #[error("Relay configuration error: {0}")]
    Relay(String),
}

/// Imported transports may store the host twice. Prefer the dedicated
/// value and emit only one canonical Host, regardless of header casing.
fn transport_headers<'a>(
    host: Option<&'a str>,
    headers: &'a BTreeMap<String, String>,
) -> BTreeMap<&'a str, &'a str> {
    let mut result = BTreeMap::new();
    if let Some(host) = host {
        result.insert("Host", host);
    }
    for (key, value) in headers {
        if key.trim().eq_ignore_ascii_case("host") {
            result.entry("Host").or_insert(value.as_str());
        } else {
            result.insert(key.as_str(), value.as_str());
        }
    }
    result
}

fn is_safe_http_header_key(key: &str) -> bool {
    let t = key.trim();
    !t.is_empty()
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Shared tag for the unauthenticated loopback-only inbound emitted on desktop when
/// `allow_lan` and `system_proxy` are both enabled (for sing-box and Xray).
pub(crate) const LOCAL_SYSPROXY_INBOUND_TAG: &str = "local-sysproxy-in";

/// Chooses a collision-free loopback port for desktop system proxy when `allow_lan` requires
/// authentication on all `0.0.0.0` inbounds (sing-box and Xray).
/// Returns `None` on mobile, when `allow_lan` is false, or when `system_proxy` is false.
pub(crate) fn resolve_local_sysproxy_port(settings: &AppSettings) -> Option<u16> {
    if !settings.allow_lan
        || !settings.system_proxy
        || cfg!(any(target_os = "android", target_os = "ios"))
    {
        return None;
    }
    let used = [
        Some(settings.mixed_port),
        settings.socks_port,
        settings.http_port,
        Some(settings.clash_api_port),
    ];
    let base = settings
        .mixed_port
        .checked_add(100)
        .unwrap_or(17890)
        .max(1024);
    for offset in 0u16..100 {
        let candidate = base.wrapping_add(offset);
        if candidate >= 1024 && !used.contains(&Some(candidate)) {
            return Some(candidate);
        }
    }
    None
}

/// Detects whether following `dialer_proxy`/`detour` edges from `target` loops back to `start`
/// or enters any cycle, preventing infinite outbound chains across all three core generators.
pub(crate) fn has_dialer_cycle(
    start: &str,
    target: &str,
    edges: &std::collections::HashMap<String, String>,
) -> bool {
    let mut visited = std::collections::HashSet::new();
    visited.insert(start);
    let mut cur = target;
    while visited.insert(cur) {
        let Some(next) = edges.get(cur) else {
            return false;
        };
        if next == start {
            return true;
        }
        cur = next.as_str();
    }
    true
}

/// Every node can be a target when even one detour is configured. In the
/// common single-hop case there are no edges to validate or resolve.
fn dialer_graph_nodes(nodes: &[ProxyNode]) -> &[ProxyNode] {
    if nodes.iter().any(|node| node.dialer_proxy.is_some()) {
        nodes
    } else {
        &[]
    }
}

/// Only allocate a name index when at least one detour needs a name lookup.
/// As before, the last runnable node with a duplicate name wins.
fn dialer_names<'a>(
    nodes: &'a [ProxyNode],
    runnable: &std::collections::HashSet<String>,
) -> std::collections::HashMap<&'a str, &'a str> {
    let needs_names = nodes
        .iter()
        .filter_map(|n| n.dialer_proxy.as_deref())
        .map(str::trim)
        .any(|d| !d.is_empty() && !runnable.contains(d));
    if !needs_names {
        return Default::default();
    }
    nodes
        .iter()
        .filter(|n| runnable.contains(&n.id))
        .map(|n| (n.name.trim(), n.id.as_str()))
        .collect()
}

/// Fail-closed validation of the active node's `dialer_proxy` chain (NP-P0-04).
/// Prevents silent downgrade to direct egress when a configured dialer/detour hop
/// is missing, self-referential, cyclic, or unsupported by the target core.
pub(crate) fn validate_active_dialer_chain(
    core_label: &str,
    nodes: &[ProxyNode],
    active_node_id: Option<&str>,
    runnable_ids: &std::collections::HashSet<String>,
    name_to_tag: &std::collections::HashMap<&str, &str>,
    allow_direct_literal: bool,
) -> Result<(), (String, String)> {
    let Some(start_node) = active_node_id
        .and_then(|id| nodes.iter().find(|n| n.id == id))
        .or_else(|| nodes.first())
    else {
        return Ok(());
    };
    if start_node
        .dialer_proxy
        .as_deref()
        .is_none_or(|d| d.trim().is_empty())
    {
        return Ok(());
    }
    let id_map: std::collections::HashMap<&str, &ProxyNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut visited = std::collections::HashSet::new();
    let mut cur = start_node;
    loop {
        visited.insert(cur.id.as_str());
        let Some(raw_dialer) = cur
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(());
        };
        if allow_direct_literal && raw_dialer.eq_ignore_ascii_case("direct") {
            return Ok(());
        }
        let next_node = id_map
            .get(raw_dialer)
            .or_else(|| name_to_tag.get(raw_dialer).and_then(|id| id_map.get(id)))
            .copied();
        let Some(next) = next_node else {
            return Err((
                cur.name.clone(),
                format!(
                    "dialer_proxy '{}' does not exist or is unavailable in {} (refusing silent direct downgrade)",
                    raw_dialer, core_label
                ),
            ));
        };
        if !runnable_ids.contains(&next.id) {
            return Err((
                cur.name.clone(),
                format!(
                    "dialer_proxy '{}' ({}) is not supported by {} (refusing silent direct downgrade)",
                    next.name, raw_dialer, core_label
                ),
            ));
        }
        if visited.contains(next.id.as_str()) {
            return Err((
                cur.name.clone(),
                format!(
                    "dialer_proxy chain contains a cycle involving '{}' ({})",
                    next.name, next.id
                ),
            ));
        }
        cur = next;
    }
}

/// Unified entry point to generate the complete configuration for the specified core engine
pub fn generate_core_config(
    core: CoreType,
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
) -> Result<String, GeneratorError> {
    generate_core_config_with_resolved_ips(
        core,
        nodes,
        groups,
        settings,
        dns,
        routing,
        active_node_id,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_core_config_with_resolved_ips(
    core: CoreType,
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
    resolved_node_ips: &[IpAddr],
) -> Result<String, GeneratorError> {
    match core {
        CoreType::SingBox => singbox::generate_singbox_config_with_resolved_ips(
            nodes,
            groups,
            settings,
            dns,
            routing,
            active_node_id,
            resolved_node_ips,
        )
        .map_err(GeneratorError::SingBox),

        CoreType::Mihomo => mihomo::generate_mihomo_config_with_resolved_ips(
            nodes,
            groups,
            settings,
            dns,
            routing,
            active_node_id,
            resolved_node_ips,
        )
        .map_err(GeneratorError::Mihomo),

        CoreType::Xray => {
            xray::generate_xray_config_with_dns(nodes, settings, dns, routing, active_node_id)
                .map_err(GeneratorError::Xray)
        }
    }
}

/// The primary listeners are not yet bound while the upstream is planned.
pub(crate) fn primary_listener_ports(settings: &AppSettings) -> Vec<u16> {
    [
        Some(settings.mixed_port),
        settings.socks_port,
        settings.http_port,
        Some(settings.clash_api_port),
        resolve_local_sysproxy_port(settings),
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub(crate) fn relay_id(id: &str) -> String {
    format!("relay-{id}")
}

pub(crate) fn relay_name(name: &str, upstream: CoreType) -> String {
    format!("{name} (Relay via {upstream})")
}

/// Configuration bundle for multi-core cooperative relay
/// (e.g. Xray upstream SOCKS relay + sing-box primary engine for TUN & routing)
#[derive(Debug, Clone)]
pub struct MultiCoreRelayConfig {
    pub primary_core: CoreType,
    pub primary_config: String,
    pub upstream_core: CoreType,
    pub upstream_config: String,
    pub relay_port: u16,
    pub primary_active_tag: String,
}

/// Generates a two-tier multi-core relay configuration when a selected node requires
/// an upstream engine (such as Xray for XHTTP/mKCP) while sing-box or mihomo manages routing.
#[allow(clippy::too_many_arguments)]
pub fn generate_multi_core_relay(
    primary_core: CoreType,
    upstream_core: CoreType,
    upstream_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    relay_port: u16,
) -> Result<MultiCoreRelayConfig, GeneratorError> {
    generate_multi_core_relay_with_resolved_ips(
        primary_core,
        upstream_core,
        upstream_node,
        all_nodes,
        groups,
        settings,
        dns,
        routing,
        relay_port,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_multi_core_relay_with_resolved_ips(
    primary_core: CoreType,
    upstream_core: CoreType,
    upstream_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    relay_port: u16,
    resolved_node_ips: &[IpAddr],
) -> Result<MultiCoreRelayConfig, GeneratorError> {
    // 1. Build upstream config (e.g. Xray/Mihomo with local SOCKS5/mixed inbound on relay_port).
    // Disable TUN, HTTP secondary inbound, Fake-IP, and colliding Clash API ports on the upstream engine
    // because the primary engine owns system routing, DNS/Fake-IP, and the dashboard controller.
    let mut upstream_settings = settings.clone();
    upstream_settings.mixed_port = relay_port;
    upstream_settings.allow_lan = false;
    upstream_settings.allow_lan_username.clear();
    upstream_settings.allow_lan_password.clear();
    upstream_settings.tun_mode = false;
    upstream_settings.system_proxy = false;
    upstream_settings.socks_port = None;
    upstream_settings.http_port = None;
    if upstream_core != CoreType::Xray {
        let mut reserved = primary_listener_ports(settings);
        reserved.push(relay_port);
        let preferred = settings.clash_api_port.saturating_add(100).max(19090);
        upstream_settings.clash_api_port =
            crate::core::process::find_available_port_excluding(preferred, false, &reserved)
                .map_err(|_| GeneratorError::Relay("找不到可用的中继控制端口".into()))?;
    }
    let mut upstream_routing = routing.clone();
    upstream_routing.mode = RoutingMode::Global;
    // The primary engine already evaluates private_direct and custom rules before forwarding to
    // the local relay port; keep the upstream relay a pure forwarder.
    upstream_routing.private_direct = false;
    upstream_routing.custom_rules.clear();
    // Only the primary owns selectors. A scene referencing a user policy
    // cannot be generated on the upstream, which receives no groups.
    upstream_routing.scene_routing_enabled = false;
    upstream_routing.scene_groups.clear();
    let mut upstream_dns = dns.clone();
    upstream_dns.fake_ip = false;

    // Collect upstream_node along with any dialer_proxy dependency chain nodes (cycle-safe)
    let mut upstream_nodes: Vec<ProxyNode> = vec![upstream_node.clone()];
    let mut seen_up_ids: std::collections::HashSet<String> =
        std::collections::HashSet::from([upstream_node.id.clone()]);
    let mut cursor_dialer = upstream_node.dialer_proxy.clone();
    while let Some(dialer_ref) = cursor_dialer.take() {
        let trimmed = dialer_ref.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(hop) = all_nodes
            .iter()
            .find(|n| n.id == trimmed || n.name.trim() == trimmed)
        {
            if seen_up_ids.insert(hop.id.clone()) {
                upstream_nodes.push(hop.clone());
                cursor_dialer = hop.dialer_proxy.clone();
            }
        }
    }

    let upstream_cfg = match upstream_core {
        CoreType::Xray => xray::generate_xray_config_with_dns(
            &upstream_nodes,
            &upstream_settings,
            &upstream_dns,
            &upstream_routing,
            Some(&upstream_node.id),
        )?,
        CoreType::Mihomo => mihomo::generate_mihomo_config(
            &upstream_nodes,
            &[],
            &upstream_settings,
            &upstream_dns,
            &upstream_routing,
            Some(&upstream_node.id),
        )?,
        CoreType::SingBox => singbox::generate_singbox_config(
            &upstream_nodes,
            &[],
            &upstream_settings,
            &upstream_dns,
            &upstream_routing,
            Some(&upstream_node.id),
        )?,
    };

    // 2. Synthesize a local SOCKS5 node representing the relay in the primary core.
    // CRITICAL: Never copy `upstream_node.dialer_proxy` onto the local `127.0.0.1:relay_port` node,
    // because the upstream core already handles the dialer chain and copying it would route
    // `127.0.0.1:relay_port` through the remote hop.
    let relay_node = ProxyNode {
        id: relay_id(&upstream_node.id),
        name: relay_name(&upstream_node.name, upstream_core),
        server: "127.0.0.1".to_string(),
        port: relay_port,
        protocol: crate::model::node::ProtocolType::Socks5,
        tls: None,
        transport: None,
        settings: crate::model::node::ProtocolConfig::Socks5(crate::model::node::Socks5Config {
            username: None,
            password: None,
            udp: true,
        }),
        subscription_id: upstream_node.subscription_id.clone(),
        group_id: upstream_node.group_id.clone(),
        latency: upstream_node.latency,
        dialer_proxy: None,
        preferred_core: Some(primary_core),
        sort_order: upstream_node.sort_order,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let mut merged_nodes = all_nodes.to_vec();
    // Replace or insert relay node
    if let Some(pos) = merged_nodes.iter().position(|n| n.id == upstream_node.id) {
        merged_nodes[pos] = relay_node.clone();
    } else {
        merged_nodes.push(relay_node.clone());
    }

    let mut merged_groups = groups.to_vec();
    for grp in &mut merged_groups {
        // Match filters against the original names, before adding the relay suffix.
        if grp.filter_regex.is_some() || grp.exclude_regex.is_some() {
            grp.node_ids = crate::service::groups::resolve_group_member_node_ids(grp, all_nodes);
            grp.filter_regex = None;
            grp.exclude_regex = None;
            grp.subscription_id = None;
        }
        for nid in &mut grp.node_ids {
            if nid == &upstream_node.id {
                *nid = relay_node.id.clone();
            }
        }
    }

    let mut primary_routing = routing.clone();
    for scene in &mut primary_routing.scene_groups {
        if scene.target_node_id.as_ref() == Some(&upstream_node.id) {
            scene.target_node_id = Some(relay_node.id.clone());
        }
    }
    for rule in &mut primary_routing.custom_rules {
        if let crate::model::RuleAction::Tag(tag) = &mut rule.action {
            if *tag == upstream_node.id {
                tag.clone_from(&relay_node.id);
            }
        }
    }

    let mut primary_resolved_ips = resolved_node_ips.to_vec();
    if let Ok(ip) = upstream_node
        .server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        if !primary_resolved_ips.contains(&ip) {
            primary_resolved_ips.push(ip);
        }
    }

    // Preserve IPv4-only WireGuard / AmneziaWG IPv6 suppression across the synthetic SOCKS5 relay node
    let mut primary_settings = settings.clone();
    let primary_dns = if dns::node_lacks_ipv6(upstream_node) {
        primary_settings.ipv6 = false;
        dns::adapt_dns_for_tun_ipv4_only(dns, Some(upstream_node))
    } else {
        dns.clone()
    };

    let primary_cfg = generate_core_config_with_resolved_ips(
        primary_core,
        &merged_nodes,
        &merged_groups,
        &primary_settings,
        &primary_dns,
        &primary_routing,
        Some(&relay_node.id),
        &primary_resolved_ips,
    )?;

    let primary_active_tag = match primary_core {
        CoreType::Mihomo => mihomo::resolve_mihomo_proxy_names_for_routing(&merged_nodes, routing)
            .get(&relay_node.id)
            .cloned()
            .unwrap_or_else(|| relay_node.name.clone()),
        _ => relay_node.id.clone(),
    };

    Ok(MultiCoreRelayConfig {
        primary_core,
        primary_config: primary_cfg,
        upstream_core,
        upstream_config: upstream_cfg,
        relay_port,
        primary_active_tag,
    })
}

#[cfg(test)]
mod profile;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TransportConfig;
    use crate::parser::{parse_share_link, parse_subscription_content};

    #[test]
    fn single_hop_matches_empty_detour_and_scene_configuration() {
        let mut node = parse_share_link("http://192.0.2.1:8080").unwrap();
        let settings = AppSettings::default();
        for core in [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray] {
            let generate = |node: &ProxyNode, scene_routing_enabled| {
                generate_core_config(
                    core,
                    std::slice::from_ref(node),
                    &[],
                    &settings,
                    &DnsSettings::default(),
                    &RoutingSettings {
                        scene_routing_enabled,
                        ..Default::default()
                    },
                    Some(&node.id),
                )
            };
            node.dialer_proxy = None;
            let simple = generate(&node, false).unwrap();
            // Force both indexes without changing the effective route.
            node.dialer_proxy = Some(" ".into());
            assert_eq!(generate(&node, true).unwrap(), simple, "{core}");
            node.dialer_proxy = Some("missing".into());
            assert!(generate(&node, false).is_err(), "{core}");
        }
    }

    #[test]
    fn websocket_and_upgrade_headers_round_trip_with_one_explicit_host() {
        let mut node = parse_share_link("trojan://sample@192.0.2.1:443").unwrap();
        for upgrade in [false, true] {
            let headers = [
                ("hOsT".into(), "old.example".into()),
                ("X-Example".into(), "keep".into()),
            ]
            .into();
            let host = Some("new.example".into());
            let path = "/test".into();
            node.transport = Some(if upgrade {
                TransportConfig::HttpUpgrade {
                    host,
                    path,
                    headers,
                }
            } else {
                TransportConfig::Ws {
                    host,
                    path,
                    headers,
                    max_early_data: None,
                    early_data_header_name: None,
                }
            });
            for core in [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray] {
                let config = generate_core_config(
                    core,
                    std::slice::from_ref(&node),
                    &[],
                    &AppSettings::default(),
                    &DnsSettings::default(),
                    &RoutingSettings::default(),
                    Some(&node.id),
                )
                .unwrap();
                assert!(!config.contains("old.example"), "{core}");
                assert_eq!(config.matches("new.example").count(), 1, "{core}");
                let report = parse_subscription_content(&config).unwrap();
                let transport = report.nodes[0].transport.as_ref().unwrap();
                let (host, headers) = match transport {
                    TransportConfig::Ws { host, headers, .. } if !upgrade => (host, headers),
                    TransportConfig::HttpUpgrade { host, headers, .. } if upgrade => {
                        (host, headers)
                    }
                    _ => panic!("unexpected transport for {core}"),
                };
                assert_eq!(host.as_deref(), Some("new.example"), "{core}");
                assert_eq!(headers["X-Example"], "keep", "{core}");
            }
        }
    }
}
