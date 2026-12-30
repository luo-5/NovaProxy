//! sing-box 1.14 configuration generator

use crate::generator::dns::{
    collect_tun_route_exclude_addresses, detect_node_region, generate_singbox_dns_for_routing,
    is_domestic_or_lan_node, resolve_effective_ipv4_only_dns, resolve_latency_probe_url,
    resolve_target_node,
};
use crate::generator::routing::{
    generate_singbox_route_with_egress, SINGBOX_DIRECT_HTTP_CLIENT_TAG,
};
use crate::model::node::{
    ProtocolConfig, ProxyNode, RealityConfig, TlsConfig, TransportConfig, TransportKind,
};
use crate::model::routing::{DnsSettings, RoutingSettings};
use crate::model::settings::{AppSettings, RoutingMode};
use crate::model::subscription::{GroupType, NodeGroup};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SingBoxGeneratorError {
    #[error("Node {0} has an invalid configuration for sing-box: {1}")]
    InvalidNodeConfig(String, String),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub(crate) fn is_runnable(n: &ProxyNode, active_node_id: Option<&str>) -> bool {
    let is_active = active_node_id == Some(n.id.as_str());
    if matches!(
        n.transport_kind(),
        TransportKind::Xhttp | TransportKind::Mkcp
    ) {
        return false;
    }
    if matches!(
        n.settings,
        ProtocolConfig::Tailscale(_) | ProtocolConfig::Tor(_)
    ) {
        return is_active;
    }
    if let ProtocolConfig::Shadowsocks(ref ss) = n.settings {
        if let Some(ref p) = ss.plugin {
            let norm = map_singbox_ss_plugin(p);
            if norm.is_none() && !p.trim().is_empty() {
                return false;
            }
        }
    }
    !matches!(
        n.settings,
        ProtocolConfig::ShadowsocksR(_)
            | ProtocolConfig::Snell(_)
            | ProtocolConfig::Mieru(_)
            | ProtocolConfig::AmneziaWg(_)
            | ProtocolConfig::TrustTunnel(_)
            | ProtocolConfig::Masque(_)
            | ProtocolConfig::Sudoku(_)
    )
}

pub fn generate_singbox_config(
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
) -> Result<String, SingBoxGeneratorError> {
    generate_singbox_config_with_resolved_ips(
        nodes,
        groups,
        settings,
        dns,
        routing,
        active_node_id,
        &[],
    )
}

pub fn generate_singbox_config_with_resolved_ips(
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
    resolved_node_ips: &[std::net::IpAddr],
) -> Result<String, SingBoxGeneratorError> {
    let mut root = Map::new();
    let active_node = resolve_target_node(nodes, active_node_id);
    let active_region = active_node
        .map(|n| detect_node_region(&n.server, resolved_node_ips))
        .unwrap_or(crate::generator::dns::NodeRegion::Unknown);
    let (effective_dns, ipv4_only_egress) =
        resolve_effective_ipv4_only_dns(settings, dns, active_node);
    let dns = &effective_dns;

    // 1. Log section
    root.insert(
        "log".to_string(),
        json!({
            "level": settings.effective_log_level().as_str(),
            "timestamp": true
        }),
    );

    // 2. Experimental / Clash API section
    let mut clash_api = json!({
        "external_controller": format!("127.0.0.1:{}", settings.clash_api_port)
    });
    if let Some(secret) = &settings.clash_api_secret {
        if !secret.is_empty() {
            clash_api["secret"] = Value::String(secret.clone());
        }
    }
    root.insert(
        "experimental".to_string(),
        json!({
            "clash_api": clash_api,
            "cache_file": {
                "enabled": true,
                "store_fakeip": dns.fake_ip && routing.mode != RoutingMode::Direct,
                "cache_id": "novaproxy-1"
            }
        }),
    );

    // 3. DNS section
    root.insert(
        "dns".to_string(),
        generate_singbox_dns_for_routing(dns, routing),
    );

    // 4. Inbounds section
    crate::model::settings::validate_allow_lan_settings(settings)
        .map_err(|msg| SingBoxGeneratorError::InvalidNodeConfig("inbounds".to_string(), msg))?;
    let listen_host = if settings.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let lan_users = if settings.allow_lan {
        Some(json!([{
            "username": settings.allow_lan_username.trim(),
            "password": settings.allow_lan_password
        }]))
    } else {
        None
    };

    let mut inbounds = Vec::new();

    if settings.tun_mode {
        let mut tun_addrs = vec!["172.19.0.1/30"];
        if !ipv4_only_egress {
            tun_addrs.push("fdfe:dcba:9876::1/126");
        }
        let mut tun_inbound = json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": crate::system::TunSettings::default().interface_name,
            "address": tun_addrs,
            "auto_route": true,
            "strict_route": true,
            "stack": "system"
        });
        let route_excludes =
            collect_tun_route_exclude_addresses(nodes, active_node_id, resolved_node_ips, dns);
        if !route_excludes.is_empty() {
            tun_inbound["route_exclude_address"] = json!(route_excludes);
        }
        inbounds.push(tun_inbound);
    }

    let mut mixed_inbound = json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen_host,
        "listen_port": settings.mixed_port
    });
    if let Some(ref users) = lan_users {
        mixed_inbound["users"] = users.clone();
    }
    inbounds.push(mixed_inbound);

    if let Some(sp) = settings.socks_port {
        if sp > 0 && sp != settings.mixed_port {
            let mut socks_inbound = json!({
                "type": "socks",
                "tag": "socks-in",
                "listen": listen_host,
                "listen_port": sp
            });
            if let Some(ref users) = lan_users {
                socks_inbound["users"] = users.clone();
            }
            inbounds.push(socks_inbound);
        }
    }

    if let Some(hp) = settings.http_port {
        if hp > 0 && hp != settings.mixed_port {
            let mut http_inbound = json!({
                "type": "http",
                "tag": "http-in",
                "listen": listen_host,
                "listen_port": hp
            });
            if let Some(ref users) = lan_users {
                http_inbound["users"] = users.clone();
            }
            inbounds.push(http_inbound);
        }
    }

    if let Some(local_port) = crate::generator::resolve_local_sysproxy_port(settings) {
        inbounds.push(json!({
            "type": "mixed",
            "tag": crate::generator::LOCAL_SYSPROXY_INBOUND_TAG,
            "listen": "127.0.0.1",
            "listen_port": local_port
        }));
    }
    root.insert("inbounds".to_string(), Value::Array(inbounds));

    // 5. Endpoints & Outbounds sections
    let mut endpoints = Vec::new();
    let mut outbounds = Vec::with_capacity(nodes.len() + 2);
    let mut all_proxy_tags = Vec::with_capacity(nodes.len());
    let mut seen_tags = HashSet::with_capacity(nodes.len());

    // First collect wireguard endpoints vs standard outbounds.
    // Precompute all runnable sing-box tags so `detour` (`dialer_proxy`) never references
    // a missing/unsupported outbound tag or creates multi-hop cycles.
    // Non-active Tailscale/Tor nodes are excluded so Lite sing-box builds (without `with_tailscale`,
    // e.g. the Android trimmed build, which also strips Tor) or hosts without a `tor` executable
    // never fail validation when connecting to normal nodes.
    let graph_nodes = super::dialer_graph_nodes(nodes);
    let runnable_tags: HashSet<String> = graph_nodes
        .iter()
        .filter(|n| is_runnable(n, active_node_id))
        .map(|n| n.id.clone())
        .collect();
    let name_to_tag = super::dialer_names(graph_nodes, &runnable_tags);
    // NP-P0-04: Fail closed if the active node's dialer_proxy chain is broken, cyclic, or unsupported.
    if routing.mode != RoutingMode::Direct {
        if let Err((node_name, reason)) = crate::generator::validate_active_dialer_chain(
            "sing-box",
            graph_nodes,
            active_node_id,
            &runnable_tags,
            &name_to_tag,
            false,
        ) {
            return Err(SingBoxGeneratorError::InvalidNodeConfig(node_name, reason));
        }
    }

    // Build raw dialer graph for cycle detection across multi-hop chains (`A -> B -> A`)
    let dialer_edges: HashMap<String, String> = graph_nodes
        .iter()
        .filter(|n| runnable_tags.contains(&n.id))
        .filter_map(|n| {
            let d = n.dialer_proxy.as_deref()?.trim();
            if d.is_empty() || d == n.id {
                return None;
            }
            let target = if runnable_tags.contains(d) {
                Some(d.to_string())
            } else {
                name_to_tag
                    .get(d)
                    .copied()
                    .filter(|t| *t != n.id)
                    .map(str::to_owned)
            }?;
            Some((n.id.clone(), target))
        })
        .collect();

    for node in nodes {
        let is_active = active_node_id == Some(node.id.as_str());
        if let ProtocolConfig::WireGuard(wg) = &node.settings {
            if !seen_tags.insert(node.id.as_str()) {
                continue;
            }
            let wg_has_ipv6 = wg.local_address.iter().any(|a| a.contains(':'));
            let allowed_ips = if wg_has_ipv6 {
                json!(["0.0.0.0/0", "::/0"])
            } else {
                json!(["0.0.0.0/0"])
            };
            let mut peers = Vec::new();
            let mut peer_obj = json!({
                "address": node.server,
                "port": node.port,
                "public_key": wg.public_key,
                "allowed_ips": allowed_ips
            });
            if let Some(psk) = &wg.preshared_key {
                if !psk.trim().is_empty() {
                    peer_obj["pre_shared_key"] = Value::String(psk.clone());
                }
            }
            if let Some(res) = wg.reserved {
                peer_obj["reserved"] = json!(res);
            }
            if let Some(ka) = wg.persistent_keepalive {
                if ka > 0 {
                    peer_obj["persistent_keepalive_interval"] = json!(ka);
                }
            }
            peers.push(peer_obj);

            let mut ep = json!({
                "type": "wireguard",
                "tag": node.id,
                "address": wg.local_address,
                "private_key": wg.private_key,
                "peers": peers,
                "mtu": wg.mtu.unwrap_or(1408)
            });
            if let Some(workers) = wg.workers {
                if workers > 0 {
                    ep["workers"] = json!(workers);
                }
            }
            apply_detour_if_any(&mut ep, node, &runnable_tags, &name_to_tag, &dialer_edges);
            endpoints.push(ep);
            all_proxy_tags.push(node.id.clone());
        } else if let ProtocolConfig::Tailscale(ts) = &node.settings {
            if !is_active {
                continue;
            }
            if !seen_tags.insert(node.id.as_str()) {
                continue;
            }
            let mut ep = json!({
                "type": "tailscale",
                "tag": node.id,
                "state_directory": format!("ts-{}", node.id),
                "ephemeral": ts.ephemeral,
                "accept_routes": ts.accept_routes
            });
            if let Some(auth_key) = &ts.auth_key {
                if !auth_key.trim().is_empty() {
                    ep["auth_key"] = Value::String(auth_key.trim().to_string());
                }
            }
            if let Some(control_url) = &ts.control_url {
                if !control_url.trim().is_empty() {
                    ep["control_url"] = Value::String(control_url.trim().to_string());
                }
            }
            if let Some(exit_node) = &ts.exit_node {
                if !exit_node.trim().is_empty() {
                    ep["exit_node"] = Value::String(exit_node.trim().to_string());
                }
            }
            apply_detour_if_any(&mut ep, node, &runnable_tags, &name_to_tag, &dialer_edges);
            endpoints.push(ep);
            all_proxy_tags.push(node.id.clone());
        } else if let Some((node_outbounds, primary_tag)) =
            compile_singbox_outbound(node, is_active, &runnable_tags, &name_to_tag, &dialer_edges)
        {
            if !seen_tags.insert(node.id.as_str()) {
                continue;
            }
            for ob in node_outbounds {
                outbounds.push(ob);
            }
            all_proxy_tags.push(primary_tag);
        } else if is_active && routing.mode != RoutingMode::Direct {
            return Err(SingBoxGeneratorError::InvalidNodeConfig(
                node.name.clone(),
                format!(
                    "protocol '{}' / transport '{:?}' is not supported natively by sing-box",
                    node.protocol,
                    node.transport_kind()
                ),
            ));
        }
    }

    if !endpoints.is_empty() {
        root.insert("endpoints".to_string(), Value::Array(endpoints));
    }

    // Proxy groups
    let mut group_tags = Vec::new();
    let mut used_outbound_tags: HashSet<String> = ["proxy", "auto", "direct", "block"]
        .into_iter()
        .map(str::to_string)
        .collect();
    used_outbound_tags.extend(all_proxy_tags.iter().cloned());

    // Auto urltest group (strictly isolated from ChinaMainland / manual LAN nodes)
    let node_by_id: HashMap<&str, &ProxyNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let overseas_auto_proxies: Vec<&str> = all_proxy_tags
        .iter()
        .filter(|tag| {
            let Some(node) = node_by_id.get(tag.as_str()) else {
                return true;
            };
            let ips = if active_node.is_some_and(|a| a.id == node.id) {
                resolved_node_ips
            } else {
                &[][..]
            };
            !is_domestic_or_lan_node(node, ips)
        })
        .map(String::as_str)
        .collect();
    let auto_proxies = if overseas_auto_proxies.is_empty() {
        vec!["direct"]
    } else {
        overseas_auto_proxies
    };
    outbounds.push(json!({
        "type": "urltest",
        "tag": "auto",
        "outbounds": auto_proxies,
        "url": crate::monitor::latency::DEFAULT_LATENCY_TEST_URL,
        "interval": "5m",
        "tolerance": 100,
        "interrupt_exist_connections": false
    }));
    group_tags.push("auto".to_string());

    // Resolve filters once per group. Never silently send an empty user policy direct.
    let mut policies = HashMap::new();
    let emitted: HashSet<_> = all_proxy_tags.iter().collect();
    for g in groups {
        let tag = if g.is_user_defined {
            crate::service::groups::tag(&g.id)
        } else {
            g.id.clone()
        };
        if !used_outbound_tags.insert(tag.clone()) {
            if g.is_user_defined {
                return Err(SingBoxGeneratorError::InvalidNodeConfig(
                    "group".into(),
                    "Duplicate policy tag".into(),
                ));
            }
            continue;
        }
        let members: Vec<String> = crate::service::groups::resolve_group_member_node_ids(g, nodes)
            .into_iter()
            .filter(|id| emitted.contains(id))
            .collect();
        if g.is_user_defined {
            if members.is_empty() {
                continue;
            }
            policies.insert(g.id.as_str(), tag.clone());
        }
        let target_members = if members.is_empty() {
            vec!["direct".to_string()]
        } else {
            members
        };

        let g_type = match g.group_type {
            GroupType::Selector => "selector",
            GroupType::UrlTest => "urltest",
            GroupType::Fallback => "urltest", // sing-box lacks native ordered fallback
            GroupType::LoadBalance => "urltest",
        };

        let mut g_obj = json!({
            "type": g_type,
            "tag": tag
        });
        g_obj["outbounds"] = Value::Array(target_members.into_iter().map(Value::String).collect());

        if g.group_type != GroupType::Selector {
            let raw_url = g
                .test_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .unwrap_or(crate::monitor::latency::DEFAULT_LATENCY_TEST_URL);
            let effective_url = resolve_latency_probe_url(
                active_region,
                raw_url,
                crate::monitor::latency::DEFAULT_LATENCY_TEST_URL,
            );
            g_obj["url"] = json!(effective_url);
            let int_secs = g.interval_secs.unwrap_or(300).max(10);
            g_obj["interval"] = json!(format!("{}s", int_secs));
            // sing-box rejects intervals longer than its default 30-minute idle timeout at startup.
            if int_secs > 1800 {
                g_obj["idle_timeout"] = json!(format!("{int_secs}s"));
            }
            g_obj["tolerance"] = json!(g.tolerance_ms.unwrap_or(50));
            g_obj["interrupt_exist_connections"] = json!(false);
        }

        outbounds.push(g_obj);
        group_tags.push(tag);
    }

    // Top-level "proxy" selector group
    let mut main_selector_outbounds =
        Vec::with_capacity(group_tags.len() + all_proxy_tags.len() + 1);
    let default_outbound = active_node_id.filter(|active| {
        group_tags
            .iter()
            .chain(&all_proxy_tags)
            .any(|tag| tag == *active)
    });
    main_selector_outbounds.extend(default_outbound);
    main_selector_outbounds.extend(
        group_tags
            .iter()
            .chain(&all_proxy_tags)
            .map(String::as_str)
            .filter(|tag| Some(*tag) != default_outbound),
    );
    main_selector_outbounds.push("direct");

    let mut proxy_selector = json!({
        "type": "selector",
        "tag": "proxy",
        "outbounds": main_selector_outbounds,
        "interrupt_exist_connections": true
    });
    if let Some(def) = default_outbound {
        proxy_selector["default"] = Value::String(def.to_owned());
    }

    let mut final_outbounds = Vec::with_capacity(outbounds.len() + 3);
    final_outbounds.push(proxy_selector);
    final_outbounds.extend(outbounds);

    let mut scene_tags = Vec::new();
    if routing.scene_routing_enabled {
        for scene in routing.scene_groups.iter().filter(|g| g.enabled) {
            if scene.target_mode == crate::model::routing::SceneTargetMode::Block {
                // Never emit deprecated `type: "block"` outbound in sing-box 1.14;
                // routing rules pointing to Block scenes emit `action: "reject"` directly.
                continue;
            }
            if !used_outbound_tags.insert(scene.id.clone()) {
                continue;
            }
            let scene_outbounds: Vec<_> = group_tags
                .iter()
                .chain(&all_proxy_tags)
                .map(String::as_str)
                .chain(std::iter::once("direct"))
                .collect();
            let default_target = match scene.target_mode {
                crate::model::routing::SceneTargetMode::Direct => "direct".to_string(),
                crate::model::routing::SceneTargetMode::Node => scene
                    .target_node_id
                    .as_deref()
                    .filter(|nid| all_proxy_tags.iter().any(|t| t == nid))
                    .map(str::to_string)
                    .unwrap_or_else(|| "auto".to_string()),
                crate::model::routing::SceneTargetMode::Auto => {
                    match scene.target_group_id.as_deref() {
                        Some(id) => policies.get(id).cloned().ok_or_else(|| {
                            SingBoxGeneratorError::InvalidNodeConfig(
                                "scene".into(),
                                "Missing or empty policy group".into(),
                            )
                        })?,
                        None => "auto".to_string(),
                    }
                }
                crate::model::routing::SceneTargetMode::Block => "auto".to_string(),
            };
            final_outbounds.push(json!({
                "type": "selector",
                "tag": scene.id,
                "outbounds": scene_outbounds,
                "default": default_target,
                "interrupt_exist_connections": false
            }));
            scene_tags.push(scene.id.clone());
        }
    }

    // Standard built-ins
    final_outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));
    final_outbounds.push(json!({
        "type": "block",
        "tag": "block"
    }));

    root.insert("outbounds".to_string(), Value::Array(final_outbounds));

    // 6. Route section (validate custom `RuleAction::Tag` targets against emitted tags)
    let mut valid_route_tags = HashSet::new();
    if super::routing::needs_target_index(routing) {
        valid_route_tags.extend(all_proxy_tags);
        valid_route_tags.extend(group_tags);
        valid_route_tags.extend(scene_tags);
        valid_route_tags.insert("proxy".to_string());
        valid_route_tags.insert("direct".to_string());
        valid_route_tags.insert("block".to_string());
    }
    let route_obj = generate_singbox_route_with_egress(
        routing,
        "proxy",
        settings.tun_mode,
        Some(&valid_route_tags),
        ipv4_only_egress,
    );
    if route_obj.get("default_http_client").and_then(Value::as_str)
        == Some(SINGBOX_DIRECT_HTTP_CLIENT_TAG)
    {
        // Omit `detour` so sing-box 1.14 dials directly without relying on outbounds[0]
        // and without emitting the deprecation warning for implicit default HTTP client.
        root.insert(
            "http_clients".to_string(),
            json!([
                {
                    "tag": SINGBOX_DIRECT_HTTP_CLIENT_TAG
                }
            ]),
        );
    }
    root.insert("route".to_string(), route_obj);

    let formatted = serde_json::to_string_pretty(&root)?;
    Ok(formatted)
}

pub mod ios;
pub use ios::{
    clamp_ios_extension_log_level, generate_singbox_ios_extension_config,
    IosExtensionConfigOptions, IosExtensionConfigPlan, DEFAULT_IOS_EXTENSION_MAX_OUTBOUNDS,
    DEFAULT_IOS_TUN_MTU,
};
mod outbound;
use outbound::{compile_singbox_outbound, map_singbox_ss_plugin};
mod transport;
use transport::{
    apply_detour_if_any, apply_singbox_multiplex_if_any, compile_required_singbox_tls,
    compile_singbox_tls, compile_singbox_transport,
};
#[cfg(test)]
mod tests;
