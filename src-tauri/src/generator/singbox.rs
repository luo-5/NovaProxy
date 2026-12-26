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
    let runnable_tags: HashSet<String> = nodes
        .iter()
        .filter(|n| {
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
        })
        .map(|n| n.id.clone())
        .collect();
    // NP-P0-04: Fail closed if the active node's dialer_proxy chain is broken, cyclic, or unsupported.
    if routing.mode != RoutingMode::Direct {
        if let Err((node_name, reason)) = crate::generator::validate_active_dialer_chain(
            "sing-box",
            nodes,
            active_node_id,
            &runnable_tags,
            false,
        ) {
            return Err(SingBoxGeneratorError::InvalidNodeConfig(node_name, reason));
        }
    }

    let name_to_tag = super::dialer_names(nodes, &runnable_tags);
    // Build raw dialer graph for cycle detection across multi-hop chains (`A -> B -> A`)
    let dialer_edges: HashMap<String, String> = nodes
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
    let mut valid_route_tags: HashSet<String> = all_proxy_tags.into_iter().collect();
    valid_route_tags.extend(group_tags);
    valid_route_tags.extend(scene_tags);
    valid_route_tags.insert("proxy".to_string());
    valid_route_tags.insert("direct".to_string());
    valid_route_tags.insert("block".to_string());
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

fn map_singbox_ss_plugin(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "obfs" | "simple-obfs" | "obfs-local" => Some("obfs-local"),
        "v2ray-plugin" => Some("v2ray-plugin"),
        _ => None,
    }
}

fn normalize_singbox_duration(raw: &str, default_unit: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let v = trimmed.parse::<u64>().ok()?;
        return (v > 0).then(|| format!("{v}{default_unit}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    for unit in ["ms", "s", "m", "h"] {
        if let Some(num) = lower.strip_suffix(unit) {
            if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                let v = num.parse::<u64>().ok()?;
                return (v > 0).then(|| format!("{v}{unit}"));
            }
        }
    }
    None
}

fn compile_singbox_outbound(
    node: &ProxyNode,
    is_active: bool,
    runnable_tags: &HashSet<String>,
    name_to_tag: &HashMap<&str, &str>,
    dialer_edges: &HashMap<String, String>,
) -> Option<(Vec<Value>, String)> {
    if matches!(
        node.transport_kind(),
        TransportKind::Xhttp | TransportKind::Mkcp
    ) {
        return None;
    }

    let mut list = Vec::new();
    let tag = node.id.clone();

    match &node.settings {
        ProtocolConfig::Shadowsocks(ss) => {
            let mut ob = json!({
                "type": "shadowsocks",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "method": ss.method,
                "password": ss.password
            });
            if let Some(plugin) = &ss.plugin {
                let p_trim = plugin.trim();
                if !p_trim.is_empty() {
                    let mapped_plugin = map_singbox_ss_plugin(p_trim)?;
                    ob["plugin"] = json!(mapped_plugin);
                    if let Some(opts) = &ss.plugin_opts {
                        if !opts.trim().is_empty() {
                            ob["plugin_opts"] = json!(opts.trim());
                        }
                    }
                }
            }
            if ss.uot == Some(true) {
                ob["udp_over_tcp"] = json!(true);
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            apply_singbox_multiplex_if_any(&mut ob, node);
            list.push(ob);
        }
        ProtocolConfig::ShadowsocksR(_) => {
            return None;
        }
        ProtocolConfig::Vmess(vm) => {
            let mut ob = json!({
                "type": "vmess",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": vm.uuid,
                "security": vm.security,
                "alter_id": vm.alter_id
            });
            if let Some(pe) = &vm.packet_encoding {
                if !pe.trim().is_empty() {
                    ob["packet_encoding"] = json!(pe.trim());
                }
            }
            if let Some(gp) = vm.global_padding {
                ob["global_padding"] = json!(gp);
            }
            if let Some(al) = vm.authenticated_length {
                ob["authenticated_length"] = json!(al);
            }
            if let Some(tls) = &node.tls {
                if tls.enabled {
                    ob["tls"] = compile_singbox_tls(tls);
                }
            }
            if let Some(tr) = &node.transport {
                if let Some(tr_val) = compile_singbox_transport(tr) {
                    ob["transport"] = tr_val;
                }
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            apply_singbox_multiplex_if_any(&mut ob, node);
            list.push(ob);
        }
        ProtocolConfig::Vless(vl) => {
            let mut ob = json!({
                "type": "vless",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": vl.uuid
            });
            let is_vision = vl
                .flow
                .as_deref()
                .is_some_and(|f| f.to_ascii_lowercase().contains("vision"));
            if let Some(flow) = &vl.flow {
                if !flow.is_empty() {
                    ob["flow"] = json!(flow);
                }
            }
            if let Some(pe) = &vl.packet_encoding {
                if !pe.trim().is_empty() {
                    ob["packet_encoding"] = json!(pe.trim());
                }
            }
            if let Some(tls) = &node.tls {
                if tls.enabled {
                    ob["tls"] = compile_singbox_tls(tls);
                }
            }
            if let Some(tr) = &node.transport {
                if let Some(tr_val) = compile_singbox_transport(tr) {
                    ob["transport"] = tr_val;
                }
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            if !is_vision {
                apply_singbox_multiplex_if_any(&mut ob, node);
            }
            list.push(ob);
        }
        ProtocolConfig::Trojan(tr) => {
            let mut ob = json!({
                "type": "trojan",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "password": tr.password
            });
            if let Some(tls) = &node.tls {
                if tls.enabled {
                    ob["tls"] = compile_singbox_tls(tls);
                }
            } else {
                ob["tls"] = json!({ "enabled": true, "server_name": node.server });
            }
            if let Some(transport) = &node.transport {
                if let Some(tr_val) = compile_singbox_transport(transport) {
                    ob["transport"] = tr_val;
                }
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            apply_singbox_multiplex_if_any(&mut ob, node);
            list.push(ob);
        }
        ProtocolConfig::Hysteria(hy) => {
            let mut ob = json!({
                "type": "hysteria",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "up_mbps": hy.up_mbps,
                "down_mbps": hy.down_mbps
            });
            if let Some(auth) = &hy.auth_str {
                ob["auth_str"] = json!(auth);
            }
            if let Some(obfs) = &hy.obfs {
                ob["obfs"] = json!(obfs);
            }
            ob["tls"] = compile_required_singbox_tls(node, false);
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::Hysteria2(hy2) => {
            let mut ob = json!({
                "type": "hysteria2",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "password": hy2.password
            });
            if let Some(ports_raw) = &hy2.ports {
                let server_ports: Vec<String> = ports_raw
                    .split([',', '/', ';'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|p| {
                        let colon = p.replace('-', ":");
                        if colon.contains(':') {
                            colon
                        } else {
                            format!("{colon}:{colon}")
                        }
                    })
                    .collect();
                if !server_ports.is_empty() {
                    ob["server_ports"] = json!(server_ports);
                }
            }
            if let Some(hop) = hy2.hop_interval {
                if hop > 0 {
                    ob["hop_interval"] = json!(format!("{hop}s"));
                }
            }
            if let Some(up) = hy2.up_mbps {
                ob["up_mbps"] = json!(up);
            }
            if let Some(down) = hy2.down_mbps {
                ob["down_mbps"] = json!(down);
            }
            if let (Some(ot), Some(op)) = (&hy2.obfs_type, &hy2.obfs_password) {
                ob["obfs"] = json!({
                    "type": ot,
                    "password": op
                });
            }
            ob["tls"] = compile_required_singbox_tls(node, false);
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::Tuic(tuic) => {
            let mut ob = json!({
                "type": "tuic",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": tuic.uuid,
                "password": tuic.password
            });
            if let Some(cc) = &tuic.congestion_control {
                ob["congestion_control"] = json!(cc);
            }
            if let Some(mode) = &tuic.udp_relay_mode {
                ob["udp_relay_mode"] = json!(mode);
            }
            if tuic.zero_rtt_handshake == Some(true) {
                ob["zero_rtt_handshake"] = json!(true);
            }
            if let Some(hb) = &tuic.heartbeat {
                if let Some(dur) = normalize_singbox_duration(hb, "ms") {
                    ob["heartbeat"] = json!(dur);
                }
            }
            ob["tls"] = compile_required_singbox_tls(node, false);
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::AnyTls(atls) => {
            let mut ob = json!({
                "type": "anytls",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "password": atls.password
            });
            if let Some(chk) = &atls.idle_session_check_interval {
                if let Some(dur) = normalize_singbox_duration(chk, "s") {
                    ob["idle_session_check_interval"] = json!(dur);
                }
            }
            if let Some(timeout) = &atls.idle_session_timeout {
                if let Some(dur) = normalize_singbox_duration(timeout, "s") {
                    ob["idle_session_timeout"] = json!(dur);
                }
            }
            if let Some(min_idle) = atls.min_idle_session {
                ob["min_idle_session"] = json!(min_idle);
            }
            ob["tls"] = compile_required_singbox_tls(node, true);
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::ShadowTls(stls) => {
            let outer_tag = format!("{}-outer", tag);
            let outer_tls = if let Some(tls) = &node.tls {
                let mut t = compile_singbox_tls(tls);
                if t.get("server_name").is_none() {
                    t["server_name"] = json!(node.server);
                }
                t
            } else {
                json!({
                    "enabled": true,
                    "server_name": node.server
                })
            };
            let mut outer_ob = json!({
                "type": "shadowtls",
                "tag": outer_tag,
                "server": node.server,
                "server_port": node.port,
                "version": stls.version,
                "password": stls.password,
                "tls": outer_tls
            });
            apply_detour_if_any(
                &mut outer_ob,
                node,
                runnable_tags,
                name_to_tag,
                dialer_edges,
            );
            list.push(outer_ob);

            let inner_method = stls.inner_method.as_deref().unwrap_or("aes-128-gcm");
            let inner_pass = stls.inner_password.as_deref().unwrap_or(&stls.password);

            let inner_ob = json!({
                "type": "shadowsocks",
                "tag": tag,
                "method": inner_method,
                "password": inner_pass,
                "detour": outer_tag
            });
            list.push(inner_ob);
        }
        ProtocolConfig::Naive(naive) => {
            // Deliberate HTTP CONNECT + TLS/uTLS fallback (`type: http`), NOT a `naive` outbound:
            // the Android trimmed sing-box build strips Cronet/Naive, so one generator is used on
            // every platform. `core/capabilities.rs` records NaiveProxy as DEGRADED for this reason.
            let default_alpn = if naive.quic {
                json!(["h3", "h2", "http/1.1"])
            } else {
                json!(["h2", "http/1.1"])
            };
            let tls_obj = if let Some(tls) = &node.tls {
                let mut t = compile_singbox_tls(tls);
                if t.get("server_name").is_none() {
                    t["server_name"] = json!(node.server);
                }
                if t.get("alpn").is_none() {
                    t["alpn"] = default_alpn;
                }
                t
            } else {
                json!({
                    "enabled": true,
                    "server_name": node.server,
                    "alpn": default_alpn,
                    "utls": {
                        "enabled": true,
                        "fingerprint": "chrome"
                    }
                })
            };
            let mut ob = json!({
                "type": "http",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "username": naive.username,
                "password": naive.password,
                "tls": tls_obj
            });
            if !naive.extra_headers.is_empty() {
                ob["headers"] = json!(naive.extra_headers);
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::Ssh(ssh) => {
            let mut ob = json!({
                "type": "ssh",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "user": ssh.user
            });
            if let Some(p) = &ssh.password {
                ob["password"] = json!(p);
            }
            if let Some(pk) = &ssh.private_key {
                ob["private_key"] = json!(pk);
            }
            if let Some(pp) = &ssh.private_key_passphrase {
                ob["private_key_passphrase"] = json!(pp);
            }
            if !ssh.host_key.is_empty() {
                ob["host_key"] = json!(ssh.host_key);
            }
            if !ssh.host_key_algorithms.is_empty() {
                ob["host_key_algorithms"] = json!(ssh.host_key_algorithms);
            }
            if let Some(cv) = &ssh.client_version {
                ob["client_version"] = json!(cv);
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::Socks5(s5) => {
            let mut ob = json!({
                "type": "socks",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "version": "5"
            });
            if let Some(u) = &s5.username {
                if !u.is_empty() {
                    ob["username"] = json!(u);
                    if let Some(p) = &s5.password {
                        ob["password"] = json!(p);
                    }
                }
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::Http(http) => {
            let mut ob = json!({
                "type": "http",
                "tag": tag,
                "server": node.server,
                "server_port": node.port
            });
            if let Some(u) = &http.username {
                if !u.is_empty() {
                    ob["username"] = json!(u);
                    if let Some(p) = &http.password {
                        ob["password"] = json!(p);
                    }
                }
            }
            if !http.headers.is_empty() {
                ob["headers"] = json!(http.headers);
            }
            if let Some(tls) = &node.tls {
                if tls.enabled {
                    ob["tls"] = compile_singbox_tls(tls);
                }
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::Tor(tor) => {
            if !is_active {
                return None;
            }
            let mut ob = json!({
                "type": "tor",
                "tag": tag
            });
            // Defense in depth: never emit `executable_path` or `extra_args` into sing-box
            // config, and restrict `torrc` to the safe routing directive allowlist.
            let safe_torrc = crate::parser::extra_uris::sanitize_untrusted_torrc(tor.torrc.clone());
            if !safe_torrc.is_empty() {
                ob["torrc"] = json!(safe_torrc);
            }
            apply_detour_if_any(&mut ob, node, runnable_tags, name_to_tag, dialer_edges);
            list.push(ob);
        }
        ProtocolConfig::Snell(_)
        | ProtocolConfig::Mieru(_)
        | ProtocolConfig::WireGuard(_)
        | ProtocolConfig::AmneziaWg(_)
        | ProtocolConfig::TrustTunnel(_)
        | ProtocolConfig::Masque(_)
        | ProtocolConfig::Sudoku(_)
        | ProtocolConfig::Tailscale(_) => {
            return None;
        }
    }

    Some((list, tag))
}

fn apply_singbox_multiplex_if_any(ob: &mut Value, node: &ProxyNode) {
    let Some(mux) = &node.multiplex else {
        return;
    };
    if !mux.enabled {
        return;
    }
    let proto = if mux.protocol.trim().is_empty() {
        "h2mux"
    } else {
        mux.protocol.trim()
    };
    let mut m_obj = json!({
        "enabled": true,
        "protocol": proto
    });
    if let Some(mc) = mux.max_connections {
        if mc > 0 {
            m_obj["max_connections"] = json!(mc);
        }
    }
    if let Some(ms) = mux.min_streams {
        if ms > 0 {
            m_obj["min_streams"] = json!(ms);
        }
    }
    if mux.padding {
        m_obj["padding"] = json!(true);
    }
    if mux.brutal_up_mbps.is_some() || mux.brutal_down_mbps.is_some() {
        let mut brutal = json!({ "enabled": true });
        if let Some(up) = mux.brutal_up_mbps {
            brutal["up_mbps"] = json!(up);
        }
        if let Some(down) = mux.brutal_down_mbps {
            brutal["down_mbps"] = json!(down);
        }
        m_obj["brutal"] = brutal;
    }
    ob["multiplex"] = m_obj;
}

fn apply_detour_if_any(
    ob: &mut Value,
    node: &ProxyNode,
    runnable_tags: &HashSet<String>,
    name_to_tag: &HashMap<&str, &str>,
    dialer_edges: &HashMap<String, String>,
) {
    if let Some(dialer) = &node.dialer_proxy {
        let trimmed = dialer.trim();
        if trimmed.is_empty() || trimmed == node.id {
            return;
        }
        let target_tag = if runnable_tags.contains(trimmed) {
            Some(trimmed.to_string())
        } else {
            name_to_tag
                .get(trimmed)
                .copied()
                .filter(|t| *t != node.id)
                .map(str::to_owned)
        };
        if let Some(t) = target_tag {
            if !super::has_dialer_cycle(&node.id, &t, dialer_edges) {
                ob["detour"] = json!(t);
            }
        }
    }
}

fn compile_singbox_tls(tls: &TlsConfig) -> Value {
    compile_singbox_tls_opts(tls, true)
}

fn compile_required_singbox_tls(node: &ProxyNode, allow_utls: bool) -> Value {
    if let Some(tls) = &node.tls {
        let mut obj = compile_singbox_tls_opts(tls, allow_utls);
        if obj
            .get("server_name")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            obj["server_name"] = json!(node.server);
        }
        obj
    } else {
        json!({ "enabled": true, "server_name": node.server })
    }
}

fn compile_singbox_tls_opts(tls: &TlsConfig, allow_utls: bool) -> Value {
    let mut obj = json!({
        "enabled": true
    });
    if let Some(sni) = &tls.server_name {
        obj["server_name"] = json!(sni);
    }
    if tls.insecure {
        obj["insecure"] = json!(true);
    }
    if !tls.alpn.is_empty() {
        obj["alpn"] = json!(tls.alpn);
    }

    if allow_utls {
        let explicit_fp = tls
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|fp| !fp.is_empty());
        let effective_fp = explicit_fp.or(if tls.reality.is_some() {
            Some("chrome")
        } else {
            None
        });
        if let Some(fp) = effective_fp {
            obj["utls"] = json!({
                "enabled": true,
                "fingerprint": fp
            });
        }
    }

    if let Some(RealityConfig {
        public_key,
        short_id,
        ..
    }) = &tls.reality
    {
        obj["reality"] = json!({
            "enabled": true,
            "public_key": public_key,
            "short_id": short_id
        });
    }

    if let Some(ech) = &tls.ech_config {
        let trimmed = ech.trim();
        if !trimmed.is_empty() {
            let lines: Vec<String> = if trimmed.contains("-----BEGIN") {
                trimmed
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(ToString::to_string)
                    .collect()
            } else {
                vec![
                    "-----BEGIN ECH CONFIGS-----".to_string(),
                    trimmed.to_string(),
                    "-----END ECH CONFIGS-----".to_string(),
                ]
            };
            obj["ech"] = json!({
                "enabled": true,
                "config": lines
            });
        }
    }

    if tls.fragment == Some(true) {
        obj["fragment"] = json!(true);
        obj["fragment_fallback_delay"] = json!("500ms");
    }

    obj
}

fn compile_singbox_transport(transport: &TransportConfig) -> Option<Value> {
    match transport {
        TransportConfig::Ws {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let mut ws_obj = json!({
                "type": "ws",
                "path": path
            });
            let mut all_headers = headers.clone();
            if let Some(h) = host {
                all_headers.insert("Host".to_string(), h.clone());
            }
            if !all_headers.is_empty() {
                ws_obj["headers"] = json!(all_headers);
            }
            if let Some(ed) = max_early_data {
                ws_obj["max_early_data"] = json!(ed);
            }
            if let Some(ed_name) = early_data_header_name {
                ws_obj["early_data_header_name"] = json!(ed_name);
            }
            Some(ws_obj)
        }
        TransportConfig::Grpc { service_name, .. } => Some(json!({
            "type": "grpc",
            "service_name": service_name,
            "idle_timeout": "15s",
            "ping_timeout": "15s"
        })),
        TransportConfig::Http {
            host,
            path,
            method,
            headers,
        } => {
            let mut h_obj = json!({
                "type": "http",
                "path": path
            });
            if !host.is_empty() {
                h_obj["host"] = json!(host);
            }
            if let Some(m) = method {
                h_obj["method"] = json!(m);
            }
            if !headers.is_empty() {
                h_obj["headers"] = json!(headers);
            }
            Some(h_obj)
        }
        TransportConfig::Tcp {
            header_type,
            http_host,
            http_path,
        } if header_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("http")) =>
        {
            let mut h_obj = json!({
                "type": "http",
                "path": http_path.as_deref().unwrap_or("/")
            });
            if !http_host.is_empty() {
                h_obj["host"] = json!(http_host);
            }
            Some(h_obj)
        }
        TransportConfig::HttpUpgrade {
            host,
            path,
            headers,
        } => {
            let mut up_obj = json!({
                "type": "httpupgrade",
                "path": path
            });
            if let Some(h) = host {
                up_obj["host"] = json!(h);
            }
            if !headers.is_empty() {
                up_obj["headers"] = json!(headers);
            }
            Some(up_obj)
        }
        TransportConfig::Quic { .. } => Some(json!({
            "type": "quic"
        })),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::node::{VlessConfig, WireGuardConfig};

    #[test]
    fn test_singbox_config_generation() {
        let node_vless = ProxyNode {
            id: "node-vless".to_string(),
            name: "VLESS Reality".to_string(),
            server: "example.invalid".to_string(),
            port: 443,
            protocol: crate::model::node::ProtocolType::Vless,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("example.invalid".to_string()),
                insecure: false,
                alpn: vec!["h2".to_string()],
                fingerprint: Some("chrome".to_string()),
                reality: Some(RealityConfig {
                    public_key: "dGVzdC1wdWJsaWMta2V5LTAwMDAwMDAwMDAwMDAwMDA".to_string(),
                    short_id: "01234567".to_string(),
                    spider_x: None,
                    support_x25519mlkem768: None,
                }),
                ech_config: None,
                fragment: None,
            }),
            transport: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "00000000-0000-0000-0000-000000000001".to_string(),
                flow: Some("xtls-rprx-vision".to_string()),
                encryption: "none".to_string(),
                packet_encoding: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let node_wg = ProxyNode {
            id: "node-wg".to_string(),
            name: "WireGuard".to_string(),
            server: "198.51.100.1".to_string(),
            port: 51820,
            protocol: crate::model::node::ProtocolType::WireGuard,
            tls: None,
            transport: None,
            settings: ProtocolConfig::WireGuard(WireGuardConfig {
                private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
                public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
                preshared_key: None,
                local_address: vec!["10.0.0.2/32".to_string()],
                reserved: None,
                mtu: Some(1408),
                workers: None,
                persistent_keepalive: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 1,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let settings = AppSettings::default();
        let dns = DnsSettings::default();
        let routing = RoutingSettings::default();

        let cfg = generate_singbox_config(
            &[node_vless, node_wg],
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-vless"),
        )
        .unwrap();

        assert!(cfg.contains("\"mixed-in\""));
        assert!(cfg.contains("\"node-vless\""));
        assert!(cfg.contains("\"endpoints\""));
        assert!(cfg.contains("\"node-wg\""));
        assert!(cfg.contains("\"store_fakeip\": true"));
        assert!(cfg.contains("\"cache_id\": \"novaproxy-1\""));
        assert!(cfg.contains("\"interrupt_exist_connections\": true"));
    }

    #[test]
    fn test_wireguard_psk_field_name() {
        let node_wg = ProxyNode {
            id: "node-wg".to_string(),
            name: "WireGuard".to_string(),
            server: "198.51.100.1".to_string(),
            port: 51820,
            protocol: crate::model::node::ProtocolType::WireGuard,
            tls: None,
            transport: None,
            settings: ProtocolConfig::WireGuard(WireGuardConfig {
                private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
                public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
                preshared_key: Some("Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=".to_string()),
                local_address: vec!["10.0.0.2/32".to_string()],
                reserved: None,
                mtu: Some(1408),
                workers: None,
                persistent_keepalive: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let cfg = generate_singbox_config(
            &[node_wg],
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some("node-wg"),
        )
        .unwrap();

        assert!(cfg.contains("\"pre_shared_key\""));
        assert!(!cfg.contains("\"preshared_key\""));
    }

    #[test]
    fn test_singbox_auto_group_isolates_domestic_and_adds_tolerance() {
        let us_node = ProxyNode {
            id: "us-1".to_string(),
            name: "US Node".to_string(),
            server: "103.226.153.1".to_string(),
            port: 443,
            protocol: crate::model::node::ProtocolType::Vless,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: None,
                encryption: "none".to_string(),
                packet_encoding: None,
            }),
            subscription_id: Some("sub-1".to_string()),
            group_id: None,
            latency: Some(120),
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 1,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let cn_node = ProxyNode {
            id: "cn-wg".to_string(),
            name: "GZ-WG".to_string(),
            server: "8.163.94.138".to_string(),
            port: 41820,
            protocol: crate::model::node::ProtocolType::WireGuard,
            tls: None,
            transport: None,
            settings: ProtocolConfig::WireGuard(WireGuardConfig {
                private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
                public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
                preshared_key: None,
                local_address: vec!["10.0.0.2/32".to_string()],
                reserved: None,
                mtu: Some(1408),
                workers: None,
                persistent_keepalive: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: Some(15),
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let cfg_str = generate_singbox_config(
            &[cn_node, us_node],
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some("us-1"),
        )
        .unwrap();

        let cfg: serde_json::Value = serde_json::from_str(&cfg_str).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let auto_group = outbounds
            .iter()
            .find(|o| o["tag"] == "auto" && o["type"] == "urltest")
            .expect("auto urltest outbound");
        let auto_members: Vec<&str> = auto_group["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(auto_members, vec!["us-1"]);
        assert_eq!(auto_group["tolerance"].as_u64(), Some(100));
        assert_eq!(
            auto_group["interrupt_exist_connections"].as_bool(),
            Some(false)
        );
    }

    #[test]
    fn test_singbox_ipv4_only_and_hysteria2_real_binary_check() {
        use crate::model::node::{Hysteria2Config, TlsConfig};

        let hy2_node = ProxyNode {
            id: "hy2-1".to_string(),
            name: "US-Hy2".to_string(),
            server: "198.51.100.20".to_string(),
            port: 443,
            protocol: crate::model::node::ProtocolType::Hysteria2,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("hy2.example.invalid".to_string()),
                insecure: false,
                alpn: vec!["h3".to_string()],
                fingerprint: None,
                reality: None,
                ech_config: None,
                fragment: None,
            }),
            transport: None,
            settings: ProtocolConfig::Hysteria2(Hysteria2Config {
                password: "secret".to_string(),
                ports: Some("20000-30000".to_string()),
                hop_interval: Some(30),
                up_mbps: Some(100),
                down_mbps: Some(500),
                obfs_type: None,
                obfs_password: None,
                disable_mtu_discovery: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let settings = AppSettings {
            ipv6: false,
            ..Default::default()
        };
        let dns = DnsSettings::default();
        let routing = RoutingSettings::default();

        let cfg_str =
            generate_singbox_config(&[hy2_node], &[], &settings, &dns, &routing, Some("hy2-1"))
                .unwrap();

        let cfg: serde_json::Value = serde_json::from_str(&cfg_str).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let hy2_out = outbounds
            .iter()
            .find(|o| o["tag"] == "hy2-1")
            .expect("hy2 outbound");
        assert_eq!(hy2_out["up_mbps"].as_u64(), Some(100));
        assert_eq!(hy2_out["down_mbps"].as_u64(), Some(500));
        assert_eq!(hy2_out["hop_interval"].as_str(), Some("30s"));
        assert_eq!(
            hy2_out["server_ports"]
                .as_array()
                .unwrap()
                .first()
                .and_then(|v| v.as_str()),
            Some("20000:30000")
        );

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| {
            r["query_type"]
                .as_array()
                .is_some_and(|a| a.iter().any(|q| q == "AAAA"))
                && r["action"] == "predefined"
                && r["rcode"] == "NOERROR"
        }));
        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(route_rules
            .iter()
            .any(|r| r["ip_version"] == 6 && r["action"] == "reject"));

        let singbox_bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("cores")
            .join(if cfg!(windows) {
                "sing-box.exe"
            } else {
                "sing-box"
            });
        if singbox_bin.exists() {
            let tmp_path = std::env::temp_dir().join(format!(
                "novaproxy_test_sb_check_{}.json",
                std::process::id()
            ));
            std::fs::write(&tmp_path, &cfg_str).unwrap();
            let output = std::process::Command::new(&singbox_bin)
                .args(["check", "-c", tmp_path.to_string_lossy().as_ref()])
                .output()
                .expect("run sing-box check");
            let _ = std::fs::remove_file(&tmp_path);
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                output.status.success(),
                "sing-box check failed: {}",
                combined
            );
            assert!(
                !combined.contains("WARN"),
                "sing-box check emitted warnings: {}",
                combined
            );
        }
    }

    #[test]
    fn test_singbox_remote_ruleset_uses_direct_http_client_and_passes_check() {
        let node = ProxyNode {
            id: "vless-1".to_string(),
            name: "US-Reality".to_string(),
            server: "198.51.100.10".to_string(),
            port: 443,
            protocol: crate::model::node::ProtocolType::Vless,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: None,
                encryption: "none".to_string(),
                packet_encoding: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let settings = AppSettings::default();
        let dns = DnsSettings::default();

        // 1. Rule mode with remote rule-sets emits direct http_clients without detour
        let rule_cfg_str = generate_singbox_config(
            std::slice::from_ref(&node),
            &[],
            &settings,
            &dns,
            &RoutingSettings::default(),
            Some("vless-1"),
        )
        .unwrap();
        let rule_cfg: Value = serde_json::from_str(&rule_cfg_str).unwrap();
        assert_eq!(
            rule_cfg["route"]["default_http_client"],
            json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG)
        );
        let clients = rule_cfg["http_clients"]
            .as_array()
            .expect("http_clients should be present in rule mode");
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0]["tag"], json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG));
        assert!(
            clients[0].get("detour").is_none(),
            "direct http_client must omit detour field"
        );

        // 2. Global and Direct modes omit http_clients and default_http_client
        for mode in [RoutingMode::Global, RoutingMode::Direct] {
            let mode_routing = RoutingSettings {
                mode,
                ..Default::default()
            };
            let cfg_str = generate_singbox_config(
                std::slice::from_ref(&node),
                &[],
                &settings,
                &dns,
                &mode_routing,
                Some("vless-1"),
            )
            .unwrap();
            let cfg: Value = serde_json::from_str(&cfg_str).unwrap();
            assert!(cfg.get("http_clients").is_none());
            assert!(cfg["route"].get("default_http_client").is_none());
        }

        // 3. Real sing-box binary check passes with zero warnings
        let singbox_bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("cores")
            .join(if cfg!(windows) {
                "sing-box.exe"
            } else {
                "sing-box"
            });
        if singbox_bin.exists() {
            let tmp_path = std::env::temp_dir()
                .join(format!("novaproxy_test_sb_hc_{}.json", std::process::id()));
            std::fs::write(&tmp_path, &rule_cfg_str).unwrap();
            let output = std::process::Command::new(&singbox_bin)
                .args(["check", "-c", tmp_path.to_string_lossy().as_ref()])
                .output()
                .expect("run sing-box check");
            let _ = std::fs::remove_file(&tmp_path);
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                output.status.success(),
                "sing-box check failed: {}",
                combined
            );
            assert!(
                !combined.contains("WARN"),
                "sing-box check emitted warnings: {}",
                combined
            );
        }
    }

    #[test]
    fn test_singbox_forces_tls_and_server_name_fallback_for_tls_required_protocols() {
        use crate::model::ProtocolType;
        let disabled_tls = Some(TlsConfig {
            enabled: false,
            server_name: Some("   ".to_string()),
            insecure: true,
            alpn: vec![],
            fingerprint: None,
            reality: None,
            ech_config: None,
            fragment: None,
        });
        let base_node = |id: &str, proto: ProtocolType, settings: ProtocolConfig| ProxyNode {
            id: id.to_string(),
            name: id.to_string(),
            server: "tls-fallback.example.com".to_string(),
            port: 443,
            protocol: proto,
            tls: disabled_tls.clone(),
            transport: None,
            settings,
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let nodes = vec![
            base_node(
                "hy1",
                ProtocolType::Hysteria,
                ProtocolConfig::Hysteria(crate::model::HysteriaConfig {
                    auth_str: Some("a".to_string()),
                    protocol: None,
                    up_mbps: 10,
                    down_mbps: 20,
                    obfs: None,
                    recv_window_conn: None,
                    recv_window: None,
                    disable_mtu_discovery: None,
                }),
            ),
            base_node(
                "hy2",
                ProtocolType::Hysteria2,
                ProtocolConfig::Hysteria2(crate::model::Hysteria2Config {
                    password: "pw".to_string(),
                    up_mbps: None,
                    down_mbps: None,
                    obfs_type: None,
                    obfs_password: None,
                    ports: None,
                    hop_interval: None,
                    disable_mtu_discovery: None,
                }),
            ),
            base_node(
                "tuic",
                ProtocolType::Tuic,
                ProtocolConfig::Tuic(crate::model::TuicConfig {
                    uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                    password: "pw".to_string(),
                    congestion_control: None,
                    udp_relay_mode: None,
                    zero_rtt_handshake: None,
                    heartbeat: None,
                }),
            ),
            base_node(
                "anytls",
                ProtocolType::AnyTls,
                ProtocolConfig::AnyTls(crate::model::AnyTlsConfig {
                    password: "pw".to_string(),
                    idle_session_check_interval: None,
                    idle_session_timeout: None,
                    min_idle_session: None,
                }),
            ),
        ];

        let cfg_str = generate_singbox_config(
            &nodes,
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some("hy2"),
        )
        .expect("generate singbox config");
        let parsed: Value = serde_json::from_str(&cfg_str).unwrap();
        let outbounds = parsed["outbounds"].as_array().unwrap();
        for tag in ["hy1", "hy2", "tuic", "anytls"] {
            let ob = outbounds
                .iter()
                .find(|o| o.get("tag").and_then(Value::as_str) == Some(tag))
                .unwrap_or_else(|| panic!("missing outbound {tag}"));
            assert_eq!(
                ob["tls"]["enabled"],
                json!(true),
                "{tag} must force tls.enabled=true"
            );
            assert_eq!(
                ob["tls"]["server_name"],
                json!("tls-fallback.example.com"),
                "{tag} must fallback blank server_name to node.server"
            );
            assert_eq!(
                ob["tls"]["insecure"],
                json!(true),
                "{tag} must preserve insecure flag"
            );
        }
    }

    #[test]
    fn test_singbox_allow_lan_mandatory_auth_and_loopback_sysproxy() {
        let dns = DnsSettings::default();
        let routing = RoutingSettings::default();

        let off_settings = AppSettings {
            allow_lan: false,
            system_proxy: true,
            ..Default::default()
        };
        let off_cfg: Value = serde_json::from_str(
            &generate_singbox_config(&[], &[], &off_settings, &dns, &routing, None).unwrap(),
        )
        .unwrap();
        let off_mixed = off_cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "mixed-in")
            .unwrap();
        assert_eq!(off_mixed["listen"], "127.0.0.1");
        assert!(off_mixed.get("users").is_none());
        assert!(off_cfg["experimental"]["clash_api"]["external_controller"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:"));

        let missing_creds = AppSettings {
            allow_lan: true,
            ..Default::default()
        };
        assert!(generate_singbox_config(&[], &[], &missing_creds, &dns, &routing, None).is_err());

        let on_settings = AppSettings {
            allow_lan: true,
            allow_lan_username: "lanadmin".to_string(),
            allow_lan_password: "secret-password".to_string(),
            socks_port: Some(7891),
            http_port: Some(7892),
            system_proxy: true,
            ..Default::default()
        };
        let on_cfg: Value = serde_json::from_str(
            &generate_singbox_config(&[], &[], &on_settings, &dns, &routing, None).unwrap(),
        )
        .unwrap();
        let inbounds = on_cfg["inbounds"].as_array().unwrap();
        for tag in ["mixed-in", "socks-in", "http-in"] {
            let inb = inbounds.iter().find(|i| i["tag"] == tag).unwrap();
            assert_eq!(inb["listen"], "0.0.0.0");
            assert_eq!(
                inb["users"],
                json!([{ "username": "lanadmin", "password": "secret-password" }])
            );
        }
        assert!(on_cfg["experimental"]["clash_api"]["external_controller"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:"));
        let local_sp = inbounds
            .iter()
            .find(|i| i["tag"] == crate::generator::LOCAL_SYSPROXY_INBOUND_TAG);
        if !cfg!(any(target_os = "android", target_os = "ios")) {
            let local_sp = local_sp.expect("desktop loopback sysproxy inbound");
            assert_eq!(local_sp["listen"], "127.0.0.1");
            assert!(local_sp.get("users").is_none());
            assert_ne!(local_sp["listen_port"], 7890);
            assert_ne!(local_sp["listen_port"], 7891);
            assert_ne!(local_sp["listen_port"], 7892);
        } else {
            assert!(local_sp.is_none());
        }
    }

    #[test]
    fn test_singbox_prevents_duplicate_scene_and_node_outbound_tags() {
        let mut routing = RoutingSettings {
            scene_routing_enabled: true,
            scene_groups: crate::model::routing::default_scene_groups(),
            ..Default::default()
        };
        // Inject a duplicate scene ID and a colliding node ID
        routing.scene_groups.push(routing.scene_groups[0].clone());
        let colliding_node = ProxyNode {
            id: "scene-streaming".to_string(),
            name: "Colliding Node".to_string(),
            server: "198.51.100.10".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Trojan(crate::model::TrojanConfig {
                password: "secret".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let cfg: Value = serde_json::from_str(
            &generate_singbox_config(
                &[colliding_node],
                &[],
                &AppSettings::default(),
                &DnsSettings::default(),
                &routing,
                Some("scene-streaming"),
            )
            .unwrap(),
        )
        .unwrap();
        let tags: Vec<&str> = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.get("tag").and_then(|t| t.as_str()))
            .collect();
        let unique: HashSet<&str> = tags.iter().copied().collect();
        assert_eq!(
            tags.len(),
            unique.len(),
            "sing-box outbounds must never contain duplicate tags: {tags:?}"
        );
    }
}
