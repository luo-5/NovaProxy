//! Xray-core 26.10 configuration generator

use crate::generator::dns::{
    generate_xray_dns_for_routing, resolve_effective_ipv4_only_dns, resolve_target_node,
};
use crate::generator::routing::generate_xray_routing_with_targets;
use crate::model::node::{
    ProtocolConfig, ProxyNode, RealityConfig, TransportConfig, TransportKind,
};
use crate::model::routing::{DnsSettings, RoutingSettings};
use crate::model::settings::AppSettings;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum XrayGeneratorError {
    #[error("Node {0} has an invalid configuration for Xray: {1}")]
    InvalidNodeConfig(String, String),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn generate_xray_config(
    nodes: &[ProxyNode],
    settings: &AppSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
) -> Result<String, XrayGeneratorError> {
    generate_xray_config_with_dns(
        nodes,
        settings,
        &DnsSettings::default(),
        routing,
        active_node_id,
    )
}

pub fn generate_xray_config_with_dns(
    nodes: &[ProxyNode],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
) -> Result<String, XrayGeneratorError> {
    let mut root = Map::new();

    // 1. Log section
    let log_level_str = match settings.effective_log_level() {
        crate::model::settings::LogLevel::Trace | crate::model::settings::LogLevel::Debug => {
            "debug"
        }
        crate::model::settings::LogLevel::Info => "info",
        crate::model::settings::LogLevel::Warn => "warning",
        crate::model::settings::LogLevel::Error => "error",
    };
    root.insert(
        "log".to_string(),
        json!({
            "loglevel": log_level_str
        }),
    );

    // 1.5 DNS section (prevents DNS pollution on standalone Xray)
    let active_node = resolve_target_node(nodes, active_node_id);
    let (effective_dns, _ipv4_only) = resolve_effective_ipv4_only_dns(settings, dns, active_node);
    if effective_dns.enabled {
        root.insert(
            "dns".to_string(),
            generate_xray_dns_for_routing(&effective_dns, routing),
        );
    }

    // 2. Inbounds section
    crate::model::settings::validate_allow_lan_settings(settings)
        .map_err(|msg| XrayGeneratorError::InvalidNodeConfig("inbounds".to_string(), msg))?;
    let listen_host = if settings.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let lan_accounts = if settings.allow_lan {
        Some(json!([{
            "user": settings.allow_lan_username.trim(),
            "pass": settings.allow_lan_password
        }]))
    } else {
        None
    };

    // Standalone desktop Xray with System Proxy enabled needs an HTTP inbound on `mixed_port`
    // (browsers/WinINet speak HTTP CONNECT); multi-core upstream relay & Android keep `socks`.
    let primary_is_http =
        !cfg!(target_os = "android") && settings.system_proxy && settings.http_port.is_none();
    let mut inbounds = if primary_is_http {
        let mut http_settings = json!({
            "allowTransparent": false
        });
        if let Some(ref accounts) = lan_accounts {
            http_settings["accounts"] = accounts.clone();
        }
        vec![json!({
            "tag": "mixed-in",
            "port": settings.mixed_port,
            "listen": listen_host,
            "protocol": "http",
            "settings": http_settings,
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
            }
        })]
    } else {
        let socks_settings = if let Some(ref accounts) = lan_accounts {
            json!({
                "auth": "password",
                "accounts": accounts,
                "udp": true
            })
        } else {
            json!({
                "auth": "noauth",
                "udp": true
            })
        };
        vec![json!({
            "tag": "mixed-in",
            "port": settings.mixed_port,
            "listen": listen_host,
            "protocol": "socks",
            "settings": socks_settings,
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
            }
        })]
    };

    if let Some(sp) = settings.socks_port {
        if sp > 0 && sp != settings.mixed_port {
            let socks_settings = if let Some(ref accounts) = lan_accounts {
                json!({
                    "auth": "password",
                    "accounts": accounts,
                    "udp": true
                })
            } else {
                json!({
                    "auth": "noauth",
                    "udp": true
                })
            };
            inbounds.push(json!({
                "tag": "socks-in",
                "port": sp,
                "listen": listen_host,
                "protocol": "socks",
                "settings": socks_settings,
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                }
            }));
        }
    }

    if let Some(hp) = settings.http_port {
        if hp > 0 && hp != settings.mixed_port {
            let mut http_settings = json!({
                "allowTransparent": false
            });
            if let Some(ref accounts) = lan_accounts {
                http_settings["accounts"] = accounts.clone();
            }
            inbounds.push(json!({
                "tag": "http-in",
                "port": hp,
                "listen": listen_host,
                "protocol": "http",
                "settings": http_settings,
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                }
            }));
        }
    }

    if let Some(local_port) = crate::generator::resolve_local_sysproxy_port(settings) {
        inbounds.push(json!({
            "tag": crate::generator::LOCAL_SYSPROXY_INBOUND_TAG,
            "port": local_port,
            "listen": "127.0.0.1",
            "protocol": "http",
            "settings": {
                "allowTransparent": false
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
            }
        }));
    }
    root.insert("inbounds".to_string(), Value::Array(inbounds));

    // 3. Outbounds section
    let mut outbounds = Vec::with_capacity(nodes.len() + 2);
    let valid_tags: HashSet<String> = nodes
        .iter()
        .filter(|n| is_xray_supported(n))
        .map(|n| n.id.clone())
        .chain(std::iter::once("direct".to_string()))
        .collect();
    // NP-P0-04: Fail closed if the active node's dialer_proxy chain is broken, cyclic, or unsupported.
    if routing.mode != crate::model::settings::RoutingMode::Direct {
        if let Err((node_name, reason)) = crate::generator::validate_active_dialer_chain(
            "xray",
            nodes,
            active_node_id,
            &valid_tags,
            true,
        ) {
            return Err(XrayGeneratorError::InvalidNodeConfig(node_name, reason));
        }
    }

    let name_to_tag = super::dialer_names(nodes, &valid_tags);
    let dialer_edges: HashMap<String, String> = nodes
        .iter()
        .filter(|n| valid_tags.contains(&n.id))
        .filter_map(|n| {
            let d = n.dialer_proxy.as_deref()?.trim();
            if d.is_empty() || d == n.id {
                return None;
            }
            let target = if valid_tags.contains(d) {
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

    // Determine target active node tag
    let primary_node = active_node_id
        .and_then(|id| nodes.iter().find(|n| n.id == id))
        .or_else(|| nodes.first());

    let mut primary_tag = primary_node.map(|n| n.id.as_str()).unwrap_or("direct");

    if let Some(target_node) = primary_node {
        if let Some(ob) = compile_xray_outbound(
            target_node,
            &target_node.id,
            &valid_tags,
            &name_to_tag,
            &dialer_edges,
        ) {
            outbounds.push(ob);
        } else if routing.mode != crate::model::settings::RoutingMode::Direct {
            return Err(XrayGeneratorError::InvalidNodeConfig(
                target_node.name.clone(),
                format!(
                    "protocol '{}' is not supported natively by Xray",
                    target_node.protocol
                ),
            ));
        } else {
            primary_tag = "direct";
        }
    }

    // Add remaining nodes as alternate outbounds
    for node in nodes {
        if primary_node.map(|p| p.id.as_str()) != Some(&node.id) {
            if let Some(ob) =
                compile_xray_outbound(node, &node.id, &valid_tags, &name_to_tag, &dialer_edges)
            {
                outbounds.push(ob);
            }
        }
    }

    // Direct and Block outbounds
    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom",
        "settings": {}
    }));
    outbounds.push(json!({
        "tag": "block",
        "protocol": "blackhole",
        "settings": {}
    }));

    root.insert("outbounds".to_string(), Value::Array(outbounds));

    // 4. Routing section
    root.insert(
        "routing".to_string(),
        generate_xray_routing_with_targets(routing, primary_tag, Some(&valid_tags)),
    );

    let formatted = serde_json::to_string_pretty(&root)?;
    Ok(formatted)
}

fn is_xray_supported(node: &ProxyNode) -> bool {
    if matches!(
        node.transport_kind(),
        crate::model::node::TransportKind::Http | crate::model::node::TransportKind::Quic
    ) {
        return false;
    }
    match &node.settings {
        ProtocolConfig::Shadowsocks(ss) => ss
            .plugin
            .as_deref()
            .map(|p| p.trim().is_empty())
            .unwrap_or(true),
        ProtocolConfig::Vless(_)
        | ProtocolConfig::Vmess(_)
        | ProtocolConfig::Trojan(_)
        | ProtocolConfig::Hysteria2(_)
        | ProtocolConfig::WireGuard(_)
        | ProtocolConfig::Socks5(_)
        | ProtocolConfig::Http(_) => true,
        _ => false,
    }
}

fn resolve_xray_dialer_proxy(
    node: &ProxyNode,
    valid_tags: &HashSet<String>,
    name_to_tag: &HashMap<&str, &str>,
    dialer_edges: &HashMap<String, String>,
) -> Option<String> {
    let dialer = node.dialer_proxy.as_deref()?.trim();
    if dialer.is_empty() || dialer == node.id {
        return None;
    }
    let candidate = if valid_tags.contains(dialer) {
        Some(dialer.to_string())
    } else {
        name_to_tag
            .get(dialer)
            .copied()
            .filter(|t| *t != node.id)
            .map(str::to_owned)
    }?;
    (!super::has_dialer_cycle(&node.id, &candidate, dialer_edges)).then_some(candidate)
}

fn compile_xray_outbound(
    node: &ProxyNode,
    tag: &str,
    valid_tags: &HashSet<String>,
    name_to_tag: &HashMap<&str, &str>,
    dialer_edges: &HashMap<String, String>,
) -> Option<Value> {
    if !is_xray_supported(node) {
        return None;
    }
    let dialer = resolve_xray_dialer_proxy(node, valid_tags, name_to_tag, dialer_edges);

    match &node.settings {
        ProtocolConfig::Vless(vl) => {
            let mut user_obj = json!({
                "id": vl.uuid,
                "encryption": vl.encryption
            });
            // XTLS Vision flow is only valid on raw TCP + TLS/REALITY (never WS/gRPC/XHTTP/mKCP)
            let is_raw_tcp = node.transport_kind() == TransportKind::Tcp
                && !matches!(
                    &node.transport,
                    Some(TransportConfig::Tcp { header_type: Some(ht), .. })
                        if ht.eq_ignore_ascii_case("http")
                );
            let has_tls_or_reality = node.tls.as_ref().is_some_and(|t| t.enabled);
            if let Some(flow) = &vl.flow {
                let f = flow.trim();
                if !f.is_empty() {
                    let is_vision = f.to_ascii_lowercase().contains("vision");
                    if !is_vision || (is_raw_tcp && has_tls_or_reality) {
                        user_obj["flow"] = json!(f);
                    }
                }
            }

            let mut ob = json!({
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": node.server,
                            "port": node.port,
                            "users": [ user_obj ]
                        }
                    ]
                }
            });

            ob["streamSettings"] = compile_xray_stream_settings(node, dialer.as_deref());
            Some(ob)
        }
        ProtocolConfig::Vmess(vm) => {
            let user_obj = json!({
                "id": vm.uuid,
                "alterId": vm.alter_id,
                "security": vm.security
            });

            let mut ob = json!({
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": node.server,
                            "port": node.port,
                            "users": [ user_obj ]
                        }
                    ]
                }
            });

            ob["streamSettings"] = compile_xray_stream_settings(node, dialer.as_deref());
            Some(ob)
        }
        ProtocolConfig::Trojan(tr) => {
            let mut ob = json!({
                "tag": tag,
                "protocol": "trojan",
                "settings": {
                    "servers": [
                        {
                            "address": node.server,
                            "port": node.port,
                            "password": tr.password
                        }
                    ]
                }
            });

            ob["streamSettings"] = compile_xray_stream_settings(node, dialer.as_deref());
            Some(ob)
        }
        ProtocolConfig::Shadowsocks(ss) => {
            let mut ob = json!({
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [
                        {
                            "address": node.server,
                            "port": node.port,
                            "method": ss.method,
                            "password": ss.password,
                            "uot": ss.uot.unwrap_or(false)
                        }
                    ]
                }
            });
            if let Some(dp) = dialer {
                ob["streamSettings"] = json!({
                    "sockopt": { "dialerProxy": dp }
                });
            }
            Some(ob)
        }
        ProtocolConfig::Hysteria2(hy2) => {
            let mut tls_settings = json!({
                "serverName": node
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.as_deref())
                    .unwrap_or(&node.server),
                "allowInsecure": node.tls.as_ref().is_some_and(|t| t.insecure)
            });
            if let Some(tls) = &node.tls {
                if !tls.alpn.is_empty() {
                    tls_settings["alpn"] = json!(tls.alpn);
                } else {
                    tls_settings["alpn"] = json!(["h3"]);
                }
                if let Some(fp) = tls
                    .fingerprint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    tls_settings["fingerprint"] = json!(fp);
                }
                if let Some(ech) = &tls.ech_config {
                    if !ech.trim().is_empty() {
                        tls_settings["echConfigList"] = json!(ech.trim());
                    }
                }
            } else {
                tls_settings["alpn"] = json!(["h3"]);
            }

            let hy_settings = json!({
                "version": 2,
                "auth": hy2.password
            });

            let mut stream = json!({
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": tls_settings,
                "hysteriaSettings": hy_settings
            });
            // Emit Xray 26.x `finalmask` for Hysteria2 Salamander obfuscation, udphop port hopping,
            // and brutal bandwidth limits.
            let mut finalmask_obj = Map::new();
            let mut udp_masks: Vec<Value> = Vec::new();
            if let (Some(ot), Some(op)) = (&hy2.obfs_type, &hy2.obfs_password) {
                if ot.eq_ignore_ascii_case("salamander") && !op.is_empty() {
                    udp_masks.push(json!({
                        "type": "salamander",
                        "settings": { "password": op }
                    }));
                }
            }
            if let Some(ports_raw) = &hy2.ports {
                let normalized = ports_raw
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(|p| p.replace(':', "-"))
                    .collect::<Vec<_>>()
                    .join(",");
                if !normalized.is_empty() {
                    let mut hop_settings = json!({
                        "mode": "intervalremote",
                        "remotePorts": normalized,
                    });
                    if let Some(interval) = hy2.hop_interval {
                        if interval > 0 {
                            // Xray v26.11.9 UDPHop.Build() rejects non-zero interval < 5s
                            hop_settings["interval"] = json!(interval.max(5));
                        }
                    }
                    udp_masks.push(json!({
                        "type": "udphop",
                        "settings": hop_settings,
                    }));
                }
            }
            if !udp_masks.is_empty() {
                finalmask_obj.insert("udp".to_string(), Value::Array(udp_masks));
            }
            if hy2.up_mbps.is_some() || hy2.down_mbps.is_some() {
                let mut qp = Map::new();
                if let Some(up) = hy2.up_mbps {
                    if up > 0 {
                        qp.insert("brutalUp".to_string(), json!(format!("{up} mbps")));
                    }
                }
                if let Some(down) = hy2.down_mbps {
                    if down > 0 {
                        qp.insert("brutalDown".to_string(), json!(format!("{down} mbps")));
                    }
                }
                if !qp.is_empty() {
                    finalmask_obj.insert("quicParams".to_string(), Value::Object(qp));
                }
            }
            if !finalmask_obj.is_empty() {
                stream["finalmask"] = Value::Object(finalmask_obj);
            }
            if let Some(dp) = dialer {
                stream["sockopt"] = json!({ "dialerProxy": dp });
            }

            let ob = json!({
                "tag": tag,
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": node.server,
                    "port": node.port
                },
                "streamSettings": stream
            });
            Some(ob)
        }
        ProtocolConfig::WireGuard(wg) => {
            let endpoint_host = if node.server.contains(':') && !node.server.starts_with('[') {
                format!("[{}]", node.server)
            } else {
                node.server.clone()
            };
            let mut peer_obj = json!({
                "publicKey": wg.public_key,
                "endpoint": format!("{}:{}", endpoint_host, node.port)
            });
            if let Some(psk) = &wg.preshared_key {
                if !psk.trim().is_empty() {
                    peer_obj["preSharedKey"] = json!(psk);
                }
            }
            if let Some(ka) = wg.persistent_keepalive {
                if ka > 0 {
                    peer_obj["keepAlive"] = json!(ka);
                }
            }

            let mut wg_settings = json!({
                "secretKey": wg.private_key,
                "address": wg.local_address,
                "peers": [ peer_obj ],
                "mtu": wg.mtu.unwrap_or(1408)
            });
            if let Some(res) = wg.reserved {
                wg_settings["reserved"] = json!(res);
            }
            if let Some(workers) = wg.workers {
                if workers > 0 {
                    wg_settings["workers"] = json!(workers);
                }
            }

            let mut ob = json!({
                "tag": tag,
                "protocol": "wireguard",
                "settings": wg_settings
            });
            if let Some(dp) = dialer {
                ob["streamSettings"] = json!({
                    "sockopt": { "dialerProxy": dp }
                });
            }
            Some(ob)
        }
        ProtocolConfig::Socks5(s5) => {
            let mut server_obj = json!({
                "address": node.server,
                "port": node.port
            });
            if let Some(u) = &s5.username {
                if !u.is_empty() {
                    server_obj["users"] =
                        json!([{ "user": u, "pass": s5.password.as_deref().unwrap_or("") }]);
                }
            }

            let mut ob = json!({
                "tag": tag,
                "protocol": "socks",
                "settings": {
                    "servers": [ server_obj ]
                }
            });
            if let Some(dp) = dialer {
                ob["streamSettings"] = json!({
                    "sockopt": { "dialerProxy": dp }
                });
            }
            Some(ob)
        }
        ProtocolConfig::Http(http) => {
            let mut server_obj = json!({
                "address": node.server,
                "port": node.port
            });
            if let Some(u) = &http.username {
                if !u.is_empty() {
                    server_obj["users"] =
                        json!([{ "user": u, "pass": http.password.as_deref().unwrap_or("") }]);
                }
            }

            let mut settings_obj = json!({
                "servers": [ server_obj ]
            });
            let mut safe_headers = Map::new();
            for (k, v) in &http.headers {
                let kt = k.trim();
                if is_safe_http_header_key(kt) && !v.contains(['\r', '\n', '\0']) {
                    safe_headers.insert(kt.to_string(), json!(v));
                }
            }
            if !safe_headers.is_empty() {
                settings_obj["headers"] = Value::Object(safe_headers);
            }

            let mut ob = json!({
                "tag": tag,
                "protocol": "http",
                "settings": settings_obj
            });
            if node.tls.as_ref().is_some_and(|t| t.enabled) {
                ob["streamSettings"] = compile_xray_stream_settings(node, dialer.as_deref());
            } else if let Some(dp) = dialer {
                ob["streamSettings"] = json!({
                    "sockopt": { "dialerProxy": dp }
                });
            }
            Some(ob)
        }
        _ => None,
    }
}

fn compile_xray_stream_settings(node: &ProxyNode, dialer_proxy: Option<&str>) -> Value {
    let mut stream = Map::new();

    let network_str = match node.transport_kind() {
        crate::model::node::TransportKind::Tcp => "tcp",
        crate::model::node::TransportKind::Ws => "ws",
        crate::model::node::TransportKind::Grpc => "grpc",
        crate::model::node::TransportKind::Http => "http",
        crate::model::node::TransportKind::HttpUpgrade => "httpupgrade",
        crate::model::node::TransportKind::Xhttp => "xhttp",
        crate::model::node::TransportKind::Mkcp => "mkcp",
        crate::model::node::TransportKind::Quic => "quic",
    };
    stream.insert("network".to_string(), json!(network_str));

    // Security & TLS / REALITY
    if let Some(tls) = &node.tls {
        if tls.enabled {
            if let Some(RealityConfig {
                public_key,
                short_id,
                spider_x,
                ..
            }) = &tls.reality
            {
                stream.insert("security".to_string(), json!("reality"));
                let sni = tls.server_name.as_deref().unwrap_or(&node.server);
                stream.insert(
                    "realitySettings".to_string(),
                    json!({
                        "show": false,
                        "fingerprint": tls
                            .fingerprint
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("chrome"),
                        "serverName": sni,
                        "publicKey": public_key,
                        "shortId": short_id,
                        "spiderX": spider_x.as_deref().unwrap_or("")
                    }),
                );
            } else {
                stream.insert("security".to_string(), json!("tls"));
                let sni = tls.server_name.as_deref().unwrap_or(&node.server);
                let mut tls_settings = json!({
                    "serverName": sni,
                    "allowInsecure": tls.insecure
                });
                if !tls.alpn.is_empty() {
                    tls_settings["alpn"] = json!(tls.alpn);
                }
                if let Some(fp) = tls
                    .fingerprint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    tls_settings["fingerprint"] = json!(fp);
                }
                if let Some(ech) = &tls.ech_config {
                    if !ech.trim().is_empty() {
                        tls_settings["echConfigList"] = json!(ech.trim());
                    }
                }
                stream.insert("tlsSettings".to_string(), tls_settings);
            }
            if tls.fragment == Some(true) {
                stream.insert(
                    "finalmask".to_string(),
                    json!({
                        "tcp": [
                            {
                                "type": "fragment",
                                "settings": {
                                    "packets": "tlshello",
                                    "length": "100-200",
                                    "interval": "10-20"
                                }
                            }
                        ]
                    }),
                );
            }
        } else {
            stream.insert("security".to_string(), json!("none"));
        }
    } else {
        stream.insert("security".to_string(), json!("none"));
    }

    // Transport specific settings
    if let Some(transport) = &node.transport {
        match transport {
            TransportConfig::Ws {
                path,
                host,
                headers,
                ..
            } => {
                let mut ws_headers = headers.clone();
                if let Some(h) = host {
                    ws_headers.insert("Host".to_string(), h.clone());
                }
                stream.insert(
                    "wsSettings".to_string(),
                    json!({
                        "path": path,
                        "headers": ws_headers
                    }),
                );
            }
            TransportConfig::Grpc {
                service_name,
                multi_mode,
                authority,
            } => {
                let mut grpc_obj = json!({
                    "serviceName": service_name,
                    "multiMode": multi_mode
                });
                if let Some(auth) = authority {
                    grpc_obj["authority"] = json!(auth);
                }
                stream.insert("grpcSettings".to_string(), grpc_obj);
            }
            TransportConfig::Xhttp {
                path,
                host,
                mode,
                extra,
            } => {
                let mut xhttp_obj = json!({
                    "path": path
                });
                if let Some(h) = host {
                    xhttp_obj["host"] = json!(h);
                }
                if let Some(m) = mode {
                    xhttp_obj["mode"] = json!(m);
                }
                if let Some(ex) = extra {
                    let trimmed = ex.trim();
                    if !trimmed.is_empty() {
                        if let Ok(parsed_obj) = serde_json::from_str::<Value>(trimmed) {
                            if parsed_obj.is_object() {
                                xhttp_obj["extra"] = parsed_obj;
                            }
                        }
                    }
                }
                stream.insert("xhttpSettings".to_string(), xhttp_obj);
            }
            TransportConfig::Mkcp {
                seed,
                header_type,
                mtu,
                tti,
                uplink_capacity,
                downlink_capacity,
                congestion,
            } => {
                let mut mkcp_obj = json!({
                    "congestion": congestion
                });
                if let Some(s) = seed {
                    mkcp_obj["seed"] = json!(s);
                }
                if let Some(ht) = header_type {
                    mkcp_obj["header"] = json!({ "type": ht });
                }
                if let Some(m) = mtu {
                    mkcp_obj["mtu"] = json!(m);
                }
                if let Some(t) = tti {
                    mkcp_obj["tti"] = json!(t);
                }
                if let Some(up) = uplink_capacity {
                    mkcp_obj["uplinkCapacity"] = json!(up);
                }
                if let Some(down) = downlink_capacity {
                    mkcp_obj["downlinkCapacity"] = json!(down);
                }
                stream.insert("kcpSettings".to_string(), mkcp_obj);
            }
            TransportConfig::HttpUpgrade { host, path, .. } => {
                let mut up_obj = json!({
                    "path": path
                });
                if let Some(h) = host {
                    up_obj["host"] = json!(h);
                }
                stream.insert("httpupgradeSettings".to_string(), up_obj);
            }
            TransportConfig::Tcp {
                header_type,
                http_host,
                http_path,
            } if header_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("http")) =>
            {
                let mut req = Map::new();
                req.insert(
                    "path".to_string(),
                    json!([http_path.as_deref().unwrap_or("/")]),
                );
                if !http_host.is_empty() {
                    req.insert("headers".to_string(), json!({ "Host": http_host }));
                }
                stream.insert(
                    "tcpSettings".to_string(),
                    json!({
                        "header": {
                            "type": "http",
                            "request": Value::Object(req)
                        }
                    }),
                );
            }
            _ => {}
        }
    }

    if let Some(dp) = dialer_proxy {
        stream.insert("sockopt".to_string(), json!({ "dialerProxy": dp }));
    }

    Value::Object(stream)
}

fn is_safe_http_header_key(key: &str) -> bool {
    let t = key.trim();
    !t.is_empty()
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::node::{TlsConfig, VlessConfig};

    #[test]
    fn test_xray_config_generation() {
        let node_xhttp = ProxyNode {
            id: "node-xhttp".to_string(),
            name: "VLESS XHTTP Reality".to_string(),
            server: "example.invalid".to_string(),
            port: 443,
            protocol: crate::model::node::ProtocolType::Vless,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("example.invalid".to_string()),
                insecure: false,
                alpn: vec![],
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
            transport: Some(TransportConfig::Xhttp {
                host: Some("example.invalid".to_string()),
                path: "/xhttp".to_string(),
                mode: Some("auto".to_string()),
                extra: None,
            }),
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

        let settings = AppSettings::default();
        let routing = RoutingSettings::default();

        let cfg =
            generate_xray_config(&[node_xhttp], &settings, &routing, Some("node-xhttp")).unwrap();

        assert!(cfg.contains("\"protocol\": \"vless\""));
        assert!(cfg.contains("\"network\": \"xhttp\""));
        assert!(cfg.contains("\"security\": \"reality\""));
        assert!(cfg.contains("\"xhttpSettings\""));
    }

    #[test]
    fn test_xray_http_headers_sanitization_and_empty_fingerprint() {
        let mut headers = std::collections::BTreeMap::new();
        headers.insert("X-Safe".to_string(), "ok".to_string());
        headers.insert("Bad\r\nHeader".to_string(), "evil".to_string());
        headers.insert("X-Evil-Val".to_string(), "a\r\nb".to_string());
        let http_node = ProxyNode {
            id: "node-http".to_string(),
            name: "HttpHdr".to_string(),
            server: "example.invalid".to_string(),
            port: 8080,
            protocol: crate::model::ProtocolType::Http,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Http(crate::model::HttpConfig {
                username: Some("u".to_string()),
                password: Some("p".to_string()),
                headers,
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
        let reality_blank_fp = ProxyNode {
            id: "node-reality".to_string(),
            name: "RealityBlankFp".to_string(),
            server: "example.invalid".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Vless,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("example.invalid".to_string()),
                insecure: false,
                alpn: vec![],
                fingerprint: Some("   ".to_string()),
                reality: Some(RealityConfig {
                    public_key: "pub".to_string(),
                    short_id: "sid".to_string(),
                    spider_x: None,
                    support_x25519mlkem768: None,
                }),
                ech_config: None,
                fragment: None,
            }),
            transport: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "00000000-0000-0000-0000-000000000002".to_string(),
                flow: None,
                encryption: "none".to_string(),
                packet_encoding: None,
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

        let cfg_str = generate_xray_config(
            &[http_node, reality_blank_fp],
            &AppSettings::default(),
            &RoutingSettings::default(),
            Some("node-http"),
        )
        .unwrap();
        let cfg: Value = serde_json::from_str(&cfg_str).unwrap();
        let obs = cfg["outbounds"].as_array().unwrap();
        let http_ob = obs
            .iter()
            .find(|o| o["protocol"] == "http")
            .expect("http outbound");
        assert_eq!(http_ob["settings"]["headers"], json!({ "X-Safe": "ok" }));

        let vless_ob = obs
            .iter()
            .find(|o| o["protocol"] == "vless")
            .expect("vless outbound");
        assert_eq!(
            vless_ob["streamSettings"]["realitySettings"]["fingerprint"],
            json!("chrome"),
            "blank REALITY fingerprint must fall back to chrome"
        );
    }

    #[test]
    fn test_xray_hysteria2_udphop_emitted_under_finalmask_udp() {
        let hy2_node = ProxyNode {
            id: "node-hy2-hop".to_string(),
            name: "Hy2Hop".to_string(),
            server: "example.invalid".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Hysteria2,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("example.invalid".to_string()),
                insecure: false,
                alpn: vec!["h3".to_string()],
                fingerprint: None,
                reality: None,
                ech_config: None,
                fragment: None,
            }),
            transport: None,
            settings: ProtocolConfig::Hysteria2(crate::model::Hysteria2Config {
                password: "pw".to_string(),
                up_mbps: Some(50),
                down_mbps: Some(100),
                obfs_type: Some("salamander".to_string()),
                obfs_password: Some("obfs-pw".to_string()),
                ports: Some("20000:20099, 30000-30050".to_string()),
                hop_interval: Some(3),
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

        let cfg_str = generate_xray_config(
            &[hy2_node],
            &AppSettings::default(),
            &RoutingSettings::default(),
            Some("node-hy2-hop"),
        )
        .unwrap();
        let cfg: Value = serde_json::from_str(&cfg_str).unwrap();
        let ob = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["protocol"] == "hysteria")
            .expect("hysteria outbound");
        assert!(
            ob["streamSettings"]["hysteriaSettings"]
                .get("udphop")
                .is_none(),
            "legacy hysteriaSettings.udphop must not be emitted for Xray 26.x"
        );
        let udp_masks = ob["streamSettings"]["finalmask"]["udp"]
            .as_array()
            .expect("finalmask.udp array");
        assert_eq!(udp_masks.len(), 2);
        assert_eq!(udp_masks[0]["type"], json!("salamander"));
        assert_eq!(udp_masks[0]["settings"]["password"], json!("obfs-pw"));
        assert_eq!(udp_masks[1]["type"], json!("udphop"));
        assert_eq!(udp_masks[1]["settings"]["mode"], json!("intervalremote"));
        assert_eq!(
            udp_masks[1]["settings"]["remotePorts"],
            json!("20000-20099,30000-30050")
        );
        assert_eq!(
            udp_masks[1]["settings"]["interval"],
            json!(5),
            "non-zero hop interval must be clamped to >= 5s for Xray v26.11.9"
        );
    }

    #[test]
    fn test_xray_allow_lan_mandatory_auth_and_loopback_sysproxy() {
        let routing = RoutingSettings::default();

        let off_cfg: Value = serde_json::from_str(
            &generate_xray_config(&[], &AppSettings::default(), &routing, None).unwrap(),
        )
        .unwrap();
        let off_mixed = off_cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "mixed-in")
            .unwrap();
        assert_eq!(off_mixed["listen"], "127.0.0.1");
        assert!(off_mixed["settings"].get("accounts").is_none());

        let missing_creds = AppSettings {
            allow_lan: true,
            ..Default::default()
        };
        assert!(generate_xray_config(&[], &missing_creds, &routing, None).is_err());

        let on_settings = AppSettings {
            allow_lan: true,
            allow_lan_username: "xrayuser".to_string(),
            allow_lan_password: "xray-secret".to_string(),
            socks_port: Some(7891),
            http_port: Some(7892),
            system_proxy: true,
            ..Default::default()
        };
        let on_cfg: Value =
            serde_json::from_str(&generate_xray_config(&[], &on_settings, &routing, None).unwrap())
                .unwrap();
        let inbounds = on_cfg["inbounds"].as_array().unwrap();
        let expected_accounts = json!([{ "user": "xrayuser", "pass": "xray-secret" }]);

        let mixed_in = inbounds.iter().find(|i| i["tag"] == "mixed-in").unwrap();
        assert_eq!(mixed_in["listen"], "0.0.0.0");
        assert_eq!(mixed_in["settings"]["auth"], "password");
        assert_eq!(mixed_in["settings"]["accounts"], expected_accounts);

        let socks_in = inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap();
        assert_eq!(socks_in["listen"], "0.0.0.0");
        assert_eq!(socks_in["settings"]["auth"], "password");
        assert_eq!(socks_in["settings"]["accounts"], expected_accounts);

        let http_in = inbounds.iter().find(|i| i["tag"] == "http-in").unwrap();
        assert_eq!(http_in["listen"], "0.0.0.0");
        assert_eq!(http_in["settings"]["accounts"], expected_accounts);

        let local_sp = inbounds
            .iter()
            .find(|i| i["tag"] == crate::generator::LOCAL_SYSPROXY_INBOUND_TAG);
        if !cfg!(any(target_os = "android", target_os = "ios")) {
            let local_sp = local_sp.expect("desktop loopback sysproxy inbound");
            assert_eq!(local_sp["listen"], "127.0.0.1");
            assert_eq!(local_sp["protocol"], "http");
            assert!(local_sp["settings"].get("accounts").is_none());
        } else {
            assert!(local_sp.is_none());
        }
    }
}
