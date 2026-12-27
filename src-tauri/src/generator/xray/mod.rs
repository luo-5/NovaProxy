//! Xray-core 26.x configuration generator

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

pub(crate) fn outbound_tags(nodes: &[ProxyNode]) -> HashSet<String> {
    nodes
        .iter()
        .filter(|n| is_xray_supported(n))
        .map(|n| n.id.clone())
        .chain(std::iter::once("direct".to_string()))
        .collect()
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
    let graph_nodes = super::dialer_graph_nodes(nodes);
    let valid_tags = if graph_nodes.is_empty() && !super::routing::needs_target_index(routing) {
        HashSet::new()
    } else {
        outbound_tags(nodes)
    };
    let name_to_tag = super::dialer_names(graph_nodes, &valid_tags);
    // NP-P0-04: Fail closed if the active node's dialer_proxy chain is broken, cyclic, or unsupported.
    if routing.mode != crate::model::settings::RoutingMode::Direct {
        if let Err((node_name, reason)) = crate::generator::validate_active_dialer_chain(
            "xray",
            graph_nodes,
            active_node_id,
            &valid_tags,
            &name_to_tag,
            true,
        ) {
            return Err(XrayGeneratorError::InvalidNodeConfig(node_name, reason));
        }
    }

    let dialer_edges: HashMap<String, String> = graph_nodes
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
    // 26.12.22 deprecates blackhole. 26.11.9 silently ignores freedom.firewall
    // and connects instead. Keep the blocking outbound until the floor changes.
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

mod outbound;
use outbound::compile_xray_outbound;
pub(crate) use outbound::is_xray_supported;
mod stream;
use stream::compile_xray_stream_settings;
#[cfg(test)]
mod tests;

use super::is_safe_http_header_key;
