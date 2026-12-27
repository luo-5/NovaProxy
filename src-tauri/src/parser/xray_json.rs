//! Xray-core / V2Ray native JSON configuration parser.
//!
//! Recognizes `outbounds[]` entries shaped as `{ "protocol": .., "settings": .., "streamSettings": .. }`
//! for `vless`, `vmess`, `trojan`, `shadowsocks`, `wireguard`, `hysteria` (v2), `socks` and `http`.

use crate::model::{
    HttpConfig, Hysteria2Config, ProtocolConfig, ProtocolType, ProxyNode, RealityConfig,
    ShadowsocksConfig, Socks5Config, TlsConfig, TransportConfig, TrojanConfig, VlessConfig,
    VmessConfig, WireGuardConfig,
};
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::singbox_json::{j_bool, j_str, j_string, j_string_vec, j_u16, j_u32};
use crate::parser::uri_common::{normalize_host, parse_host_port};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

fn obj_at<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a Map<String, Value>> {
    obj.get(key)?.as_object()
}

fn first_obj<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a Map<String, Value>> {
    obj.get(key)?.as_array()?.first()?.as_object()
}

/// Returns true if the JSON root looks like an Xray / V2Ray config: an `outbounds` array
/// containing at least one entry with a `protocol` key and no sing-box style `type` key.
pub fn looks_like_xray_config(root: &Map<String, Value>) -> bool {
    root.get("outbounds")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().filter_map(Value::as_object).any(|o| {
                o.contains_key("protocol")
                    && !o.contains_key("type")
                    && (o.contains_key("settings") || o.contains_key("streamSettings"))
            })
        })
}

/// Parses all proxy outbounds of an Xray / V2Ray config
pub fn parse_xray_config(root: &Map<String, Value>) -> ParseResult<(Vec<ProxyNode>, Vec<String>)> {
    let outbounds = root
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or(ParseError::MissingField("outbounds"))?;

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    for (idx, item) in outbounds.iter().enumerate() {
        let Some(ob) = item.as_object() else {
            continue;
        };
        if let Some(res) = parse_xray_outbound(ob, nodes.len() as i32) {
            match res {
                Ok(node) => nodes.push(node),
                Err(e) => {
                    let tag = j_string(ob, "tag").unwrap_or_else(|| format!("#{idx}"));
                    warnings.push(format!("skipped Xray outbound '{tag}': {e}"));
                }
            }
        }
    }
    Ok((nodes, warnings))
}

/// Parses a single Xray outbound; returns `None` for non-proxy outbounds (freedom, blackhole, ...)
pub fn parse_xray_outbound(
    ob: &Map<String, Value>,
    sort_order: i32,
) -> Option<ParseResult<ProxyNode>> {
    let protocol = j_str(ob, "protocol")?.trim().to_ascii_lowercase();
    if matches!(
        protocol.as_str(),
        "freedom" | "blackhole" | "dns" | "loopback" | "direct" | "block"
    ) {
        return None;
    }
    Some(parse_xray_inner(ob, &protocol, sort_order))
}

fn parse_stream_transport(stream: &Map<String, Value>) -> Option<TransportConfig> {
    let network = j_string(stream, "network")
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());

    match network.as_str() {
        "ws" | "websocket" => {
            let opts = obj_at(stream, "wsSettings");
            let mut headers = BTreeMap::new();
            if let Some(h) = opts.and_then(|o| obj_at(o, "headers")) {
                for (k, v) in h {
                    if let Some(vs) = v.as_str() {
                        headers.insert(k.clone(), vs.to_string());
                    }
                }
            }
            let host = opts.and_then(|o| j_string(o, "host")).or_else(|| {
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
            });
            Some(TransportConfig::Ws {
                path: opts
                    .and_then(|o| j_string(o, "path"))
                    .unwrap_or_else(|| "/".to_string()),
                host,
                headers,
                max_early_data: opts.and_then(|o| j_u32(o, "maxEarlyData")),
                early_data_header_name: opts.and_then(|o| j_string(o, "earlyDataHeaderName")),
            })
        }
        "grpc" | "gun" => {
            let opts = obj_at(stream, "grpcSettings");
            Some(TransportConfig::Grpc {
                service_name: opts
                    .and_then(|o| j_string(o, "serviceName"))
                    .unwrap_or_default(),
                multi_mode: opts.and_then(|o| j_bool(o, "multiMode")).unwrap_or(false),
                authority: opts.and_then(|o| j_string(o, "authority")),
            })
        }
        "h2" | "http" => {
            let opts = obj_at(stream, "httpSettings");
            Some(TransportConfig::Http {
                host: opts.map(|o| j_string_vec(o, "host")).unwrap_or_default(),
                path: opts
                    .and_then(|o| j_string(o, "path"))
                    .unwrap_or_else(|| "/".to_string()),
                method: opts.and_then(|o| j_string(o, "method")),
                headers: BTreeMap::new(),
            })
        }
        "httpupgrade" => {
            let opts = obj_at(stream, "httpupgradeSettings")
                .or_else(|| obj_at(stream, "httpUpgradeSettings"));
            Some(TransportConfig::HttpUpgrade {
                host: opts.and_then(|o| j_string(o, "host")),
                path: opts
                    .and_then(|o| j_string(o, "path"))
                    .unwrap_or_else(|| "/".to_string()),
                headers: BTreeMap::new(),
            })
        }
        "xhttp" | "splithttp" => {
            let opts =
                obj_at(stream, "xhttpSettings").or_else(|| obj_at(stream, "splithttpSettings"));
            Some(TransportConfig::Xhttp {
                host: opts.and_then(|o| j_string(o, "host")),
                path: opts
                    .and_then(|o| j_string(o, "path"))
                    .unwrap_or_else(|| "/".to_string()),
                mode: opts.and_then(|o| j_string(o, "mode")),
                extra: opts
                    .and_then(|o| o.get("extra"))
                    .filter(|v| v.is_object())
                    .map(Value::to_string),
            })
        }
        "kcp" | "mkcp" => {
            let opts = obj_at(stream, "kcpSettings");
            Some(TransportConfig::Mkcp {
                seed: opts.and_then(|o| j_string(o, "seed")),
                header_type: opts
                    .and_then(|o| obj_at(o, "header"))
                    .and_then(|h| j_string(h, "type"))
                    .filter(|t| t != "none"),
                mtu: opts.and_then(|o| j_u16(o, "mtu")),
                tti: opts.and_then(|o| j_u16(o, "tti")),
                uplink_capacity: opts.and_then(|o| j_u16(o, "uplinkCapacity")),
                downlink_capacity: opts.and_then(|o| j_u16(o, "downlinkCapacity")),
                congestion: opts.and_then(|o| j_bool(o, "congestion")).unwrap_or(false),
            })
        }
        "quic" => {
            let opts = obj_at(stream, "quicSettings");
            Some(TransportConfig::Quic {
                security: opts.and_then(|o| j_string(o, "security")),
                key: opts.and_then(|o| j_string(o, "key")),
                header_type: opts
                    .and_then(|o| obj_at(o, "header"))
                    .and_then(|h| j_string(h, "type"))
                    .filter(|t| t != "none"),
            })
        }
        "tcp" | "raw" => {
            let opts = obj_at(stream, "tcpSettings").or_else(|| obj_at(stream, "rawSettings"));
            let header = opts.and_then(|o| obj_at(o, "header"));
            let header_type = header
                .and_then(|h| j_string(h, "type"))
                .filter(|t| t != "none");
            if header_type.as_deref() != Some("http") {
                return None;
            }
            let request = header.and_then(|h| obj_at(h, "request"));
            let http_host = request
                .and_then(|r| obj_at(r, "headers"))
                .map(|h| {
                    h.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| match v {
                            Value::Array(a) => a
                                .iter()
                                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                                .filter(|s| !s.is_empty())
                                .collect(),
                            Value::String(s) => vec![s.trim().to_string()],
                            _ => Vec::new(),
                        })
                        .unwrap_or_default()
                })
                .unwrap_or_default();
            let http_path = request
                .map(|r| j_string_vec(r, "path"))
                .and_then(|v| v.into_iter().next());
            Some(TransportConfig::Tcp {
                header_type,
                http_host,
                http_path,
            })
        }
        _ => None,
    }
}

fn parse_stream_tls(stream: &Map<String, Value>) -> Option<TlsConfig> {
    let security = j_string(stream, "security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "none".to_string());
    let empty = Map::new();
    let has_fragment = obj_at(stream, "sockopt")
        .and_then(|so| j_string(so, "dialerProxy"))
        .is_some_and(|dp| dp.eq_ignore_ascii_case("fragment"));

    match security.as_str() {
        "tls" | "xtls" => {
            let o = obj_at(stream, "tlsSettings").unwrap_or(&empty);
            Some(TlsConfig {
                enabled: true,
                server_name: j_string(o, "serverName"),
                insecure: j_bool(o, "allowInsecure").unwrap_or(false),
                alpn: j_string_vec(o, "alpn"),
                fingerprint: j_string(o, "fingerprint"),
                reality: None,
                ech_config: j_string(o, "echConfigList"),
                fragment: has_fragment.then_some(true),
            })
        }
        "reality" => {
            let o = obj_at(stream, "realitySettings").unwrap_or(&empty);
            let reality = j_string(o, "publicKey").map(|public_key| RealityConfig {
                public_key,
                short_id: j_string(o, "shortId").unwrap_or_default(),
                spider_x: j_string(o, "spiderX"),
                support_x25519mlkem768: None,
            });
            Some(TlsConfig {
                enabled: true,
                server_name: j_string(o, "serverName"),
                insecure: false,
                alpn: Vec::new(),
                fingerprint: j_string(o, "fingerprint"),
                reality,
                ech_config: None,
                fragment: has_fragment.then_some(true),
            })
        }
        _ => None,
    }
}

/// Extracts `(host, port)` from an Xray server entry (`address` + `port`)
fn entry_host_port(entry: &Map<String, Value>) -> ParseResult<(String, u16)> {
    let raw = j_string(entry, "address").ok_or(ParseError::MissingField("address"))?;
    let server = normalize_host(&raw);
    if server.is_empty() {
        return Err(ParseError::MissingField("address"));
    }
    let port = j_u16(entry, "port")
        .filter(|&p| p > 0)
        .ok_or_else(|| ParseError::InvalidPort("missing port".to_string()))?;
    Ok((server, port))
}

fn parse_mbps(raw: Option<String>) -> Option<u32> {
    let raw = raw?;
    let digits: String = raw
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u32>().ok()
}

fn parse_xray_inner(
    ob: &Map<String, Value>,
    protocol: &str,
    sort_order: i32,
) -> ParseResult<ProxyNode> {
    let empty = Map::new();
    let settings = obj_at(ob, "settings").unwrap_or(&empty);
    let stream = obj_at(ob, "streamSettings").unwrap_or(&empty);
    let transport = parse_stream_transport(stream);
    let tls = parse_stream_tls(stream);
    let mut transport = transport;
    let mut tls = tls;

    // Servers / vnext lists may also be flattened directly into `settings` (new Xray style)
    let entry_of = |list_key: &str| first_obj(settings, list_key).unwrap_or(settings);

    let (server, port, proto_type, proto_cfg) = match protocol {
        "vless" => {
            let entry = entry_of("vnext");
            let user = first_obj(entry, "users").unwrap_or(entry);
            let (server, port) = entry_host_port(entry)?;
            (
                server,
                port,
                ProtocolType::Vless,
                ProtocolConfig::Vless(VlessConfig {
                    uuid: j_string(user, "id").ok_or(ParseError::MissingField("id"))?,
                    flow: j_string(user, "flow"),
                    encryption: j_string(user, "encryption").unwrap_or_else(|| "none".to_string()),
                    packet_encoding: None,
                }),
            )
        }
        "vmess" => {
            let entry = entry_of("vnext");
            let user = first_obj(entry, "users").unwrap_or(entry);
            let (server, port) = entry_host_port(entry)?;
            (
                server,
                port,
                ProtocolType::Vmess,
                ProtocolConfig::Vmess(VmessConfig {
                    uuid: j_string(user, "id").ok_or(ParseError::MissingField("id"))?,
                    alter_id: j_u16(user, "alterId").unwrap_or(0),
                    security: j_string(user, "security").unwrap_or_else(|| "auto".to_string()),
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                }),
            )
        }
        "trojan" => {
            let entry = entry_of("servers");
            let (server, port) = entry_host_port(entry)?;
            if tls.is_none() {
                // Trojan always runs over TLS even when `security` is omitted
                tls = Some(TlsConfig {
                    enabled: true,
                    ..TlsConfig::default()
                });
            }
            (
                server,
                port,
                ProtocolType::Trojan,
                ProtocolConfig::Trojan(TrojanConfig {
                    password: j_string(entry, "password")
                        .ok_or(ParseError::MissingField("password"))?,
                }),
            )
        }
        "shadowsocks" => {
            let entry = entry_of("servers");
            let (server, port) = entry_host_port(entry)?;
            (
                server,
                port,
                ProtocolType::Shadowsocks,
                ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                    method: j_string(entry, "method").ok_or(ParseError::MissingField("method"))?,
                    password: j_string(entry, "password")
                        .ok_or(ParseError::MissingField("password"))?,
                    plugin: None,
                    plugin_opts: None,
                    uot: j_bool(entry, "uot"),
                }),
            )
        }
        "wireguard" => {
            let peer = first_obj(settings, "peers").ok_or(ParseError::MissingField("peers"))?;
            let endpoint =
                j_string(peer, "endpoint").ok_or(ParseError::MissingField("endpoint"))?;
            let (server, port) = parse_host_port(&endpoint)?;
            let reserved = settings
                .get("reserved")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    if arr.len() != 3 {
                        return None;
                    }
                    let byte = |i: usize| arr[i].as_u64().and_then(|v| u8::try_from(v).ok());
                    Some([byte(0)?, byte(1)?, byte(2)?])
                });
            let mut local_address = j_string_vec(settings, "address");
            if local_address.is_empty() {
                local_address.push("10.0.0.2/32".to_string());
            }
            (
                server,
                port,
                ProtocolType::WireGuard,
                ProtocolConfig::WireGuard(WireGuardConfig {
                    private_key: j_string(settings, "secretKey")
                        .ok_or(ParseError::MissingField("secretKey"))?,
                    public_key: j_string(peer, "publicKey")
                        .ok_or(ParseError::MissingField("publicKey"))?,
                    preshared_key: j_string(peer, "preSharedKey"),
                    local_address,
                    reserved,
                    mtu: j_u16(settings, "mtu"),
                    workers: j_u16(settings, "workers").and_then(|v| u8::try_from(v).ok()),
                    persistent_keepalive: j_u16(peer, "keepAlive").filter(|&v| v > 0),
                }),
            )
        }
        "hysteria" => {
            let hy = obj_at(stream, "hysteriaSettings").unwrap_or(&empty);
            let version = j_u16(hy, "version")
                .or_else(|| j_u16(settings, "version"))
                .unwrap_or(2);
            if version != 2 {
                return Err(ParseError::UnsupportedScheme(format!(
                    "xray:hysteria v{version}"
                )));
            }
            let (server, port) = entry_host_port(settings)?;
            // Hysteria2 always runs over TLS
            if tls.is_none() {
                tls = Some(TlsConfig {
                    enabled: true,
                    ..TlsConfig::default()
                });
            }
            transport = None;
            let finalmask = obj_at(stream, "finalmask");
            let mut obfs_type = None;
            let mut obfs_password = None;
            let mut up_mbps = parse_mbps(j_string(hy, "up"));
            let mut down_mbps = parse_mbps(j_string(hy, "down"));
            let mut ports: Option<String> = None;
            let mut hop_interval: Option<u32> = None;
            if let Some(fm) = finalmask {
                if let Some(udp_list) = fm.get("udp").and_then(Value::as_array) {
                    for item in udp_list {
                        if let Some(m) = item.as_object() {
                            let mask_type = j_string(m, "type");
                            if mask_type
                                .as_deref()
                                .is_some_and(|t| t.eq_ignore_ascii_case("salamander"))
                            {
                                obfs_type = Some("salamander".to_string());
                                obfs_password =
                                    obj_at(m, "settings").and_then(|s| j_string(s, "password"));
                            } else if mask_type
                                .as_deref()
                                .is_some_and(|t| t.eq_ignore_ascii_case("udphop"))
                            {
                                if let Some(s) = obj_at(m, "settings") {
                                    if ports.is_none() {
                                        ports = j_string(s, "remotePorts")
                                            .or_else(|| j_string(s, "ports"))
                                            .or_else(|| j_string(s, "port"));
                                    }
                                    if hop_interval.is_none() {
                                        hop_interval = j_string(s, "interval").and_then(|raw| {
                                            raw.split('-')
                                                .next()
                                                .and_then(|n| n.trim().parse::<u32>().ok())
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(quic_params) = obj_at(fm, "quicParams") {
                    if up_mbps.is_none() {
                        up_mbps = parse_mbps(j_string(quic_params, "brutalUp"));
                    }
                    if down_mbps.is_none() {
                        down_mbps = parse_mbps(j_string(quic_params, "brutalDown"));
                    }
                }
            }
            if ports.is_none() && hop_interval.is_none() {
                if let Some(hop) = obj_at(hy, "udphop") {
                    ports = j_string(hop, "remotePorts")
                        .or_else(|| j_string(hop, "ports"))
                        .or_else(|| j_string(hop, "port"));
                    hop_interval = j_string(hop, "interval").and_then(|s| {
                        s.split('-')
                            .next()
                            .and_then(|n| n.trim().parse::<u32>().ok())
                    });
                }
            }
            (
                server,
                port,
                ProtocolType::Hysteria2,
                ProtocolConfig::Hysteria2(Hysteria2Config {
                    password: j_string(hy, "auth")
                        .or_else(|| j_string(hy, "password"))
                        .ok_or(ParseError::MissingField("auth"))?,
                    up_mbps,
                    down_mbps,
                    obfs_type,
                    obfs_password,
                    ports,
                    hop_interval,
                    disable_mtu_discovery: None,
                }),
            )
        }
        "socks" | "http" => {
            let entry = entry_of("servers");
            let user = first_obj(entry, "users").unwrap_or(entry);
            let (server, port) = entry_host_port(entry)?;
            let username = j_string(user, "user");
            let password = j_string(user, "pass");
            if protocol == "socks" {
                (
                    server,
                    port,
                    ProtocolType::Socks5,
                    ProtocolConfig::Socks5(Socks5Config {
                        username,
                        password,
                        udp: true,
                    }),
                )
            } else {
                let mut headers = BTreeMap::new();
                if let Some(hdr_obj) = settings.get("headers").and_then(Value::as_object) {
                    for (k, v) in hdr_obj {
                        if let Some(val) = v.as_str() {
                            headers.insert(k.clone(), val.to_string());
                        }
                    }
                }
                (
                    server,
                    port,
                    ProtocolType::Http,
                    ProtocolConfig::Http(HttpConfig {
                        username,
                        password,
                        headers,
                    }),
                )
            }
        }
        other => return Err(ParseError::UnsupportedScheme(format!("xray:{other}"))),
    };

    // Plain tcp/udp-only protocols never carry stream transports
    if matches!(
        proto_type,
        ProtocolType::WireGuard | ProtocolType::Socks5 | ProtocolType::Http
    ) {
        transport = None;
    }

    let name = j_string(ob, "tag")
        .unwrap_or_else(|| crate::parser::uri_common::endpoint_label(&server, port));
    let dialer_proxy = obj_at(stream, "sockopt").and_then(|s| j_string(s, "dialerProxy"));

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: proto_type,
        tls,
        transport,
        settings: proto_cfg,
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy,
        preferred_core: None,
        sort_order,
        multiplex: None,
        ipv4_only_egress: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xray_json_parses_http_headers() {
        let json = r#"{
          "outbounds": [{
            "tag": "http-out",
            "protocol": "http",
            "settings": {
              "servers": [{ "address": "198.51.100.1", "port": 8080 }],
              "headers": { "X-Custom": "hello", "User-Agent": "NovaProxy" }
            }
          }]
        }"#;
        let root: Value = serde_json::from_str(json).expect("valid json");
        let (nodes, warnings) =
            parse_xray_config(root.as_object().unwrap()).expect("parse xray json");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(nodes.len(), 1);
        match &nodes[0].settings {
            ProtocolConfig::Http(http) => {
                assert_eq!(
                    http.headers.get("X-Custom").map(String::as_str),
                    Some("hello")
                );
                assert_eq!(
                    http.headers.get("User-Agent").map(String::as_str),
                    Some("NovaProxy")
                );
            }
            other => panic!("expected http outbound, got {other:?}"),
        }
    }

    #[test]
    fn test_xray_json_parses_finalmask_salamander_and_udphop() {
        let json = r#"{
          "outbounds": [{
            "tag": "hy2-fm",
            "protocol": "hysteria",
            "settings": { "version": 2, "address": "203.0.113.5", "port": 443 },
            "streamSettings": {
              "network": "hysteria",
              "security": "tls",
              "hysteriaSettings": { "version": 2, "auth": "secret-auth" },
              "finalmask": {
                "udp": [
                  { "type": "salamander", "settings": { "password": "sal-pw" } },
                  { "type": "udphop", "settings": { "mode": "intervalremote", "interval": "20-40", "remotePorts": "20000-20099" } }
                ]
              }
            }
          }]
        }"#;
        let root: Value = serde_json::from_str(json).expect("valid json");
        let (nodes, warnings) =
            parse_xray_config(root.as_object().unwrap()).expect("parse xray hy2 finalmask");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(nodes.len(), 1);
        match &nodes[0].settings {
            ProtocolConfig::Hysteria2(h2) => {
                assert_eq!(h2.obfs_type.as_deref(), Some("salamander"));
                assert_eq!(h2.obfs_password.as_deref(), Some("sal-pw"));
                assert_eq!(h2.ports.as_deref(), Some("20000-20099"));
                assert_eq!(h2.hop_interval, Some(20));
            }
            other => panic!("expected hysteria2, got {other:?}"),
        }
    }
}
