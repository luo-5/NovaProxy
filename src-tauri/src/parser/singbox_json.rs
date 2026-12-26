use crate::model::MultiplexConfig;
use crate::model::{
    AnyTlsConfig, GroupType, HttpConfig, Hysteria2Config, HysteriaConfig, NaiveConfig, NodeGroup,
    ProtocolConfig, ProtocolType, ProxyNode, RealityConfig, ShadowTlsConfig, ShadowsocksConfig,
    ShadowsocksRConfig, Socks5Config, SshConfig, TailscaleConfig, TlsConfig, TorConfig,
    TransportConfig, TrojanConfig, TuicConfig, VlessConfig, VmessConfig, WireGuardConfig,
};
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::uri_common::normalize_host;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

pub(crate) fn j_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

pub(crate) fn j_string(obj: &Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key)? {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(crate) fn j_u64(obj: &Map<String, Value>, key: &str) -> Option<u64> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

pub(crate) fn j_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

pub(crate) fn j_u32(obj: &Map<String, Value>, key: &str) -> Option<u32> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

pub(crate) fn j_bool(obj: &Map<String, Value>, key: &str) -> Option<bool> {
    match obj.get(key)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn j_string_vec(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn parse_sb_tls(obj: &Map<String, Value>) -> Option<TlsConfig> {
    let tls_obj = obj.get("tls")?.as_object()?;
    let enabled = j_bool(tls_obj, "enabled").unwrap_or(true);
    if !enabled {
        return None;
    }

    let server_name = j_string(tls_obj, "server_name");
    let insecure = j_bool(tls_obj, "insecure").unwrap_or(false);
    let alpn = j_string_vec(tls_obj, "alpn");
    let fingerprint = tls_obj
        .get("utls")
        .and_then(Value::as_object)
        .and_then(|u| j_string(u, "fingerprint"));

    let reality = tls_obj
        .get("reality")
        .and_then(Value::as_object)
        .and_then(|r| {
            if !j_bool(r, "enabled").unwrap_or(true) {
                return None;
            }
            let public_key = j_string(r, "public_key")?;
            let short_id = j_string(r, "short_id").unwrap_or_default();
            Some(RealityConfig {
                public_key,
                short_id,
                spider_x: None,
                support_x25519mlkem768: None,
            })
        });

    // `tls.ech` may be an object (`{enabled, config: [..] | "..."}`), a bare array of PEM lines,
    // or a bare string.
    let join_lines = |arr: &[Value]| -> Option<String> {
        let lines: Vec<&str> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        (!lines.is_empty()).then(|| lines.join("\n"))
    };
    let ech_config = tls_obj.get("ech").and_then(|ech| match ech {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Array(arr) => join_lines(arr),
        Value::Object(o) => {
            if !j_bool(o, "enabled").unwrap_or(true) {
                return None;
            }
            match o.get("config") {
                Some(Value::String(s)) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
                Some(Value::Array(arr)) => join_lines(arr),
                _ => None,
            }
        }
        _ => None,
    });
    let fragment = if j_bool(tls_obj, "fragment") == Some(true) {
        Some(true)
    } else {
        None
    };

    Some(TlsConfig {
        enabled: true,
        server_name,
        insecure,
        alpn,
        fingerprint,
        reality,
        ech_config,
        fragment,
    })
}

fn parse_sb_multiplex(obj: &Map<String, Value>) -> Option<MultiplexConfig> {
    let mux = obj.get("multiplex")?.as_object()?;
    if !j_bool(mux, "enabled").unwrap_or(false) {
        return None;
    }
    let brutal = mux
        .get("brutal")
        .and_then(Value::as_object)
        .filter(|b| j_bool(b, "enabled").unwrap_or(false));
    Some(MultiplexConfig {
        enabled: true,
        protocol: j_string(mux, "protocol")
            .map(|p| p.to_ascii_lowercase())
            .unwrap_or_else(|| "h2mux".to_string()),
        max_connections: j_u32(mux, "max_connections"),
        min_streams: j_u32(mux, "min_streams"),
        padding: j_bool(mux, "padding").unwrap_or(false),
        brutal_up_mbps: brutal.and_then(|b| j_u32(b, "up_mbps")),
        brutal_down_mbps: brutal.and_then(|b| j_u32(b, "down_mbps")),
    })
}

fn j_reserved(obj: &Map<String, Value>) -> Option<[u8; 3]> {
    let arr = obj.get("reserved")?.as_array()?;
    if arr.len() < 3 {
        return None;
    }
    let byte = |i: usize| arr[i].as_u64().and_then(|v| u8::try_from(v).ok());
    Some([byte(0)?, byte(1)?, byte(2)?])
}

fn j_scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_sb_transport(obj: &Map<String, Value>) -> Option<TransportConfig> {
    let tr = obj.get("transport")?.as_object()?;
    let t_type = j_str(tr, "type")?.trim().to_ascii_lowercase();

    let mut headers = BTreeMap::new();
    let mut host_from_header = None;
    if let Some(hdrs) = tr.get("headers").and_then(Value::as_object) {
        for (k, v) in hdrs {
            let val_str = match v {
                Value::String(s) => Some(s.clone()),
                Value::Array(arr) => arr.first().and_then(Value::as_str).map(ToString::to_string),
                _ => None,
            };
            if let Some(vs) = val_str {
                if k.eq_ignore_ascii_case("host") {
                    host_from_header = Some(vs.clone());
                }
                headers.insert(k.clone(), vs);
            }
        }
    }

    match t_type.as_str() {
        "ws" => Some(TransportConfig::Ws {
            path: j_string(tr, "path").unwrap_or_else(|| "/".to_string()),
            host: host_from_header,
            headers,
            max_early_data: j_u32(tr, "max_early_data"),
            early_data_header_name: j_string(tr, "early_data_header_name"),
        }),
        "grpc" => Some(TransportConfig::Grpc {
            service_name: j_string(tr, "service_name").unwrap_or_default(),
            multi_mode: false,
            authority: None,
        }),
        "http" => Some(TransportConfig::Http {
            host: j_string_vec(tr, "host"),
            path: j_string(tr, "path").unwrap_or_else(|| "/".to_string()),
            method: j_string(tr, "method"),
            headers,
        }),
        "httpupgrade" => Some(TransportConfig::HttpUpgrade {
            host: j_string(tr, "host").or(host_from_header),
            path: j_string(tr, "path").unwrap_or_else(|| "/".to_string()),
            headers,
        }),
        "quic" => Some(TransportConfig::Quic {
            security: None,
            key: None,
            header_type: None,
        }),
        _ => None,
    }
}

fn parse_sb_outbound(obj: &Map<String, Value>, sort_order: i32) -> Option<ParseResult<ProxyNode>> {
    let ob_type = j_str(obj, "type")?.trim().to_ascii_lowercase();
    // Skip non-node outbounds
    if matches!(
        ob_type.as_str(),
        "direct" | "block" | "dns" | "selector" | "urltest"
    ) {
        return None;
    }

    let parse_inner = || -> ParseResult<ProxyNode> {
        // New-style sing-box `wireguard` endpoints carry their remote in `peers[0]`
        let first_peer = if ob_type == "wireguard" {
            obj.get("peers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
        } else {
            None
        };
        let server_ports = j_string_vec(obj, "server_ports");
        let (server, port) = if ob_type == "tor" {
            // The embedded Tor outbound has no remote server; expose its local SOCKS endpoint
            ("127.0.0.1".to_string(), 9050u16)
        } else if ob_type == "tailscale" {
            let control = j_string(obj, "control_url").and_then(|u| url::Url::parse(&u).ok());
            let host = control
                .as_ref()
                .and_then(|u| u.host_str().map(normalize_host))
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| "controlplane.tailscale.com".to_string());
            let port = control
                .as_ref()
                .and_then(|u| u.port_or_known_default())
                .unwrap_or(443);
            (host, port)
        } else {
            let raw_server = j_string(obj, "server")
                .or_else(|| first_peer.and_then(|p| j_string(p, "address")))
                .or_else(|| first_peer.and_then(|p| j_string(p, "server")))
                .ok_or(ParseError::MissingField("server"))?;
            let server = normalize_host(&raw_server);
            let fallback_hy2_port = if ob_type == "hysteria2" {
                // Prefer an exact/single port spec (e.g. `443:443` or `443`) over a wide hop range (`20000:50000`)
                server_ports
                    .iter()
                    .find_map(|spec| {
                        let s = spec.trim();
                        if let Some((a, b)) = s.split_once(':').or_else(|| s.split_once('-')) {
                            let pa = a.trim().parse::<u16>().ok()?;
                            let pb = b.trim().parse::<u16>().ok()?;
                            (pa > 0 && pa == pb).then_some(pa)
                        } else {
                            s.parse::<u16>().ok().filter(|&p| p > 0)
                        }
                    })
                    .or_else(|| {
                        server_ports.first().and_then(|spec| {
                            spec.split(&[':', '-'][..])
                                .next()
                                .and_then(|s| s.trim().parse::<u16>().ok())
                        })
                    })
                    .or(Some(443))
            } else {
                None
            };
            let port = j_u16(obj, "server_port")
                .or_else(|| j_u16(obj, "port"))
                .or_else(|| first_peer.and_then(|p| j_u16(p, "port")))
                .or_else(|| first_peer.and_then(|p| j_u16(p, "server_port")))
                .or(fallback_hy2_port)
                .filter(|&p| p > 0)
                .ok_or_else(|| ParseError::InvalidPort("missing server_port".to_string()))?;
            (server, port)
        };

        let name = j_string(obj, "tag").unwrap_or_else(|| format!("{server}:{port}"));
        let dialer_proxy = j_string(obj, "detour");
        let tls = parse_sb_tls(obj);
        let transport = parse_sb_transport(obj);
        let multiplex = parse_sb_multiplex(obj);

        let (protocol, settings) = match ob_type.as_str() {
            "shadowsocks" => (
                ProtocolType::Shadowsocks,
                ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                    method: j_string(obj, "method").ok_or(ParseError::MissingField("method"))?,
                    password: j_string(obj, "password")
                        .ok_or(ParseError::MissingField("password"))?,
                    plugin: j_string(obj, "plugin"),
                    plugin_opts: j_string(obj, "plugin_opts"),
                    uot: obj.get("udp_over_tcp").and_then(|v| match v {
                        Value::Bool(b) => Some(*b),
                        Value::Object(m) => j_bool(m, "enabled"),
                        _ => None,
                    }),
                }),
            ),
            "shadowsocksr" => (
                ProtocolType::ShadowsocksR,
                ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
                    method: j_string(obj, "method").ok_or(ParseError::MissingField("method"))?,
                    password: j_string(obj, "password")
                        .ok_or(ParseError::MissingField("password"))?,
                    protocol: j_string(obj, "protocol")
                        .ok_or(ParseError::MissingField("protocol"))?,
                    protocol_param: j_string(obj, "protocol_param"),
                    obfs: j_string(obj, "obfs").ok_or(ParseError::MissingField("obfs"))?,
                    obfs_param: j_string(obj, "obfs_param"),
                }),
            ),
            "vmess" => (
                ProtocolType::Vmess,
                ProtocolConfig::Vmess(VmessConfig {
                    uuid: j_string(obj, "uuid").ok_or(ParseError::MissingField("uuid"))?,
                    alter_id: j_u16(obj, "alter_id").unwrap_or(0),
                    security: j_string(obj, "security").unwrap_or_else(|| "auto".to_string()),
                    global_padding: j_bool(obj, "global_padding"),
                    authenticated_length: j_bool(obj, "authenticated_length"),
                    packet_encoding: j_string(obj, "packet_encoding"),
                }),
            ),
            "vless" => (
                ProtocolType::Vless,
                ProtocolConfig::Vless(VlessConfig {
                    uuid: j_string(obj, "uuid").ok_or(ParseError::MissingField("uuid"))?,
                    flow: j_string(obj, "flow"),
                    encryption: "none".to_string(),
                    packet_encoding: j_string(obj, "packet_encoding"),
                }),
            ),
            "trojan" => (
                ProtocolType::Trojan,
                ProtocolConfig::Trojan(TrojanConfig {
                    password: j_string(obj, "password")
                        .ok_or(ParseError::MissingField("password"))?,
                }),
            ),
            "hysteria" => (
                ProtocolType::Hysteria,
                ProtocolConfig::Hysteria(HysteriaConfig {
                    auth_str: j_string(obj, "auth_str").or_else(|| j_string(obj, "auth")),
                    protocol: Some("udp".to_string()),
                    up_mbps: j_u32(obj, "up_mbps").unwrap_or(100),
                    down_mbps: j_u32(obj, "down_mbps").unwrap_or(100),
                    obfs: j_string(obj, "obfs"),
                    recv_window_conn: None,
                    recv_window: None,
                    disable_mtu_discovery: j_bool(obj, "disable_mtu_discovery"),
                }),
            ),
            "hysteria2" => {
                let (obfs_type, obfs_password) = match obj.get("obfs").and_then(Value::as_object) {
                    Some(o) => (j_string(o, "type"), j_string(o, "password")),
                    None => (None, None),
                };
                let normalized_ports = if !server_ports.is_empty() {
                    let hop_specs: Vec<String> = server_ports
                        .iter()
                        .filter_map(|p| {
                            let norm = p.trim().replace(':', "-");
                            if norm.is_empty() {
                                return None;
                            }
                            if let Some((a, b)) = norm.split_once('-') {
                                if a.trim() == b.trim()
                                    && a.trim().parse::<u16>().ok() == Some(port)
                                {
                                    return None;
                                }
                            } else if norm.parse::<u16>().ok() == Some(port) {
                                return None;
                            }
                            Some(norm)
                        })
                        .collect();
                    if !hop_specs.is_empty() {
                        Some(hop_specs.join(","))
                    } else {
                        None
                    }
                } else {
                    j_string(obj, "ports")
                        .or_else(|| j_string(obj, "mport"))
                        .map(|s| s.replace(':', "-"))
                        .filter(|s| !s.is_empty())
                };
                let hop_interval = j_string(obj, "hop_interval")
                    .or_else(|| j_string(obj, "hop-interval"))
                    .and_then(|s| crate::parser::hysteria::parse_duration_secs(&s));
                let up_mbps = j_u32(obj, "up_mbps")
                    .filter(|&v| v > 0)
                    .or_else(|| {
                        j_string(obj, "up_mbps")
                            .and_then(|s| crate::parser::hysteria::parse_bandwidth_mbps(&s))
                    })
                    .or_else(|| {
                        j_string(obj, "up")
                            .and_then(|s| crate::parser::hysteria::parse_bandwidth_mbps(&s))
                    });
                let down_mbps = j_u32(obj, "down_mbps")
                    .filter(|&v| v > 0)
                    .or_else(|| {
                        j_string(obj, "down_mbps")
                            .and_then(|s| crate::parser::hysteria::parse_bandwidth_mbps(&s))
                    })
                    .or_else(|| {
                        j_string(obj, "down")
                            .and_then(|s| crate::parser::hysteria::parse_bandwidth_mbps(&s))
                    });
                let disable_mtu_discovery = j_bool(obj, "disable_mtu_discovery")
                    .or_else(|| j_bool(obj, "disable-mtu-discovery"));
                (
                    ProtocolType::Hysteria2,
                    ProtocolConfig::Hysteria2(Hysteria2Config {
                        password: j_string(obj, "password")
                            .ok_or(ParseError::MissingField("password"))?,
                        up_mbps,
                        down_mbps,
                        obfs_type,
                        obfs_password,
                        ports: normalized_ports,
                        hop_interval,
                        disable_mtu_discovery,
                    }),
                )
            }
            "tuic" => (
                ProtocolType::Tuic,
                ProtocolConfig::Tuic(TuicConfig {
                    uuid: j_string(obj, "uuid").ok_or(ParseError::MissingField("uuid"))?,
                    password: j_string(obj, "password").unwrap_or_default(),
                    congestion_control: j_string(obj, "congestion_control"),
                    udp_relay_mode: j_string(obj, "udp_relay_mode"),
                    zero_rtt_handshake: j_bool(obj, "zero_rtt_handshake"),
                    heartbeat: j_string(obj, "heartbeat"),
                }),
            ),
            "wireguard" => (
                ProtocolType::WireGuard,
                ProtocolConfig::WireGuard(WireGuardConfig {
                    private_key: j_string(obj, "private_key")
                        .ok_or(ParseError::MissingField("private_key"))?,
                    public_key: j_string(obj, "peer_public_key")
                        .or_else(|| first_peer.and_then(|p| j_string(p, "public_key")))
                        .ok_or(ParseError::MissingField("peer_public_key"))?,
                    preshared_key: j_string(obj, "pre_shared_key")
                        .or_else(|| first_peer.and_then(|p| j_string(p, "pre_shared_key"))),
                    local_address: {
                        let mut addrs = j_string_vec(obj, "local_address");
                        if addrs.is_empty() {
                            addrs = j_string_vec(obj, "address");
                        }
                        if addrs.is_empty() {
                            vec!["10.0.0.2/32".to_string()]
                        } else {
                            addrs
                        }
                    },
                    reserved: j_reserved(obj).or_else(|| first_peer.and_then(j_reserved)),
                    mtu: j_u16(obj, "mtu"),
                    workers: j_u16(obj, "workers").and_then(|v| u8::try_from(v).ok()),
                    persistent_keepalive: j_u16(obj, "persistent_keepalive")
                        .or_else(|| first_peer.and_then(|p| j_u16(p, "persistent_keepalive")))
                        .filter(|&v| v > 0),
                }),
            ),
            "tailscale" => (
                ProtocolType::Tailscale,
                ProtocolConfig::Tailscale(TailscaleConfig {
                    auth_key: j_string(obj, "auth_key"),
                    control_url: j_string(obj, "control_url"),
                    ephemeral: j_bool(obj, "ephemeral").unwrap_or(false),
                    exit_node: j_string(obj, "exit_node"),
                    accept_routes: j_bool(obj, "accept_routes").unwrap_or(false),
                }),
            ),
            "tor" => (
                ProtocolType::Tor,
                ProtocolConfig::Tor(TorConfig {
                    // Never inherit executable paths or raw CLI arguments from external sing-box JSON.
                    executable_path: None,
                    extra_args: Vec::new(),
                    torrc: crate::parser::extra_uris::sanitize_untrusted_torrc(
                        obj.get("torrc")
                            .and_then(Value::as_object)
                            .map(|m| {
                                m.iter()
                                    .filter_map(|(k, v)| {
                                        j_scalar_to_string(v).map(|val| (k.clone(), val))
                                    })
                                    .collect::<BTreeMap<String, String>>()
                            })
                            .unwrap_or_default(),
                    ),
                }),
            ),
            "anytls" => (
                ProtocolType::AnyTls,
                ProtocolConfig::AnyTls(AnyTlsConfig {
                    password: j_string(obj, "password")
                        .ok_or(ParseError::MissingField("password"))?,
                    idle_session_check_interval: j_string(obj, "idle_session_check_interval"),
                    idle_session_timeout: j_string(obj, "idle_session_timeout"),
                    min_idle_session: j_u32(obj, "min_idle_session"),
                }),
            ),
            "shadowtls" => {
                let version = if obj.get("version").is_some_and(|v| !v.is_null()) {
                    match j_u64(obj, "version") {
                        Some(v @ 1..=3) => v as u8,
                        _ => {
                            return Err(ParseError::InvalidUri(
                                "Invalid ShadowTLS version (expected 1..=3)".to_string(),
                            ));
                        }
                    }
                } else {
                    3
                };
                (
                    ProtocolType::ShadowTls,
                    ProtocolConfig::ShadowTls(ShadowTlsConfig {
                        version,
                        password: j_string(obj, "password")
                            .ok_or(ParseError::MissingField("password"))?,
                        inner_protocol: None,
                        inner_method: None,
                        inner_password: None,
                    }),
                )
            }
            "naive" => (
                ProtocolType::Naive,
                ProtocolConfig::Naive(NaiveConfig {
                    username: j_string(obj, "username")
                        .ok_or(ParseError::MissingField("username"))?,
                    password: j_string(obj, "password").unwrap_or_default(),
                    extra_headers: BTreeMap::new(),
                    insecure_concurrency: j_u16(obj, "insecure_concurrency")
                        .and_then(|v| u8::try_from(v).ok()),
                    quic: j_bool(obj, "quic").unwrap_or(false),
                }),
            ),
            "ssh" => (
                ProtocolType::Ssh,
                ProtocolConfig::Ssh(SshConfig {
                    user: j_string(obj, "user").unwrap_or_else(|| "root".to_string()),
                    password: j_string(obj, "password"),
                    private_key: j_string(obj, "private_key"),
                    private_key_passphrase: j_string(obj, "private_key_passphrase"),
                    host_key: j_string_vec(obj, "host_key"),
                    host_key_algorithms: j_string_vec(obj, "host_key_algorithms"),
                    client_version: j_string(obj, "client_version"),
                }),
            ),
            "socks" => (
                ProtocolType::Socks5,
                ProtocolConfig::Socks5(Socks5Config {
                    username: j_string(obj, "username"),
                    password: j_string(obj, "password"),
                    udp: true,
                }),
            ),
            "http" => {
                let mut headers = BTreeMap::new();
                if let Some(hdr_obj) = obj.get("headers").and_then(Value::as_object) {
                    for (k, v) in hdr_obj {
                        if let Some(val) = j_scalar_to_string(v) {
                            headers.insert(k.clone(), val);
                        }
                    }
                }
                (
                    ProtocolType::Http,
                    ProtocolConfig::Http(HttpConfig {
                        username: j_string(obj, "username"),
                        password: j_string(obj, "password"),
                        headers,
                    }),
                )
            }
            other => return Err(ParseError::UnsupportedScheme(format!("sing-box:{other}"))),
        };

        let ipv4_only_egress = j_string(obj, "domain_strategy")
            .or_else(|| {
                obj.get("domain_resolver")
                    .and_then(Value::as_object)
                    .and_then(|dr| j_string(dr, "strategy"))
            })
            .and_then(|s| s.eq_ignore_ascii_case("ipv4_only").then_some(true));

        Ok(ProxyNode {
            id: Uuid::new_v4().to_string(),
            name,
            server,
            port,
            protocol,
            tls,
            transport,
            settings,
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy,
            preferred_core: None,
            sort_order,
            multiplex,
            ipv4_only_egress,
        })
    };

    Some(parse_inner())
}

/// Parses a `sing-box` JSON configuration (`outbounds:` array) or `SIP008` JSON (`servers:` array)
pub fn parse_json_subscription(json_text: &str) -> ParseResult<(Vec<ProxyNode>, Vec<String>)> {
    let (nodes, _groups, warnings) = parse_json_subscription_with_groups(json_text)?;
    Ok((nodes, warnings))
}

fn parse_singbox_proxy_groups(outbounds: &[Value], nodes: &[ProxyNode]) -> Vec<NodeGroup> {
    let mut name_to_ids: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    for n in nodes {
        name_to_ids
            .entry(n.name.trim())
            .or_default()
            .push(n.id.as_str());
    }

    struct RawGroup {
        name: String,
        group_type: GroupType,
        members: Vec<String>,
        test_url: Option<String>,
        interval_secs: Option<u32>,
    }

    let mut raw_groups = Vec::new();
    for item in outbounds {
        let Some(ob_map) = item.as_object() else {
            continue;
        };
        let ob_type = j_str(ob_map, "type")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let group_type = match ob_type.as_str() {
            "selector" => GroupType::Selector,
            "urltest" => GroupType::UrlTest,
            _ => continue,
        };
        let Some(name) = j_string(ob_map, "tag") else {
            continue;
        };
        let members = j_string_vec(ob_map, "outbounds");
        let test_url = j_string(ob_map, "url");
        let interval_secs = j_string(ob_map, "interval")
            .and_then(|s| crate::parser::hysteria::parse_duration_secs(&s));
        raw_groups.push(RawGroup {
            name,
            group_type,
            members,
            test_url,
            interval_secs,
        });
    }

    let members_by_group: std::collections::HashMap<&str, &[String]> = raw_groups
        .iter()
        .map(|g| (g.name.trim(), g.members.as_slice()))
        .collect();
    const IGNORED_TAGS: &[&str] = &["DIRECT", "REJECT", "BLOCK", "DNS", "PASS"];
    let mut memo = std::collections::HashMap::new();

    let mut result = Vec::new();
    for (idx, rg) in raw_groups.iter().enumerate() {
        let node_ids = crate::parser::uri_common::collect_group_node_ids(
            &rg.name,
            &members_by_group,
            &name_to_ids,
            IGNORED_TAGS,
            &mut memo,
        );
        if node_ids.is_empty() {
            continue;
        }
        let deterministic_id = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(b"singbox-group:");
            hasher.update(rg.name.as_bytes());
            let digest = hasher.finalize();
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&digest[..16]);
            bytes[6] = (bytes[6] & 0x0f) | 0x50;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            Uuid::from_bytes(bytes).to_string()
        };
        result.push(NodeGroup {
            id: deterministic_id,
            name: rg.name.clone(),
            group_type: rg.group_type,
            node_ids,
            test_url: rg.test_url.clone(),
            interval_secs: rg.interval_secs,
            sort_order: idx as i32,
            ..Default::default()
        });
    }
    result
}

/// Parses a `sing-box` JSON configuration (preserving `selector`/`urltest` groups), Xray JSON, or `SIP008` JSON.
pub fn parse_json_subscription_with_groups(
    json_text: &str,
) -> ParseResult<(Vec<ProxyNode>, Vec<NodeGroup>, Vec<String>)> {
    let val: Value = serde_json::from_str(json_text)?;

    // Check if root is an array of SIP008 servers or sing-box outbounds
    if let Some(arr) = val.as_array() {
        let (nodes, warnings) = parse_json_array(arr)?;
        return Ok((nodes, Vec::new(), warnings));
    }

    let obj = val
        .as_object()
        .ok_or_else(|| ParseError::InvalidUri("JSON root is not an object".to_string()))?;

    // Xray / V2Ray native config (`outbounds[].protocol` + `settings` + `streamSettings`)
    if crate::parser::xray_json::looks_like_xray_config(obj) {
        let (nodes, warnings) = crate::parser::xray_json::parse_xray_config(obj)?;
        return Ok((nodes, Vec::new(), warnings));
    }

    let outbounds = obj.get("outbounds").and_then(Value::as_array);
    let endpoints = obj.get("endpoints").and_then(Value::as_array);
    if outbounds.is_some() || endpoints.is_some() {
        let mut nodes = Vec::new();
        let mut warnings = Vec::new();

        // Pre-index outer `shadowtls` outbounds by tag so paired `shadowsocks -> detour: shadowtls`
        // outbounds (such as those emitted by NovaProxy's own sing-box generator) roundtrip cleanly.
        let mut shadowtls_by_tag: std::collections::HashMap<String, &Map<String, Value>> =
            std::collections::HashMap::new();
        let mut consumed_shadowtls_tags: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        if let Some(obs) = outbounds {
            for item in obs {
                if let Some(m) = item.as_object() {
                    if j_str(m, "type").is_some_and(|t| t.eq_ignore_ascii_case("shadowtls")) {
                        if let Some(tag) = j_string(m, "tag") {
                            shadowtls_by_tag.insert(tag, m);
                        }
                    }
                }
            }
            for item in obs {
                if let Some(m) = item.as_object() {
                    if j_str(m, "type").is_some_and(|t| t.eq_ignore_ascii_case("shadowsocks"))
                        && j_string(m, "server").is_none()
                    {
                        if let Some(detour) = j_string(m, "detour") {
                            if shadowtls_by_tag.contains_key(&detour) {
                                consumed_shadowtls_tags.insert(detour);
                            }
                        }
                    }
                }
            }
        }

        let items = outbounds
            .into_iter()
            .flatten()
            .map(|v| ("outbound", v))
            .chain(endpoints.into_iter().flatten().map(|v| ("endpoint", v)));
        for (idx, (kind, item)) in items.enumerate() {
            let Some(ob_map) = item.as_object() else {
                continue;
            };
            let ob_type = j_str(ob_map, "type")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if ob_type == "shadowtls" {
                if let Some(tag) = j_string(ob_map, "tag") {
                    if consumed_shadowtls_tags.contains(&tag) {
                        continue;
                    }
                }
            }
            if ob_type == "shadowsocks" && j_string(ob_map, "server").is_none() {
                if let Some(detour) = j_string(ob_map, "detour") {
                    if let Some(&outer_map) = shadowtls_by_tag.get(&detour) {
                        if let Some(Ok(mut st_node)) = parse_sb_outbound(outer_map, idx as i32) {
                            if let Some(inner_tag) = j_string(ob_map, "tag") {
                                st_node.name = inner_tag;
                            }
                            if let ProtocolConfig::ShadowTls(ref mut st) = st_node.settings {
                                st.inner_protocol = Some("shadowsocks".to_string());
                                st.inner_method = j_string(ob_map, "method");
                                st.inner_password = j_string(ob_map, "password");
                            }
                            nodes.push(st_node);
                            continue;
                        }
                    }
                }
            }
            if let Some(res) = parse_sb_outbound(ob_map, idx as i32) {
                match res {
                    Ok(node) => nodes.push(node),
                    Err(e) => {
                        let tag = j_string(ob_map, "tag").unwrap_or_else(|| format!("#{idx}"));
                        warnings.push(format!("skipped sing-box {kind} '{tag}': {e}"));
                    }
                }
            }
        }
        let groups = outbounds
            .map(|obs| parse_singbox_proxy_groups(obs, &nodes))
            .unwrap_or_default();
        return Ok((nodes, groups, warnings));
    }

    if let Some(servers) = obj.get("servers").and_then(Value::as_array) {
        let (nodes, warnings) = parse_sip008_servers(servers)?;
        return Ok((nodes, Vec::new(), warnings));
    }

    // Single outbound object?
    if obj.contains_key("type") && obj.contains_key("server") {
        if let Some(res) = parse_sb_outbound(obj, 0) {
            return Ok((vec![res?], Vec::new(), Vec::new()));
        }
    }

    Err(ParseError::InvalidUri(
        "JSON document contains neither 'outbounds'/'endpoints' (sing-box/Xray) nor 'servers' (SIP008)"
            .to_string(),
    ))
}

fn parse_json_array(arr: &[Value]) -> ParseResult<(Vec<ProxyNode>, Vec<String>)> {
    if arr.first().and_then(Value::as_object).is_some_and(|o| {
        o.contains_key("server_port") && o.contains_key("method") && !o.contains_key("type")
    }) {
        return parse_sip008_servers(arr);
    }

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        if let Some(ob_map) = item.as_object() {
            if let Some(res) = parse_sb_outbound(ob_map, idx as i32) {
                match res {
                    Ok(n) => nodes.push(n),
                    Err(e) => warnings.push(format!("skipped item[{idx}]: {e}")),
                }
            }
        }
    }
    Ok((nodes, warnings))
}

/// Parses SIP008 Shadowsocks `servers` array
pub fn parse_sip008_servers(servers: &[Value]) -> ParseResult<(Vec<ProxyNode>, Vec<String>)> {
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    for (idx, item) in servers.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            warnings.push(format!("SIP008 server[{idx}] is not an object"));
            continue;
        };

        let parse_one = || -> ParseResult<ProxyNode> {
            let raw_server = j_string(obj, "server").ok_or(ParseError::MissingField("server"))?;
            let server = normalize_host(&raw_server);
            let port = j_u16(obj, "server_port")
                .or_else(|| j_u16(obj, "port"))
                .filter(|&p| p > 0)
                .ok_or_else(|| ParseError::InvalidPort("missing server_port".to_string()))?;
            let method = j_string(obj, "method").ok_or(ParseError::MissingField("method"))?;
            let password = j_string(obj, "password").ok_or(ParseError::MissingField("password"))?;
            let name = j_string(obj, "remarks")
                .or_else(|| j_string(obj, "name"))
                .unwrap_or_else(|| format!("{server}:{port}"));
            let plugin = j_string(obj, "plugin");
            let plugin_opts = j_string(obj, "plugin_opts");

            Ok(ProxyNode {
                id: Uuid::new_v4().to_string(),
                name,
                server,
                port,
                protocol: ProtocolType::Shadowsocks,
                tls: None,
                transport: None,
                settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                    method,
                    password,
                    plugin,
                    plugin_opts,
                    uot: None,
                }),
                subscription_id: None,
                group_id: None,
                latency: None,
                dialer_proxy: None,
                preferred_core: None,
                sort_order: idx as i32,
                multiplex: None,
                ipv4_only_egress: None,
            })
        };

        match parse_one() {
            Ok(n) => nodes.push(n),
            Err(e) => warnings.push(format!("skipped SIP008 server[{idx}]: {e}")),
        }
    }

    Ok((nodes, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_singbox_json_u8_bounds_and_http_headers() {
        let wg_json = r#"{
          "outbounds": [{
            "type": "wireguard",
            "tag": "wg-big-workers",
            "server": "198.51.100.1",
            "server_port": 51820,
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "peer_public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "workers": 256
          }, {
            "type": "naive",
            "tag": "naive-big-conc",
            "server": "198.51.100.2",
            "server_port": 443,
            "username": "u",
            "password": "p",
            "insecure_concurrency": 300
          }, {
            "type": "http",
            "tag": "http-hdrs",
            "server": "198.51.100.3",
            "server_port": 8080,
            "headers": { "X-Custom": "val", "X-Num": 42 }
          }]
        }"#;
        let (nodes, _groups, warnings) =
            parse_json_subscription_with_groups(wg_json).expect("parse singbox json");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(nodes.len(), 3);
        if let ProtocolConfig::WireGuard(wg) = &nodes[0].settings {
            assert_eq!(wg.workers, None, "workers=256 must not wrap to 0");
        } else {
            panic!("expected wireguard");
        }
        if let ProtocolConfig::Naive(nv) = &nodes[1].settings {
            assert_eq!(
                nv.insecure_concurrency, None,
                "insecure_concurrency=300 must not wrap"
            );
        } else {
            panic!("expected naive");
        }
        if let ProtocolConfig::Http(http) = &nodes[2].settings {
            assert_eq!(
                http.headers.get("X-Custom").map(String::as_str),
                Some("val")
            );
            assert_eq!(http.headers.get("X-Num").map(String::as_str), Some("42"));
        } else {
            panic!("expected http");
        }

        let bad_stls = r#"{
          "outbounds": [{
            "type": "shadowtls",
            "tag": "stls-bad",
            "server": "198.51.100.4",
            "server_port": 443,
            "version": 257,
            "password": "pw"
          }]
        }"#;
        let (stls_nodes, _groups, stls_warnings) =
            parse_json_subscription_with_groups(bad_stls).expect("parse invalid shadowtls json");
        assert!(
            stls_nodes.is_empty(),
            "shadowtls version 257 must be rejected"
        );
        assert!(!stls_warnings.is_empty());
    }
}
