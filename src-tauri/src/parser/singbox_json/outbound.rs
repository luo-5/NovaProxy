use super::*;

pub(super) fn parse_sb_outbound(
    obj: &Map<String, Value>,
    sort_order: i32,
) -> Option<ParseResult<ProxyNode>> {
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
            let fallback_hy2_port = if ob_type == "hysteria2"
                && !obj.contains_key("server_port")
                && !obj.contains_key("port")
            {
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

        let name = j_string(obj, "tag")
            .unwrap_or_else(|| crate::parser::uri_common::endpoint_label(&server, port));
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
                    recv_window_conn: j_u64(obj, "recv_window_conn"),
                    recv_window: j_u64(obj, "recv_window"),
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
                    persistent_keepalive: first_peer
                        .and_then(|p| j_u16(p, "persistent_keepalive_interval"))
                        .or_else(|| j_u16(obj, "persistent_keepalive"))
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
