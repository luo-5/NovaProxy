use super::*;

/// Parses a single Clash / Mihomo proxy mapping into a `ProxyNode`
pub fn parse_clash_proxy_map(map: &serde_yaml::Mapping, sort_order: i32) -> ParseResult<ProxyNode> {
    let proxy_type = get_str(map, "type")
        .ok_or(ParseError::MissingField("type"))?
        .trim()
        .to_ascii_lowercase();

    let first_wg_peer = if proxy_type == "wireguard" {
        map.get(Value::String("peers".to_string()))
            .and_then(|v| v.as_sequence())
            .and_then(|seq| seq.first())
            .and_then(|v| v.as_mapping())
    } else {
        None
    };

    let raw_server = get_string(map, "server")
        .or_else(|| first_wg_peer.and_then(|p| get_string(p, "server")))
        .ok_or(ParseError::MissingField("server"))?;
    let server = normalize_host(&raw_server);
    if server.is_empty() {
        return Err(ParseError::MissingField("server"));
    }

    let port = get_u16(map, "port")
        .or_else(|| first_wg_peer.and_then(|p| get_u16(p, "port")))
        .filter(|&p| p > 0)
        .ok_or_else(|| ParseError::InvalidPort("missing or invalid port".to_string()))?;

    let name = get_string(map, "name")
        .unwrap_or_else(|| crate::parser::uri_common::endpoint_label(&server, port));
    let dialer_proxy = get_string(map, "dialer-proxy");
    let multiplex = parse_clash_smux(map);

    let (protocol, settings, tls, transport) = match proxy_type.as_str() {
        "ss" | "shadowsocks" => {
            let method = get_string(map, "cipher")
                .or_else(|| get_string(map, "method"))
                .ok_or(ParseError::MissingField("cipher"))?;
            let password =
                get_string(map, "password").ok_or(ParseError::MissingField("password"))?;
            let plugin = get_string(map, "plugin");
            let plugin_lower = plugin
                .as_deref()
                .map(|p| p.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let plugin_opts = get_submap(map, "plugin-opts").and_then(|opts| {
                let mut parts = Vec::new();
                if plugin_lower == "v2ray-plugin" {
                    if let Some(mode) = get_string(opts, "mode") {
                        parts.push(format!("mode={mode}"));
                    }
                    if get_bool(opts, "tls").unwrap_or(false) {
                        parts.push("tls".to_string());
                    }
                    if let Some(host) = get_string(opts, "host") {
                        parts.push(format!("host={host}"));
                    }
                    if let Some(path) = get_string(opts, "path") {
                        parts.push(format!("path={path}"));
                    }
                    if get_bool(opts, "mux").is_some_and(|m| !m) {
                        parts.push("mux=0".to_string());
                    }
                } else {
                    if let Some(mode) = get_string(opts, "mode") {
                        parts.push(format!("obfs={mode}"));
                    }
                    if let Some(host) = get_string(opts, "host") {
                        parts.push(format!("obfs-host={host}"));
                    }
                }
                (!parts.is_empty()).then(|| parts.join(";"))
            });
            let uot = get_bool(map, "udp-over-tcp");
            let is_shadow_tls = matches!(plugin_lower.as_str(), "shadow-tls" | "shadowtls");
            if is_shadow_tls {
                // Mihomo models ShadowTLS as an `ss` entry with `plugin: shadow-tls`; keep the
                // inner Shadowsocks credentials so the node can be re-emitted faithfully.
                let opts = get_submap(map, "plugin-opts");
                let st_password = opts
                    .and_then(|o| get_string(o, "password"))
                    .unwrap_or_default();
                let st_version = opts
                    .and_then(|o| get_u16(o, "version"))
                    .and_then(|v| u8::try_from(v).ok())
                    .unwrap_or(3);
                let st_tls = TlsConfig {
                    enabled: true,
                    server_name: opts.and_then(|o| get_string(o, "host")),
                    insecure: get_bool(map, "skip-cert-verify").unwrap_or(false),
                    alpn: opts.map(|o| get_string_vec(o, "alpn")).unwrap_or_default(),
                    fingerprint: get_string(map, "client-fingerprint")
                        .or_else(|| opts.and_then(|o| get_string(o, "client-fingerprint"))),
                    reality: None,
                    ech_config: None,
                    fragment: None,
                };
                (
                    ProtocolType::ShadowTls,
                    ProtocolConfig::ShadowTls(ShadowTlsConfig {
                        version: st_version,
                        password: st_password,
                        inner_protocol: Some("shadowsocks".to_string()),
                        inner_method: Some(method),
                        inner_password: Some(password),
                    }),
                    Some(st_tls),
                    None,
                )
            } else {
                (
                    ProtocolType::Shadowsocks,
                    ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                        method,
                        password,
                        plugin,
                        plugin_opts: plugin_opts.filter(|s| !s.is_empty()),
                        uot,
                    }),
                    None,
                    None,
                )
            }
        }
        "ssr" => {
            let method = get_string(map, "cipher").ok_or(ParseError::MissingField("cipher"))?;
            let password =
                get_string(map, "password").ok_or(ParseError::MissingField("password"))?;
            let protocol =
                get_string(map, "protocol").ok_or(ParseError::MissingField("protocol"))?;
            let obfs = get_string(map, "obfs").ok_or(ParseError::MissingField("obfs"))?;
            let protocol_param =
                get_string(map, "protocol-param").or_else(|| get_string(map, "protoparam"));
            let obfs_param = get_string(map, "obfs-param").or_else(|| get_string(map, "obfsparam"));
            (
                ProtocolType::ShadowsocksR,
                ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
                    method,
                    password,
                    protocol,
                    protocol_param,
                    obfs,
                    obfs_param,
                }),
                None,
                None,
            )
        }
        "vmess" => {
            let uuid = get_string(map, "uuid").ok_or(ParseError::MissingField("uuid"))?;
            let alter_id = get_u16(map, "alterId").unwrap_or(0);
            let security = get_string(map, "cipher").unwrap_or_else(|| "auto".to_string());
            let tls = parse_clash_tls(map, false);
            let transport = parse_clash_transport(map);
            (
                ProtocolType::Vmess,
                ProtocolConfig::Vmess(VmessConfig {
                    uuid,
                    alter_id,
                    security,
                    global_padding: get_bool(map, "global-padding"),
                    authenticated_length: get_bool(map, "authenticated-length"),
                    packet_encoding: get_string(map, "packet-encoding"),
                }),
                tls,
                transport,
            )
        }
        "vless" => {
            let uuid = get_string(map, "uuid").ok_or(ParseError::MissingField("uuid"))?;
            let flow = get_string(map, "flow");
            let tls = parse_clash_tls(map, false);
            let transport = parse_clash_transport(map);
            (
                ProtocolType::Vless,
                ProtocolConfig::Vless(VlessConfig {
                    uuid,
                    flow,
                    encryption: get_string(map, "encryption").unwrap_or_else(|| "none".to_string()),
                    packet_encoding: get_string(map, "packet-encoding"),
                }),
                tls,
                transport,
            )
        }
        "trojan" => {
            let password =
                get_string(map, "password").ok_or(ParseError::MissingField("password"))?;
            let tls = parse_clash_tls(map, true);
            let transport = parse_clash_transport(map);
            (
                ProtocolType::Trojan,
                ProtocolConfig::Trojan(TrojanConfig { password }),
                tls,
                transport,
            )
        }
        "hysteria" => {
            let auth_str = get_string(map, "auth-str").or_else(|| get_string(map, "auth_str"));
            let up_mbps = get_u32_mbps(map, "up").unwrap_or(100);
            let down_mbps = get_u32_mbps(map, "down").unwrap_or(100);
            let tls = parse_clash_tls(map, true);
            (
                ProtocolType::Hysteria,
                ProtocolConfig::Hysteria(HysteriaConfig {
                    auth_str,
                    protocol: get_string(map, "protocol"),
                    up_mbps,
                    down_mbps,
                    obfs: get_string(map, "obfs"),
                    recv_window_conn: get_u64(map, "recv-window-conn"),
                    recv_window: get_u64(map, "recv-window"),
                    disable_mtu_discovery: get_bool(map, "disable_mtu_discovery"),
                }),
                tls,
                None,
            )
        }
        "hysteria2" | "hy2" => {
            let password =
                get_string(map, "password").ok_or(ParseError::MissingField("password"))?;
            let tls = parse_clash_tls(map, true);
            let parse_bw_key = |key: &str| -> Option<u32> {
                get_string(map, key)
                    .and_then(|s| crate::parser::hysteria::parse_bandwidth_mbps(&s))
                    .or_else(|| get_u32_mbps(map, key).filter(|&v| v > 0))
            };
            let up_mbps = parse_bw_key("up")
                .or_else(|| parse_bw_key("up-mbps"))
                .or_else(|| parse_bw_key("up_mbps"))
                .or_else(|| parse_bw_key("upmbps"));
            let down_mbps = parse_bw_key("down")
                .or_else(|| parse_bw_key("down-mbps"))
                .or_else(|| parse_bw_key("down_mbps"))
                .or_else(|| parse_bw_key("downmbps"));
            let ports = ["ports", "mport", "server-ports", "server_ports"]
                .iter()
                .find_map(|key| {
                    let vec = get_string_vec(map, key);
                    if !vec.is_empty() {
                        Some(vec.join(","))
                    } else {
                        get_string(map, key)
                    }
                })
                .filter(|s| !s.is_empty());
            let hop_interval = get_string(map, "hop-interval")
                .or_else(|| get_string(map, "hop_interval"))
                .or_else(|| get_string(map, "hopinterval"))
                .and_then(|s| crate::parser::hysteria::parse_duration_secs(&s));
            let disable_mtu_discovery = get_bool(map, "disable-mtu-discovery")
                .or_else(|| get_bool(map, "disable_mtu_discovery"));
            (
                ProtocolType::Hysteria2,
                ProtocolConfig::Hysteria2(Hysteria2Config {
                    password,
                    up_mbps,
                    down_mbps,
                    obfs_type: get_string(map, "obfs"),
                    obfs_password: get_string(map, "obfs-password")
                        .or_else(|| get_string(map, "obfs_password")),
                    ports,
                    hop_interval,
                    disable_mtu_discovery,
                }),
                tls,
                None,
            )
        }
        "tuic" => {
            let uuid = get_string(map, "uuid").ok_or(ParseError::MissingField("uuid"))?;
            let password = get_string(map, "password").unwrap_or_default();
            let tls = parse_clash_tls(map, true);
            (
                ProtocolType::Tuic,
                ProtocolConfig::Tuic(TuicConfig {
                    uuid,
                    password,
                    congestion_control: get_string(map, "congestion-controller"),
                    udp_relay_mode: get_string(map, "udp-relay-mode"),
                    zero_rtt_handshake: get_bool(map, "reduce-rtt"),
                    heartbeat: get_duration_with_unit(map, "heartbeat-interval", "ms"),
                }),
                tls,
                None,
            )
        }
        "wireguard" => {
            let private_key =
                get_string(map, "private-key").ok_or(ParseError::MissingField("private-key"))?;
            let public_key = get_string(map, "public-key")
                .or_else(|| first_wg_peer.and_then(|p| get_string(p, "public-key")))
                .ok_or(ParseError::MissingField("public-key"))?;
            let local_address = parse_clash_local_addresses(map);
            let preshared_key = get_string(map, "pre-shared-key")
                .or_else(|| get_string(map, "preshared-key"))
                .or_else(|| {
                    first_wg_peer.and_then(|p| {
                        get_string(p, "pre-shared-key").or_else(|| get_string(p, "preshared-key"))
                    })
                });
            let reserved = parse_clash_wireguard_reserved(map)
                .or_else(|| first_wg_peer.and_then(parse_clash_wireguard_reserved));
            let persistent_keepalive = get_u16(map, "persistent-keepalive")
                .or_else(|| first_wg_peer.and_then(|p| get_u16(p, "persistent-keepalive")))
                .filter(|&v| v > 0);
            if let Some(awg) = get_submap(map, "amnezia-wg-option") {
                let h = |key: &str| get_u32_mbps(awg, key);
                (
                    ProtocolType::AmneziaWg,
                    ProtocolConfig::AmneziaWg(AmneziaWgConfig {
                        private_key,
                        public_key,
                        preshared_key,
                        local_address,
                        reserved,
                        mtu: get_u16(map, "mtu"),
                        persistent_keepalive,
                        jc: get_u16(awg, "jc"),
                        jmin: get_u16(awg, "jmin"),
                        jmax: get_u16(awg, "jmax"),
                        s1: get_u16(awg, "s1"),
                        s2: get_u16(awg, "s2"),
                        h1: h("h1"),
                        h2: h("h2"),
                        h3: h("h3"),
                        h4: h("h4"),
                    }),
                    None,
                    None,
                )
            } else {
                (
                    ProtocolType::WireGuard,
                    ProtocolConfig::WireGuard(WireGuardConfig {
                        private_key,
                        public_key,
                        preshared_key,
                        local_address,
                        reserved,
                        mtu: get_u16(map, "mtu"),
                        workers: None,
                        persistent_keepalive,
                    }),
                    None,
                    None,
                )
            }
        }
        "trusttunnel" => {
            let username =
                get_string(map, "username").ok_or(ParseError::MissingField("username"))?;
            let password = get_string(map, "password").unwrap_or_default();
            let tls = parse_clash_tls(map, true);
            (
                ProtocolType::TrustTunnel,
                ProtocolConfig::TrustTunnel(TrustTunnelConfig {
                    username,
                    password,
                    quic: get_bool(map, "quic").unwrap_or(false),
                    health_check: get_bool(map, "health-check"),
                }),
                tls,
                None,
            )
        }
        "masque" => {
            let private_key =
                get_string(map, "private-key").ok_or(ParseError::MissingField("private-key"))?;
            let public_key =
                get_string(map, "public-key").ok_or(ParseError::MissingField("public-key"))?;
            (
                ProtocolType::Masque,
                ProtocolConfig::Masque(MasqueConfig {
                    private_key,
                    public_key,
                    local_address: parse_clash_local_addresses(map),
                    mtu: get_u16(map, "mtu"),
                    congestion_control: get_string(map, "congestion-controller")
                        .or_else(|| get_string(map, "congestion-control")),
                }),
                None,
                None,
            )
        }
        "sudoku" => {
            let key = get_string(map, "key").ok_or(ParseError::MissingField("key"))?;
            (
                ProtocolType::Sudoku,
                ProtocolConfig::Sudoku(SudokuConfig {
                    key,
                    aead_method: get_string(map, "aead-method"),
                    padding_min: get_u64(map, "padding-min").and_then(|v| u8::try_from(v).ok()),
                    padding_max: get_u64(map, "padding-max").and_then(|v| u8::try_from(v).ok()),
                    table_type: get_string(map, "table-type"),
                }),
                None,
                None,
            )
        }
        "anytls" => {
            let password =
                get_string(map, "password").ok_or(ParseError::MissingField("password"))?;
            let tls = parse_clash_tls(map, true);
            (
                ProtocolType::AnyTls,
                ProtocolConfig::AnyTls(AnyTlsConfig {
                    password,
                    idle_session_check_interval: get_duration_with_unit(
                        map,
                        "idle-session-check-interval",
                        "s",
                    ),
                    idle_session_timeout: get_duration_with_unit(map, "idle-session-timeout", "s"),
                    min_idle_session: get_u32(map, "min-idle-session"),
                }),
                tls,
                None,
            )
        }
        "shadow-tls" | "shadowtls" => {
            let password =
                get_string(map, "password").ok_or(ParseError::MissingField("password"))?;
            let version = if map.contains_key(Value::String("version".to_string())) {
                match get_u64(map, "version") {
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
            let tls = parse_clash_tls(map, true);
            (
                ProtocolType::ShadowTls,
                ProtocolConfig::ShadowTls(ShadowTlsConfig {
                    version,
                    password,
                    inner_protocol: None,
                    inner_method: None,
                    inner_password: None,
                }),
                tls,
                None,
            )
        }
        "snell" => {
            let psk = get_string(map, "psk").ok_or(ParseError::MissingField("psk"))?;
            let version = if map.contains_key(Value::String("version".to_string())) {
                match get_u64(map, "version") {
                    Some(v @ 1..=6) => v as u8,
                    _ => {
                        return Err(ParseError::InvalidUri(
                            "Invalid Snell version (expected 1..=6)".to_string(),
                        ));
                    }
                }
            } else {
                4
            };
            let obfs_opts = get_submap(map, "obfs-opts");
            (
                ProtocolType::Snell,
                ProtocolConfig::Snell(SnellConfig {
                    psk,
                    version,
                    obfs_mode: obfs_opts.and_then(|o| get_string(o, "mode")),
                    obfs_host: obfs_opts.and_then(|o| get_string(o, "host")),
                }),
                None,
                None,
            )
        }
        "mieru" => {
            let username =
                get_string(map, "username").ok_or(ParseError::MissingField("username"))?;
            let password =
                get_string(map, "password").ok_or(ParseError::MissingField("password"))?;
            let transport = get_string(map, "transport").unwrap_or_else(|| "TCP".to_string());
            (
                ProtocolType::Mieru,
                ProtocolConfig::Mieru(MieruConfig {
                    username,
                    password,
                    transport,
                    port_range: get_string(map, "port-range"),
                    multiplexing: get_string(map, "multiplexing"),
                }),
                None,
                None,
            )
        }
        "ssh" => {
            let user = get_string(map, "username").unwrap_or_else(|| "root".to_string());
            (
                ProtocolType::Ssh,
                ProtocolConfig::Ssh(SshConfig {
                    user,
                    password: get_string(map, "password"),
                    private_key: get_string(map, "private-key"),
                    private_key_passphrase: get_string(map, "private-key-passphrase"),
                    host_key: get_string_vec(map, "host-key"),
                    host_key_algorithms: get_string_vec(map, "host-key-algorithms"),
                    client_version: None,
                }),
                None,
                None,
            )
        }
        "socks5" => {
            let tls = parse_clash_tls(map, false);
            (
                ProtocolType::Socks5,
                ProtocolConfig::Socks5(Socks5Config {
                    username: get_string(map, "username"),
                    password: get_string(map, "password"),
                    udp: get_bool(map, "udp").unwrap_or(true),
                }),
                tls,
                None,
            )
        }
        "http" => {
            let tls = parse_clash_tls(map, false);
            let mut headers = BTreeMap::new();
            if let Some(hdr_map) = get_submap(map, "headers") {
                for (k, v) in hdr_map {
                    if let (Some(ks), Some(vs)) = (
                        k.as_str(),
                        match v {
                            Value::String(s) => Some(s.clone()),
                            Value::Number(n) => Some(n.to_string()),
                            Value::Bool(b) => Some(b.to_string()),
                            _ => None,
                        },
                    ) {
                        headers.insert(ks.to_string(), vs);
                    }
                }
            }
            (
                ProtocolType::Http,
                ProtocolConfig::Http(HttpConfig {
                    username: get_string(map, "username"),
                    password: get_string(map, "password"),
                    headers,
                }),
                tls,
                None,
            )
        }
        other => return Err(ParseError::UnsupportedScheme(format!("clash:{other}"))),
    };

    let ipv4_only_egress = get_string(map, "ip-version")
        .or_else(|| get_string(map, "ip_version"))
        .and_then(|v| {
            let lower = v.trim().to_ascii_lowercase();
            if lower == "ipv4" || lower == "ipv4_only" {
                Some(true)
            } else {
                None
            }
        });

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
}
