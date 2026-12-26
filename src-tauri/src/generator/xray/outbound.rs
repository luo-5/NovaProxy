use super::*;

pub(super) fn is_xray_supported(node: &ProxyNode) -> bool {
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
    (!crate::generator::has_dialer_cycle(&node.id, &candidate, dialer_edges)).then_some(candidate)
}

pub(super) fn compile_xray_outbound(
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
