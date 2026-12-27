use super::*;

pub(super) fn map_singbox_ss_plugin(raw: &str) -> Option<&'static str> {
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

pub(super) fn compile_singbox_outbound(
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
            if let Some(window) = hy.recv_window_conn {
                ob["recv_window_conn"] = json!(window);
            }
            if let Some(window) = hy.recv_window {
                ob["recv_window"] = json!(window);
            }
            if let Some(disable) = hy.disable_mtu_discovery {
                ob["disable_mtu_discovery"] = json!(disable);
            }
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
