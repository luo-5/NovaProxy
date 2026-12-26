use super::*;

pub(super) fn compile_mihomo_proxy_yaml(
    node: &ProxyNode,
    yaml_name: &str,
    id_to_name: &HashMap<String, String>,
    dialer_edges: &HashMap<String, String>,
) -> Option<String> {
    if matches!(
        node.transport_kind(),
        crate::model::node::TransportKind::Quic | crate::model::node::TransportKind::Mkcp
    ) {
        return None;
    }
    let mut s = String::with_capacity(256);
    s.push_str(&format!("  - name: \"{}\"\n", escape_yaml(yaml_name)));

    match &node.settings {
        ProtocolConfig::Shadowsocks(ss) => {
            s.push_str("    type: ss\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    cipher: \"{}\"\n", escape_yaml(&ss.method)));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&ss.password)
            ));
            s.push_str("    udp: true\n");
            if ss.uot == Some(true) {
                s.push_str("    udp-over-tcp: true\n");
            }
            if let Some(plugin) = &ss.plugin {
                let mihomo_plugin = match plugin.trim() {
                    "obfs-local" | "simple-obfs" => "obfs",
                    other => other,
                };
                if !mihomo_plugin.is_empty() {
                    s.push_str(&format!("    plugin: \"{}\"\n", escape_yaml(mihomo_plugin)));
                    if let Some(opts) = &ss.plugin_opts {
                        let safe_opts: Vec<(String, String)> =
                            parse_ss_plugin_opts_map(mihomo_plugin, opts)
                                .into_iter()
                                .filter(|(k, _)| is_safe_http_header_key(k))
                                .map(|(k, v)| (k.trim().to_string(), v))
                                .collect();
                        if !safe_opts.is_empty() {
                            s.push_str("    plugin-opts:\n");
                            for (k, v) in safe_opts {
                                let safe_k = escape_yaml(&k);
                                if v == "true" || v == "false" {
                                    s.push_str(&format!("      {safe_k}: {v}\n"));
                                } else {
                                    s.push_str(&format!(
                                        "      {safe_k}: \"{}\"\n",
                                        escape_yaml(&v)
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            append_mihomo_smux_yaml(&mut s, node.multiplex.as_ref());
        }
        ProtocolConfig::ShadowsocksR(ssr) => {
            s.push_str("    type: ssr\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    cipher: \"{}\"\n", escape_yaml(&ssr.method)));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&ssr.password)
            ));
            s.push_str(&format!(
                "    protocol: \"{}\"\n",
                escape_yaml(&ssr.protocol)
            ));
            if let Some(pp) = &ssr.protocol_param {
                s.push_str(&format!("    protocol-param: \"{}\"\n", escape_yaml(pp)));
            }
            s.push_str(&format!("    obfs: \"{}\"\n", escape_yaml(&ssr.obfs)));
            if let Some(op) = &ssr.obfs_param {
                s.push_str(&format!("    obfs-param: \"{}\"\n", escape_yaml(op)));
            }
            s.push_str("    udp: true\n");
        }
        ProtocolConfig::Vmess(vm) => {
            s.push_str("    type: vmess\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    uuid: \"{}\"\n", escape_yaml(&vm.uuid)));
            s.push_str(&format!("    alterId: {}\n", vm.alter_id));
            s.push_str(&format!("    cipher: \"{}\"\n", escape_yaml(&vm.security)));
            if let Some(pe) = &vm.packet_encoding {
                let trimmed = pe.trim();
                if !trimmed.is_empty() {
                    s.push_str(&format!(
                        "    packet-encoding: \"{}\"\n",
                        escape_yaml(trimmed)
                    ));
                }
            }
            s.push_str("    udp: true\n");
            append_mihomo_tls_yaml(&mut s, node.tls.as_ref(), &node.server);
            append_mihomo_transport_yaml(&mut s, node.transport.as_ref());
            append_mihomo_smux_yaml(&mut s, node.multiplex.as_ref());
        }
        ProtocolConfig::Vless(vl) => {
            s.push_str("    type: vless\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    uuid: \"{}\"\n", escape_yaml(&vl.uuid)));
            let is_vision = vl
                .flow
                .as_deref()
                .is_some_and(|f| f.to_ascii_lowercase().contains("vision"));
            if let Some(flow) = &vl.flow {
                let trimmed = flow.trim();
                if !trimmed.is_empty() {
                    s.push_str(&format!("    flow: \"{}\"\n", escape_yaml(trimmed)));
                }
            }
            let enc = vl.encryption.trim();
            if !enc.is_empty() && !enc.eq_ignore_ascii_case("none") {
                s.push_str(&format!("    encryption: \"{}\"\n", escape_yaml(enc)));
            }
            if let Some(pe) = &vl.packet_encoding {
                let trimmed = pe.trim();
                if !trimmed.is_empty() {
                    s.push_str(&format!(
                        "    packet-encoding: \"{}\"\n",
                        escape_yaml(trimmed)
                    ));
                }
            }
            s.push_str("    udp: true\n");
            append_mihomo_tls_yaml(&mut s, node.tls.as_ref(), &node.server);
            append_mihomo_transport_yaml(&mut s, node.transport.as_ref());
            if !is_vision {
                append_mihomo_smux_yaml(&mut s, node.multiplex.as_ref());
            }
        }
        ProtocolConfig::Trojan(tr) => {
            s.push_str("    type: trojan\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&tr.password)
            ));
            s.push_str("    udp: true\n");
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
            append_mihomo_transport_yaml(&mut s, node.transport.as_ref());
            append_mihomo_smux_yaml(&mut s, node.multiplex.as_ref());
        }
        ProtocolConfig::Hysteria(hy) => {
            s.push_str("    type: hysteria\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            if let Some(auth) = &hy.auth_str {
                s.push_str(&format!("    auth-str: \"{}\"\n", escape_yaml(auth)));
            }
            if let Some(proto) = &hy.protocol {
                if !proto.is_empty() {
                    s.push_str(&format!("    protocol: \"{}\"\n", escape_yaml(proto)));
                }
            }
            s.push_str(&format!("    up: \"{} Mbps\"\n", hy.up_mbps));
            s.push_str(&format!("    down: \"{} Mbps\"\n", hy.down_mbps));
            if let Some(obfs) = &hy.obfs {
                if !obfs.is_empty() {
                    s.push_str(&format!("    obfs: \"{}\"\n", escape_yaml(obfs)));
                }
            }
            if let Some(rwc) = hy.recv_window_conn {
                s.push_str(&format!("    recv-window-conn: {}\n", rwc));
            }
            if let Some(rw) = hy.recv_window {
                s.push_str(&format!("    recv-window: {}\n", rw));
            }
            if let Some(dmd) = hy.disable_mtu_discovery {
                s.push_str(&format!("    disable_mtu_discovery: {}\n", dmd));
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::Hysteria2(hy2) => {
            s.push_str("    type: hysteria2\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            if let Some(ports_raw) = &hy2.ports {
                let normalized = ports_raw
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(|p| p.replace(':', "-"))
                    .collect::<Vec<_>>()
                    .join(",");
                if !normalized.is_empty() {
                    s.push_str(&format!("    ports: \"{}\"\n", escape_yaml(&normalized)));
                }
            }
            if let Some(hop) = hy2.hop_interval {
                if hop > 0 {
                    s.push_str(&format!("    hop-interval: {}\n", hop));
                }
            }
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&hy2.password)
            ));
            if let Some(up) = hy2.up_mbps {
                s.push_str(&format!("    up: \"{} Mbps\"\n", up));
            }
            if let Some(down) = hy2.down_mbps {
                s.push_str(&format!("    down: \"{} Mbps\"\n", down));
            }
            if let (Some(ot), Some(op)) = (&hy2.obfs_type, &hy2.obfs_password) {
                s.push_str(&format!("    obfs: \"{}\"\n", escape_yaml(ot)));
                s.push_str(&format!("    obfs-password: \"{}\"\n", escape_yaml(op)));
            }
            if let Some(dmd) = hy2.disable_mtu_discovery {
                s.push_str(&format!("    disable-mtu-discovery: {}\n", dmd));
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::Tuic(tuic) => {
            s.push_str("    type: tuic\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    uuid: \"{}\"\n", escape_yaml(&tuic.uuid)));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&tuic.password)
            ));
            if let Some(cc) = &tuic.congestion_control {
                s.push_str(&format!(
                    "    congestion-controller: \"{}\"\n",
                    escape_yaml(cc)
                ));
            }
            if let Some(mode) = &tuic.udp_relay_mode {
                s.push_str(&format!("    udp-relay-mode: \"{}\"\n", escape_yaml(mode)));
            }
            if let Some(hb) = &tuic.heartbeat {
                if let Some(ms) = parse_go_duration_to_ms(hb, true) {
                    if ms > 0 {
                        s.push_str(&format!("    heartbeat-interval: {}\n", ms));
                    }
                }
            }
            s.push_str(&format!(
                "    reduce-rtt: {}\n",
                tuic.zero_rtt_handshake.unwrap_or(false)
            ));
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::WireGuard(wg) => {
            append_mihomo_wireguard_base(
                &mut s,
                &node.server,
                node.port,
                &wg.local_address,
                &wg.private_key,
                &wg.public_key,
                wg.preshared_key.as_deref(),
                wg.reserved,
                wg.mtu,
                wg.persistent_keepalive,
            );
        }
        ProtocolConfig::AmneziaWg(awg) => {
            append_mihomo_wireguard_base(
                &mut s,
                &node.server,
                node.port,
                &awg.local_address,
                &awg.private_key,
                &awg.public_key,
                awg.preshared_key.as_deref(),
                awg.reserved,
                awg.mtu,
                awg.persistent_keepalive,
            );
            let has_awg_opts = awg.jc.is_some()
                || awg.jmin.is_some()
                || awg.jmax.is_some()
                || awg.s1.is_some()
                || awg.s2.is_some()
                || awg.h1.is_some()
                || awg.h2.is_some()
                || awg.h3.is_some()
                || awg.h4.is_some();
            if has_awg_opts {
                s.push_str("    amnezia-wg-option:\n");
                if let Some(v) = awg.jc {
                    s.push_str(&format!("      jc: {v}\n"));
                }
                if let Some(v) = awg.jmin {
                    s.push_str(&format!("      jmin: {v}\n"));
                }
                if let Some(v) = awg.jmax {
                    s.push_str(&format!("      jmax: {v}\n"));
                }
                if let Some(v) = awg.s1 {
                    s.push_str(&format!("      s1: {v}\n"));
                }
                if let Some(v) = awg.s2 {
                    s.push_str(&format!("      s2: {v}\n"));
                }
                if let Some(v) = awg.h1 {
                    s.push_str(&format!("      h1: {v}\n"));
                }
                if let Some(v) = awg.h2 {
                    s.push_str(&format!("      h2: {v}\n"));
                }
                if let Some(v) = awg.h3 {
                    s.push_str(&format!("      h3: {v}\n"));
                }
                if let Some(v) = awg.h4 {
                    s.push_str(&format!("      h4: {v}\n"));
                }
            }
        }
        ProtocolConfig::AnyTls(atls) => {
            s.push_str("    type: anytls\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&atls.password)
            ));
            if let Some(chk) = &atls.idle_session_check_interval {
                if let Some(ms) = parse_go_duration_to_ms(chk, false) {
                    let secs = (ms / 1000).max(1);
                    s.push_str(&format!("    idle-session-check-interval: {}\n", secs));
                }
            }
            if let Some(timeout) = &atls.idle_session_timeout {
                if let Some(ms) = parse_go_duration_to_ms(timeout, false) {
                    let secs = (ms / 1000).max(1);
                    s.push_str(&format!("    idle-session-timeout: {}\n", secs));
                }
            }
            if let Some(min_idle) = atls.min_idle_session {
                s.push_str(&format!("    min-idle-session: {}\n", min_idle));
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::Snell(snell) => {
            s.push_str("    type: snell\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    psk: \"{}\"\n", escape_yaml(&snell.psk)));
            s.push_str(&format!("    version: {}\n", snell.version));
            if let Some(m) = &snell.obfs_mode {
                if !m.trim().is_empty() {
                    s.push_str("    obfs-opts:\n");
                    s.push_str(&format!("      mode: \"{}\"\n", escape_yaml(m.trim())));
                    if let Some(h) = &snell.obfs_host {
                        if !h.trim().is_empty() {
                            s.push_str(&format!("      host: \"{}\"\n", escape_yaml(h.trim())));
                        }
                    }
                }
            }
        }
        ProtocolConfig::Mieru(mieru) => {
            s.push_str("    type: mieru\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    transport: \"{}\"\n",
                escape_yaml(&mieru.transport)
            ));
            if let Some(pr) = &mieru.port_range {
                if !pr.is_empty() {
                    s.push_str(&format!("    port-range: \"{}\"\n", escape_yaml(pr)));
                }
            }
            if let Some(mux) = &mieru.multiplexing {
                if !mux.is_empty() {
                    s.push_str(&format!("    multiplexing: \"{}\"\n", escape_yaml(mux)));
                }
            }
            s.push_str(&format!(
                "    username: \"{}\"\n",
                escape_yaml(&mieru.username)
            ));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&mieru.password)
            ));
        }
        ProtocolConfig::Ssh(ssh) => {
            s.push_str("    type: ssh\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    username: \"{}\"\n", escape_yaml(&ssh.user)));
            if let Some(p) = &ssh.password {
                s.push_str(&format!("    password: \"{}\"\n", escape_yaml(p)));
            }
            if let Some(pk) = &ssh.private_key {
                s.push_str(&format!("    private-key: \"{}\"\n", escape_yaml(pk)));
            }
            if let Some(pp) = &ssh.private_key_passphrase {
                s.push_str(&format!(
                    "    private-key-passphrase: \"{}\"\n",
                    escape_yaml(pp)
                ));
            }
            if !ssh.host_key.is_empty() {
                s.push_str(&format!(
                    "    host-key: {}\n",
                    format_yaml_string_list(&ssh.host_key)
                ));
            }
            if !ssh.host_key_algorithms.is_empty() {
                s.push_str(&format!(
                    "    host-key-algorithms: {}\n",
                    format_yaml_string_list(&ssh.host_key_algorithms)
                ));
            }
        }
        ProtocolConfig::Socks5(s5) => {
            s.push_str("    type: socks5\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            if let Some(u) = &s5.username {
                if !u.is_empty() {
                    s.push_str(&format!("    username: \"{}\"\n", escape_yaml(u)));
                    if let Some(p) = &s5.password {
                        s.push_str(&format!("    password: \"{}\"\n", escape_yaml(p)));
                    }
                }
            }
            s.push_str(&format!("    udp: {}\n", s5.udp));
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, false);
        }
        ProtocolConfig::Http(http) => {
            s.push_str("    type: http\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            if let Some(u) = &http.username {
                if !u.is_empty() {
                    s.push_str(&format!("    username: \"{}\"\n", escape_yaml(u)));
                    if let Some(p) = &http.password {
                        s.push_str(&format!("    password: \"{}\"\n", escape_yaml(p)));
                    }
                }
            }
            if !http.headers.is_empty() {
                s.push_str("    headers:\n");
                for (k, v) in &http.headers {
                    if is_safe_http_header_key(k) {
                        s.push_str(&format!(
                            "      \"{}\": \"{}\"\n",
                            escape_yaml(k.trim()),
                            escape_yaml(v)
                        ));
                    }
                }
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, false);
        }
        ProtocolConfig::Naive(naive) => {
            // Deliberate HTTP CONNECT + TLS fallback (`type: http`), NOT the NaiveProxy protocol.
            // Kept in sync with generator/singbox.rs and the DEGRADED note in core/capabilities.rs.
            s.push_str("    type: http\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    username: \"{}\"\n",
                escape_yaml(&naive.username)
            ));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&naive.password)
            ));
            if let Some(tls) = &node.tls {
                append_mihomo_tls_fields(&mut s, Some(tls), &node.server, false);
            } else {
                s.push_str("    tls: true\n");
                s.push_str(&format!("    sni: \"{}\"\n", escape_yaml(&node.server)));
            }
            if !naive.extra_headers.is_empty() {
                s.push_str("    headers:\n");
                for (k, v) in &naive.extra_headers {
                    if is_safe_http_header_key(k) {
                        s.push_str(&format!(
                            "      \"{}\": \"{}\"\n",
                            escape_yaml(k.trim()),
                            escape_yaml(v)
                        ));
                    }
                }
            }
        }
        ProtocolConfig::ShadowTls(stls) => {
            let inner_method = stls
                .inner_method
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or("aes-128-gcm");
            let inner_pass = stls
                .inner_password
                .as_deref()
                .filter(|p| !p.is_empty())
                .unwrap_or(&stls.password);
            let host = node
                .tls
                .as_ref()
                .and_then(|t| t.server_name.as_deref())
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .unwrap_or(&node.server);

            s.push_str("    type: ss\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    cipher: \"{}\"\n", escape_yaml(inner_method)));
            s.push_str(&format!("    password: \"{}\"\n", escape_yaml(inner_pass)));
            s.push_str("    udp: true\n");
            s.push_str("    plugin: shadow-tls\n");
            if let Some(fp) = node.tls.as_ref().and_then(|t| t.fingerprint.as_deref()) {
                if !fp.trim().is_empty() {
                    s.push_str(&format!(
                        "    client-fingerprint: \"{}\"\n",
                        escape_yaml(fp.trim())
                    ));
                }
            }
            s.push_str("    plugin-opts:\n");
            s.push_str(&format!("      host: \"{}\"\n", escape_yaml(host)));
            s.push_str(&format!(
                "      password: \"{}\"\n",
                escape_yaml(&stls.password)
            ));
            s.push_str(&format!("      version: {}\n", stls.version));
        }
        ProtocolConfig::TrustTunnel(tt) => {
            s.push_str("    type: trusttunnel\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    username: \"{}\"\n",
                escape_yaml(&tt.username)
            ));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&tt.password)
            ));
            s.push_str(&format!("    quic: {}\n", tt.quic));
            if let Some(hc) = tt.health_check {
                s.push_str(&format!("    health-check: {}\n", hc));
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::Masque(mq) => {
            s.push_str("    type: masque\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    private-key: \"{}\"\n",
                escape_yaml(&mq.private_key)
            ));
            s.push_str(&format!(
                "    public-key: \"{}\"\n",
                escape_yaml(&mq.public_key)
            ));
            let ipv4 = mq
                .local_address
                .iter()
                .find(|a| !a.contains(':'))
                .and_then(|a| a.split('/').next())
                .unwrap_or("172.16.0.2");
            s.push_str(&format!("    ip: \"{}\"\n", escape_yaml(ipv4)));
            if let Some(ipv6) = mq
                .local_address
                .iter()
                .find(|a| a.contains(':'))
                .and_then(|a| a.split('/').next())
            {
                s.push_str(&format!("    ipv6: \"{}\"\n", escape_yaml(ipv6)));
            }
            if let Some(mtu) = mq.mtu {
                s.push_str(&format!("    mtu: {}\n", mtu));
            }
            s.push_str("    udp: true\n");
            if let Some(cc) = &mq.congestion_control {
                if !cc.trim().is_empty() {
                    s.push_str(&format!(
                        "    congestion-controller: \"{}\"\n",
                        escape_yaml(cc.trim())
                    ));
                }
            }
        }
        ProtocolConfig::Sudoku(sk) => {
            s.push_str("    type: sudoku\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    key: \"{}\"\n", escape_yaml(&sk.key)));
            if let Some(aead) = &sk.aead_method {
                if !aead.trim().is_empty() {
                    s.push_str(&format!(
                        "    aead-method: \"{}\"\n",
                        escape_yaml(aead.trim())
                    ));
                }
            }
            if let Some(pmin) = sk.padding_min {
                s.push_str(&format!("    padding-min: {}\n", pmin));
            }
            if let Some(pmax) = sk.padding_max {
                s.push_str(&format!("    padding-max: {}\n", pmax));
            }
            if let Some(tt) = &sk.table_type {
                if !tt.trim().is_empty() {
                    s.push_str(&format!("    table-type: \"{}\"\n", escape_yaml(tt.trim())));
                }
            }
        }
        ProtocolConfig::Tailscale(_) | ProtocolConfig::Tor(_) => {
            return None;
        }
    }

    if node.ipv4_only_egress == Some(true) {
        s.push_str("    ip-version: ipv4\n");
    }

    if let Some(target_id) = dialer_edges.get(&node.id) {
        if !crate::generator::has_dialer_cycle(&node.id, target_id, dialer_edges) {
            if let Some(resolved_name) = id_to_name.get(target_id) {
                s.push_str(&format!(
                    "    dialer-proxy: \"{}\"\n",
                    escape_yaml(resolved_name)
                ));
            }
        }
    }

    Some(s)
}
