use super::*;

pub(super) fn append_mihomo_tls_yaml(s: &mut String, tls: Option<&TlsConfig>, default_sni: &str) {
    append_mihomo_tls_fields(s, tls, default_sni, false);
}

pub(super) fn append_mihomo_tls_fields(
    s: &mut String,
    tls: Option<&TlsConfig>,
    default_sni: &str,
    implicit_tls: bool,
) {
    let Some(tls) = tls else {
        if implicit_tls {
            s.push_str(&format!("    sni: \"{}\"\n", escape_yaml(default_sni)));
        }
        return;
    };
    if !tls.enabled && !implicit_tls {
        return;
    }
    let sni = tls.server_name.as_deref().unwrap_or(default_sni);
    if implicit_tls {
        s.push_str(&format!("    sni: \"{}\"\n", escape_yaml(sni)));
    } else {
        s.push_str("    tls: true\n");
        s.push_str(&format!("    servername: \"{}\"\n", escape_yaml(sni)));
    }
    if tls.insecure {
        s.push_str("    skip-cert-verify: true\n");
    }
    if !tls.alpn.is_empty() {
        s.push_str(&format!(
            "    alpn: {}\n",
            format_yaml_string_list(&tls.alpn)
        ));
    }
    let effective_fp = tls
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|fp| !fp.is_empty())
        .or(if tls.reality.is_some() {
            Some("chrome")
        } else {
            None
        });
    if let Some(fp) = effective_fp {
        s.push_str(&format!(
            "    client-fingerprint: \"{}\"\n",
            escape_yaml(fp)
        ));
    }
    if let Some(RealityConfig {
        public_key,
        short_id,
        support_x25519mlkem768,
        ..
    }) = &tls.reality
    {
        s.push_str("    reality-opts:\n");
        s.push_str(&format!(
            "      public-key: \"{}\"\n",
            escape_yaml(public_key)
        ));
        s.push_str(&format!("      short-id: \"{}\"\n", escape_yaml(short_id)));
        if *support_x25519mlkem768 == Some(true) {
            s.push_str("      support-x25519mlkem768: true\n");
        }
    }
    if let Some(ech) = &tls.ech_config {
        let trimmed = ech.trim();
        if !trimmed.is_empty() {
            s.push_str("    ech-opts:\n");
            s.push_str("      enable: true\n");
            s.push_str(&format!("      config: \"{}\"\n", escape_yaml(trimmed)));
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn append_mihomo_wireguard_base(
    s: &mut String,
    server: &str,
    port: u16,
    local_address: &[String],
    private_key: &str,
    public_key: &str,
    preshared_key: Option<&str>,
    reserved: Option<[u8; 3]>,
    mtu: Option<u16>,
    persistent_keepalive: Option<u16>,
) {
    s.push_str("    type: wireguard\n");
    s.push_str(&format!("    server: \"{}\"\n", escape_yaml(server)));
    s.push_str(&format!("    port: {}\n", port));
    let ipv4 = local_address
        .iter()
        .find(|a| !a.contains(':'))
        .and_then(|a| a.split('/').next())
        .unwrap_or("10.0.0.2");
    s.push_str(&format!("    ip: \"{}\"\n", escape_yaml(ipv4)));
    if let Some(ipv6) = local_address
        .iter()
        .find(|a| a.contains(':'))
        .and_then(|a| a.split('/').next())
    {
        s.push_str(&format!("    ipv6: \"{}\"\n", escape_yaml(ipv6)));
    }
    s.push_str(&format!(
        "    private-key: \"{}\"\n",
        escape_yaml(private_key)
    ));
    s.push_str(&format!(
        "    public-key: \"{}\"\n",
        escape_yaml(public_key)
    ));
    if let Some(psk) = preshared_key {
        if !psk.trim().is_empty() {
            s.push_str(&format!("    pre-shared-key: \"{}\"\n", escape_yaml(psk)));
        }
    }
    if let Some(res) = reserved {
        s.push_str(&format!(
            "    reserved: [{}, {}, {}]\n",
            res[0], res[1], res[2]
        ));
    }
    if let Some(mtu) = mtu {
        s.push_str(&format!("    mtu: {}\n", mtu));
    }
    if let Some(ka) = persistent_keepalive {
        if ka > 0 {
            s.push_str(&format!("    persistent-keepalive: {}\n", ka));
        }
    }
    s.push_str("    udp: true\n");
}

pub(super) fn append_mihomo_smux_yaml(s: &mut String, multiplex: Option<&MultiplexConfig>) {
    let Some(mux) = multiplex else { return };
    if !mux.enabled {
        return;
    }
    let proto = if mux.protocol.trim().is_empty() {
        "h2mux"
    } else {
        mux.protocol.trim()
    };
    s.push_str("    smux:\n");
    s.push_str("      enabled: true\n");
    s.push_str(&format!("      protocol: \"{}\"\n", escape_yaml(proto)));
    if let Some(mc) = mux.max_connections {
        if mc > 0 {
            s.push_str(&format!("      max-connections: {}\n", mc));
        }
    }
    if let Some(ms) = mux.min_streams {
        if ms > 0 {
            s.push_str(&format!("      min-streams: {}\n", ms));
        }
    }
    if mux.padding {
        s.push_str("      padding: true\n");
    }
    if mux.brutal_up_mbps.is_some() || mux.brutal_down_mbps.is_some() {
        s.push_str("      brutal-opts:\n");
        s.push_str("        enabled: true\n");
        if let Some(up) = mux.brutal_up_mbps {
            s.push_str(&format!("        up: {}\n", up));
        }
        if let Some(down) = mux.brutal_down_mbps {
            s.push_str(&format!("        down: {}\n", down));
        }
    }
}

pub(super) fn append_mihomo_transport_yaml(s: &mut String, transport: Option<&TransportConfig>) {
    let Some(transport) = transport else { return };
    match transport {
        TransportConfig::Ws {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            s.push_str("    network: ws\n");
            s.push_str("    ws-opts:\n");
            s.push_str(&format!("      path: \"{}\"\n", escape_yaml(path)));
            let mut merged_headers = headers.clone();
            if let Some(h) = host {
                merged_headers.insert("Host".to_string(), h.clone());
            }
            if !merged_headers.is_empty() {
                s.push_str("      headers:\n");
                for (k, v) in merged_headers {
                    if is_safe_http_header_key(&k) {
                        s.push_str(&format!(
                            "        \"{}\": \"{}\"\n",
                            escape_yaml(k.trim()),
                            escape_yaml(&v)
                        ));
                    }
                }
            }
            if let Some(ed) = max_early_data {
                s.push_str(&format!("      max-early-data: {ed}\n"));
            }
            if let Some(eh) = early_data_header_name {
                if !eh.trim().is_empty() {
                    s.push_str(&format!(
                        "      early-data-header-name: \"{}\"\n",
                        escape_yaml(eh.trim())
                    ));
                }
            }
        }
        TransportConfig::Grpc { service_name, .. } => {
            s.push_str("    network: grpc\n");
            s.push_str("    grpc-opts:\n");
            s.push_str(&format!(
                "      grpc-service-name: \"{}\"\n",
                escape_yaml(service_name)
            ));
        }
        TransportConfig::Http { host, path, .. } => {
            s.push_str("    network: h2\n");
            s.push_str("    h2-opts:\n");
            s.push_str(&format!("      path: \"{}\"\n", escape_yaml(path)));
            if !host.is_empty() {
                s.push_str(&format!("      host: {}\n", format_yaml_string_list(host)));
            }
        }
        TransportConfig::HttpUpgrade {
            host,
            path,
            headers,
        } => {
            // Mihomo implements HTTPUpgrade over `network: ws` with `v2ray-http-upgrade: true`
            s.push_str("    network: ws\n");
            s.push_str("    ws-opts:\n");
            s.push_str(&format!("      path: \"{}\"\n", escape_yaml(path)));
            s.push_str("      v2ray-http-upgrade: true\n");
            let mut merged_headers = headers.clone();
            if let Some(h) = host {
                merged_headers.insert("Host".to_string(), h.clone());
            }
            if !merged_headers.is_empty() {
                s.push_str("      headers:\n");
                for (k, v) in merged_headers {
                    if is_safe_http_header_key(&k) {
                        s.push_str(&format!(
                            "        \"{}\": \"{}\"\n",
                            escape_yaml(k.trim()),
                            escape_yaml(&v)
                        ));
                    }
                }
            }
        }
        TransportConfig::Xhttp {
            host, path, mode, ..
        } => {
            s.push_str("    network: xhttp\n");
            s.push_str("    xhttp-opts:\n");
            s.push_str(&format!("      path: \"{}\"\n", escape_yaml(path)));
            if let Some(h) = host {
                if !h.trim().is_empty() {
                    s.push_str(&format!("      host: \"{}\"\n", escape_yaml(h.trim())));
                }
            }
            if let Some(m) = mode {
                if !m.trim().is_empty() {
                    s.push_str(&format!("      mode: \"{}\"\n", escape_yaml(m.trim())));
                }
            }
        }
        TransportConfig::Tcp {
            header_type,
            http_host,
            http_path,
        } if header_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("http")) =>
        {
            s.push_str("    network: http\n");
            s.push_str("    http-opts:\n");
            s.push_str(&format!(
                "      path: [\"{}\"]\n",
                escape_yaml(http_path.as_deref().unwrap_or("/"))
            ));
            if !http_host.is_empty() {
                s.push_str(&format!(
                    "      headers:\n        Host: {}\n",
                    format_yaml_string_list(http_host)
                ));
            }
        }
        _ => {}
    }
}

pub(super) fn parse_ss_plugin_opts_map(plugin: &str, raw_opts: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in raw_opts.split(';') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match trimmed.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None if trimmed.eq_ignore_ascii_case("tls") && plugin == "v2ray-plugin" => {
                ("tls", "true")
            }
            None => continue,
        };
        let key = match (plugin, raw_k) {
            ("obfs", "obfs") => "mode",
            ("obfs", "obfs-host") => "host",
            _ => raw_k,
        };
        if !key.is_empty() && !raw_v.is_empty() {
            out.push((key.to_string(), raw_v.to_string()));
        }
    }
    out
}

pub(super) fn escape_yaml(s: &str) -> std::borrow::Cow<'_, str> {
    if !s
        .bytes()
        .any(|b| matches!(b, b'\\' | b'"' | b'\n' | b'\r' | b'\t' | 0))
    {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t")
            .replace('\0', ""),
    )
}
