use super::*;

pub(super) fn apply_singbox_multiplex_if_any(ob: &mut Value, node: &ProxyNode) {
    let Some(mux) = &node.multiplex else {
        return;
    };
    if !mux.enabled {
        return;
    }
    let proto = if mux.protocol.trim().is_empty() {
        "h2mux"
    } else {
        mux.protocol.trim()
    };
    let mut m_obj = json!({
        "enabled": true,
        "protocol": proto
    });
    if let Some(mc) = mux.max_connections {
        if mc > 0 {
            m_obj["max_connections"] = json!(mc);
        }
    }
    if let Some(ms) = mux.min_streams {
        if ms > 0 {
            m_obj["min_streams"] = json!(ms);
        }
    }
    if mux.padding {
        m_obj["padding"] = json!(true);
    }
    if mux.brutal_up_mbps.is_some() || mux.brutal_down_mbps.is_some() {
        let mut brutal = json!({ "enabled": true });
        if let Some(up) = mux.brutal_up_mbps {
            brutal["up_mbps"] = json!(up);
        }
        if let Some(down) = mux.brutal_down_mbps {
            brutal["down_mbps"] = json!(down);
        }
        m_obj["brutal"] = brutal;
    }
    ob["multiplex"] = m_obj;
}

pub(super) fn apply_detour_if_any(
    ob: &mut Value,
    node: &ProxyNode,
    runnable_tags: &HashSet<String>,
    name_to_tag: &HashMap<&str, &str>,
    dialer_edges: &HashMap<String, String>,
) {
    if let Some(dialer) = &node.dialer_proxy {
        let trimmed = dialer.trim();
        if trimmed.is_empty() || trimmed == node.id {
            return;
        }
        let target_tag = if runnable_tags.contains(trimmed) {
            Some(trimmed.to_string())
        } else {
            name_to_tag
                .get(trimmed)
                .copied()
                .filter(|t| *t != node.id)
                .map(str::to_owned)
        };
        if let Some(t) = target_tag {
            if !crate::generator::has_dialer_cycle(&node.id, &t, dialer_edges) {
                ob["detour"] = json!(t);
            }
        }
    }
}

pub(super) fn compile_singbox_tls(tls: &TlsConfig) -> Value {
    compile_singbox_tls_opts(tls, true)
}

pub(super) fn compile_required_singbox_tls(node: &ProxyNode, allow_utls: bool) -> Value {
    if let Some(tls) = &node.tls {
        let mut obj = compile_singbox_tls_opts(tls, allow_utls);
        if obj
            .get("server_name")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            obj["server_name"] = json!(node.server);
        }
        obj
    } else {
        json!({ "enabled": true, "server_name": node.server })
    }
}

fn compile_singbox_tls_opts(tls: &TlsConfig, allow_utls: bool) -> Value {
    let mut obj = json!({
        "enabled": true
    });
    if let Some(sni) = &tls.server_name {
        obj["server_name"] = json!(sni);
    }
    if tls.insecure {
        obj["insecure"] = json!(true);
    }
    if !tls.alpn.is_empty() {
        obj["alpn"] = json!(tls.alpn);
    }

    if allow_utls {
        let explicit_fp = tls
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|fp| !fp.is_empty());
        let effective_fp = explicit_fp.or(if tls.reality.is_some() {
            Some("chrome")
        } else {
            None
        });
        if let Some(fp) = effective_fp {
            obj["utls"] = json!({
                "enabled": true,
                "fingerprint": fp
            });
        }
    }

    if let Some(RealityConfig {
        public_key,
        short_id,
        ..
    }) = &tls.reality
    {
        obj["reality"] = json!({
            "enabled": true,
            "public_key": public_key,
            "short_id": short_id
        });
    }

    if let Some(ech) = &tls.ech_config {
        let trimmed = ech.trim();
        if !trimmed.is_empty() {
            let lines: Vec<String> = if trimmed.contains("-----BEGIN") {
                trimmed
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(ToString::to_string)
                    .collect()
            } else {
                vec![
                    "-----BEGIN ECH CONFIGS-----".to_string(),
                    trimmed.to_string(),
                    "-----END ECH CONFIGS-----".to_string(),
                ]
            };
            obj["ech"] = json!({
                "enabled": true,
                "config": lines
            });
        }
    }

    if tls.fragment == Some(true) {
        obj["fragment"] = json!(true);
        obj["fragment_fallback_delay"] = json!("500ms");
    }

    obj
}

pub(super) fn compile_singbox_transport(transport: &TransportConfig) -> Option<Value> {
    match transport {
        TransportConfig::Ws {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let mut ws_obj = json!({
                "type": "ws",
                "path": path
            });
            let all_headers = crate::generator::transport_headers(host.as_deref(), headers);
            if !all_headers.is_empty() {
                ws_obj["headers"] = json!(all_headers);
            }
            if let Some(ed) = max_early_data {
                ws_obj["max_early_data"] = json!(ed);
            }
            if let Some(ed_name) = early_data_header_name {
                ws_obj["early_data_header_name"] = json!(ed_name);
            }
            Some(ws_obj)
        }
        TransportConfig::Grpc { service_name, .. } => Some(json!({
            "type": "grpc",
            "service_name": service_name,
            "idle_timeout": "15s",
            "ping_timeout": "15s"
        })),
        TransportConfig::Http {
            host,
            path,
            method,
            headers,
        } => {
            let mut h_obj = json!({
                "type": "http",
                "path": path
            });
            if !host.is_empty() {
                h_obj["host"] = json!(host);
            }
            if let Some(m) = method {
                h_obj["method"] = json!(m);
            }
            if !headers.is_empty() {
                h_obj["headers"] = json!(headers);
            }
            Some(h_obj)
        }
        TransportConfig::Tcp {
            header_type,
            http_host,
            http_path,
        } if header_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("http")) =>
        {
            let mut h_obj = json!({
                "type": "http",
                "path": http_path.as_deref().unwrap_or("/")
            });
            if !http_host.is_empty() {
                h_obj["host"] = json!(http_host);
            }
            Some(h_obj)
        }
        TransportConfig::HttpUpgrade {
            host,
            path,
            headers,
        } => {
            let mut up_obj = json!({
                "type": "httpupgrade",
                "path": path
            });
            let mut headers = crate::generator::transport_headers(host.as_deref(), headers);
            if let Some(h) = headers.remove("Host") {
                up_obj["host"] = json!(h);
            }
            if !headers.is_empty() {
                up_obj["headers"] = json!(headers);
            }
            Some(up_obj)
        }
        TransportConfig::Quic { .. } => Some(json!({
            "type": "quic"
        })),
        _ => None,
    }
}
