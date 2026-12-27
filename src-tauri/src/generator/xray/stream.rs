use super::*;

pub(super) fn compile_xray_stream_settings(node: &ProxyNode, dialer_proxy: Option<&str>) -> Value {
    let mut stream = Map::new();

    let network_str = match node.transport_kind() {
        crate::model::node::TransportKind::Tcp => "tcp",
        crate::model::node::TransportKind::Ws => "ws",
        crate::model::node::TransportKind::Grpc => "grpc",
        crate::model::node::TransportKind::Http => "http",
        crate::model::node::TransportKind::HttpUpgrade => "httpupgrade",
        crate::model::node::TransportKind::Xhttp => "xhttp",
        crate::model::node::TransportKind::Mkcp => "mkcp",
        crate::model::node::TransportKind::Quic => "quic",
    };
    stream.insert("network".to_string(), json!(network_str));

    // Security & TLS / REALITY
    if let Some(tls) = &node.tls {
        if tls.enabled {
            if let Some(RealityConfig {
                public_key,
                short_id,
                spider_x,
                ..
            }) = &tls.reality
            {
                stream.insert("security".to_string(), json!("reality"));
                let sni = tls.server_name.as_deref().unwrap_or(&node.server);
                stream.insert(
                    "realitySettings".to_string(),
                    json!({
                        "show": false,
                        "fingerprint": tls
                            .fingerprint
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("chrome"),
                        "serverName": sni,
                        "publicKey": public_key,
                        "shortId": short_id,
                        "spiderX": spider_x.as_deref().unwrap_or("")
                    }),
                );
            } else {
                stream.insert("security".to_string(), json!("tls"));
                let sni = tls.server_name.as_deref().unwrap_or(&node.server);
                let mut tls_settings = json!({
                    "serverName": sni,
                    "allowInsecure": tls.insecure
                });
                if !tls.alpn.is_empty() {
                    tls_settings["alpn"] = json!(tls.alpn);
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
                stream.insert("tlsSettings".to_string(), tls_settings);
            }
            if tls.fragment == Some(true) {
                stream.insert(
                    "finalmask".to_string(),
                    json!({
                        "tcp": [
                            {
                                "type": "fragment",
                                "settings": {
                                    "packets": "tlshello",
                                    "length": "100-200",
                                    "interval": "10-20"
                                }
                            }
                        ]
                    }),
                );
            }
        } else {
            stream.insert("security".to_string(), json!("none"));
        }
    } else {
        stream.insert("security".to_string(), json!("none"));
    }

    // Transport specific settings
    if let Some(transport) = &node.transport {
        match transport {
            TransportConfig::Ws {
                path,
                host,
                headers,
                ..
            } => {
                // Xray 26.x uses a dedicated host field. Older imports may
                // still carry a case variant of Host in the header map.
                let mut ws_host = host.as_ref();
                let mut ws_headers = Map::new();
                for (key, value) in headers {
                    if key.eq_ignore_ascii_case("host") {
                        ws_host.get_or_insert(value);
                    } else {
                        ws_headers.insert(key.clone(), json!(value));
                    }
                }
                let mut ws = json!({ "path": path, "headers": ws_headers });
                if let Some(h) = ws_host {
                    ws["host"] = json!(h);
                }
                stream.insert("wsSettings".to_string(), ws);
            }
            TransportConfig::Grpc {
                service_name,
                multi_mode,
                authority,
            } => {
                let mut grpc_obj = json!({
                    "serviceName": service_name,
                    "multiMode": multi_mode
                });
                if let Some(auth) = authority {
                    grpc_obj["authority"] = json!(auth);
                }
                stream.insert("grpcSettings".to_string(), grpc_obj);
            }
            TransportConfig::Xhttp {
                path,
                host,
                mode,
                extra,
            } => {
                let mut xhttp_obj = json!({
                    "path": path
                });
                if let Some(h) = host {
                    xhttp_obj["host"] = json!(h);
                }
                if let Some(m) = mode {
                    xhttp_obj["mode"] = json!(m);
                }
                if let Some(ex) = extra {
                    let trimmed = ex.trim();
                    if !trimmed.is_empty() {
                        if let Ok(parsed_obj) = serde_json::from_str::<Value>(trimmed) {
                            if parsed_obj.is_object() {
                                xhttp_obj["extra"] = parsed_obj;
                            }
                        }
                    }
                }
                stream.insert("xhttpSettings".to_string(), xhttp_obj);
            }
            TransportConfig::Mkcp {
                seed,
                header_type,
                mtu,
                tti,
                uplink_capacity,
                downlink_capacity,
                congestion,
            } => {
                let mut mkcp_obj = json!({
                    "congestion": congestion
                });
                if let Some(s) = seed {
                    mkcp_obj["seed"] = json!(s);
                }
                if let Some(ht) = header_type {
                    mkcp_obj["header"] = json!({ "type": ht });
                }
                if let Some(m) = mtu {
                    mkcp_obj["mtu"] = json!(m);
                }
                if let Some(t) = tti {
                    mkcp_obj["tti"] = json!(t);
                }
                if let Some(up) = uplink_capacity {
                    mkcp_obj["uplinkCapacity"] = json!(up);
                }
                if let Some(down) = downlink_capacity {
                    mkcp_obj["downlinkCapacity"] = json!(down);
                }
                stream.insert("kcpSettings".to_string(), mkcp_obj);
            }
            TransportConfig::HttpUpgrade { host, path, .. } => {
                let mut up_obj = json!({
                    "path": path
                });
                if let Some(h) = host {
                    up_obj["host"] = json!(h);
                }
                stream.insert("httpupgradeSettings".to_string(), up_obj);
            }
            TransportConfig::Tcp {
                header_type,
                http_host,
                http_path,
            } if header_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("http")) =>
            {
                let mut req = Map::new();
                req.insert(
                    "path".to_string(),
                    json!([http_path.as_deref().unwrap_or("/")]),
                );
                if !http_host.is_empty() {
                    req.insert("headers".to_string(), json!({ "Host": http_host }));
                }
                stream.insert(
                    "tcpSettings".to_string(),
                    json!({
                        "header": {
                            "type": "http",
                            "request": Value::Object(req)
                        }
                    }),
                );
            }
            _ => {}
        }
    }

    if let Some(dp) = dialer_proxy {
        stream.insert("sockopt".to_string(), json!({ "dialerProxy": dp }));
    }

    Value::Object(stream)
}
