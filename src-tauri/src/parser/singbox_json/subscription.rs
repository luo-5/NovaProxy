use super::*;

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
