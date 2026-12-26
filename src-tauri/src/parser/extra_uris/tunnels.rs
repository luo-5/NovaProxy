use super::*;

/// Parses `masque://<privateKey>@host:port?publicKey=..&address=..&mtu=..&congestion=..#name`
pub fn parse_masque(uri: &str) -> ParseResult<ProxyNode> {
    let normalized = encode_userinfo_slashes(uri);
    let url = Url::parse(&normalized).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let private_key = url_secret(&url)
        .or_else(|| first_param(&params, &["privatekey", "private_key"]).cloned())
        .ok_or(ParseError::MissingField("private_key"))?;
    let public_key = first_param(&params, &["publickey", "public_key"])
        .map(|s| s.trim().to_string())
        .ok_or(ParseError::MissingField("publickey"))?;
    let local_address = first_param(&params, &["address", "ip"])
        .map(|a| {
            split_csv(a)
                .into_iter()
                .map(|s| ensure_cidr_suffix(&s))
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["10.0.0.2/32".to_string()]);

    Ok(new_node(
        name,
        server,
        port,
        ProtocolType::Masque,
        None,
        ProtocolConfig::Masque(MasqueConfig {
            private_key,
            public_key,
            local_address,
            mtu: params.get("mtu").and_then(|v| v.trim().parse::<u16>().ok()),
            congestion_control: first_param(&params, &["congestion", "congestion_control"])
                .map(|s| s.trim().to_string()),
        }),
    ))
}

pub fn to_uri_masque(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Masque(c) => c,
        _ => return Err(wrong_protocol("MASQUE")),
    };
    let mut pairs: Vec<(&'static str, String)> = vec![("publicKey", cfg.public_key.clone())];
    if !cfg.local_address.is_empty() {
        pairs.push(("address", cfg.local_address.join(",")));
    }
    if let Some(mtu) = cfg.mtu {
        pairs.push(("mtu", mtu.to_string()));
    }
    if let Some(ref cc) = cfg.congestion_control {
        pairs.push(("congestion", cc.clone()));
    }
    let query = encode_query_pairs(&pairs);
    let user = urlencoding::encode(&cfg.private_key);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    Ok(format!(
        "masque://{user}@{host}:{}?{query}#{remarks}",
        node.port
    ))
}

/// Parses `trusttunnel://user:pass@host:443?quic=1&health_check=1&sni=..#name`
pub fn parse_trusttunnel(uri: &str) -> ParseResult<ProxyNode> {
    let url = Url::parse(uri.trim()).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = parse_query_map(&url);
    let name = extract_remarks(&url, &server, port);

    let (user_opt, pass_opt) = extract_user_pass(&url);
    let username = user_opt.ok_or(ParseError::MissingField("username"))?;
    let password = pass_opt.unwrap_or_default();

    let (_, tls) = parse_v2ray_transport_and_tls(&params, true);
    let health_check = params
        .get("health_check")
        .or_else(|| params.get("health-check"))
        .map(|v| parse_bool_flag(Some(v)));

    let mut node = new_node(
        name,
        server,
        port,
        ProtocolType::TrustTunnel,
        tls,
        ProtocolConfig::TrustTunnel(TrustTunnelConfig {
            username,
            password,
            quic: parse_bool_flag(params.get("quic")),
            health_check,
        }),
    );
    node.multiplex = parse_multiplex_params(&params);
    Ok(node)
}

pub fn to_uri_trusttunnel(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::TrustTunnel(c) => c,
        _ => return Err(wrong_protocol("TrustTunnel")),
    };
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if cfg.quic {
        pairs.push(("quic", "1".to_string()));
    }
    if let Some(hc) = cfg.health_check {
        pairs.push(("health_check", if hc { "1" } else { "0" }.to_string()));
    }
    append_v2ray_transport_and_tls_params(&mut pairs, &None, &node.tls, true);
    append_multiplex_params(&mut pairs, &node.multiplex);
    let query = encode_query_pairs(&pairs);
    let u = urlencoding::encode(&cfg.username);
    let p = urlencoding::encode(&cfg.password);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    Ok(format!(
        "trusttunnel://{u}:{p}@{host}:{}?{query}#{remarks}",
        node.port
    ))
}

/// Parses `tailscale://` / `headscale://` share links:
/// `tailscale://<authKey>@host:443?control_url=..&ephemeral=1&exit_node=..&accept_routes=1#name`.
/// For `headscale://` the control URL defaults to `https://host:port`.
pub fn parse_tailscale(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    let is_headscale = trimmed.to_ascii_lowercase().starts_with("headscale://");
    let url = Url::parse(trimmed).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let auth_key = url_secret(&url)
        .or_else(|| first_param(&params, &["authkey", "auth_key"]).map(|s| s.trim().to_string()));
    let control_url = first_param(&params, &["control_url", "controlurl", "control-url"])
        .map(|s| s.trim().to_string())
        .or_else(|| {
            is_headscale.then(|| format!("https://{}:{port}", format_host_for_uri(&server)))
        });

    Ok(new_node(
        name,
        server,
        port,
        ProtocolType::Tailscale,
        None,
        ProtocolConfig::Tailscale(TailscaleConfig {
            auth_key,
            control_url,
            ephemeral: parse_bool_flag(params.get("ephemeral")),
            exit_node: first_param(&params, &["exit_node", "exitnode", "exit-node"])
                .map(|s| s.trim().to_string()),
            accept_routes: parse_bool_flag(
                params
                    .get("accept_routes")
                    .or_else(|| params.get("accept-routes")),
            ),
        }),
    ))
}

pub fn to_uri_tailscale(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Tailscale(c) => c,
        _ => return Err(wrong_protocol("Tailscale")),
    };
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if let Some(ref cu) = cfg.control_url {
        pairs.push(("control_url", cu.clone()));
    }
    if cfg.ephemeral {
        pairs.push(("ephemeral", "1".to_string()));
    }
    if let Some(ref en) = cfg.exit_node {
        pairs.push(("exit_node", en.clone()));
    }
    if cfg.accept_routes {
        pairs.push(("accept_routes", "1".to_string()));
    }
    let query = encode_query_pairs(&pairs);
    let auth = match &cfg.auth_key {
        Some(k) if !k.is_empty() => format!("{}@", urlencoding::encode(k)),
        _ => String::new(),
    };
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    if query.is_empty() {
        Ok(format!("tailscale://{auth}{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!(
            "tailscale://{auth}{host}:{}?{query}#{remarks}",
            node.port
        ))
    }
}

/// Allowlist of safe Tor routing/circuit `torrc` directives permitted from untrusted external
/// URIs/JSON imports. Directives that spawn binaries, open listener ports, touch the filesystem,
/// or include external files (e.g., `ClientTransportPlugin`, `ControlPort`, `SocksPort`,
/// `DataDirectory`, `Log`, `%include`) are strictly stripped.
pub(crate) fn sanitize_untrusted_torrc(raw: BTreeMap<String, String>) -> BTreeMap<String, String> {
    const SAFE_KEYS: &[&str] = &[
        "exitnodes",
        "entrynodes",
        "excludenodes",
        "excludeexitnodes",
        "strictnodes",
        "maxcircuitdirtiness",
        "newcircuitperiod",
        "circuitbuildtimeout",
        "fascistfirewall",
        "reachableaddresses",
    ];
    raw.into_iter()
        .filter(|(k, v)| {
            let key_lower = k.trim().to_ascii_lowercase();
            SAFE_KEYS.contains(&key_lower.as_str())
                && !v.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        })
        .collect()
}

/// Parses `tor://[host[:port]]?torrc.Key=Value#name`.
/// Defaults to the local SOCKS endpoint `127.0.0.1:9050`.
/// Untrusted `executable_path`, `extra_args`, and dangerous `torrc` directives are stripped to
/// prevent arbitrary local command execution from external subscriptions or share links.
pub fn parse_tor(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    let rest = match trimmed.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("tor") => rest,
        _ => return Err(ParseError::UnsupportedScheme(trimmed.to_string())),
    };

    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (before_frag, None),
    };
    let authority = before_query.trim_end_matches('/').trim();

    let (server, port) = if authority.is_empty() {
        ("127.0.0.1".to_string(), 9050u16)
    } else if authority.starts_with('[') {
        if authority.contains("]:") {
            parse_host_port(authority)?
        } else {
            (
                crate::parser::uri_common::normalize_host(authority),
                9050u16,
            )
        }
    } else if authority.contains(':') {
        parse_host_port(authority)?
    } else {
        (authority.to_string(), 9050u16)
    };

    let params = query.map(parse_raw_query_map).unwrap_or_default();
    let name = match frag.map(decode_component) {
        Some(f) if !f.trim().is_empty() => f.trim().to_string(),
        _ => format!("{}:{}", format_host_for_uri(&server), port),
    };

    let mut raw_torrc = BTreeMap::new();
    for (k, v) in &params {
        if let Some(key) = k.strip_prefix("torrc.") {
            if !key.is_empty() {
                raw_torrc.insert(key.to_string(), v.clone());
            }
        }
    }
    let torrc = sanitize_untrusted_torrc(raw_torrc);

    Ok(new_node(
        name,
        server,
        port,
        ProtocolType::Tor,
        None,
        ProtocolConfig::Tor(TorConfig {
            // Never inherit executable paths or raw CLI arguments from untrusted URIs.
            executable_path: None,
            extra_args: Vec::new(),
            torrc,
        }),
    ))
}

pub fn to_uri_tor(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Tor(c) => c,
        _ => return Err(wrong_protocol("Tor")),
    };
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in sanitize_untrusted_torrc(cfg.torrc.clone()) {
        serializer.append_pair(&format!("torrc.{k}"), &v);
    }
    let query = serializer.finish();
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    if query.is_empty() {
        Ok(format!("tor://{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!("tor://{host}:{}?{query}#{remarks}", node.port))
    }
}

/// Parses `sudoku://<key>@host:port?aead=..&padding_min=..&padding_max=..&table=..#name`
pub fn parse_sudoku(uri: &str) -> ParseResult<ProxyNode> {
    let url = Url::parse(uri.trim()).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, None)?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let key = url_secret(&url)
        .or_else(|| first_param(&params, &["key"]).cloned())
        .ok_or(ParseError::MissingField("key"))?;

    Ok(new_node(
        name,
        server,
        port,
        ProtocolType::Sudoku,
        None,
        ProtocolConfig::Sudoku(SudokuConfig {
            key,
            aead_method: first_param(&params, &["aead", "aead_method", "aead-method"])
                .map(|s| s.trim().to_string()),
            padding_min: params
                .get("padding_min")
                .and_then(|v| v.trim().parse::<u8>().ok()),
            padding_max: params
                .get("padding_max")
                .and_then(|v| v.trim().parse::<u8>().ok()),
            table_type: first_param(&params, &["table", "table_type", "table-type"])
                .map(|s| s.trim().to_string()),
        }),
    ))
}

pub fn to_uri_sudoku(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Sudoku(c) => c,
        _ => return Err(wrong_protocol("Sudoku")),
    };
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if let Some(ref a) = cfg.aead_method {
        pairs.push(("aead", a.clone()));
    }
    if let Some(v) = cfg.padding_min {
        pairs.push(("padding_min", v.to_string()));
    }
    if let Some(v) = cfg.padding_max {
        pairs.push(("padding_max", v.to_string()));
    }
    if let Some(ref t) = cfg.table_type {
        pairs.push(("table", t.clone()));
    }
    let query = encode_query_pairs(&pairs);
    let user = urlencoding::encode(&cfg.key);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    if query.is_empty() {
        Ok(format!("sudoku://{user}@{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!(
            "sudoku://{user}@{host}:{}?{query}#{remarks}",
            node.port
        ))
    }
}
