use super::*;

/// Parses `ssh://` share links
pub fn parse_ssh(uri: &str) -> ParseResult<ProxyNode> {
    let url = Url::parse(uri.trim()).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(22))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let (user_opt, pass_opt) = extract_user_pass(&url);
    let user = user_opt.unwrap_or_else(|| "root".to_string());

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Ssh,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Ssh(SshConfig {
            user,
            password: pass_opt,
            private_key: params.get("private_key").cloned(),
            private_key_passphrase: params.get("private_key_passphrase").cloned(),
            host_key: params
                .get("host_key")
                .map(|s| split_csv(s))
                .unwrap_or_default(),
            host_key_algorithms: params
                .get("host_key_algorithms")
                .map(|s| split_csv(s))
                .unwrap_or_default(),
            client_version: params.get("client_version").cloned(),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    })
}

pub fn to_uri_ssh(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Ssh(c) => c,
        _ => return Err(ParseError::InvalidUri("not an SSH node".to_string())),
    };
    let u = urlencoding::encode(&cfg.user);
    let auth = match &cfg.password {
        Some(p) if !p.is_empty() => format!("{u}:{}", urlencoding::encode(p)),
        _ => u.into_owned(),
    };
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if let Some(ref pk) = cfg.private_key {
        if !pk.is_empty() {
            pairs.push(("private_key", pk.clone()));
        }
    }
    if let Some(ref pp) = cfg.private_key_passphrase {
        if !pp.is_empty() {
            pairs.push(("private_key_passphrase", pp.clone()));
        }
    }
    if !cfg.host_key.is_empty() {
        pairs.push(("host_key", cfg.host_key.join(",")));
    }
    if !cfg.host_key_algorithms.is_empty() {
        pairs.push(("host_key_algorithms", cfg.host_key_algorithms.join(",")));
    }
    if let Some(ref cv) = cfg.client_version {
        if !cv.is_empty() {
            pairs.push(("client_version", cv.clone()));
        }
    }
    let query = encode_query_pairs(&pairs);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    if query.is_empty() {
        Ok(format!("ssh://{auth}@{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!(
            "ssh://{auth}@{host}:{}?{query}#{remarks}",
            node.port
        ))
    }
}

/// Parses `socks5://`, `socks5h://`, or `socks://` share links
pub fn parse_socks5(uri: &str) -> ParseResult<ProxyNode> {
    let url = Url::parse(uri.trim()).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(1080))?;
    let params = parse_query_map(&url);
    let name = extract_remarks(&url, &server, port);
    let (username, password) = extract_user_pass(&url);
    let (_, tls) = parse_v2ray_transport_and_tls(&params, false);

    let udp = params
        .get("udp")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(true);

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Socks5,
        tls,
        transport: None,
        settings: ProtocolConfig::Socks5(Socks5Config {
            username,
            password,
            udp,
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    })
}

pub fn to_uri_socks5(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Socks5(c) => c,
        _ => return Err(ParseError::InvalidUri("not a SOCKS5 node".to_string())),
    };
    let auth = match (&cfg.username, &cfg.password) {
        (Some(u), Some(p)) if !u.is_empty() => {
            format!("{}:{}@", urlencoding::encode(u), urlencoding::encode(p))
        }
        (Some(u), None) if !u.is_empty() => format!("{}@", urlencoding::encode(u)),
        _ => String::new(),
    };
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if !cfg.udp {
        pairs.push(("udp", "0".to_string()));
    }
    append_v2ray_transport_and_tls_params(&mut pairs, &None, &node.tls, false);
    let query = encode_query_pairs(&pairs);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    if query.is_empty() {
        Ok(format!("socks5://{auth}{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!(
            "socks5://{auth}{host}:{}?{query}#{remarks}",
            node.port
        ))
    }
}

/// Parses `http://` or `https://` proxy share links
pub fn parse_http(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    let url = Url::parse(trimmed).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let is_https = url.scheme() == "https";
    // Url elides explicit :80 for HTTP, but our omitted-port proxy default is
    // 8080. Recover just the port from the original authority, before path/query.
    let default_port = if is_https {
        443
    } else {
        trimmed
            .split_once("://")
            .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
            .and_then(|authority| authority.rsplit_once(':'))
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .filter(|&port| port == 80)
            .unwrap_or(8080)
    };
    let (server, port) = extract_url_host_port(&url, Some(default_port))?;
    let params = parse_query_map(&url);
    let name = extract_remarks(&url, &server, port);
    let (username, password) = extract_user_pass(&url);
    let (_, tls) = parse_v2ray_transport_and_tls(&params, is_https);

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Http,
        tls,
        transport: None,
        settings: ProtocolConfig::Http(HttpConfig {
            username,
            password,
            headers: BTreeMap::new(),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    })
}

pub fn to_uri_http(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Http(c) => c,
        _ => return Err(ParseError::InvalidUri("not an HTTP node".to_string())),
    };
    let is_https = matches!(&node.tls, Some(t) if t.enabled);
    let scheme = if is_https { "https" } else { "http" };
    let auth = match (&cfg.username, &cfg.password) {
        (Some(u), Some(p)) if !u.is_empty() => {
            format!("{}:{}@", urlencoding::encode(u), urlencoding::encode(p))
        }
        (Some(u), None) if !u.is_empty() => format!("{}@", urlencoding::encode(u)),
        _ => String::new(),
    };
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    append_v2ray_transport_and_tls_params(&mut pairs, &None, &node.tls, is_https);
    let query = encode_query_pairs(&pairs);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    if query.is_empty() {
        Ok(format!("{scheme}://{auth}{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!(
            "{scheme}://{auth}{host}:{}?{query}#{remarks}",
            node.port
        ))
    }
}

pub(super) fn new_node(
    name: String,
    server: String,
    port: u16,
    protocol: ProtocolType,
    tls: Option<TlsConfig>,
    settings: ProtocolConfig,
) -> ProxyNode {
    ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol,
        tls,
        transport: None,
        settings,
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    }
}

pub(super) fn first_param<'a>(
    params: &'a std::collections::BTreeMap<String, String>,
    keys: &[&str],
) -> Option<&'a String> {
    keys.iter()
        .find_map(|k| params.get(*k).filter(|v| !v.trim().is_empty()))
}

pub(super) fn wrong_protocol(label: &str) -> ParseError {
    ParseError::InvalidUri(format!("not a {label} node"))
}
