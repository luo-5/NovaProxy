use crate::model::{
    AnyTlsConfig, HttpConfig, MasqueConfig, MieruConfig, NaiveConfig, ProtocolConfig, ProtocolType,
    ProxyNode, ShadowTlsConfig, SnellConfig, Socks5Config, SshConfig, SudokuConfig,
    TailscaleConfig, TlsConfig, TorConfig, TrustTunnelConfig,
};
use crate::parser::base64::decode_base64_to_string;
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::uri_common::{
    append_multiplex_params, append_v2ray_transport_and_tls_params, decode_component,
    encode_query_pairs, encode_remarks, encode_userinfo_slashes, ensure_cidr_suffix,
    extract_remarks, extract_url_host_port, format_host_for_uri, lowercase_keys, parse_bool_flag,
    parse_host_port, parse_multiplex_params, parse_query_map, parse_raw_query_map,
    parse_v2ray_transport_and_tls, split_csv, url_secret,
};
use std::collections::BTreeMap;
use url::Url;
use uuid::Uuid;

fn extract_user_pass(url: &Url) -> (Option<String>, Option<String>) {
    let raw_user = url.username();
    let raw_pass = url.password();

    if raw_user.is_empty() && raw_pass.is_none() {
        return (None, None);
    }

    let decoded_user = urlencoding::decode(raw_user)
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| raw_user.to_string());

    if let Some(p) = raw_pass {
        let decoded_pass = urlencoding::decode(p)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| p.to_string());
        return (
            Some(decoded_user).filter(|s| !s.is_empty()),
            Some(decoded_pass),
        );
    }

    // Check if username is base64(user:pass) (common in v2rayN socks:// links)
    if !decoded_user.contains(':') {
        if let Ok(b64_str) = decode_base64_to_string(&decoded_user) {
            if let Some((u, p)) = b64_str.split_once(':') {
                return (Some(u.to_string()), Some(p.to_string()));
            }
        }
    } else if let Some((u, p)) = decoded_user.split_once(':') {
        return (Some(u.to_string()), Some(p.to_string()));
    }

    (Some(decoded_user).filter(|s| !s.is_empty()), None)
}

/// Parses `anytls://` share links
pub fn parse_anytls(uri: &str) -> ParseResult<ProxyNode> {
    let url = Url::parse(uri.trim()).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let password = url_secret(&url)
        .or_else(|| params.get("password").filter(|s| !s.is_empty()).cloned())
        .ok_or(ParseError::MissingField("password"))?;

    let (transport, tls) = parse_v2ray_transport_and_tls(&params, true);

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::AnyTls,
        tls,
        transport,
        settings: ProtocolConfig::AnyTls(AnyTlsConfig {
            password,
            idle_session_check_interval: params.get("idle_session_check_interval").cloned(),
            idle_session_timeout: params.get("idle_session_timeout").cloned(),
            min_idle_session: params
                .get("min_idle_session")
                .and_then(|v| v.parse::<u32>().ok()),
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

pub fn to_uri_anytls(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::AnyTls(c) => c,
        _ => return Err(ParseError::InvalidUri("not an AnyTLS node".to_string())),
    };
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    append_v2ray_transport_and_tls_params(&mut pairs, &node.transport, &node.tls, true);
    if let Some(ref v) = cfg.idle_session_check_interval {
        pairs.push(("idle_session_check_interval", v.clone()));
    }
    if let Some(ref v) = cfg.idle_session_timeout {
        pairs.push(("idle_session_timeout", v.clone()));
    }
    if let Some(v) = cfg.min_idle_session {
        pairs.push(("min_idle_session", v.to_string()));
    }
    let query = encode_query_pairs(&pairs);
    let user = urlencoding::encode(&cfg.password);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    if query.is_empty() {
        Ok(format!("anytls://{user}@{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!(
            "anytls://{user}@{host}:{}?{query}#{remarks}",
            node.port
        ))
    }
}

/// Parses `shadowtls://` share links
pub fn parse_shadowtls(uri: &str) -> ParseResult<ProxyNode> {
    let url = Url::parse(uri.trim()).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let password = url_secret(&url)
        .or_else(|| params.get("password").filter(|s| !s.is_empty()).cloned())
        .ok_or(ParseError::MissingField("password"))?;

    let version = match params.get("version").or_else(|| params.get("v")) {
        Some(raw) => match raw.trim().parse::<u8>() {
            Ok(v @ 1..=3) => v,
            _ => {
                return Err(ParseError::InvalidUri(format!(
                    "Invalid ShadowTLS version '{raw}' (expected 1..=3)"
                )));
            }
        },
        None => 3,
    };

    let (_, tls) = parse_v2ray_transport_and_tls(&params, true);

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::ShadowTls,
        tls,
        transport: None,
        settings: ProtocolConfig::ShadowTls(ShadowTlsConfig {
            version,
            password,
            inner_protocol: params.get("inner_protocol").cloned(),
            inner_method: params.get("inner_method").cloned(),
            inner_password: params.get("inner_password").cloned(),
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

pub fn to_uri_shadowtls(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::ShadowTls(c) => c,
        _ => return Err(ParseError::InvalidUri("not a ShadowTLS node".to_string())),
    };
    let mut pairs: Vec<(&'static str, String)> = vec![("version", cfg.version.to_string())];
    if let Some(ref p) = cfg.inner_protocol {
        pairs.push(("inner_protocol", p.clone()));
    }
    if let Some(ref m) = cfg.inner_method {
        pairs.push(("inner_method", m.clone()));
    }
    if let Some(ref pw) = cfg.inner_password {
        pairs.push(("inner_password", pw.clone()));
    }
    append_v2ray_transport_and_tls_params(&mut pairs, &None, &node.tls, true);
    let query = encode_query_pairs(&pairs);
    let user = urlencoding::encode(&cfg.password);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    Ok(format!(
        "shadowtls://{user}@{host}:{}?{query}#{remarks}",
        node.port
    ))
}

/// Parses `naive+https://`, `naive+quic://`, or `naive://` share links
pub fn parse_naive(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    let quic_scheme = lower.starts_with("naive+quic://");

    let url = Url::parse(trimmed).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let (user_opt, pass_opt) = extract_user_pass(&url);
    let username = user_opt.ok_or(ParseError::MissingField("username"))?;
    let password = pass_opt.unwrap_or_default();

    let sni = params.get("sni").filter(|s| !s.is_empty()).cloned();
    let insecure = parse_bool_flag(params.get("insecure"));

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Naive,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: sni,
            insecure,
            alpn: Vec::new(),
            fingerprint: None,
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Naive(NaiveConfig {
            username,
            password,
            extra_headers: BTreeMap::new(),
            insecure_concurrency: params
                .get("insecure-concurrency")
                .or_else(|| params.get("insecure_concurrency"))
                .and_then(|v| v.parse::<u8>().ok()),
            quic: quic_scheme || parse_bool_flag(params.get("quic")),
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

pub fn to_uri_naive(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Naive(c) => c,
        _ => return Err(ParseError::InvalidUri("not a NaiveProxy node".to_string())),
    };
    let scheme = if cfg.quic {
        "naive+quic"
    } else {
        "naive+https"
    };
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if let Some(ref tls) = node.tls {
        if let Some(ref sni) = tls.server_name {
            if !sni.is_empty() {
                pairs.push(("sni", sni.clone()));
            }
        }
        if tls.insecure {
            pairs.push(("insecure", "1".to_string()));
        }
    }
    if let Some(ic) = cfg.insecure_concurrency {
        pairs.push(("insecure-concurrency", ic.to_string()));
    }
    let query = encode_query_pairs(&pairs);
    let u = urlencoding::encode(&cfg.username);
    let p = urlencoding::encode(&cfg.password);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    if query.is_empty() {
        Ok(format!("{scheme}://{u}:{p}@{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!(
            "{scheme}://{u}:{p}@{host}:{}?{query}#{remarks}",
            node.port
        ))
    }
}

/// Parses `snell://` share links
pub fn parse_snell(uri: &str) -> ParseResult<ProxyNode> {
    let url = Url::parse(uri.trim()).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, None)?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let psk = url_secret(&url).ok_or(ParseError::MissingField("psk"))?;

    let version = match params.get("version").or_else(|| params.get("v")) {
        Some(raw) => match raw.trim().parse::<u8>() {
            Ok(v @ 1..=6) => v,
            _ => {
                return Err(ParseError::InvalidUri(format!(
                    "Invalid Snell version '{raw}' (expected 1..=6)"
                )));
            }
        },
        None => 4,
    };

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Snell,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Snell(SnellConfig {
            psk,
            version,
            obfs_mode: params
                .get("obfs")
                .or_else(|| params.get("obfs_mode"))
                .filter(|s| !s.is_empty())
                .cloned(),
            obfs_host: params
                .get("obfs-host")
                .or_else(|| params.get("obfs_host"))
                .filter(|s| !s.is_empty())
                .cloned(),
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

pub fn to_uri_snell(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Snell(c) => c,
        _ => return Err(ParseError::InvalidUri("not a Snell node".to_string())),
    };
    let mut pairs: Vec<(&'static str, String)> = vec![("version", cfg.version.to_string())];
    if let Some(ref m) = cfg.obfs_mode {
        pairs.push(("obfs", m.clone()));
    }
    if let Some(ref h) = cfg.obfs_host {
        pairs.push(("obfs-host", h.clone()));
    }
    let query = encode_query_pairs(&pairs);
    let psk = urlencoding::encode(&cfg.psk);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    Ok(format!(
        "snell://{psk}@{host}:{}?{query}#{remarks}",
        node.port
    ))
}

/// Parses `mieru://` share links
pub fn parse_mieru(uri: &str) -> ParseResult<ProxyNode> {
    let url = Url::parse(uri.trim()).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, None)?;
    let params = parse_query_map(&url);
    let name = extract_remarks(&url, &server, port);

    let (user_opt, pass_opt) = extract_user_pass(&url);
    let username = user_opt.ok_or(ParseError::MissingField("username"))?;
    let password = pass_opt.ok_or(ParseError::MissingField("password"))?;

    let transport = params
        .get("transport")
        .or_else(|| params.get("protocol"))
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| "TCP".to_string());

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Mieru,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Mieru(MieruConfig {
            username,
            password,
            transport,
            port_range: params
                .get("port_range")
                .or_else(|| params.get("port-range"))
                .filter(|s| !s.trim().is_empty())
                .cloned(),
            multiplexing: params.get("multiplexing").cloned(),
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

pub fn to_uri_mieru(node: &ProxyNode) -> ParseResult<String> {
    let cfg = match &node.settings {
        ProtocolConfig::Mieru(c) => c,
        _ => return Err(ParseError::InvalidUri("not a Mieru node".to_string())),
    };
    let mut pairs: Vec<(&'static str, String)> = vec![("transport", cfg.transport.clone())];
    if let Some(ref pr) = cfg.port_range {
        pairs.push(("port_range", pr.clone()));
    }
    if let Some(ref mux) = cfg.multiplexing {
        pairs.push(("multiplexing", mux.clone()));
    }
    let query = encode_query_pairs(&pairs);
    let u = urlencoding::encode(&cfg.username);
    let p = urlencoding::encode(&cfg.password);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    Ok(format!(
        "mieru://{u}:{p}@{host}:{}?{query}#{remarks}",
        node.port
    ))
}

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
    let lower = trimmed.to_ascii_lowercase();
    let is_https = lower.starts_with("https://");

    let url = Url::parse(trimmed).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(if is_https { 443 } else { 8080 }))?;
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

fn new_node(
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

fn first_param<'a>(
    params: &'a std::collections::BTreeMap<String, String>,
    keys: &[&str],
) -> Option<&'a String> {
    keys.iter()
        .find_map(|k| params.get(*k).filter(|v| !v.trim().is_empty()))
}

fn wrong_protocol(label: &str) -> ParseError {
    ParseError::InvalidUri(format!("not a {label} node"))
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snell_and_shadowtls_secret_and_version_bounds() {
        let sn = parse_snell("snell://id:secret@example.com:8443?Version=6#SnellV6")
            .expect("snell v6 with uppercase Version and colon PSK should succeed");
        match sn.settings {
            ProtocolConfig::Snell(cfg) => {
                assert_eq!(cfg.psk, "id:secret");
                assert_eq!(cfg.version, 6);
            }
            other => panic!("unexpected config: {other:?}"),
        }

        assert!(parse_snell("snell://psk@example.com:8443?version=7#Bad").is_err());
        assert!(parse_snell("snell://psk@example.com:8443?version=abc#Bad").is_err());
        assert!(parse_shadowtls("shadowtls://pw@example.com:443?version=4#Bad").is_err());
        assert!(parse_shadowtls("shadowtls://pw@example.com:443?version=256#Bad").is_err());
    }
}
