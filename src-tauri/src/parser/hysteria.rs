use crate::model::{
    Hysteria2Config, HysteriaConfig, ProtocolConfig, ProtocolType, ProxyNode, TlsConfig,
};
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::uri_common::{
    encode_query_pairs, encode_remarks, extract_remarks, extract_url_host_port,
    format_host_for_uri, lowercase_keys, parse_bool_flag, parse_query_map,
};
use url::Url;
use uuid::Uuid;

/// Parses Hysteria/Clash bandwidth strings (e.g. `"100"`, `"100 Mbps"`, `"100M"`,
/// `"1.5 Gbps"`, `"50000 Kbps"`, `"100 MBps"`) into integer Mbps. Returns `None` for 0 or invalid.
pub fn parse_bandwidth_mbps(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let num_end = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    if num_end == 0 {
        return None;
    }
    let num: f64 = trimmed[..num_end].parse().ok()?;
    if !num.is_finite() || num <= 0.0 {
        return None;
    }
    let unit_raw = trimmed[num_end..].trim();
    let unit_lower = unit_raw.to_ascii_lowercase();
    let is_bytes_per_sec = unit_raw.contains("Bps") || unit_raw.contains("B/s");

    let mbps = if unit_lower.is_empty() || unit_lower == "m" || unit_lower.starts_with("mb") {
        if is_bytes_per_sec {
            num * 8.0
        } else {
            num
        }
    } else if unit_lower == "g" || unit_lower.starts_with("gb") {
        if is_bytes_per_sec {
            num * 8000.0
        } else {
            num * 1000.0
        }
    } else if unit_lower == "k" || unit_lower.starts_with("kb") {
        let bits_k = if is_bytes_per_sec { num * 8.0 } else { num };
        (bits_k / 1000.0).ceil().max(1.0)
    } else if unit_lower == "bps" || unit_lower == "b/s" {
        let bits = if is_bytes_per_sec { num * 8.0 } else { num };
        (bits / 1_000_000.0).ceil().max(1.0)
    } else {
        return None;
    };

    if !mbps.is_finite() || mbps <= 0.0 || mbps > u32::MAX as f64 {
        return None;
    }
    let rounded = mbps.round() as u32;
    (rounded > 0).then_some(rounded)
}

/// Parses Hysteria2 hop interval strings (e.g. `"30"`, `"30s"`, `"30S"`, `"30sec"`,
/// `"2m"`, `"1h"`, `"1m30s"`, `"30000ms"`) into whole seconds. Returns `None` for 0 or invalid.
pub fn parse_duration_secs(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let secs = trimmed.parse::<u32>().ok()?;
        return (secs > 0).then_some(secs);
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut total_secs: f64 = 0.0;
    let mut matched = false;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start {
            return None;
        }
        let num: f64 = trimmed[num_start..i].parse().ok()?;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = trimmed[unit_start..i].to_ascii_lowercase();
        let mult = match unit.as_str() {
            "" | "s" | "sec" | "secs" => 1.0,
            "ms" => 0.001,
            "m" | "min" | "mins" => 60.0,
            "h" | "hr" | "hrs" => 3600.0,
            _ => return None,
        };
        total_secs += num * mult;
        matched = true;
    }

    if !matched || !total_secs.is_finite() || total_secs <= 0.0 || total_secs > u32::MAX as f64 {
        return None;
    }
    let rounded = total_secs.round() as u32;
    (rounded > 0).then_some(rounded)
}

/// Normalizes Hysteria2 URI authority port-hopping syntax such as:
/// - `hysteria2://pw@host:443,20000-50000/?...` -> `hysteria2://pw@host:443/?...` + Some("20000-50000")
/// - `hysteria2://pw@host:20000-50000/?...` -> `hysteria2://pw@host:20000/?...` + Some("20000-50000")
fn strip_hy2_authority_ports(uri: &str) -> (String, Option<String>) {
    let Some(scheme_pos) = uri.find("://") else {
        return (uri.to_string(), None);
    };
    let prefix = &uri[..scheme_pos + 3];
    let rest = &uri[scheme_pos + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];

    let (userinfo_part, hostport_part) = match authority.rfind('@') {
        Some(idx) => (&authority[..=idx], &authority[idx + 1..]),
        None => ("", authority),
    };

    let port_colon = if hostport_part.starts_with('[') {
        hostport_part.find(']').and_then(|close_idx| {
            hostport_part[close_idx + 1..]
                .find(':')
                .map(|c| close_idx + 1 + c)
        })
    } else {
        hostport_part.rfind(':')
    };

    let Some(colon_idx) = port_colon else {
        return (uri.to_string(), None);
    };
    let host_only = &hostport_part[..colon_idx];
    let port_spec = hostport_part[colon_idx + 1..].trim();
    if !port_spec.contains(',') && !port_spec.contains('-') {
        return (uri.to_string(), None);
    }

    let mut hop_segments: Vec<String> = Vec::new();
    let mut primary_port: Option<u16> = None;

    // Do not partially accept a malformed authority. Pass the original to
    // Url::parse so that a bad segment cannot silently change the hop set.
    for seg in port_spec.split(',').map(str::trim) {
        let (start, end) = seg
            .split_once('-')
            .map_or((seg, None), |(a, b)| (a, Some(b)));
        let Ok(port) = start.trim().parse::<u16>() else {
            return (uri.to_string(), None);
        };
        if port == 0 {
            return (uri.to_string(), None);
        }
        if let Some(end) = end {
            let Ok(last) = end.trim().parse::<u16>() else {
                return (uri.to_string(), None);
            };
            if last < port {
                return (uri.to_string(), None);
            }
            hop_segments.push(format!("{port}-{last}"));
        } else if primary_port.is_some() {
            hop_segments.push(port.to_string());
        }
        primary_port.get_or_insert(port);
    }

    let Some(port) = primary_port else {
        return (uri.to_string(), None);
    };
    let rewritten = format!("{prefix}{userinfo_part}{host_only}:{port}{tail}");
    let ports_opt = (!hop_segments.is_empty()).then(|| hop_segments.join(","));
    (rewritten, ports_opt)
}

/// Parses a Hysteria v1 (`hysteria://` or `hy://`) share link into a `ProxyNode`
pub fn parse_v1(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("hysteria://") && !lower.starts_with("hy://") {
        return Err(ParseError::UnsupportedScheme(trimmed.to_string()));
    }

    let url = Url::parse(trimmed).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let user_auth = if !url.username().is_empty() {
        Some(
            urlencoding::decode(url.username())
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| url.username().to_string()),
        )
    } else {
        None
    };

    let auth_str = params
        .get("auth")
        .or_else(|| params.get("auth_str"))
        .cloned()
        .or(user_auth)
        .filter(|s| !s.is_empty());

    let protocol = params
        .get("protocol")
        .cloned()
        .filter(|s| !s.is_empty())
        .or_else(|| Some("udp".to_string()));

    let up_mbps = params
        .get("upmbps")
        .or_else(|| params.get("up_mbps"))
        .or_else(|| params.get("up-mbps"))
        .or_else(|| params.get("up"))
        .and_then(|v| parse_bandwidth_mbps(v))
        .unwrap_or(100);

    let down_mbps = params
        .get("downmbps")
        .or_else(|| params.get("down_mbps"))
        .or_else(|| params.get("down-mbps"))
        .or_else(|| params.get("down"))
        .and_then(|v| parse_bandwidth_mbps(v))
        .unwrap_or(100);

    let obfs = params
        .get("obfsparam")
        .or_else(|| params.get("obfs"))
        .cloned()
        .filter(|s| !s.is_empty() && s != "none");

    let sni = params
        .get("peer")
        .or_else(|| params.get("sni"))
        .cloned()
        .filter(|s| !s.is_empty());

    let insecure =
        parse_bool_flag(params.get("insecure")) || parse_bool_flag(params.get("allowinsecure"));

    let alpn = params
        .get("alpn")
        .map(|a| {
            a.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let tls = Some(TlsConfig {
        enabled: true,
        server_name: sni,
        insecure,
        alpn,
        fingerprint: params.get("fp").filter(|s| !s.is_empty()).cloned(),
        reality: None,
        ech_config: None,
        fragment: None,
    });

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Hysteria,
        tls,
        transport: None,
        settings: ProtocolConfig::Hysteria(HysteriaConfig {
            auth_str,
            protocol,
            up_mbps,
            down_mbps,
            obfs,
            recv_window_conn: params
                .get("recv_window_conn")
                .and_then(|v| v.parse::<u64>().ok()),
            recv_window: params
                .get("recv_window")
                .and_then(|v| v.parse::<u64>().ok()),
            disable_mtu_discovery: params
                .get("disable_mtu_discovery")
                .or_else(|| params.get("disable-mtu-discovery"))
                .map(|v| parse_bool_flag(Some(v))),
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

/// Serializes a `ProxyNode` of type `Hysteria` into a `hysteria://` URI
pub fn to_uri_v1(node: &ProxyNode) -> ParseResult<String> {
    let hy = match &node.settings {
        ProtocolConfig::Hysteria(c) => c,
        _ => {
            return Err(ParseError::InvalidUri(
                "node is not a Hysteria v1 node".to_string(),
            ))
        }
    };

    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if let Some(ref proto) = hy.protocol {
        if !proto.is_empty() {
            pairs.push(("protocol", proto.clone()));
        }
    }
    if let Some(ref auth) = hy.auth_str {
        if !auth.is_empty() {
            pairs.push(("auth", auth.clone()));
        }
    }
    if let Some(ref tls) = node.tls {
        if let Some(ref sni) = tls.server_name {
            if !sni.is_empty() {
                pairs.push(("peer", sni.clone()));
            }
        }
        if tls.insecure {
            pairs.push(("insecure", "1".to_string()));
        }
        if !tls.alpn.is_empty() {
            pairs.push(("alpn", tls.alpn.join(",")));
        }
        if let Some(ref fp) = tls.fingerprint {
            if !fp.is_empty() {
                pairs.push(("fp", fp.clone()));
            }
        }
    }
    pairs.push(("upmbps", hy.up_mbps.to_string()));
    pairs.push(("downmbps", hy.down_mbps.to_string()));
    if let Some(rwc) = hy.recv_window_conn {
        pairs.push(("recv_window_conn", rwc.to_string()));
    }
    if let Some(rw) = hy.recv_window {
        pairs.push(("recv_window", rw.to_string()));
    }
    if let Some(disable) = hy.disable_mtu_discovery {
        pairs.push(("disable_mtu_discovery", u8::from(disable).to_string()));
    }
    if let Some(ref obfs) = hy.obfs {
        if !obfs.is_empty() {
            pairs.push(("obfs", "xplus".to_string()));
            pairs.push(("obfsParam", obfs.clone()));
        }
    }

    let query = encode_query_pairs(&pairs);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    Ok(format!("hysteria://{host}:{}?{query}#{remarks}", node.port))
}

/// Parses a Hysteria2 (`hysteria2://` or `hy2://`) share link into a `ProxyNode`
pub fn parse_v2(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("hysteria2://") && !lower.starts_with("hy2://") {
        return Err(ParseError::UnsupportedScheme(trimmed.to_string()));
    }

    let (normalized_uri, authority_ports) = strip_hy2_authority_ports(trimmed);
    let url = Url::parse(&normalized_uri).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let decoded_user = urlencoding::decode(url.username())
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| url.username().to_string());
    let decoded_pass = url.password().map(|p| {
        urlencoding::decode(p)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| p.to_string())
    });

    let password = match (decoded_user.is_empty(), decoded_pass) {
        (false, Some(p)) => format!("{decoded_user}:{p}"),
        (false, None) => decoded_user,
        (true, Some(p)) => p,
        (true, None) => params
            .get("password")
            .or_else(|| params.get("auth"))
            .cloned()
            .unwrap_or_default(),
    };

    if password.is_empty() {
        return Err(ParseError::MissingField("password"));
    }

    let obfs_type = params
        .get("obfs")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "none");

    let obfs_password = params
        .get("obfs-password")
        .or_else(|| params.get("obfs_password"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let ports = params
        .get("mport")
        .or_else(|| params.get("ports"))
        .or_else(|| params.get("server_ports"))
        .or_else(|| params.get("server-ports"))
        .or_else(|| params.get("port-range"))
        .or_else(|| params.get("port_range"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(authority_ports);

    let hop_interval = params
        .get("hop_interval")
        .or_else(|| params.get("hop-interval"))
        .or_else(|| params.get("hopinterval"))
        .or_else(|| params.get("hop"))
        .and_then(|v| parse_duration_secs(v));

    let up_mbps = params
        .get("upmbps")
        .or_else(|| params.get("up_mbps"))
        .or_else(|| params.get("up-mbps"))
        .or_else(|| params.get("up"))
        .or_else(|| params.get("up_speed"))
        .or_else(|| params.get("upspeed"))
        .and_then(|v| parse_bandwidth_mbps(v));
    let down_mbps = params
        .get("downmbps")
        .or_else(|| params.get("down_mbps"))
        .or_else(|| params.get("down-mbps"))
        .or_else(|| params.get("down"))
        .or_else(|| params.get("down_speed"))
        .or_else(|| params.get("downspeed"))
        .and_then(|v| parse_bandwidth_mbps(v));

    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let insecure =
        parse_bool_flag(params.get("insecure")) || parse_bool_flag(params.get("allowinsecure"));

    let alpn = params
        .get("alpn")
        .map(|a| {
            a.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let disable_mtu_discovery = params
        .get("disable_mtu_discovery")
        .or_else(|| params.get("disable-mtu-discovery"))
        .map(|v| parse_bool_flag(Some(v)));

    let tls = Some(TlsConfig {
        enabled: true,
        server_name: sni,
        insecure,
        alpn,
        fingerprint: params
            .get("fp")
            .or_else(|| params.get("fingerprint"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        reality: None,
        ech_config: None,
        fragment: None,
    });

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Hysteria2,
        tls,
        transport: None,
        settings: ProtocolConfig::Hysteria2(Hysteria2Config {
            password,
            up_mbps,
            down_mbps,
            obfs_type,
            obfs_password,
            ports,
            hop_interval,
            disable_mtu_discovery,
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

/// Serializes a `ProxyNode` of type `Hysteria2` into a `hysteria2://` URI
pub fn to_uri_v2(node: &ProxyNode) -> ParseResult<String> {
    let hy2 = match &node.settings {
        ProtocolConfig::Hysteria2(c) => c,
        _ => {
            return Err(ParseError::InvalidUri(
                "node is not a Hysteria2 node".to_string(),
            ))
        }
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
        if !tls.alpn.is_empty() {
            pairs.push(("alpn", tls.alpn.join(",")));
        }
        if let Some(ref fp) = tls.fingerprint {
            if !fp.is_empty() {
                pairs.push(("fp", fp.clone()));
            }
        }
    }
    if let Some(ref obfs) = hy2.obfs_type {
        if !obfs.is_empty() {
            pairs.push(("obfs", obfs.clone()));
        }
    }
    if let Some(ref obfs_pw) = hy2.obfs_password {
        if !obfs_pw.is_empty() {
            pairs.push(("obfs-password", obfs_pw.clone()));
        }
    }
    if let Some(ref ports) = hy2.ports {
        if !ports.is_empty() {
            pairs.push(("mport", ports.clone()));
        }
    }
    if let Some(hop) = hy2.hop_interval {
        pairs.push(("hop_interval", hop.to_string()));
    }
    if let Some(up) = hy2.up_mbps {
        pairs.push(("upmbps", up.to_string()));
    }
    if let Some(down) = hy2.down_mbps {
        pairs.push(("downmbps", down.to_string()));
    }
    if let Some(disable) = hy2.disable_mtu_discovery {
        pairs.push(("disable_mtu_discovery", u8::from(disable).to_string()));
    }

    let query = encode_query_pairs(&pairs);
    let user = urlencoding::encode(&hy2.password);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);

    if query.is_empty() {
        Ok(format!(
            "hysteria2://{user}@{host}:{}/#{remarks}",
            node.port
        ))
    } else {
        Ok(format!(
            "hysteria2://{user}@{host}:{}/?{query}#{remarks}",
            node.port
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_v2_passthrough_bandwidth_mport_and_hop_interval() {
        let uri = "hysteria2://secret@hy2.example.invalid:443/?up=100%20mbps&down=500%20Mbps&mport=20000-30000&hop-interval=45s&disable_mtu_discovery=1&sni=hy2.example.invalid#HK-Hy2";
        let node = parse_v2(uri).expect("parse hy2 uri");
        assert_eq!(node.port, 443);
        let ProtocolConfig::Hysteria2(ref hy2) = node.settings else {
            panic!("expected Hysteria2 config");
        };
        assert_eq!(hy2.up_mbps, Some(100));
        assert_eq!(hy2.down_mbps, Some(500));
        assert_eq!(hy2.ports.as_deref(), Some("20000-30000"));
        assert_eq!(hy2.hop_interval, Some(45));
        assert_eq!(hy2.disable_mtu_discovery, Some(true));

        let exported = to_uri_v2(&node).expect("export hy2 uri");
        assert!(
            exported.contains("disable_mtu_discovery=1"),
            "exported hy2 URI must preserve disable_mtu_discovery: {exported}"
        );
        let reparsed = parse_v2(&exported).expect("reparse exported hy2 uri");
        let ProtocolConfig::Hysteria2(ref hy2_rt) = reparsed.settings else {
            panic!("expected Hysteria2 config after roundtrip");
        };
        assert_eq!(hy2_rt.disable_mtu_discovery, Some(true));
    }

    #[test]
    fn test_parse_v2_authority_port_hopping_range() {
        let uri = "hy2://pw@198.51.100.10:443,20000-20099/?upmbps=50&downmbps=200&hop_interval=30#MultiPort";
        let node = parse_v2(uri).expect("parse hy2 authority range");
        assert_eq!(node.port, 443);
        let ProtocolConfig::Hysteria2(hy2) = node.settings else {
            panic!("expected Hysteria2 config");
        };
        assert_eq!(hy2.up_mbps, Some(50));
        assert_eq!(hy2.down_mbps, Some(200));
        assert_eq!(hy2.ports.as_deref(), Some("20000-20099"));
        assert_eq!(hy2.hop_interval, Some(30));
    }

    #[test]
    fn hysteria_window_sizes_and_mtu_survive_uri_and_singbox_round_trips() {
        use crate::generator::generate_core_config;
        use crate::model::{AppSettings, CoreType, DnsSettings, RoutingSettings};
        let uri = "hy://192.0.2.1:443?auth=sample&recv_window_conn=3145728&recv_window=12582912&disable-mtu-discovery=1&up=20&down=120&obfs=xplus&obfsParam=abc";
        let node = parse_v1(uri).unwrap();
        let ProtocolConfig::Hysteria(hy) = &node.settings else {
            panic!("expected Hysteria")
        };
        assert_eq!(hy.disable_mtu_discovery, Some(true));
        assert_eq!(
            parse_v1(&to_uri_v1(&node).unwrap()).unwrap().settings,
            node.settings
        );
        let text = generate_core_config(
            CoreType::SingBox,
            std::slice::from_ref(&node),
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some(&node.id),
        )
        .unwrap();
        let report = crate::parser::parse_subscription_content(&text).unwrap();
        assert_eq!(report.nodes[0].settings, node.settings);
    }

    #[test]
    fn hysteria2_preserves_explicit_false_and_rejects_partial_port_hops() {
        for spec in [
            "20000-10000",
            "0,443",
            "443,70000",
            "443,,444",
            "443,invalid",
        ] {
            assert!(
                parse_v2(&format!("hy2://test@[2001:db8::1]:{spec}/")).is_err(),
                "{spec}"
            );
        }
        let node =
            parse_v2("hy2://test@[2001:db8::1]:443,20000-21000/?disable_mtu_discovery=0").unwrap();
        let reparsed = parse_v2(&to_uri_v2(&node).unwrap()).unwrap();
        assert_eq!(reparsed.settings, node.settings);
        assert_eq!(reparsed.server, node.server);
    }
}
