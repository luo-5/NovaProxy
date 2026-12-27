use crate::model::{AmneziaWgConfig, ProtocolConfig, ProtocolType, ProxyNode, WireGuardConfig};
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::uri_common::{
    encode_query_pairs, encode_remarks, encode_userinfo_slashes, ensure_cidr_suffix,
    extract_remarks, extract_url_host_port, format_host_for_uri, lowercase_keys, parse_host_port,
    parse_query_map, split_csv, url_secret,
};
use url::Url;
use uuid::Uuid;

pub(super) fn parse_reserved_bytes(raw: &str) -> Option<[u8; 3]> {
    let mut parts = raw.split(',');
    let mut bytes = [0; 3];
    for byte in &mut bytes {
        *byte = parts.next()?.trim().parse().ok()?;
    }
    parts.next().is_none().then_some(bytes)
}

/// AmneziaWG obfuscation parameters (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`..`H4`)
#[derive(Debug, Default, Clone)]
struct AwgFields {
    jc: Option<u16>,
    jmin: Option<u16>,
    jmax: Option<u16>,
    s1: Option<u16>,
    s2: Option<u16>,
    h1: Option<u32>,
    h2: Option<u32>,
    h3: Option<u32>,
    h4: Option<u32>,
    /// True once any AmneziaWG-specific key has been seen (even if its value failed to parse)
    present: bool,
}

impl AwgFields {
    /// Records `key` (already lower-cased) if it is an AmneziaWG key; returns whether it was one
    fn set(&mut self, key: &str, val: &str) -> bool {
        let val = val.trim();
        match key {
            "jc" => self.jc = val.parse().ok(),
            "jmin" => self.jmin = val.parse().ok(),
            "jmax" => self.jmax = val.parse().ok(),
            "s1" => self.s1 = val.parse().ok(),
            "s2" => self.s2 = val.parse().ok(),
            "h1" => self.h1 = val.parse().ok(),
            "h2" => self.h2 = val.parse().ok(),
            "h3" => self.h3 = val.parse().ok(),
            "h4" => self.h4 = val.parse().ok(),
            _ => return false,
        }
        self.present = true;
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn into_config(
        self,
        private_key: String,
        public_key: String,
        preshared_key: Option<String>,
        local_address: Vec<String>,
        reserved: Option<[u8; 3]>,
        mtu: Option<u16>,
        persistent_keepalive: Option<u16>,
    ) -> AmneziaWgConfig {
        AmneziaWgConfig {
            private_key,
            public_key,
            preshared_key,
            local_address,
            reserved,
            mtu,
            persistent_keepalive,
            jc: self.jc,
            jmin: self.jmin,
            jmax: self.jmax,
            s1: self.s1,
            s2: self.s2,
            h1: self.h1,
            h2: self.h2,
            h3: self.h3,
            h4: self.h4,
        }
    }
}

/// Parses an `awg://` / `amneziawg://` share link:
/// `awg://<privateKey>@host:port?publicKey=..&address=..&mtu=..&reserved=1,2,3&psk=..&jc=..&jmin=..
/// &jmax=..&s1=..&s2=..&h1=..&h2=..&h3=..&h4=..#name`
pub fn parse_awg(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("awg://") && !lower.starts_with("amneziawg://") {
        return Err(ParseError::UnsupportedScheme(trimmed.to_string()));
    }

    let normalized_uri = encode_userinfo_slashes(trimmed);
    let url = Url::parse(&normalized_uri).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(51820))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let private_key = url_secret(&url)
        .or_else(|| params.get("privatekey").cloned())
        .or_else(|| params.get("private_key").cloned())
        .map(|s| s.trim().replace(' ', "+"))
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::MissingField("private_key"))?;

    let public_key = params
        .get("publickey")
        .or_else(|| params.get("public_key"))
        .or_else(|| params.get("peer_public_key"))
        .map(|s| s.trim().replace(' ', "+"))
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::MissingField("publickey"))?;

    let preshared_key = params
        .get("presharedkey")
        .or_else(|| params.get("preshared_key"))
        .or_else(|| params.get("psk"))
        .map(|s| s.trim().replace(' ', "+"))
        .filter(|s| !s.is_empty());

    let local_address = params
        .get("address")
        .or_else(|| params.get("ip"))
        .map(|a| {
            split_csv(a)
                .into_iter()
                .map(|s| ensure_cidr_suffix(&s))
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["10.0.0.2/32".to_string()]);

    let reserved = params.get("reserved").and_then(|r| parse_reserved_bytes(r));
    let mtu = params.get("mtu").and_then(|m| m.trim().parse::<u16>().ok());
    let persistent_keepalive = params
        .get("keepalive")
        .or_else(|| params.get("persistent_keepalive"))
        .or_else(|| params.get("persistent-keepalive"))
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&v| v > 0);

    let mut awg = AwgFields::default();
    for (k, v) in &params {
        awg.set(k, v);
    }

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::AmneziaWg,
        tls: None,
        transport: None,
        settings: ProtocolConfig::AmneziaWg(awg.into_config(
            private_key,
            public_key,
            preshared_key,
            local_address,
            reserved,
            mtu,
            persistent_keepalive,
        )),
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

/// Serializes a `ProxyNode` of type `AmneziaWg` into an `awg://` URI
pub fn to_uri_awg(node: &ProxyNode) -> ParseResult<String> {
    let awg = match &node.settings {
        ProtocolConfig::AmneziaWg(c) => c,
        _ => {
            return Err(ParseError::InvalidUri(
                "node is not an AmneziaWG node".to_string(),
            ))
        }
    };

    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    pairs.push(("publicKey", awg.public_key.clone()));
    if let Some(ref psk) = awg.preshared_key {
        pairs.push(("psk", psk.clone()));
    }
    if !awg.local_address.is_empty() {
        pairs.push(("address", awg.local_address.join(",")));
    }
    if let Some(res) = awg.reserved {
        pairs.push(("reserved", format!("{},{},{}", res[0], res[1], res[2])));
    }
    if let Some(v) = awg.mtu {
        pairs.push(("mtu", v.to_string()));
    }
    if let Some(ka) = awg.persistent_keepalive {
        if ka > 0 {
            pairs.push(("keepalive", ka.to_string()));
        }
    }
    let u16_params: [(&'static str, Option<u16>); 5] = [
        ("jc", awg.jc),
        ("jmin", awg.jmin),
        ("jmax", awg.jmax),
        ("s1", awg.s1),
        ("s2", awg.s2),
    ];
    for (k, v) in u16_params {
        if let Some(v) = v {
            pairs.push((k, v.to_string()));
        }
    }
    let u32_params: [(&'static str, Option<u32>); 4] = [
        ("h1", awg.h1),
        ("h2", awg.h2),
        ("h3", awg.h3),
        ("h4", awg.h4),
    ];
    for (k, v) in u32_params {
        if let Some(v) = v {
            pairs.push((k, v.to_string()));
        }
    }

    let query = encode_query_pairs(&pairs);
    let user = urlencoding::encode(&awg.private_key);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);
    Ok(format!(
        "awg://{user}@{host}:{}?{query}#{remarks}",
        node.port
    ))
}

/// Parses a `wireguard://` or `wg://` share link (or a WireGuard `.conf` INI block) into a `ProxyNode`
pub fn parse(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        return parse_wg_conf(trimmed);
    }

    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("wireguard://") && !lower.starts_with("wg://") {
        return Err(ParseError::UnsupportedScheme(trimmed.to_string()));
    }

    let normalized_uri = encode_userinfo_slashes(trimmed);
    let url = Url::parse(&normalized_uri).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let (server, port) = extract_url_host_port(&url, Some(51820))?;
    let params = lowercase_keys(&parse_query_map(&url));
    let name = extract_remarks(&url, &server, port);

    let private_key = if !url.username().is_empty() {
        urlencoding::decode(url.username())
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| url.username().to_string())
    } else {
        params
            .get("privatekey")
            .or_else(|| params.get("private_key"))
            .cloned()
            .unwrap_or_default()
    }
    .trim()
    .replace(' ', "+");

    if private_key.is_empty() {
        return Err(ParseError::MissingField("private_key"));
    }

    let public_key = params
        .get("publickey")
        .or_else(|| params.get("public_key"))
        .or_else(|| params.get("peer_public_key"))
        .map(|s| s.trim().replace(' ', "+"))
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::MissingField("publickey"))?;

    let preshared_key = params
        .get("presharedkey")
        .or_else(|| params.get("preshared_key"))
        .or_else(|| params.get("psk"))
        .map(|s| s.trim().replace(' ', "+"))
        .filter(|s| !s.is_empty());

    let local_address: Vec<String> = params
        .get("address")
        .or_else(|| params.get("ip"))
        .map(|a| {
            a.split(',')
                .map(ensure_cidr_suffix)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["10.0.0.2/32".to_string()]);

    let reserved = params.get("reserved").and_then(|r| parse_reserved_bytes(r));

    let mtu = params.get("mtu").and_then(|m| m.parse::<u16>().ok());
    let workers = params.get("workers").and_then(|w| w.parse::<u8>().ok());
    let persistent_keepalive = params
        .get("keepalive")
        .or_else(|| params.get("persistent_keepalive"))
        .or_else(|| params.get("persistent-keepalive"))
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&v| v > 0);

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: private_key.trim().to_string(),
            public_key,
            preshared_key,
            local_address,
            reserved,
            mtu,
            workers,
            persistent_keepalive,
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

/// Parses a standard WireGuard `.conf` INI configuration text
pub fn parse_wg_conf(conf: &str) -> ParseResult<ProxyNode> {
    let mut private_key = String::new();
    let mut public_key = String::new();
    let mut preshared_key = None;
    let mut local_address = Vec::new();
    let mut mtu = None;
    let mut reserved = None;
    let mut persistent_keepalive = None;
    let mut endpoint = String::new();
    let mut name = None;
    let mut awg = AwgFields::default();

    let mut seen_peer = false;
    for raw_line in conf.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            let trimmed_comment = comment.trim();
            if name.is_none() && !trimmed_comment.is_empty() {
                name = Some(trimmed_comment.to_string());
            }
            continue;
        }
        // Strip inline `#` comments (WireGuard keys/endpoints never contain `#`)
        let clean_line = line.split('#').next().unwrap_or(line).trim();
        // A ProxyNode has a single peer. Mixing later endpoints and keys with
        // earlier optional fields would create a peer absent from the source.
        if clean_line.eq_ignore_ascii_case("[Peer]") {
            if seen_peer {
                return Err(ParseError::InvalidUri(
                    "WireGuard 配置包含多个对端，请将每个对端拆成独立配置后导入".into(),
                ));
            }
            seen_peer = true;
            continue;
        }
        if let Some((k, v)) = clean_line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "privatekey" => private_key = val.to_string(),
                "publickey" => public_key = val.to_string(),
                "presharedkey" => {
                    if !val.is_empty() {
                        preshared_key = Some(val.to_string());
                    }
                }
                "address" => {
                    // Accumulate multi-line `Address = ...` entries instead of overwriting
                    local_address.extend(
                        val.split(',')
                            .map(ensure_cidr_suffix)
                            .filter(|s| !s.is_empty()),
                    );
                }
                "mtu" => mtu = val.parse::<u16>().ok(),
                "reserved" => reserved = parse_reserved_bytes(val),
                "persistentkeepalive" => {
                    persistent_keepalive = val.parse::<u16>().ok().filter(|&v| v > 0);
                }
                "endpoint" => endpoint = val.to_string(),
                other => {
                    awg.set(other, val);
                }
            }
        }
    }

    if private_key.is_empty() {
        return Err(ParseError::MissingField("PrivateKey"));
    }
    if public_key.is_empty() {
        return Err(ParseError::MissingField("PublicKey"));
    }
    if endpoint.is_empty() {
        return Err(ParseError::MissingField("Endpoint"));
    }

    let (server, port) = parse_host_port(&endpoint)?;
    if local_address.is_empty() {
        local_address.push("10.0.0.2/32".to_string());
    }

    let node_name = name.unwrap_or_else(|| format!("{}:{}", format_host_for_uri(&server), port));

    if awg.present {
        return Ok(ProxyNode {
            id: Uuid::new_v4().to_string(),
            name: node_name,
            server,
            port,
            protocol: ProtocolType::AmneziaWg,
            tls: None,
            transport: None,
            settings: ProtocolConfig::AmneziaWg(awg.into_config(
                private_key,
                public_key,
                preshared_key,
                local_address,
                reserved,
                mtu,
                persistent_keepalive,
            )),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        });
    }

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name: node_name,
        server,
        port,
        protocol: ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key,
            public_key,
            preshared_key,
            local_address,
            reserved,
            mtu,
            workers: None,
            persistent_keepalive,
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

/// Serializes a `ProxyNode` of type `WireGuard` into a `wireguard://` URI
pub fn to_uri(node: &ProxyNode) -> ParseResult<String> {
    let wg = match &node.settings {
        ProtocolConfig::WireGuard(c) => c,
        _ => {
            return Err(ParseError::InvalidUri(
                "node is not a WireGuard node".to_string(),
            ))
        }
    };

    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    pairs.push(("publickey", wg.public_key.clone()));
    if let Some(ref psk) = wg.preshared_key {
        if !psk.is_empty() {
            pairs.push(("presharedkey", psk.clone()));
        }
    }
    if !wg.local_address.is_empty() {
        pairs.push(("address", wg.local_address.join(",")));
    }
    if let Some(res) = wg.reserved {
        pairs.push(("reserved", format!("{},{},{}", res[0], res[1], res[2])));
    }
    if let Some(mtu) = wg.mtu {
        pairs.push(("mtu", mtu.to_string()));
    }
    if let Some(workers) = wg.workers {
        pairs.push(("workers", workers.to_string()));
    }
    if let Some(ka) = wg.persistent_keepalive {
        if ka > 0 {
            pairs.push(("keepalive", ka.to_string()));
        }
    }

    let query = encode_query_pairs(&pairs);
    let user = urlencoding::encode(&wg.private_key);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);

    Ok(format!(
        "wireguard://{user}@{host}:{}?{query}#{remarks}",
        node.port
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::generate_core_config;
    use crate::model::{AppSettings, CoreType, DnsSettings, RoutingSettings};
    use crate::parser::parse_subscription_content;

    #[test]
    fn wireguard_json_round_trip_retains_workers_and_peer_keepalive() {
        let node = parse("wg://private@[2001:db8::1]:51821?publickey=peer&psk=shared&address=10.0.0.2/32,fd00::1/128&reserved=0,100,255&workers=3&keepalive=25&mtu=1350").unwrap();
        for core in [CoreType::SingBox, CoreType::Xray] {
            let config = generate_core_config(
                core,
                std::slice::from_ref(&node),
                &[],
                &AppSettings::default(),
                &DnsSettings::default(),
                &RoutingSettings::default(),
                Some(&node.id),
            )
            .unwrap();
            let report = parse_subscription_content(&config).unwrap();
            assert_eq!(report.nodes.len(), 1, "{core}");
            let parsed = &report.nodes[0];
            assert_eq!(parsed.server, node.server, "{core}");
            assert_eq!(parsed.port, node.port, "{core}");
            assert_eq!(parsed.settings, node.settings, "{core}");
        }
    }

    #[test]
    fn wireguard_config_never_combines_different_peers() {
        let config = "[Interface]\nPrivateKey=local\n[Peer]\nPublicKey=one\nPresharedKey=shared\nEndpoint=192.0.2.1:51820\n[Peer] # second\nPublicKey=two\nEndpoint=192.0.2.2:51821";
        assert!(parse_wg_conf(config).is_err());
        assert!(parse_subscription_content(config).is_err());
    }

    #[test]
    fn reserved_bytes_require_exactly_three_valid_octets_across_formats() {
        assert_eq!(parse_reserved_bytes(" 0, 100, 255 "), Some([0, 100, 255]));
        for invalid in ["1,2,3,4", "1,2,,3", "1,2,256,3"] {
            assert_eq!(parse_reserved_bytes(invalid), None);
        }
        for config in [
            r#"{"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"local","peers":[{"publicKey":"remote","endpoint":"192.0.2.1:51820"}],"reserved":[1,2,3,4]}}]}"#,
            r#"{"endpoints":[{"type":"wireguard","private_key":"local","peers":[{"address":"192.0.2.1","port":51820,"public_key":"remote","reserved":[1,2,3,4]}]}]}"#,
            "proxies:\n  - {type: wireguard, name: test, server: 192.0.2.1, port: 51820, private-key: local, public-key: remote, ip: 10.0.0.2, reserved: [1,2,3,4]}",
            "proxies:\n  - {type: wireguard, name: test, server: 192.0.2.1, port: 51820, private-key: local, public-key: remote, ip: 10.0.0.2, reserved: '1,2,256,3'}",
        ] {
            let report = parse_subscription_content(config).unwrap();
            let ProtocolConfig::WireGuard(wg) = &report.nodes[0].settings else { panic!("expected WireGuard") };
            assert_eq!(wg.reserved, None);
        }
    }
}
