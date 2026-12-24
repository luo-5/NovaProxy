use crate::model::{ProtocolConfig, ProtocolType, ProxyNode, TrojanConfig};
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::uri_common::{
    append_multiplex_params, append_v2ray_transport_and_tls_params, encode_query_pairs,
    encode_remarks, extract_remarks, extract_url_host_port, format_host_for_uri,
    parse_multiplex_params, parse_query_map, parse_v2ray_transport_and_tls, url_secret,
};
use url::Url;
use uuid::Uuid;

/// Parses a `trojan://` or `trojan-go://` share link into a `ProxyNode`.
///
/// `trojan-go://password@host:port/?sni=..&type=ws&host=..&path=..#name` is mapped onto a regular
/// Trojan node; `type=ws` becomes `TransportConfig::Ws` with `host` / `path`, and `sni` the TLS
/// server name. `type=original` (plain trojan) yields no transport.
pub fn parse(uri: &str) -> ParseResult<ProxyNode> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("trojan://") && !lower.starts_with("trojan-go://") {
        return Err(ParseError::UnsupportedScheme(trimmed.to_string()));
    }

    let url = Url::parse(trimmed).map_err(|e| ParseError::InvalidUri(e.to_string()))?;
    let password = url_secret(&url).ok_or(ParseError::MissingField("password"))?;

    let (server, port) = extract_url_host_port(&url, Some(443))?;
    let params = parse_query_map(&url);
    // Trojan defaults to TLS enabled unless security=none
    let (transport, tls) = parse_v2ray_transport_and_tls(&params, true);
    let name = extract_remarks(&url, &server, port);
    let multiplex = parse_multiplex_params(&params);

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolType::Trojan,
        tls,
        transport,
        settings: ProtocolConfig::Trojan(TrojanConfig { password }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex,
        ipv4_only_egress: None,
    })
}

/// Alias for [`parse`] kept for call-site clarity when handling `trojan-go://` links
pub fn parse_trojan_go(uri: &str) -> ParseResult<ProxyNode> {
    parse(uri)
}

/// Serializes a `ProxyNode` of type `Trojan` into a `trojan://` URI
pub fn to_uri(node: &ProxyNode) -> ParseResult<String> {
    let trojan = match &node.settings {
        ProtocolConfig::Trojan(c) => c,
        _ => {
            return Err(ParseError::InvalidUri(
                "node is not a Trojan node".to_string(),
            ))
        }
    };

    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    append_v2ray_transport_and_tls_params(&mut pairs, &node.transport, &node.tls, false);
    append_multiplex_params(&mut pairs, &node.multiplex);

    let query = encode_query_pairs(&pairs);
    let user = urlencoding::encode(&trojan.password);
    let host = format_host_for_uri(&node.server);
    let remarks = encode_remarks(&node.name);

    if query.is_empty() {
        Ok(format!("trojan://{user}@{host}:{}#{remarks}", node.port))
    } else {
        Ok(format!(
            "trojan://{user}@{host}:{}?{query}#{remarks}",
            node.port
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trojan_preserves_colon_in_password() {
        let node = parse("trojan://user:pass123@example.com:443#ColonPW").expect("parse trojan");
        match node.settings {
            ProtocolConfig::Trojan(cfg) => assert_eq!(cfg.password, "user:pass123"),
            other => panic!("unexpected protocol config: {other:?}"),
        }
    }
}
