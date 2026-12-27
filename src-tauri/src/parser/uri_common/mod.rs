use crate::model::{MultiplexConfig, RealityConfig, TlsConfig, TransportConfig};
use crate::parser::error::{ParseError, ParseResult};
use std::collections::BTreeMap;
use url::Url;

/// Normalizes a server host string by stripping surrounding `[` and `]` for IPv6 literals
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Formats a host for URI authority inclusion (adds `[` and `]` if the host is an IPv6 address)
pub fn format_host_for_uri(host: &str) -> String {
    let clean = normalize_host(host);
    if clean.contains(':') {
        format!("[{clean}]")
    } else {
        clean
    }
}

pub(crate) fn endpoint_label(server: &str, port: u16) -> String {
    format!("{}:{port}", format_host_for_uri(server))
}

/// Parses `host:port` or `[ipv6]:port`
pub fn parse_host_port(input: &str) -> ParseResult<(String, u16)> {
    let trimmed = input.trim();
    if trimmed.starts_with('[') {
        let close_idx = trimmed
            .find(']')
            .ok_or_else(|| ParseError::InvalidUri(format!("unclosed IPv6 bracket in {trimmed}")))?;
        let host = trimmed[1..close_idx].to_string();
        let rest = &trimmed[close_idx + 1..];
        let port_str = rest
            .strip_prefix(':')
            .ok_or_else(|| ParseError::InvalidPort(format!("missing port in {trimmed}")))?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ParseError::InvalidPort(port_str.to_string()))?;
        if host.is_empty() || port == 0 {
            return Err(ParseError::InvalidUri(format!(
                "invalid host/port in {trimmed}"
            )));
        }
        Ok((host, port))
    } else {
        let colon_idx = trimmed
            .rfind(':')
            .ok_or_else(|| ParseError::InvalidPort(format!("missing ':' in {trimmed}")))?;
        let host = trimmed[..colon_idx].trim().to_string();
        let port_str = trimmed[colon_idx + 1..].trim();
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ParseError::InvalidPort(port_str.to_string()))?;
        if host.is_empty() || port == 0 {
            return Err(ParseError::InvalidUri(format!(
                "invalid host/port in {trimmed}"
            )));
        }
        Ok((host, port))
    }
}

/// Extracts normalized host and port from a parsed `url::Url`
pub fn extract_url_host_port(url: &Url, default_port: Option<u16>) -> ParseResult<(String, u16)> {
    let raw_host = url
        .host_str()
        .ok_or(ParseError::MissingField("server host"))?;
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return Err(ParseError::MissingField("server host"));
    }
    let port = url
        .port()
        .or(default_port)
        .ok_or_else(|| ParseError::InvalidPort("missing port".to_string()))?;
    if port == 0 {
        return Err(ParseError::InvalidPort("0".to_string()));
    }
    Ok((host, port))
}

/// Parses a URL's query string using strict RFC 3986 percent-decoding (preserving literal `+`
/// instead of converting `+` into spaces as `application/x-www-form-urlencoded` does, which
/// would otherwise corrupt Base64 keys, ECH configs, REALITY `pbk`, SSR params, and passwords).
pub fn parse_query_map(url: &Url) -> BTreeMap<String, String> {
    url.query().map(parse_raw_query_map).unwrap_or_default()
}

/// Percent-encodes unescaped `/` characters inside the `userinfo` section (before the last `@`
/// prior to `?`/`#`) so Base64 private keys containing `/` in `wireguard://`/`wg://`/`awg://`/`masque://`
/// URIs do not truncate the authority host during `Url::parse`.
pub fn encode_userinfo_slashes(uri: &str) -> String {
    let trimmed = uri.trim();
    let Some(scheme_idx) = trimmed.find("://") else {
        return trimmed.to_string();
    };
    let after_scheme = &trimmed[scheme_idx + 3..];
    let stop_idx = after_scheme.find(['?', '#']).unwrap_or(after_scheme.len());
    let authority_and_path = &after_scheme[..stop_idx];
    let Some(last_at) = authority_and_path.rfind('@') else {
        return trimmed.to_string();
    };
    let userinfo = &authority_and_path[..last_at];
    if !userinfo.contains('/') {
        return trimmed.to_string();
    }
    let encoded_userinfo = userinfo.replace('/', "%2F");
    format!(
        "{}{}{}",
        &trimmed[..scheme_idx + 3],
        encoded_userinfo,
        &after_scheme[last_at..]
    )
}

/// Ensures an IP address string has a CIDR prefix (`/32` for IPv4, `/128` for IPv6).
pub fn ensure_cidr_suffix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        return trimmed.to_string();
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(_) => format!("{trimmed}/32"),
            std::net::IpAddr::V6(_) => format!("{trimmed}/128"),
        }
    } else {
        trimmed.to_string()
    }
}

/// Returns a copy of `params` with all keys lower-cased (for case-insensitive lookups)
pub fn lowercase_keys(params: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    params
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect()
}

/// Recursively expands nested proxy-group references into deduplicated node IDs while
/// guarding against cycles, diamond-DAG exponential blowup (via memoization + depth/size caps),
/// and skipping built-in outbound tags (e.g. `DIRECT`, `REJECT`).
pub(crate) fn collect_group_node_ids(
    group_name: &str,
    members_by_group: &std::collections::HashMap<&str, &[String]>,
    name_to_ids: &std::collections::HashMap<&str, Vec<&str>>,
    ignored_tags: &[&str],
    memo: &mut std::collections::HashMap<String, Vec<String>>,
) -> Vec<String> {
    const MAX_DEPTH: usize = 32;
    const MAX_EXPANDED_IDS: usize = 10_000;

    #[allow(clippy::too_many_arguments)]
    fn expand(
        group_name: &str,
        depth: usize,
        members_by_group: &std::collections::HashMap<&str, &[String]>,
        name_to_ids: &std::collections::HashMap<&str, Vec<&str>>,
        ignored_tags: &[&str],
        visiting: &mut std::collections::HashSet<String>,
        memo: &mut std::collections::HashMap<String, Vec<String>>,
    ) -> (Vec<String>, bool) {
        let trimmed_group = group_name.trim();
        if let Some(cached) = memo.get(trimmed_group) {
            return (cached.clone(), false);
        }
        if depth >= MAX_DEPTH || !visiting.insert(trimmed_group.to_string()) {
            return (Vec::new(), true);
        }

        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut incomplete = false;
        let members_opt = members_by_group
            .get(trimmed_group)
            .or_else(|| members_by_group.get(group_name));
        if let Some(members) = members_opt {
            for member in *members {
                if out.len() >= MAX_EXPANDED_IDS {
                    incomplete = true;
                    break;
                }
                let trimmed = member.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let upper = trimmed.to_ascii_uppercase();
                if ignored_tags.iter().any(|tag| *tag == upper) {
                    continue;
                }
                if let Some(ids) = name_to_ids.get(trimmed) {
                    for &id in ids {
                        if out.len() >= MAX_EXPANDED_IDS {
                            incomplete = true;
                            break;
                        }
                        if seen.insert(id.to_string()) {
                            out.push(id.to_string());
                        }
                    }
                } else if members_by_group.contains_key(trimmed) {
                    let (sub_ids, sub_incomplete) = expand(
                        trimmed,
                        depth + 1,
                        members_by_group,
                        name_to_ids,
                        ignored_tags,
                        visiting,
                        memo,
                    );
                    if sub_incomplete {
                        incomplete = true;
                    }
                    for id in sub_ids {
                        if out.len() >= MAX_EXPANDED_IDS {
                            incomplete = true;
                            break;
                        }
                        if seen.insert(id.clone()) {
                            out.push(id);
                        }
                    }
                }
            }
        }
        visiting.remove(trimmed_group);
        // Cache every complete, cycle-free subtree immediately so diamond DAGs run in O(V+E)
        if !incomplete {
            memo.insert(trimmed_group.to_string(), out.clone());
        }
        (out, incomplete)
    }

    let mut visiting = std::collections::HashSet::new();
    expand(
        group_name,
        0,
        members_by_group,
        name_to_ids,
        ignored_tags,
        &mut visiting,
        memo,
    )
    .0
}

/// Percent-decodes a URI component, falling back to the raw text on invalid UTF-8
pub fn decode_component(raw: &str) -> String {
    urlencoding::decode(raw)
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| raw.to_string())
}

/// Returns the decoded `user[:password]` userinfo secret of a URL (if non-empty)
pub fn url_secret(url: &Url) -> Option<String> {
    let user = decode_component(url.username());
    let secret = match url.password() {
        Some(p) => format!("{user}:{}", decode_component(p)),
        None => user,
    };
    Some(secret).filter(|s| !s.is_empty())
}

/// Splits a comma-separated list into trimmed, non-empty items
pub fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Parses a raw query string (`a=1&b=2`) using strict RFC 3986 percent-decoding (preserving `+`)
pub fn parse_raw_query_map(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let trimmed = query.trim_start_matches('?');
    for part in trimmed.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let key = decode_component(raw_k);
        if key.is_empty() {
            continue;
        }
        let val = decode_component(raw_v);
        map.insert(key, val);
    }
    map
}

/// Encodes non-empty query key-value pairs using RFC 3986 percent-encoding (`%20` for spaces)
/// so `+` and whitespace round-trip symmetrically with `parse_raw_query_map`.
pub fn encode_query_pairs(pairs: &[(&str, String)]) -> String {
    let mut parts = Vec::with_capacity(pairs.len());
    for (k, v) in pairs {
        if !v.is_empty() {
            parts.push(format!(
                "{}={}",
                urlencoding::encode(k),
                urlencoding::encode(v)
            ));
        }
    }
    parts.join("&")
}

/// Decodes URL fragment (`#remarks`) or falls back to `server:port`
pub fn extract_remarks(url: &Url, server: &str, port: u16) -> String {
    if let Some(frag) = url.fragment() {
        let decoded = urlencoding::decode(frag)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| frag.to_string());
        let trimmed = decoded.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    endpoint_label(server, port)
}

/// Percent-encodes node name for `#fragment`
pub fn encode_remarks(name: &str) -> String {
    urlencoding::encode(name).into_owned()
}

/// Parses common bool strings (`"1"`, `"true"`, `"yes"`)
pub fn parse_bool_flag(val: Option<&String>) -> bool {
    matches!(
        val.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    )
}

mod transport;
pub use transport::{
    append_multiplex_params, append_v2ray_transport_and_tls_params, parse_multiplex_params,
    parse_v2ray_transport_and_tls,
};
#[cfg(test)]
mod tests;
