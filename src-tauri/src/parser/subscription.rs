use crate::model::{NodeGroup, ProxyNode, Subscription};
use crate::parser::base64::{decode_base64_to_string, strip_bom_and_trim};
use crate::parser::clash_yaml::parse_clash_yaml_with_groups;
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::parse_share_link;
use crate::parser::singbox_json::parse_json_subscription_with_groups;
use crate::parser::wireguard::parse_wg_conf;
use chrono::Utc;
use reqwest::header::USER_AGENT;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
#[cfg(test)]
use ts_rs::TS;

/// Detected subscription document format
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionFormat {
    PlainLinks,
    Base64Links,
    ClashYaml,
    SingBoxOrSip008Json,
    WireGuardConf,
}

/// Result of parsing subscription content or batch links
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct SubscriptionParseReport {
    pub format: SubscriptionFormat,
    pub nodes: Vec<ProxyNode>,
    #[serde(default)]
    pub groups: Vec<NodeGroup>,
    pub warnings: Vec<String>,
}

/// Parsed `subscription-userinfo` HTTP header fields
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct SubscriptionUserInfo {
    #[cfg_attr(test, ts(type = "number | null"))]
    pub upload: Option<u64>,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub download: Option<u64>,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub total: Option<u64>,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub expire: Option<i64>,
    pub update_interval_mins: Option<u32>,
    pub home_url: Option<String>,
}

/// Parses the `subscription-userinfo` header value:
/// e.g. `upload=1234; download=5678; total=10737418240; expire=1798761600`
pub fn parse_subscription_userinfo(header_val: &str) -> SubscriptionUserInfo {
    let mut info = SubscriptionUserInfo::default();

    for part in header_val.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "upload" => {
                    info.upload = val.parse::<u64>().ok().or_else(|| {
                        val.parse::<f64>()
                            .ok()
                            .filter(|f| {
                                f.is_finite() && *f >= 0.0 && *f < 18_446_744_073_709_551_616.0
                            })
                            .map(|f| f as u64)
                    });
                }
                "download" => {
                    info.download = val.parse::<u64>().ok().or_else(|| {
                        val.parse::<f64>()
                            .ok()
                            .filter(|f| {
                                f.is_finite() && *f >= 0.0 && *f < 18_446_744_073_709_551_616.0
                            })
                            .map(|f| f as u64)
                    });
                }
                "total" => {
                    info.total = val.parse::<u64>().ok().or_else(|| {
                        val.parse::<f64>()
                            .ok()
                            .filter(|f| {
                                f.is_finite() && *f >= 0.0 && *f < 18_446_744_073_709_551_616.0
                            })
                            .map(|f| f as u64)
                    });
                }
                "expire" => {
                    info.expire = val.parse::<i64>().ok().or_else(|| {
                        val.parse::<f64>()
                            .ok()
                            .filter(|f| {
                                f.is_finite()
                                    && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0)
                                        .contains(f)
                            })
                            .map(|f| f as i64)
                    });
                }
                _ => {}
            }
        }
    }

    info
}

fn looks_like_clash_yaml(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim();
        t.starts_with("proxies:") || t.starts_with("Proxy:")
    })
}

fn looks_like_http_proxy_uri(line: &str) -> bool {
    let Ok(url) = url::Url::parse(line) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    // Reject web page URLs (e.g. renewal/error pages like `https://provider.com/user/renew`)
    let path = url.path();
    let has_web_path = !path.is_empty() && path != "/";
    if has_web_path {
        return false;
    }
    let has_auth = !url.username().is_empty() || url.password().is_some();
    let has_explicit_port = url.port().is_some();
    has_auth || has_explicit_port
}

fn looks_like_share_link_line(line: &str) -> bool {
    let t = line.trim();
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return looks_like_http_proxy_uri(t);
    }
    lower.starts_with("vless://")
        || lower.starts_with("vmess://")
        || lower.starts_with("trojan://")
        || lower.starts_with("ss://")
        || lower.starts_with("ssr://")
        || lower.starts_with("hysteria://")
        || lower.starts_with("hy://")
        || lower.starts_with("hysteria2://")
        || lower.starts_with("hy2://")
        || lower.starts_with("tuic://")
        || lower.starts_with("wireguard://")
        || lower.starts_with("wg://")
        || lower.starts_with("anytls://")
        || lower.starts_with("shadowtls://")
        || lower.starts_with("naive+https://")
        || lower.starts_with("naive+quic://")
        || lower.starts_with("naive://")
        || lower.starts_with("snell://")
        || lower.starts_with("mieru://")
        || lower.starts_with("ssh://")
        || lower.starts_with("socks5://")
        || lower.starts_with("socks5h://")
        || lower.starts_with("socks://")
        || lower.starts_with("awg://")
        || lower.starts_with("amneziawg://")
        || lower.starts_with("masque://")
        || lower.starts_with("trusttunnel://")
        || lower.starts_with("tailscale://")
        || lower.starts_with("headscale://")
        || lower.starts_with("tor://")
        || lower.starts_with("sudoku://")
        || lower.starts_with("trojan-go://")
}

/// Parses multi-line plain share links with fault tolerance
pub fn parse_multiline_links(text: &str) -> (Vec<ProxyNode>, Vec<String>) {
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line.starts_with("STATUS=")
            || line.starts_with("REMARKS=")
        {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if (lower.starts_with("http://") || lower.starts_with("https://"))
            && !looks_like_http_proxy_uri(line)
        {
            warnings.push(format!(
                "Line {}: ignored non-proxy web URL '{}'",
                idx + 1,
                line
            ));
            continue;
        }

        match parse_share_link(line) {
            Ok(mut node) => {
                node.sort_order = nodes.len() as i32;
                nodes.push(node);
            }
            Err(err) => {
                warnings.push(format!("Line {}: {}", idx + 1, err));
            }
        }
    }

    (nodes, warnings)
}

/// Auto-detects the subscription format and parses all proxy nodes with fault tolerance
pub fn parse_subscription_content(raw_input: &str) -> ParseResult<SubscriptionParseReport> {
    let cleaned = strip_bom_and_trim(raw_input);
    if cleaned.is_empty() {
        return Err(ParseError::EmptyInput);
    }
    let head_lower = cleaned
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    if head_lower.starts_with("<!doctype") || head_lower.starts_with("<html") {
        return Err(ParseError::InvalidUri(
            "Subscription endpoint returned an HTML web page instead of proxy nodes".to_string(),
        ));
    }

    // 1. WireGuard .conf INI (check BEFORE JSON because `[Interface]` starts with `[`)
    if cleaned.contains("[Interface]") && cleaned.contains("[Peer]") {
        let node = parse_wg_conf(cleaned)?;
        return Ok(SubscriptionParseReport {
            format: SubscriptionFormat::WireGuardConf,
            nodes: vec![node],
            groups: Vec::new(),
            warnings: Vec::new(),
        });
    }

    // 2. JSON (sing-box outbounds or SIP008 servers)
    if cleaned.starts_with('{') || cleaned.starts_with('[') {
        let (nodes, groups, warnings) = parse_json_subscription_with_groups(cleaned)?;
        let (deduped_nodes, id_map) = deduplicate_nodes_with_id_map(nodes);
        let mapped_groups = remap_groups_after_dedup(groups, &id_map);
        return Ok(SubscriptionParseReport {
            format: SubscriptionFormat::SingBoxOrSip008Json,
            nodes: deduped_nodes,
            groups: mapped_groups,
            warnings,
        });
    }

    // 3. Clash / Mihomo YAML
    if looks_like_clash_yaml(cleaned) {
        let (nodes, groups, warnings) = parse_clash_yaml_with_groups(cleaned)?;
        return Ok(build_clash_yaml_report(nodes, groups, warnings));
    }

    // 4. Plain-text share links (if at least one line starts with a known URI scheme)
    if cleaned.lines().any(looks_like_share_link_line) {
        let (nodes, warnings) = parse_multiline_links(cleaned);
        if nodes.is_empty() && !warnings.is_empty() {
            return Err(ParseError::InvalidUri(warnings.join("; ")));
        }
        return Ok(SubscriptionParseReport {
            format: SubscriptionFormat::PlainLinks,
            nodes: deduplicate_nodes(nodes),
            groups: Vec::new(),
            warnings,
        });
    }

    // 5. Try Base64 decoding (may decode into links, Clash YAML, JSON, or WireGuard conf)
    if let Ok(decoded) = decode_base64_to_string(cleaned) {
        let decoded_clean = strip_bom_and_trim(&decoded);
        if decoded_clean.starts_with('{') || decoded_clean.starts_with('[') {
            if let Ok((nodes, groups, warnings)) =
                parse_json_subscription_with_groups(decoded_clean)
            {
                let (deduped_nodes, id_map) = deduplicate_nodes_with_id_map(nodes);
                let mapped_groups = remap_groups_after_dedup(groups, &id_map);
                return Ok(SubscriptionParseReport {
                    format: SubscriptionFormat::SingBoxOrSip008Json,
                    nodes: deduped_nodes,
                    groups: mapped_groups,
                    warnings,
                });
            }
        }
        if looks_like_clash_yaml(decoded_clean) {
            if let Ok((nodes, groups, warnings)) = parse_clash_yaml_with_groups(decoded_clean) {
                return Ok(build_clash_yaml_report(nodes, groups, warnings));
            }
        }
        if decoded_clean.contains("[Interface]") && decoded_clean.contains("[Peer]") {
            if let Ok(node) = parse_wg_conf(decoded_clean) {
                return Ok(SubscriptionParseReport {
                    format: SubscriptionFormat::WireGuardConf,
                    nodes: vec![node],
                    groups: Vec::new(),
                    warnings: Vec::new(),
                });
            }
        }
        let (nodes, warnings) = parse_multiline_links(decoded_clean);
        if !nodes.is_empty() {
            return Ok(SubscriptionParseReport {
                format: SubscriptionFormat::Base64Links,
                nodes: deduplicate_nodes(nodes),
                groups: Vec::new(),
                warnings,
            });
        }
    }

    Err(ParseError::InvalidUri(
        "Unrecognized subscription or share link format".to_string(),
    ))
}

/// Deduplicates nodes by their deterministic SHA-256 fingerprint (`compute_fingerprint()`),
fn deduplicate_nodes_with_id_map(
    nodes: Vec<ProxyNode>,
) -> (Vec<ProxyNode>, HashMap<String, String>) {
    let mut fp_to_kept_id: HashMap<String, String> = HashMap::new();
    let mut orig_to_kept_id: HashMap<String, String> = HashMap::with_capacity(nodes.len());
    let mut unique = Vec::with_capacity(nodes.len());

    for mut node in nodes {
        let fp = node.compute_fingerprint();
        if let Some(kept_id) = fp_to_kept_id.get(&fp) {
            orig_to_kept_id.insert(node.id.clone(), kept_id.clone());
        } else {
            let kept_id = node.id.clone();
            fp_to_kept_id.insert(fp, kept_id.clone());
            orig_to_kept_id.insert(kept_id.clone(), kept_id);
            node.sort_order = unique.len() as i32;
            unique.push(node);
        }
    }

    (unique, orig_to_kept_id)
}

fn remap_groups_after_dedup(
    groups: Vec<NodeGroup>,
    id_map: &HashMap<String, String>,
) -> Vec<NodeGroup> {
    let mut out = Vec::with_capacity(groups.len());
    for mut g in groups {
        let mut seen = HashSet::new();
        let mut mapped = Vec::with_capacity(g.node_ids.len());
        for orig_id in g.node_ids {
            if let Some(kept_id) = id_map.get(&orig_id) {
                if seen.insert(kept_id.clone()) {
                    mapped.push(kept_id.clone());
                }
            }
        }
        if !mapped.is_empty() {
            g.node_ids = mapped;
            g.sort_order = out.len() as i32;
            out.push(g);
        }
    }
    out
}

fn build_clash_yaml_report(
    nodes: Vec<ProxyNode>,
    groups: Vec<NodeGroup>,
    warnings: Vec<String>,
) -> SubscriptionParseReport {
    let (deduped_nodes, id_map) = deduplicate_nodes_with_id_map(nodes);
    let mapped_groups = remap_groups_after_dedup(groups, &id_map);
    SubscriptionParseReport {
        format: SubscriptionFormat::ClashYaml,
        nodes: deduped_nodes,
        groups: mapped_groups,
        warnings,
    }
}

/// Deduplicates nodes based on `compute_fingerprint()`, keeping the first occurrence and
/// preserving the first occurrence's order.
pub fn deduplicate_nodes(nodes: Vec<ProxyNode>) -> Vec<ProxyNode> {
    let mut seen = HashSet::with_capacity(nodes.len());
    let mut unique = Vec::with_capacity(nodes.len());
    for mut node in nodes {
        if seen.insert(node.compute_fingerprint()) {
            node.sort_order = unique.len() as i32;
            unique.push(node);
        }
    }
    unique
}

/// Incrementally merges newly parsed subscription nodes with the subscription's existing nodes:
/// - Matches by 4-tier greedy 1-to-1 matching (`fingerprint` -> `(protocol, server, port)` ->
///   `(protocol, name)` -> exact `name`) so node `id` stays stable across parameter/IP/port refreshes
/// - Preserves existing `id`, user-customized `name`, `sort_order`, `latency`, `group_id`,
///   `dialer_proxy`, and `preferred_core` while updating server/port/tls/transport/settings in place
/// - Assigns `subscription_id` to all resulting nodes
pub fn merge_subscription_nodes(
    subscription_id: &str,
    existing_nodes: &[ProxyNode],
    incoming_nodes: Vec<ProxyNode>,
) -> Vec<ProxyNode> {
    let mut seen = HashSet::with_capacity(incoming_nodes.len());

    let mut max_sort_order = existing_nodes
        .iter()
        .map(|n| n.sort_order)
        .max()
        .unwrap_or(-1);

    // NP-P2-02: O(n) HashMap-indexed 4-tier matching (replaces O(n^2) linear scans).
    let mut fp_index: HashMap<String, Vec<usize>> = HashMap::with_capacity(existing_nodes.len());
    let mut host_index: HashMap<(crate::model::ProtocolType, String, u16), Vec<usize>> =
        HashMap::with_capacity(existing_nodes.len());
    let mut proto_name_index: HashMap<(crate::model::ProtocolType, &str), Vec<usize>> =
        HashMap::with_capacity(existing_nodes.len());
    let mut name_index: HashMap<&str, Vec<usize>> = HashMap::with_capacity(existing_nodes.len());

    for (idx, prev) in existing_nodes.iter().enumerate() {
        fp_index
            .entry(prev.compute_fingerprint())
            .or_default()
            .push(idx);
        host_index
            .entry((
                prev.protocol,
                prev.server.trim().to_ascii_lowercase(),
                prev.port,
            ))
            .or_default()
            .push(idx);
        let pname = prev.name.trim();
        if !pname.is_empty() {
            proto_name_index
                .entry((prev.protocol, pname))
                .or_default()
                .push(idx);
            name_index.entry(pname).or_default().push(idx);
        }
    }

    let mut claimed_existing_ids: HashSet<&str> = HashSet::with_capacity(existing_nodes.len());
    let mut merged = Vec::with_capacity(incoming_nodes.len());

    for mut incoming in incoming_nodes {
        let incoming_fp = incoming.compute_fingerprint();
        if !seen.insert(incoming_fp.clone()) {
            continue;
        }
        let incoming_server = incoming.server.trim().to_ascii_lowercase();
        let incoming_name = incoming.name.trim();
        incoming.subscription_id = Some(subscription_id.to_string());

        // Tier 1: Exact SHA-256 fingerprint match
        let matched_idx = fp_index
            .get(&incoming_fp)
            .and_then(|idxs| {
                idxs.iter()
                    .copied()
                    .find(|&idx| !claimed_existing_ids.contains(existing_nodes[idx].id.as_str()))
            })
            // Tier 2: Stable business key `(protocol, server, port)`, preferring identical name
            .or_else(|| {
                let idxs = host_index.get(&(incoming.protocol, incoming_server, incoming.port))?;
                let mut best: Option<usize> = None;
                for &idx in idxs {
                    let prev = &existing_nodes[idx];
                    if claimed_existing_ids.contains(prev.id.as_str()) {
                        continue;
                    }
                    if !incoming_name.is_empty() && prev.name.trim() == incoming_name {
                        return Some(idx);
                    }
                    if best.is_none() {
                        best = Some(idx);
                    }
                }
                best
            })
            // Tier 3: `(protocol, exact name)` when provider rotates server IP/port/credentials
            .or_else(|| {
                if incoming_name.is_empty() {
                    return None;
                }
                proto_name_index
                    .get(&(incoming.protocol, incoming_name))
                    .and_then(|idxs| {
                        idxs.iter().copied().find(|&idx| {
                            !claimed_existing_ids.contains(existing_nodes[idx].id.as_str())
                        })
                    })
            })
            // Tier 4: exact `name` within the same subscription when protocol changes in place
            .or_else(|| {
                if incoming_name.is_empty() {
                    return None;
                }
                name_index.get(incoming_name).and_then(|idxs| {
                    idxs.iter().copied().find(|&idx| {
                        !claimed_existing_ids.contains(existing_nodes[idx].id.as_str())
                    })
                })
            });

        if let Some(idx) = matched_idx {
            let prev = &existing_nodes[idx];
            claimed_existing_ids.insert(&prev.id);
            incoming.id = prev.id.clone();
            if !prev.name.trim().is_empty() {
                incoming.name = prev.name.clone();
            }
            incoming.sort_order = prev.sort_order;
            let same_endpoint = prev.server.eq_ignore_ascii_case(&incoming.server)
                && prev.port == incoming.port
                && prev.protocol == incoming.protocol;
            incoming.latency = if same_endpoint { prev.latency } else { None };
            if same_endpoint && incoming.ipv4_only_egress.is_none() {
                incoming.ipv4_only_egress = prev.ipv4_only_egress;
            }
            incoming.group_id = prev.group_id.clone();
            if prev.dialer_proxy.is_some() {
                incoming.dialer_proxy = prev.dialer_proxy.clone();
            }
            if prev.preferred_core.is_some() {
                incoming.preferred_core = prev.preferred_core;
            }
        } else {
            max_sort_order = max_sort_order.saturating_add(1);
            incoming.sort_order = max_sort_order;
        }

        merged.push(incoming);
    }

    merged.sort_by_key(|n| n.sort_order);
    merged
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostDnsGuardAction {
    Direct,
    RouteViaProxy(u16),
    Reject(String),
}

fn evaluate_resolved_subscription_ips(
    host: &str,
    resolved: &[std::net::IpAddr],
    local_proxy_port: Option<u16>,
) -> HostDnsGuardAction {
    for &ip in resolved {
        if is_private_or_local_ip(ip) && !is_fake_ip_addr(ip) {
            return HostDnsGuardAction::Reject(format!(
                "Subscription host '{}' resolved to private/loopback address '{}' (blocked by SSRF guard)",
                host, ip
            ));
        }
    }
    if let Some(&fake_ip) = resolved.iter().find(|&&ip| is_fake_ip_addr(ip)) {
        if let Some(port) = local_proxy_port {
            return HostDnsGuardAction::RouteViaProxy(port);
        }
        return HostDnsGuardAction::Reject(format!(
            "Subscription host '{}' resolved to Fake-IP address '{}' while local proxy is unavailable (blocked by SSRF guard)",
            host, fake_ip
        ));
    }
    HostDnsGuardAction::Direct
}

/// Returns `true` if `ip` belongs to the Fake-IP range (`198.18.0.0/15` or `fc00::/18`).
pub fn is_fake_ip_addr(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0xfe) == 18
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_fake_ip_addr(std::net::IpAddr::V4(mapped));
            }
            (v6.segments()[0] & 0xffc0) == 0xfc00
        }
    }
}

/// Returns `true` if `ip` belongs to a loopback, private, link-local, CGNAT, ULA, multicast, or unspecified range.
pub fn is_private_or_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
                || a == 0
                || (a == 192 && b == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_local_ip(std::net::IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Redacts query parameters and userinfo from a URL before including it in logs or error messages.
pub fn redact_url_query(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(mut u) => {
            if !u.username().is_empty() {
                let _ = u.set_username("***");
            }
            if u.password().is_some() {
                let _ = u.set_password(Some("***"));
            }
            if u.query().is_some() {
                u.set_query(Some("[REDACTED]"));
            }
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

/// Validates that `raw` is an `https://` URL (blocking plaintext `http://` by default) and,
/// unless `allow_private` is true, blocks loopback, RFC1918 private, link-local/cloud metadata,
/// and internal hostnames (NP-P0-06, WP-08).
pub fn validate_public_http_url(raw: &str, allow_private: bool) -> Result<reqwest::Url, String> {
    validate_public_http_url_with_options(raw, allow_private, false)
}

/// Validates a subscription URL against HTTPS-by-default rules (`allow_insecure_http`) while
/// always enforcing SSRF, loopback, private-IP, link-local, and metadata host blocking (WP-08).
pub fn validate_subscription_url_with_options(
    raw: &str,
    allow_insecure_http: bool,
) -> Result<reqwest::Url, String> {
    validate_public_http_url_with_options(raw, false, allow_insecure_http)
}

/// Full URL validator allowing callers (e.g., opted-in HTTP subscriptions or local mock-server
/// tests) to control `allow_private` and `allow_insecure_http` independently.
pub fn validate_public_http_url_with_options(
    raw: &str,
    allow_private: bool,
    allow_insecure_http: bool,
) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(
                "Plaintext http:// URLs are blocked by default; use https:// or explicitly allow insecure HTTP."
                    .to_string(),
            )
        }
        other => {
            return Err(format!(
                "Unsupported URL scheme '{other}' (only https, or explicitly allowed http, is permitted)"
            ))
        }
    }
    let Some(host_str) = parsed.host_str() else {
        return Err("URL is missing a host".to_string());
    };
    if allow_private {
        return Ok(parsed);
    }

    let host_lower = host_str
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "metadata.google.internal"
    {
        return Err(format!(
            "Refusing to access local/internal host '{host_lower}'"
        ));
    }

    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        if is_private_or_local_ip(ip) {
            return Err(format!(
                "Refusing to access private/loopback/metadata IP '{ip}'"
            ));
        }
    }
    Ok(parsed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedHopTarget {
    DirectPinned {
        domain: String,
        addrs: Vec<std::net::SocketAddr>,
    },
    DirectLiteral,
    ViaProxy(u16),
}

async fn resolve_and_guard_subscription_hop(
    url: &reqwest::Url,
    allow_private_hosts: bool,
    allow_insecure_http: bool,
    force_proxy: bool,
    local_proxy_port: Option<u16>,
) -> ParseResult<ResolvedHopTarget> {
    validate_public_http_url_with_options(url.as_str(), allow_private_hosts, allow_insecure_http)
        .map_err(ParseError::Network)?;

    if force_proxy {
        let Some(port) = local_proxy_port else {
            return Err(ParseError::Network(
                "Subscription is configured to update via proxy, but the proxy core is not running"
                    .to_string(),
            ));
        };
        return Ok(ResolvedHopTarget::ViaProxy(port));
    }

    if allow_private_hosts {
        return Ok(ResolvedHopTarget::DirectLiteral);
    }

    match url.host() {
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => Ok(ResolvedHopTarget::DirectLiteral),
        Some(url::Host::Domain(domain)) => {
            let port = url.port_or_known_default().unwrap_or(443);
            let addrs_iter = tokio::net::lookup_host((domain, port)).await.map_err(|e| {
                ParseError::Network(format!(
                    "Failed to resolve subscription host '{}' (SSRF guard fail-closed): {}",
                    domain, e
                ))
            })?;
            let mut addrs: Vec<std::net::SocketAddr> = Vec::new();
            for addr in addrs_iter {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            if addrs.is_empty() {
                return Err(ParseError::Network(format!(
                    "Subscription host '{}' resolved to no addresses (SSRF guard fail-closed)",
                    domain
                )));
            }
            let resolved_ips: Vec<std::net::IpAddr> = addrs.iter().map(|a| a.ip()).collect();
            match evaluate_resolved_subscription_ips(domain, &resolved_ips, local_proxy_port) {
                HostDnsGuardAction::Direct => Ok(ResolvedHopTarget::DirectPinned {
                    domain: domain.to_string(),
                    addrs,
                }),
                HostDnsGuardAction::RouteViaProxy(port) => {
                    tracing::info!(
                        target: "novaproxy::subscription",
                        host = %domain,
                        proxy_port = port,
                        "Subscription host resolved to Fake-IP under TUN; routing refresh via local proxy"
                    );
                    Ok(ResolvedHopTarget::ViaProxy(port))
                }
                HostDnsGuardAction::Reject(msg) => Err(ParseError::Network(msg)),
            }
        }
        None => Err(ParseError::Network("URL is missing a host".to_string())),
    }
}

fn resolve_redirect_target(
    current: &reqwest::Url,
    location: &str,
    allow_private_hosts: bool,
    allow_insecure_http: bool,
) -> Result<reqwest::Url, String> {
    let next = current
        .join(location.trim())
        .map_err(|e| format!("Invalid redirect Location URL: {e}"))?;
    validate_public_http_url_with_options(next.as_str(), allow_private_hosts, allow_insecure_http)?;
    Ok(next)
}

fn build_hop_http_client(
    target: &ResolvedHopTarget,
    timeout_secs: u64,
    user_agent: &str,
) -> ParseResult<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Ok(val) = reqwest::header::HeaderValue::from_str(user_agent) {
        headers.insert(USER_AGENT, val);
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(3)))
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(headers);

    match target {
        ResolvedHopTarget::ViaProxy(port) => {
            let proxy_url = format!("http://127.0.0.1:{port}");
            let proxy = reqwest::Proxy::all(&proxy_url)
                .map_err(|e| ParseError::Network(format!("invalid proxy '{proxy_url}': {e}")))?;
            builder = builder.proxy(proxy);
        }
        ResolvedHopTarget::DirectLiteral => {
            builder = builder.no_proxy();
        }
        ResolvedHopTarget::DirectPinned { domain, addrs } => {
            builder = builder.no_proxy().resolve_to_addrs(domain, addrs);
        }
    }

    builder
        .build()
        .map_err(|e| ParseError::Network(e.to_string()))
}

fn is_redirect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Downloads a subscription URL with custom User-Agent, timeout, retry, SSRF/redirect guards,
/// bounded response size (10 MiB), and optional local proxy, returning the parsed report
/// and extracted `SubscriptionUserInfo`.
pub async fn fetch_and_parse_subscription(
    sub: &Subscription,
    local_proxy_port: Option<u16>,
    timeout_secs: u64,
    max_retries: usize,
) -> ParseResult<(SubscriptionParseReport, SubscriptionUserInfo)> {
    #[cfg(test)]
    let allow_private = std::env::var("NOVAPROXY_ALLOW_PRIVATE_SUBSCRIPTIONS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    #[cfg(not(test))]
    let allow_private = false;
    fetch_and_parse_subscription_with_options(
        sub,
        local_proxy_port,
        timeout_secs,
        max_retries,
        allow_private,
    )
    .await
}

/// Configurable subscription fetcher allowing unit tests to permit local loopback mock servers.
/// Enforces `sub.allow_insecure_http` for both the initial request and every redirect hop so
/// HTTPS subscriptions cannot be downgraded to plaintext HTTP.
pub async fn fetch_and_parse_subscription_with_options(
    sub: &Subscription,
    local_proxy_port: Option<u16>,
    timeout_secs: u64,
    max_retries: usize,
    allow_private_hosts: bool,
) -> ParseResult<(SubscriptionParseReport, SubscriptionUserInfo)> {
    const MAX_SUBSCRIPTION_BYTES: usize = 10 * 1024 * 1024;
    const MAX_SUBSCRIPTION_NODES: usize = 10_000;
    const MAX_SUBSCRIPTION_REDIRECTS: usize = 5;

    let validated_url = validate_public_http_url_with_options(
        &sub.url,
        allow_private_hosts,
        sub.allow_insecure_http,
    )
    .map_err(ParseError::Network)?;
    let safe_url_display = redact_url_query(validated_url.as_str());

    let ua = sub
        .user_agent
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(concat!(
            "clash.meta/v1.19.35 NovaProxy/",
            env!("CARGO_PKG_VERSION")
        ));

    let attempts = max_retries.max(1);
    let mut last_err = None;

    for attempt in 1..=attempts {
        let mut current_url = validated_url.clone();
        let mut hop_count = 0usize;
        let final_resp = loop {
            let hop_target = resolve_and_guard_subscription_hop(
                &current_url,
                allow_private_hosts,
                sub.allow_insecure_http,
                sub.use_proxy,
                local_proxy_port,
            )
            .await?;

            let client = build_hop_http_client(&hop_target, timeout_secs, ua)?;

            match client.get(current_url.clone()).send().await {
                Ok(resp) if is_redirect_status(resp.status()) => {
                    if hop_count >= MAX_SUBSCRIPTION_REDIRECTS {
                        return Err(ParseError::Network(format!(
                            "Too many redirects (max {MAX_SUBSCRIPTION_REDIRECTS})"
                        )));
                    }
                    let Some(location_hdr) = resp.headers().get(reqwest::header::LOCATION) else {
                        return Err(ParseError::Network(format!(
                            "Redirect response {} from {} is missing Location header",
                            resp.status(),
                            redact_url_query(current_url.as_str())
                        )));
                    };
                    let location_str = location_hdr.to_str().map_err(|_| {
                        ParseError::Network(
                            "Redirect Location header contains invalid UTF-8".to_string(),
                        )
                    })?;
                    let next_url = resolve_redirect_target(
                        &current_url,
                        location_str,
                        allow_private_hosts,
                        sub.allow_insecure_http,
                    )
                    .map_err(ParseError::Network)?;
                    current_url = next_url;
                    hop_count += 1;
                }
                Ok(resp) => break Ok(resp),
                Err(e) => break Err(e),
            }
        };

        match final_resp {
            Ok(mut resp) => {
                if !resp.status().is_success() {
                    last_err = Some(ParseError::Network(format!(
                        "HTTP status {} from {}",
                        resp.status(),
                        safe_url_display
                    )));
                } else {
                    if let Some(cl) = resp.content_length() {
                        if cl > MAX_SUBSCRIPTION_BYTES as u64 {
                            return Err(ParseError::Network(format!(
                                "Subscription response exceeds maximum size of {} MiB",
                                MAX_SUBSCRIPTION_BYTES / (1024 * 1024)
                            )));
                        }
                    }

                    let headers = resp.headers().clone();
                    let mut user_info = headers
                        .get("subscription-userinfo")
                        .and_then(|v| v.to_str().ok())
                        .map(parse_subscription_userinfo)
                        .unwrap_or_default();

                    if let Some(interval_hours) = headers
                        .get("profile-update-interval")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u32>().ok())
                    {
                        user_info.update_interval_mins = Some(interval_hours.saturating_mul(60));
                    }

                    if let Some(web_url) = headers
                        .get("profile-web-page-url")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim().to_string())
                        .filter(|s| {
                            !s.is_empty()
                                && reqwest::Url::parse(s)
                                    .is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
                        })
                    {
                        user_info.home_url = Some(web_url);
                    }

                    let mut raw_bytes = Vec::new();
                    while let Some(chunk) = resp
                        .chunk()
                        .await
                        .map_err(|e| ParseError::Network(e.to_string()))?
                    {
                        if raw_bytes.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
                            return Err(ParseError::Network(format!(
                                "Subscription response exceeds maximum size of {} MiB",
                                MAX_SUBSCRIPTION_BYTES / (1024 * 1024)
                            )));
                        }
                        raw_bytes.extend_from_slice(&chunk);
                    }
                    let body = String::from_utf8_lossy(&raw_bytes);
                    let mut report = parse_subscription_content(&body)?;
                    if report.nodes.len() > MAX_SUBSCRIPTION_NODES {
                        report.nodes.truncate(MAX_SUBSCRIPTION_NODES);
                    }
                    return Ok((report, user_info));
                }
            }
            Err(e) => {
                last_err = Some(ParseError::Network(format!(
                    "Request to {} failed: {}",
                    safe_url_display, e
                )));
            }
        }

        if attempt < attempts {
            tokio::time::sleep(Duration::from_millis(300 * attempt as u64)).await;
        }
    }

    Err(last_err.unwrap_or_else(|| ParseError::Network("unknown network failure".to_string())))
}

/// Applies `SubscriptionUserInfo` and timestamp onto a `Subscription` model
pub fn apply_userinfo_to_subscription(sub: &mut Subscription, info: &SubscriptionUserInfo) {
    sub.updated_at = Some(Utc::now().timestamp());
    if info.upload.is_some() {
        sub.upload = info.upload;
    }
    if info.download.is_some() {
        sub.download = info.download;
    }
    if info.total.is_some() {
        sub.total = info.total;
    }
    if info.expire.is_some() {
        sub.expire = info.expire;
    }
    if sub.update_interval_mins.is_none() && info.update_interval_mins.is_some() {
        sub.update_interval_mins = info.update_interval_mins;
    }
    if sub.home_url.is_none() && info.home_url.is_some() {
        sub.home_url = info.home_url.clone();
    }
}

pub const LOCAL_CONFIG_URL_PREFIX: &str = "local://";
const MAX_LOCAL_CONFIG_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct LocalConfigImportResult {
    pub subscription: Subscription,
    pub report: SubscriptionParseReport,
    pub replaced_existing: bool,
}

fn strip_config_extension(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    for ext in [".yaml", ".yml", ".json", ".conf", ".txt"] {
        if lower.ends_with(ext) && name.len() > ext.len() {
            return &name[..name.len() - ext.len()];
        }
    }
    name
}

/// Imports a local configuration file (Clash YAML, sing-box/SIP008 JSON, WireGuard .conf,
/// share links, or base64 links) into the database as a `local://` subscription.
pub fn import_local_config_into_db(
    db: &crate::storage::Database,
    file_name: &str,
    content: &str,
) -> Result<LocalConfigImportResult, String> {
    if content.trim().is_empty() {
        return Err("Local config content is empty".to_string());
    }
    if content.len() > MAX_LOCAL_CONFIG_BYTES {
        return Err(format!(
            "Local config exceeds maximum allowed size of {} MiB",
            MAX_LOCAL_CONFIG_BYTES / (1024 * 1024)
        ));
    }

    let clean_name = std::path::Path::new(file_name)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("imported-config.yaml")
        .to_string();

    let report = parse_subscription_content(content).map_err(|e| e.to_string())?;
    if report.nodes.is_empty() {
        return Err("No valid proxy nodes were found in the local config".to_string());
    }

    let raw_path = std::path::Path::new(file_name);
    let local_url = match raw_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => {
            use sha2::Digest as _;
            let norm_parent = parent.to_string_lossy().replace('\\', "/");
            let hash = hex::encode(sha2::Sha256::digest(norm_parent.as_bytes()));
            format!("{LOCAL_CONFIG_URL_PREFIX}{clean_name}#{}", &hash[..12])
        }
        None => format!("{LOCAL_CONFIG_URL_PREFIX}{clean_name}"),
    };
    let display_name = strip_config_extension(&clean_name).trim();
    let display_name = if display_name.is_empty() {
        clean_name.clone()
    } else {
        display_name.to_string()
    };

    let existing_subs = db.list_subscriptions().map_err(|e| e.to_string())?;
    let existing = existing_subs.into_iter().find(|s| s.url == local_url);
    let now = Utc::now().timestamp();

    let (sub, replaced_existing) = match existing {
        Some(mut prev) => {
            prev.name = display_name;
            prev.enabled = true;
            prev.updated_at = Some(now);
            (prev, true)
        }
        None => (
            Subscription {
                id: format!("sub-local-{}", uuid::Uuid::new_v4()),
                name: display_name,
                url: local_url,
                enabled: true,
                user_agent: None,
                update_interval_mins: None,
                use_proxy: false,
                updated_at: Some(now),
                upload: None,
                download: None,
                total: None,
                expire: None,
                home_url: None,
                sort_order: 0,
                allow_insecure_http: false,
            },
            false,
        ),
    };

    let report = db
        .commit_subscription_report(&sub, None, report)
        .map_err(|e| e.to_string())?;

    let prior = db
        .get_app_settings()
        .map_err(|e| e.to_string())?
        .active_node_id;
    let exists = match prior.as_deref() {
        Some(id) => db.get_node(id).map_err(|e| e.to_string())?.is_some(),
        None => false,
    };
    if !exists {
        let next = report.nodes.first().map(|n| n.id.clone());
        db.modify_app_settings_atomic(false, false, |settings| {
            if settings.active_node_id != prior || prior == next {
                return Ok((false, ()));
            }
            settings.active_node_id = next;
            Ok((true, ()))
        })?;
    }

    Ok(LocalConfigImportResult {
        subscription: sub,
        report,
        replaced_existing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_import_local_clash_yaml_and_overwrite() {
        let db = crate::storage::Database::open_in_memory().expect("open in-memory db");

        let yaml_v1 = r#"
proxies:
  - name: "HK-01"
    type: ss
    server: hk1.example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: "pass1"
proxy-groups:
  - name: "Auto"
    type: url-test
    proxies:
      - "HK-01"
"#;

        let res1 = import_local_config_into_db(&db, "/tmp/my-provider.yaml", yaml_v1)
            .expect("initial local import");
        assert!(!res1.replaced_existing);
        assert!(res1.subscription.id.starts_with("sub-local-"));
        assert!(
            res1.subscription
                .url
                .starts_with("local://my-provider.yaml#"),
            "unexpected local url: {}",
            res1.subscription.url
        );
        assert_eq!(res1.subscription.name, "my-provider");
        assert_eq!(res1.report.nodes.len(), 1);
        assert_eq!(res1.report.groups.len(), 1);

        let settings = db.get_app_settings().expect("get settings");
        assert_eq!(
            settings.active_node_id.as_deref(),
            Some(res1.report.nodes[0].id.as_str())
        );

        let yaml_v2 = r#"
proxies:
  - name: "HK-01"
    type: ss
    server: hk1.example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: "pass1"
  - name: "JP-02"
    type: ss
    server: jp2.example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: "pass2"
"#;

        let res2 = import_local_config_into_db(&db, "/tmp/my-provider.yaml", yaml_v2)
            .expect("overwrite same-path local import");
        assert!(res2.replaced_existing);
        assert_eq!(res2.subscription.id, res1.subscription.id);
        assert_eq!(res2.report.nodes.len(), 2);
        assert_eq!(db.list_subscriptions().expect("list subs").len(), 1);

        // Same basename from a different directory must NOT overwrite the previous local config (NP-P1-06)
        let res3 = import_local_config_into_db(&db, "/other/my-provider.yaml", yaml_v1)
            .expect("distinct-dir local import");
        assert!(!res3.replaced_existing);
        assert_ne!(res3.subscription.id, res1.subscription.id);
        assert_ne!(res3.subscription.url, res1.subscription.url);
        assert_eq!(db.list_subscriptions().expect("list subs").len(), 2);
    }

    #[test]
    fn test_merge_subscription_nodes_preserves_id_and_user_metadata() {
        use crate::model::node::{ProtocolConfig, ProtocolType, VlessConfig};

        let make_node = |id: &str, name: &str, server: &str, port: u16| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: server.to_string(),
            port,
            protocol: ProtocolType::Vless,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: None,
                encryption: "none".to_string(),
                packet_encoding: None,
            }),
            subscription_id: Some("sub-1".to_string()),
            group_id: Some("grp-1".to_string()),
            latency: Some(88),
            dialer_proxy: Some("relay-1".to_string()),
            preferred_core: Some(crate::model::CoreType::SingBox),
            sort_order: 3,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let existing = vec![make_node(
            "stable-uuid-1",
            "US-Reality-01",
            "198.51.100.1",
            443,
        )];

        // Provider rotates server IP/port while keeping node name
        let mut incoming_node = make_node("fresh-uuid-99", "US-Reality-01", "198.51.100.2", 8443);
        incoming_node.latency = None;
        incoming_node.sort_order = 0;
        incoming_node.preferred_core = None;

        let merged = merge_subscription_nodes("sub-1", &existing, vec![incoming_node]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, "stable-uuid-1");
        assert_eq!(merged[0].server, "198.51.100.2");
        assert_eq!(merged[0].port, 8443);
        // Stale latency MUST be cleared when endpoint IP/port changes
        assert_eq!(merged[0].latency, None);
        assert_eq!(merged[0].sort_order, 3);
        assert_eq!(merged[0].dialer_proxy.as_deref(), Some("relay-1"));
        assert_eq!(
            merged[0].preferred_core,
            Some(crate::model::CoreType::SingBox)
        );

        // Unchanged endpoint MUST preserve existing latency
        let mut same_ep = make_node("fresh-uuid-100", "US-Reality-01", "198.51.100.1", 443);
        same_ep.latency = None;
        let merged_same = merge_subscription_nodes("sub-1", &existing, vec![same_ep]);
        assert_eq!(merged_same[0].latency, Some(88));
    }

    #[test]
    fn test_dual_node_clash_and_singbox_docking_fidelity() {
        use crate::generator::dns::node_lacks_ipv6;
        use crate::generator::mihomo::generate_mihomo_config;
        use crate::generator::routing::{
            generate_mihomo_rules_yaml_with_egress, generate_singbox_route_with_egress,
        };
        use crate::model::{AppSettings, DnsSettings, RoutingSettings};

        let clash_yaml = r#"
proxies:
  - name: "US-LA Reality"
    type: vless
    server: "203.0.113.20"
    port: 443
    uuid: "11111111-1111-1111-1111-111111111111"
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: "us.example.invalid"
    client-fingerprint: chrome
    packet-encoding: xudp
    ip-version: ipv4
    reality-opts:
      public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      short-id: "11223344"
      support-x25519mlkem768: true
  - name: "JP-TK Reality"
    type: vless
    server: "198.51.100.10"
    port: 28881
    uuid: "22222222-2222-2222-2222-222222222222"
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: "www.sony.jp"
    client-fingerprint: chrome
    packet-encoding: xudp
    reality-opts:
      public-key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
      short-id: "55667788"
      support-x25519mlkem768: true
  - name: "US-LA Hy2"
    type: hysteria2
    server: "203.0.113.20"
    port: 443
    ports: "20000-50000"
    hop-interval: 45
    password: "hy2-test-password"
    obfs: salamander
    obfs-password: "obfs-test-password"
    sni: "203-0-113-20.sslip.io"
    alpn: [h3]
    disable-mtu-discovery: true
    ip-version: ipv4
"#;
        let report = parse_subscription_content(clash_yaml).expect("parse clash yaml");
        assert_eq!(report.nodes.len(), 3);
        let us_r = &report.nodes[0];
        let jp_r = &report.nodes[1];
        let us_h = &report.nodes[2];

        assert!(
            node_lacks_ipv6(us_r),
            "US node with ip-version: ipv4 must set ipv4_only_egress"
        );
        assert!(
            !node_lacks_ipv6(jp_r),
            "JP IPv4-literal dual-stack node must NOT be marked IPv4-only"
        );
        assert!(node_lacks_ipv6(us_h));

        let mihomo_yaml = generate_mihomo_config(
            &report.nodes,
            &report.groups,
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some(&us_r.id),
        )
        .expect("generate mihomo yaml");
        assert!(mihomo_yaml.contains("support-x25519mlkem768: true"));
        assert!(mihomo_yaml.contains("packet-encoding: \"xudp\""));
        assert!(mihomo_yaml.contains("disable-mtu-discovery: true"));
        assert!(mihomo_yaml.contains("ip-version: ipv4"));

        // Sing-box JSON with selector/urltest groups + reversed server_ports + domain_resolver ipv4_only
        let sb_json = r#"{
          "outbounds": [
            {
              "type": "selector",
              "tag": "Stealth",
              "outbounds": ["US-LA Hy2"]
            },
            {
              "type": "hysteria2",
              "tag": "US-LA Hy2",
              "server": "203.0.113.20",
              "server_ports": ["20000:50000", "443:443"],
              "hop_interval": "45s",
              "password": "pw",
              "disable_mtu_discovery": true,
              "domain_resolver": { "server": "dns_direct", "strategy": "ipv4_only" },
              "tls": { "enabled": true, "server_name": "203-0-113-20.sslip.io", "alpn": ["h3"] }
            }
          ]
        }"#;
        let sb_rep = parse_subscription_content(sb_json).expect("parse singbox json");
        assert_eq!(sb_rep.nodes.len(), 1);
        assert_eq!(sb_rep.groups.len(), 1);
        assert_eq!(sb_rep.groups[0].name, "Stealth");
        assert_eq!(sb_rep.nodes[0].port, 443);
        assert_eq!(sb_rep.nodes[0].ipv4_only_egress, Some(true));
        if let crate::model::ProtocolConfig::Hysteria2(ref h2) = sb_rep.nodes[0].settings {
            assert_eq!(h2.ports.as_deref(), Some("20000-50000"));
            assert_eq!(h2.disable_mtu_discovery, Some(true));
        } else {
            panic!("expected hysteria2");
        }

        // Single-port server_ports (["443:443"]) should set main port 443 and leave hop ports None
        let sb_single_port = r#"{
          "outbounds": [
            {
              "type": "hysteria2",
              "tag": "SinglePort-Hy2",
              "server": "203.0.113.20",
              "server_ports": ["443:443"],
              "password": "pw"
            }
          ]
        }"#;
        let sb_single_rep =
            parse_subscription_content(sb_single_port).expect("parse single-port singbox json");
        assert_eq!(sb_single_rep.nodes[0].port, 443);
        if let crate::model::ProtocolConfig::Hysteria2(ref h2) = sb_single_rep.nodes[0].settings {
            assert_eq!(h2.ports, None);
        } else {
            panic!("expected hysteria2");
        }

        // Custom ruleset mirror base URL
        let custom_routing = RoutingSettings {
            ruleset_mirror_base: Some(
                "https://panel.example.invalid/hy2-panel/rulesets".to_string(),
            ),
            ..Default::default()
        };
        let sb_route =
            generate_singbox_route_with_egress(&custom_routing, "proxy", false, None, true);
        assert!(sb_route
            .to_string()
            .contains("https://panel.example.invalid/hy2-panel/rulesets/geosite-cn.srs"));
        let mh_rules = generate_mihomo_rules_yaml_with_egress(
            &custom_routing,
            "PROXY",
            false,
            None,
            None,
            true,
        );
        assert!(
            mh_rules.contains("https://panel.example.invalid/hy2-panel/rulesets/geosite-cn.mrs")
        );
        assert!(mh_rules.contains("format: mrs"));
    }

    #[test]
    fn test_import_local_config_overwrite_replaces_stale_active_node_id() {
        let db = crate::storage::Database::open_in_memory().expect("open in-memory db");
        let yaml_v1 = r#"
proxies:
  - name: "Old-Node-A"
    type: trojan
    server: 198.51.100.1
    port: 443
    password: pw1
"#;
        let first =
            import_local_config_into_db(&db, "local-test.yaml", yaml_v1).expect("import v1");
        let old_id = first.report.nodes[0].id.clone();
        assert_eq!(
            db.get_app_settings().unwrap().active_node_id.as_deref(),
            Some(old_id.as_str())
        );

        // Overwrite same local config with a completely different node
        let yaml_v2 = r#"
proxies:
  - name: "New-Node-B"
    type: trojan
    server: 203.0.113.2
    port: 8443
    password: pw2
"#;
        let second =
            import_local_config_into_db(&db, "local-test.yaml", yaml_v2).expect("import v2");
        assert!(second.replaced_existing);
        let new_id = second.report.nodes[0].id.clone();
        assert_ne!(old_id, new_id);
        assert_eq!(
            db.get_app_settings().unwrap().active_node_id.as_deref(),
            Some(new_id.as_str()),
            "stale active_node_id removed by local config overwrite must be updated to a valid node"
        );
    }

    #[test]
    fn test_is_fake_ip_addr_strictly_matches_fake_ip_ranges() {
        let parse = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        // Fake-IP ranges that must match
        assert!(is_fake_ip_addr(parse("198.18.0.28")));
        assert!(is_fake_ip_addr(parse("198.19.255.254")));
        assert!(is_fake_ip_addr(parse("fc00::1")));
        assert!(is_fake_ip_addr(parse("fc3f:ffff::1")));
        assert!(is_fake_ip_addr(parse("::ffff:198.18.0.28")));

        // Private/loopback/metadata/adjacent ranges that must stay blocked
        assert!(!is_fake_ip_addr(parse("127.0.0.1")));
        assert!(!is_fake_ip_addr(parse("10.0.0.1")));
        assert!(!is_fake_ip_addr(parse("192.168.1.1")));
        assert!(!is_fake_ip_addr(parse("169.254.169.254")));
        assert!(!is_fake_ip_addr(parse("198.20.0.1")));
        assert!(!is_fake_ip_addr(parse("198.17.255.254")));
        assert!(!is_fake_ip_addr(parse("fd00::1")));
        assert!(!is_fake_ip_addr(parse("fc40::1")));
    }

    #[test]
    fn test_evaluate_resolved_subscription_ips_handles_mixed_fake_ip_and_ssrf() {
        let parse = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let public_v4 = parse("1.1.1.1");
        let public_v6 = parse("2606:4700:4700::1111");
        let fake_v4 = parse("198.18.0.28");
        let loopback = parse("127.0.0.1");

        // 1. Pure public -> direct
        assert_eq!(
            evaluate_resolved_subscription_ips("sub.example.com", &[public_v4, public_v6], None),
            HostDnsGuardAction::Direct
        );

        // 2. Pure Fake-IP with proxy -> route via proxy; without proxy -> reject
        assert_eq!(
            evaluate_resolved_subscription_ips("sub.example.com", &[fake_v4], Some(7890)),
            HostDnsGuardAction::RouteViaProxy(7890)
        );
        assert!(matches!(
            evaluate_resolved_subscription_ips("sub.example.com", &[fake_v4], None),
            HostDnsGuardAction::Reject(msg) if msg.contains("Fake-IP")
        ));

        // 3. Mixed Fake-IP + public IPv6 with proxy -> route via proxy; without proxy -> reject
        assert_eq!(
            evaluate_resolved_subscription_ips(
                "sub.example.com",
                &[fake_v4, public_v6],
                Some(7890)
            ),
            HostDnsGuardAction::RouteViaProxy(7890)
        );
        assert!(matches!(
            evaluate_resolved_subscription_ips("sub.example.com", &[fake_v4, public_v6], None),
            HostDnsGuardAction::Reject(msg) if msg.contains("Fake-IP")
        ));

        // 4. Mixed Fake-IP + loopback even WITH proxy -> always hard reject SSRF
        assert!(matches!(
            evaluate_resolved_subscription_ips(
                "sub.example.com",
                &[fake_v4, loopback],
                Some(7890)
            ),
            HostDnsGuardAction::Reject(msg) if msg.contains("private/loopback")
        ));
    }

    #[test]
    fn test_resolve_redirect_target_blocks_ssrf_and_handles_relative_urls() {
        let base = reqwest::Url::parse("https://sub.example.com/api/v1/client?token=abc").unwrap();

        for blocked in [
            "http://127.0.0.1:8080/sub",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/",
            "file:///etc/passwd",
        ] {
            assert!(
                resolve_redirect_target(&base, blocked, false, false).is_err(),
                "redirect target {blocked} must be blocked"
            );
        }

        let rel = resolve_redirect_target(&base, "/next?a=1", false, false)
            .expect("relative redirect should resolve cleanly");
        assert_eq!(rel.as_str(), "https://sub.example.com/next?a=1");
    }

    #[tokio::test]
    async fn test_resolve_and_guard_subscription_hop_fail_closed_on_dns_error() {
        let nxdomain =
            reqwest::Url::parse("https://nonexistent.novaproxy-test.invalid/sub").unwrap();
        let err = resolve_and_guard_subscription_hop(&nxdomain, false, false, false, None)
            .await
            .expect_err("DNS lookup failure must fail-closed");
        assert!(
            err.to_string().contains("fail-closed") || err.to_string().contains("Fake-IP"),
            "unexpected error message: {err}"
        );

        let loopback = reqwest::Url::parse("http://127.0.0.1:8080/sub").unwrap();
        assert!(
            resolve_and_guard_subscription_hop(&loopback, false, true, false, None)
                .await
                .is_err(),
            "loopback URL must be rejected when allow_private_hosts=false"
        );
        assert!(
            resolve_and_guard_subscription_hop(&loopback, false, true, true, Some(7890))
                .await
                .is_err(),
            "loopback URL must also be rejected even when force_proxy=true"
        );
    }

    #[tokio::test]
    async fn test_fetch_subscription_manual_redirect_enforces_hop_limit_and_ssrf_guard() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for _ in 0..20 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let resp = if let Some(step) = path.strip_prefix("/loop/") {
                    let next = step.parse::<usize>().unwrap_or(0) + 1;
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: /loop/{next}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else if path == "/ok-redirect" {
                    "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if path == "/final" {
                    let body = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@203.0.113.10:8388#Redirected-SS";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSubscription-Userinfo: upload=1; download=2; total=100\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let make_sub = |path: &str| Subscription {
            id: "sub-test".to_string(),
            name: "Test".to_string(),
            url: format!("http://127.0.0.1:{port}{path}"),
            enabled: true,
            use_proxy: false,
            user_agent: None,
            update_interval_mins: None,
            upload: None,
            download: None,
            total: None,
            expire: None,
            updated_at: None,
            home_url: None,
            sort_order: 0,
            allow_insecure_http: true,
        };

        let loop_err =
            fetch_and_parse_subscription_with_options(&make_sub("/loop/0"), None, 5, 1, true)
                .await
                .expect_err("6+ redirect hops must fail");
        assert!(
            loop_err.to_string().contains("Too many redirects (max 5)"),
            "unexpected redirect loop error: {loop_err}"
        );

        let (report, info) =
            fetch_and_parse_subscription_with_options(&make_sub("/ok-redirect"), None, 5, 1, true)
                .await
                .expect("single valid redirect should succeed");
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.nodes[0].name, "Redirected-SS");
        assert_eq!(info.total, Some(100));

        server.abort();
    }

    #[test]
    fn test_validate_subscription_url_https_default_and_ssrf_guard() {
        // Default rejects plaintext HTTP even for public hosts
        assert!(validate_public_http_url("http://example.com/sub", false).is_err());
        assert!(validate_subscription_url_with_options("http://example.com/sub", false).is_err());

        // HTTPS succeeds by default
        assert!(validate_public_http_url("https://example.com/sub?token=abc", false).is_ok());
        assert!(
            validate_subscription_url_with_options("https://example.com/sub?token=abc", false)
                .is_ok()
        );

        // Opt-in allows public HTTP while still rejecting loopback, RFC1918 private, and metadata IPs
        assert!(validate_subscription_url_with_options("http://example.com/sub", true).is_ok());
        assert!(validate_subscription_url_with_options("http://127.0.0.1/sub", true).is_err());
        assert!(validate_subscription_url_with_options("http://192.168.1.1/sub", true).is_err());
        assert!(validate_subscription_url_with_options(
            "http://169.254.169.254/latest/meta-data/",
            true
        )
        .is_err());

        // Non-HTTP(S) schemes remain rejected even with opt-in
        assert!(validate_subscription_url_with_options("file:///etc/passwd", true).is_err());
        assert!(validate_subscription_url_with_options("ftp://example.com/sub", true).is_err());
    }

    #[test]
    fn test_parse_subscription_userinfo_rejects_non_finite_and_out_of_range() {
        let info =
            parse_subscription_userinfo("upload=NaN; download=inf; total=1e30; expire=-1e30");
        assert_eq!(info.upload, None);
        assert_eq!(info.download, None);
        assert_eq!(info.total, None);
        assert_eq!(info.expire, None);

        let valid =
            parse_subscription_userinfo("upload=12.5; download=34; total=100; expire=1700000000");
        assert_eq!(valid.upload, Some(12));
        assert_eq!(valid.download, Some(34));
        assert_eq!(valid.total, Some(100));
        assert_eq!(valid.expire, Some(1700000000));
    }
}
