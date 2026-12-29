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
    if has_auth || url.port().is_some() {
        return true;
    }
    // url::Url elides :80 / :443. Accept those only with the exported
    // proxy marker, keeping normal websites and subscription links out.
    let has_port = line
        .split_once("://")
        .and_then(|(_, tail)| tail.split(['/', '?', '#']).next())
        .and_then(|authority| authority.rsplit_once(':'))
        .is_some_and(|(_, port)| port.parse::<u16>().is_ok());
    if !has_port || url.fragment().is_none() {
        return false;
    }
    let mut tcp = false;
    for (key, value) in url.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "type" if value == "tcp" => tcp = true,
            "security" | "sni" | "fp" | "alpn" | "allowinsecure" | "ech" | "fragment" | "pbk"
            | "sid" | "spx" => {}
            _ => return false,
        }
    }
    tcp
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
            warnings.push(format!("第 {} 行是网页地址，已跳过", idx + 1));
            continue;
        }

        match parse_share_link(line) {
            Ok(mut node) => {
                node.sort_order = nodes.len() as i32;
                nodes.push(node);
            }
            Err(err) => {
                // Parser errors may contain credentials or a complete input line.
                let reason = match err {
                    ParseError::InvalidPort(_) => "端口不合法",
                    ParseError::MissingField(_) => "缺少必要字段",
                    ParseError::UnsupportedScheme(_) => "不支持的节点格式",
                    _ => "节点格式不正确",
                };
                warnings.push(format!("第 {} 行{reason}，已跳过", idx + 1));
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

    // A broken first record can resemble a structured document. Recover
    // independent share links only when parsing the document itself failed.
    let recover_links = |error| {
        if cleaned.lines().any(looks_like_share_link_line) {
            let (nodes, warnings) = parse_multiline_links(cleaned);
            if !nodes.is_empty() {
                return Ok(SubscriptionParseReport {
                    format: SubscriptionFormat::PlainLinks,
                    nodes: deduplicate_nodes(nodes),
                    groups: Vec::new(),
                    warnings,
                });
            }
        }
        Err(error)
    };

    // 1. WireGuard .conf INI (check BEFORE JSON because `[Interface]` starts with `[`)
    if cleaned.contains("[Interface]") && cleaned.contains("[Peer]") {
        let node = match parse_wg_conf(cleaned) {
            Ok(node) => node,
            Err(e) => return recover_links(e),
        };
        return Ok(SubscriptionParseReport {
            format: SubscriptionFormat::WireGuardConf,
            nodes: vec![node],
            groups: Vec::new(),
            warnings: Vec::new(),
        });
    }

    // 2. JSON (sing-box outbounds or SIP008 servers)
    if cleaned.starts_with('{') || cleaned.starts_with('[') {
        let (nodes, groups, warnings) = match parse_json_subscription_with_groups(cleaned) {
            Ok(parsed) => parsed,
            Err(e) => return recover_links(e),
        };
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
        return match parse_clash_yaml_with_groups(cleaned) {
            Ok((nodes, groups, warnings)) => Ok(build_clash_yaml_report(nodes, groups, warnings)),
            Err(e) => recover_links(e),
        };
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

mod merge;
pub(crate) use merge::pin_batch_dialer_proxies;
use merge::{build_clash_yaml_report, deduplicate_nodes_with_id_map, remap_groups_after_dedup};
pub use merge::{deduplicate_nodes, merge_subscription_nodes};
mod network;
pub(crate) use network::fetch_with_runtime_proxy;
pub use network::{
    apply_userinfo_to_subscription, fetch_and_parse_subscription,
    fetch_and_parse_subscription_with_options, is_fake_ip_addr, is_private_or_local_ip,
    redact_url_query, validate_public_http_url, validate_public_http_url_with_options,
    validate_subscription_url_with_options,
};
#[cfg(test)]
use network::{
    evaluate_resolved_subscription_ips, resolve_and_guard_subscription_hop,
    resolve_redirect_target, HostDnsGuardAction,
};
mod local;
pub use local::{import_local_config_into_db, LocalConfigImportResult, LOCAL_CONFIG_URL_PREFIX};
#[cfg(test)]
mod tests;
