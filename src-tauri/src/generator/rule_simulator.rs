//! Pure local, zero-network routing rule simulator matching `generator/routing.rs` priority.

use crate::generator::cn_ip::{is_cn_ip, is_non_public_ip};
use crate::model::node::ProxyNode;
use crate::model::routing::{RoutingSettings, RuleAction, RuleItem, RuleType, SceneTargetMode};
use crate::model::settings::RoutingMode;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
#[cfg(test)]
use ts_rs::TS;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RuleSimulationInput {
    pub query: String,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RuleEvaluationStep {
    pub stage: String,
    pub matched: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RuleSimulationResult {
    pub normalized_host: String,
    pub detected_kind: String, // "domain" | "ipv4" | "ipv6"
    pub resolved_port: Option<u16>,
    pub final_action: String, // "proxy" | "direct" | "block" | "scene" | "tag" | "unknown"
    pub resolved_target_label: String,
    pub matched_rule_source: String,
    pub matched_rule_summary: String,
    pub matched_rule_id: Option<String>,
    pub ruleset_caveats: Vec<String>,
    pub trace: Vec<RuleEvaluationStep>,
}

fn parse_query_host_and_port(raw: &str) -> Result<(String, Option<u16>, Option<IpAddr>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Query cannot be empty".to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Query contains invalid control characters".to_string());
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok((ip.to_string(), None, Some(ip)));
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip_part, after)) = rest.split_once(']') {
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|_| format!("Invalid IPv6 address: '{ip_part}'"))?;
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0);
            return Ok((ip.to_string(), port, Some(ip)));
        }
    }

    if trimmed.contains("://") {
        if let Ok(parsed) = url::Url::parse(trimmed) {
            if let Some(host) = parsed.host_str() {
                let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
                let ip = unbracketed.parse::<IpAddr>().ok();
                let port = parsed.port_or_known_default();
                let normalized = ip
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| unbracketed.trim_end_matches('.').to_ascii_lowercase());
                return Ok((normalized, port, ip));
            }
        }
    }

    let without_path = trimmed
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(trimmed)
        .trim();

    if let Some((h, p_str)) = without_path.rsplit_once(':') {
        if !h.contains(':') && p_str.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(p) = p_str.parse::<u16>() {
                let ip = h.parse::<IpAddr>().ok();
                let norm = ip
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| h.trim_end_matches('.').to_ascii_lowercase());
                return Ok((norm, (p > 0).then_some(p), ip));
            }
        }
    }

    let norm = without_path.trim_end_matches('.').to_ascii_lowercase();
    let ip = norm.parse::<IpAddr>().ok();
    Ok((norm, None, ip))
}

fn ip_matches_cidr(ip: IpAddr, raw_cidr: &str) -> bool {
    let trimmed = raw_cidr.trim();
    let (ip_str, prefix_opt) = match trimmed.split_once('/') {
        Some((a, b)) => (a.trim(), Some(b.trim())),
        None => (trimmed, None),
    };
    let Ok(net_ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(addr), IpAddr::V4(net)) => {
            let prefix = match prefix_opt {
                Some(p) => match p.parse::<u8>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(addr) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(addr), IpAddr::V6(net)) => {
            let prefix = match prefix_opt {
                Some(p) => match p.parse::<u8>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(addr) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

fn port_matches_pattern(port: Option<u16>, pattern: &str) -> bool {
    let Some(target) = port else {
        return false;
    };
    for part in pattern.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let normalized = part.replace(':', "-");
        if let Ok(p) = normalized.parse::<u16>() {
            if p == target {
                return true;
            }
        } else if let Some((a, b)) = normalized.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if target >= start && target <= end {
                    return true;
                }
            }
        }
    }
    false
}

fn domain_suffix_matches(host: &str, suffix: &str) -> bool {
    let clean_suffix = suffix
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean_suffix.is_empty() {
        return false;
    }
    host == clean_suffix || host.ends_with(&format!(".{clean_suffix}"))
}

fn resolve_node_label(nodes: &[ProxyNode], node_id: Option<&str>, fallback: &str) -> String {
    if let Some(id) = node_id {
        if let Some(n) = nodes.iter().find(|n| n.id == id || n.name == id) {
            return n.name.clone();
        }
    }
    fallback.to_string()
}

fn resolve_action_outcome(
    action: &RuleAction,
    routing: &RoutingSettings,
    nodes: &[ProxyNode],
    active_node_name: &str,
) -> (String, String, Option<String>) {
    match action {
        RuleAction::Proxy => ("proxy".to_string(), active_node_name.to_string(), None),
        RuleAction::Direct => ("direct".to_string(), "DIRECT".to_string(), None),
        RuleAction::Block => ("block".to_string(), "REJECT".to_string(), None),
        RuleAction::Tag(tag) => {
            if routing.scene_routing_enabled {
                if let Some(scene) = routing
                    .scene_groups
                    .iter()
                    .find(|g| g.enabled && g.id == *tag)
                {
                    let label = match scene.target_mode {
                        SceneTargetMode::Direct => format!("{} -> DIRECT", scene.name),
                        SceneTargetMode::Block => format!("{} -> REJECT", scene.name),
                        SceneTargetMode::Auto => format!(
                            "{} -> {}",
                            scene.name,
                            scene
                                .target_group_id
                                .as_deref()
                                .map(crate::service::groups::tag)
                                .unwrap_or_else(|| "AUTO".into())
                        ),
                        SceneTargetMode::Node => {
                            let n = resolve_node_label(
                                nodes,
                                scene.target_node_id.as_deref(),
                                active_node_name,
                            );
                            format!("{} -> {n}", scene.name)
                        }
                    };
                    return ("scene".to_string(), label, None);
                }
            }
            match tag.trim().to_ascii_lowercase().as_str() {
                "direct" => ("direct".to_string(), "DIRECT".to_string(), None),
                "block" | "reject" => ("block".to_string(), "REJECT".to_string(), None),
                "auto" => ("proxy".to_string(), "AUTO".to_string(), None),
                "proxy" => ("proxy".to_string(), active_node_name.to_string(), None),
                _ => (
                    "proxy".to_string(),
                    active_node_name.to_string(),
                    Some(format!(
                        "Scene group '{tag}' is inactive; fell back to default proxy '{active_node_name}'"
                    )),
                ),
            }
        }
    }
}

// Patterns are user data. Cache a bounded number, including failed
// compilations. Neither compilation nor matching holds the cache lock.
fn domain_regex_matches(pattern: &str, host: &str) -> bool {
    use std::sync::{Arc, OnceLock};
    type Cache = std::collections::VecDeque<(String, Option<Arc<Regex>>)>;
    static CACHE: OnceLock<parking_lot::Mutex<Cache>> = OnceLock::new();
    if pattern.len() > 4096 {
        return Regex::new(pattern).is_ok_and(|re| re.is_match(host));
    }
    let cache = CACHE.get_or_init(Default::default);
    let hit = cache
        .lock()
        .iter()
        .find(|(key, _)| key == pattern)
        .map(|(_, value)| value.clone());
    let re = hit.unwrap_or_else(|| {
        let compiled = Regex::new(pattern).ok().map(Arc::new);
        let mut entries = cache.lock();
        if entries.len() == 8 {
            entries.pop_front();
        }
        entries.push_back((pattern.to_owned(), compiled.clone()));
        compiled
    });
    re.is_some_and(|re| re.is_match(host))
}

fn rule_matches_locally(
    rule: &RuleItem,
    host: &str,
    ip: Option<IpAddr>,
    port: Option<u16>,
    process: Option<&str>,
    is_process_only: bool,
) -> Option<bool> {
    let pat = rule.pattern.trim();
    if pat.is_empty() {
        return Some(false);
    }
    match rule.rule_type {
        RuleType::Domain => {
            Some(!is_process_only && ip.is_none() && host.eq_ignore_ascii_case(pat))
        }
        RuleType::DomainSuffix => {
            Some(!is_process_only && ip.is_none() && domain_suffix_matches(host, pat))
        }
        RuleType::DomainKeyword => {
            Some(!is_process_only && ip.is_none() && host.contains(&pat.to_ascii_lowercase()))
        }
        RuleType::DomainRegex => {
            if is_process_only || ip.is_some() {
                return Some(false);
            }
            Some(domain_regex_matches(pat, host))
        }
        RuleType::IpCidr => {
            Some(!is_process_only && ip.is_some_and(|addr| ip_matches_cidr(addr, pat)))
        }
        RuleType::Port => Some(port_matches_pattern(port, pat)),
        RuleType::ProcessName => Some(process.is_some_and(|p| p.eq_ignore_ascii_case(pat))),
        RuleType::GeoSite => {
            if is_process_only || ip.is_some() {
                Some(false)
            } else {
                None
            }
        }
        RuleType::GeoIp => {
            if is_process_only {
                Some(false)
            } else {
                None
            }
        }
    }
}

/// Evaluates how NovaProxy routes `input` strictly following `generator/routing.rs` priority,
/// using zero network calls. Rules relying on external binary GeoSite/GeoIP rule-sets are
/// honestly surfaced in `ruleset_caveats` instead of being guessed.
pub fn simulate_routing_rule(
    input: &RuleSimulationInput,
    routing: &RoutingSettings,
    nodes: &[ProxyNode],
    active_node_id: Option<&str>,
    ipv4_only_egress: bool,
) -> Result<RuleSimulationResult, String> {
    let process = input
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let query_empty = input.query.trim().is_empty();
    let (host, parsed_port, ip_opt, is_process_only) = if query_empty {
        if let Some(proc_name) = process {
            (proc_name.to_string(), None, None, true)
        } else {
            return Err("Query or process name cannot be empty".to_string());
        }
    } else {
        let (h, p, ip) = parse_query_host_and_port(&input.query)?;
        (h, p, ip, false)
    };
    let resolved_port = input.port.filter(|&p| p > 0).or(parsed_port);

    let detected_kind = if is_process_only {
        "process"
    } else {
        match ip_opt {
            Some(IpAddr::V4(_)) => "ipv4",
            Some(IpAddr::V6(_)) => "ipv6",
            None => "domain",
        }
    }
    .to_string();

    let active_node_name = resolve_node_label(nodes, active_node_id, "PROXY");
    let mut trace = Vec::new();
    let mut caveats = Vec::new();

    // 1. Direct / Global mode short-circuits
    if routing.mode == RoutingMode::Direct {
        trace.push(RuleEvaluationStep {
            stage: "mode".to_string(),
            matched: true,
            detail: "Routing mode is Direct".to_string(),
        });
        return Ok(RuleSimulationResult {
            normalized_host: host,
            detected_kind,
            resolved_port,
            final_action: "direct".to_string(),
            resolved_target_label: "DIRECT".to_string(),
            matched_rule_source: "mode".to_string(),
            matched_rule_summary: "Global Direct Mode".to_string(),
            matched_rule_id: None,
            ruleset_caveats: caveats,
            trace,
        });
    }

    if routing.mode == RoutingMode::Global {
        if ipv4_only_egress && matches!(ip_opt, Some(IpAddr::V6(_))) {
            trace.push(RuleEvaluationStep {
                stage: "ipv4_only_egress".to_string(),
                matched: true,
                detail: "IPv6 rejected by IPv4-only egress node policy".to_string(),
            });
            return Ok(RuleSimulationResult {
                normalized_host: host,
                detected_kind,
                resolved_port,
                final_action: "block".to_string(),
                resolved_target_label: "REJECT".to_string(),
                matched_rule_source: "ipv4_only_egress".to_string(),
                matched_rule_summary: "ip_version == 6 -> reject".to_string(),
                matched_rule_id: None,
                ruleset_caveats: caveats,
                trace,
            });
        }
        trace.push(RuleEvaluationStep {
            stage: "mode".to_string(),
            matched: true,
            detail: format!("Routing mode is Global -> {active_node_name}"),
        });
        return Ok(RuleSimulationResult {
            normalized_host: host,
            detected_kind,
            resolved_port,
            final_action: "proxy".to_string(),
            resolved_target_label: active_node_name,
            matched_rule_source: "mode".to_string(),
            matched_rule_summary: "Global Proxy Mode".to_string(),
            matched_rule_id: None,
            ruleset_caveats: caveats,
            trace,
        });
    }

    // 2. Private network bypass
    if routing.private_direct {
        if let Some(ip) = ip_opt {
            let is_priv = is_non_public_ip(ip);
            trace.push(RuleEvaluationStep {
                stage: "private_direct".to_string(),
                matched: is_priv,
                detail: if is_priv {
                    format!("{ip} is private/non-public -> DIRECT")
                } else {
                    format!("{ip} is public")
                },
            });
            if is_priv {
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: "direct".to_string(),
                    resolved_target_label: "DIRECT".to_string(),
                    matched_rule_source: "private_direct".to_string(),
                    matched_rule_summary: "Private/LAN IP -> DIRECT".to_string(),
                    matched_rule_id: None,
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        }
    }

    // 3. Custom rules ordered by sort_order
    let mut sorted_rules: Vec<&RuleItem> = routing.custom_rules.iter().collect();
    sorted_rules.sort_by_key(|r| r.sort_order);
    for rule in sorted_rules {
        if !rule.enabled {
            continue;
        }
        match rule_matches_locally(rule, &host, ip_opt, resolved_port, process, is_process_only) {
            Some(true) => {
                let (action, target_label, fallback_note) =
                    resolve_action_outcome(&rule.action, routing, nodes, &active_node_name);
                let summary = format!("{} {} -> {}", rule.rule_type.as_str(), rule.pattern, action);
                trace.push(RuleEvaluationStep {
                    stage: "custom_rule".to_string(),
                    matched: true,
                    detail: match fallback_note {
                        Some(note) => format!("{summary} ({note})"),
                        None => summary.clone(),
                    },
                });
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: action,
                    resolved_target_label: target_label,
                    matched_rule_source: "custom_rule".to_string(),
                    matched_rule_summary: summary,
                    matched_rule_id: Some(rule.id.clone()),
                    ruleset_caveats: caveats,
                    trace,
                });
            }
            Some(false) => {}
            None => {
                let msg = format!(
                    "Rule {}:{} requires compiled binary ruleset evaluation in core",
                    rule.rule_type.as_str(),
                    rule.pattern
                );
                caveats.push(msg.clone());
                trace.push(RuleEvaluationStep {
                    stage: "custom_rule_ruleset".to_string(),
                    matched: false,
                    detail: msg.clone(),
                });
                // An earlier GeoSite/GeoIP rule may still win in the real core. Stop here
                // instead of reporting a later local match as definitive.
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: "unknown".to_string(),
                    resolved_target_label: "RULESET".to_string(),
                    matched_rule_source: "custom_rule_ruleset".to_string(),
                    matched_rule_summary: msg,
                    matched_rule_id: Some(rule.id.clone()),
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        }
    }

    // 4. Opt-in scene policy groups
    if routing.scene_routing_enabled && ip_opt.is_none() && !is_process_only {
        for scene in routing.scene_groups.iter().filter(|g| g.enabled) {
            if let Some(matched_suffix) = scene
                .builtin_domains
                .iter()
                .find(|d| domain_suffix_matches(&host, d))
            {
                let (action, target_label) = match scene.target_mode {
                    SceneTargetMode::Direct => {
                        ("direct".to_string(), format!("{} -> DIRECT", scene.name))
                    }
                    SceneTargetMode::Block => {
                        ("block".to_string(), format!("{} -> REJECT", scene.name))
                    }
                    SceneTargetMode::Auto => (
                        "scene".to_string(),
                        format!(
                            "{} -> {}",
                            scene.name,
                            scene
                                .target_group_id
                                .as_deref()
                                .map(crate::service::groups::tag)
                                .unwrap_or_else(|| "AUTO".into())
                        ),
                    ),
                    SceneTargetMode::Node => {
                        let n = resolve_node_label(
                            nodes,
                            scene.target_node_id.as_deref(),
                            &active_node_name,
                        );
                        ("scene".to_string(), format!("{} -> {n}", scene.name))
                    }
                };
                let summary = format!("scene {} ({matched_suffix})", scene.name);
                trace.push(RuleEvaluationStep {
                    stage: "scene_group".to_string(),
                    matched: true,
                    detail: summary.clone(),
                });
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: action,
                    resolved_target_label: target_label,
                    matched_rule_source: "scene_group".to_string(),
                    matched_rule_summary: summary,
                    matched_rule_id: Some(scene.id.clone()),
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        }
    }

    // 5. Preset Ads Block & CN Direct
    if routing.ads_block && ip_opt.is_none() && !is_process_only {
        caveats.push(
            "geosite-ads membership is evaluated at runtime using the pinned binary ruleset"
                .to_string(),
        );
    }

    if routing.cn_direct && !is_process_only {
        if let Some(ip) = ip_opt {
            let cn = is_cn_ip(ip);
            trace.push(RuleEvaluationStep {
                stage: "geoip_cn".to_string(),
                matched: cn,
                detail: if cn {
                    format!("{ip} matched offline China Mainland GeoIP -> DIRECT")
                } else {
                    format!("{ip} is outside offline China Mainland GeoIP")
                },
            });
            if cn {
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: "direct".to_string(),
                    resolved_target_label: "DIRECT".to_string(),
                    matched_rule_source: "geoip_cn".to_string(),
                    matched_rule_summary: "China Mainland IP (geoip-cn) -> DIRECT".to_string(),
                    matched_rule_id: None,
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        } else {
            caveats.push(
                "geosite-cn membership is evaluated at runtime using the pinned binary ruleset"
                    .to_string(),
            );
        }
    }

    if ipv4_only_egress && matches!(ip_opt, Some(IpAddr::V6(_))) {
        trace.push(RuleEvaluationStep {
            stage: "ipv4_only_egress".to_string(),
            matched: true,
            detail: "Remaining IPv6 rejected by IPv4-only egress node policy".to_string(),
        });
        return Ok(RuleSimulationResult {
            normalized_host: host,
            detected_kind,
            resolved_port,
            final_action: "block".to_string(),
            resolved_target_label: "REJECT".to_string(),
            matched_rule_source: "ipv4_only_egress".to_string(),
            matched_rule_summary: "ip_version == 6 -> reject".to_string(),
            matched_rule_id: None,
            ruleset_caveats: caveats,
            trace,
        });
    }

    // 6. Default fallback outbound
    let (final_action, resolved_target_label) = match routing
        .default_outbound
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "direct" => ("direct".to_string(), "DIRECT".to_string()),
        "block" | "reject" => ("block".to_string(), "REJECT".to_string()),
        _ => ("proxy".to_string(), active_node_name),
    };
    trace.push(RuleEvaluationStep {
        stage: "default_outbound".to_string(),
        matched: true,
        detail: format!("Fell through to default outbound -> {resolved_target_label}"),
    });
    Ok(RuleSimulationResult {
        normalized_host: host,
        detected_kind,
        resolved_port,
        final_action,
        resolved_target_label,
        matched_rule_source: "default_outbound".to_string(),
        matched_rule_summary: format!("Default outbound ({})", routing.default_outbound),
        matched_rule_id: None,
        ruleset_caveats: caveats,
        trace,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::routing::{default_scene_groups, SceneTargetMode};
    use crate::model::{ProtocolConfig, ProtocolType, TrojanConfig};

    fn sample_nodes() -> Vec<ProxyNode> {
        vec![ProxyNode {
            id: "node-us".to_string(),
            name: "US-West".to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            protocol: ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Trojan(TrojanConfig {
                password: "pw".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        }]
    }

    #[test]
    fn test_parse_url_ipv6_private_and_cn_ip() {
        let routing = RoutingSettings::default();
        let nodes = sample_nodes();

        let priv_res = simulate_routing_rule(
            &RuleSimulationInput {
                query: "http://192.168.1.1:8080/admin".to_string(),
                process_name: None,
                port: None,
            },
            &routing,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(priv_res.normalized_host, "192.168.1.1");
        assert_eq!(priv_res.resolved_port, Some(8080));
        assert_eq!(priv_res.final_action, "direct");
        assert_eq!(priv_res.matched_rule_source, "private_direct");

        // 223.5.5.5 is AliDNS (China Mainland)
        let cn_res = simulate_routing_rule(
            &RuleSimulationInput {
                query: "223.5.5.5".to_string(),
                process_name: None,
                port: None,
            },
            &routing,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(cn_res.final_action, "direct");
        assert_eq!(cn_res.matched_rule_source, "geoip_cn");

        // IPv6 URL rejected under ipv4_only_egress
        let v6_res = simulate_routing_rule(
            &RuleSimulationInput {
                query: "https://[2606:4700:4700::1111]:443/dns-query".to_string(),
                process_name: None,
                port: None,
            },
            &routing,
            &nodes,
            Some("node-us"),
            true,
        )
        .unwrap();
        assert_eq!(v6_res.detected_kind, "ipv6");
        assert_eq!(v6_res.final_action, "block");
    }

    #[test]
    fn test_custom_rule_priority_scene_groups_and_caveats() {
        let nodes = sample_nodes();
        let mut scenes = default_scene_groups();
        scenes[0].target_mode = SceneTargetMode::Node;
        scenes[0].target_node_id = Some("node-us".to_string());

        let routing = RoutingSettings {
            mode: RoutingMode::Rule,
            scene_routing_enabled: false,
            scene_groups: scenes.clone(),
            custom_rules: vec![
                RuleItem {
                    id: "r-low".to_string(),
                    enabled: true,
                    rule_type: RuleType::DomainSuffix,
                    pattern: "openai.com".to_string(),
                    action: RuleAction::Direct,
                    description: None,
                    sort_order: 10,
                },
                RuleItem {
                    id: "r-high".to_string(),
                    enabled: true,
                    rule_type: RuleType::DomainRegex,
                    pattern: r"^api\.openai\.com$".to_string(),
                    action: RuleAction::Block,
                    description: None,
                    sort_order: 1,
                },
                RuleItem {
                    id: "r-geo".to_string(),
                    enabled: true,
                    rule_type: RuleType::GeoSite,
                    pattern: "google".to_string(),
                    action: RuleAction::Proxy,
                    description: None,
                    sort_order: 2,
                },
            ],
            ..Default::default()
        };

        // Higher priority regex beats later domain suffix
        let res_regex = simulate_routing_rule(
            &RuleSimulationInput {
                query: "https://api.openai.com/v1/models".to_string(),
                process_name: None,
                port: None,
            },
            &routing,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(res_regex.final_action, "block");
        assert_eq!(res_regex.matched_rule_id.as_deref(), Some("r-high"));

        // Scene routing OFF: unresolved GeoSite stops evaluation instead of guessing later stages
        let res_off = simulate_routing_rule(
            &RuleSimulationInput {
                query: "claude.ai".to_string(),
                process_name: None,
                port: None,
            },
            &routing,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(res_off.matched_rule_source, "custom_rule_ruleset");
        assert_eq!(res_off.final_action, "unknown");
        assert_eq!(res_off.matched_rule_id.as_deref(), Some("r-geo"));
        assert!(res_off
            .ruleset_caveats
            .iter()
            .any(|c| c.contains("geosite:google")));

        // Scene routing ON: unresolved GeoSite still stops before scene matching
        let mut routing_on = routing;
        routing_on.scene_routing_enabled = true;
        routing_on.scene_groups = scenes;
        let res_on = simulate_routing_rule(
            &RuleSimulationInput {
                query: "claude.ai".to_string(),
                process_name: None,
                port: None,
            },
            &routing_on,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(res_on.matched_rule_source, "custom_rule_ruleset");
        assert_eq!(res_on.final_action, "unknown");

        // Scene routing ON without the blocking GeoSite rule: claude.ai matches AI scene group
        routing_on.custom_rules.retain(|r| r.id != "r-geo");
        let res_on = simulate_routing_rule(
            &RuleSimulationInput {
                query: "claude.ai".to_string(),
                process_name: None,
                port: None,
            },
            &routing_on,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(res_on.final_action, "scene");
        assert_eq!(res_on.matched_rule_source, "scene_group");
        assert!(res_on.resolved_target_label.contains("US-West"));
    }

    #[test]
    fn test_process_only_query_and_inactive_scene_fallback() {
        let nodes = sample_nodes();
        let routing = RoutingSettings {
            mode: RoutingMode::Rule,
            scene_routing_enabled: false,
            custom_rules: vec![
                RuleItem {
                    id: "r-proc".to_string(),
                    enabled: true,
                    rule_type: RuleType::ProcessName,
                    pattern: "chrome.exe".to_string(),
                    action: RuleAction::Direct,
                    description: None,
                    sort_order: 1,
                },
                RuleItem {
                    id: "r-inactive-scene".to_string(),
                    enabled: true,
                    rule_type: RuleType::DomainSuffix,
                    pattern: "example.org".to_string(),
                    action: RuleAction::Tag("scene-ai".to_string()),
                    description: None,
                    sort_order: 2,
                },
            ],
            ..Default::default()
        };

        let proc_res = simulate_routing_rule(
            &RuleSimulationInput {
                query: "   ".to_string(),
                process_name: Some("Chrome.exe".to_string()),
                port: None,
            },
            &routing,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(proc_res.detected_kind, "process");
        assert_eq!(proc_res.final_action, "direct");
        assert_eq!(proc_res.matched_rule_id.as_deref(), Some("r-proc"));

        let fallback_res = simulate_routing_rule(
            &RuleSimulationInput {
                query: "sub.example.org".to_string(),
                process_name: None,
                port: None,
            },
            &routing,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(fallback_res.final_action, "proxy");
        assert_eq!(fallback_res.resolved_target_label, "US-West");
        assert!(fallback_res
            .trace
            .iter()
            .any(|s| s.detail.contains("inactive")));

        // GeoSite must NOT block pure-IP or process-only queries, and GeoIP must NOT block process-only queries
        let routing_with_geo = RoutingSettings {
            mode: RoutingMode::Rule,
            custom_rules: vec![
                RuleItem {
                    id: "r-geosite".to_string(),
                    enabled: true,
                    rule_type: RuleType::GeoSite,
                    pattern: "google".to_string(),
                    action: RuleAction::Proxy,
                    description: None,
                    sort_order: 1,
                },
                RuleItem {
                    id: "r-geoip".to_string(),
                    enabled: true,
                    rule_type: RuleType::GeoIp,
                    pattern: "us".to_string(),
                    action: RuleAction::Proxy,
                    description: None,
                    sort_order: 2,
                },
                RuleItem {
                    id: "r-proc-after".to_string(),
                    enabled: true,
                    rule_type: RuleType::ProcessName,
                    pattern: "chrome.exe".to_string(),
                    action: RuleAction::Direct,
                    description: None,
                    sort_order: 3,
                },
            ],
            ..Default::default()
        };
        let proc_past_geo = simulate_routing_rule(
            &RuleSimulationInput {
                query: String::new(),
                process_name: Some("chrome.exe".to_string()),
                port: None,
            },
            &routing_with_geo,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(proc_past_geo.final_action, "direct");
        assert_eq!(
            proc_past_geo.matched_rule_id.as_deref(),
            Some("r-proc-after")
        );

        let routing_geosite_only = RoutingSettings {
            mode: RoutingMode::Rule,
            custom_rules: vec![
                RuleItem {
                    id: "r-geosite".to_string(),
                    enabled: true,
                    rule_type: RuleType::GeoSite,
                    pattern: "google".to_string(),
                    action: RuleAction::Proxy,
                    description: None,
                    sort_order: 1,
                },
                RuleItem {
                    id: "r-ip-after".to_string(),
                    enabled: true,
                    rule_type: RuleType::IpCidr,
                    pattern: "8.8.8.8/32".to_string(),
                    action: RuleAction::Block,
                    description: None,
                    sort_order: 2,
                },
            ],
            ..Default::default()
        };
        let ip_past_geosite = simulate_routing_rule(
            &RuleSimulationInput {
                query: "8.8.8.8".to_string(),
                process_name: None,
                port: None,
            },
            &routing_geosite_only,
            &nodes,
            Some("node-us"),
            false,
        )
        .unwrap();
        assert_eq!(ip_past_geosite.final_action, "block");
        assert_eq!(
            ip_past_geosite.matched_rule_id.as_deref(),
            Some("r-ip-after")
        );
    }
}
