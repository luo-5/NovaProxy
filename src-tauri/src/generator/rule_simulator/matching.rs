use super::*;
use std::sync::Arc;

pub(super) fn parse_query_host_and_port(
    raw: &str,
) -> Result<(String, Option<u16>, Option<IpAddr>), String> {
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

pub(super) fn ip_matches_cidr(ip: IpAddr, raw_cidr: &str) -> bool {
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

pub(super) fn domain_suffix_matches(host: &str, suffix: &str) -> bool {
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

pub(super) fn resolve_node_label(
    nodes: &[ProxyNode],
    node_id: Option<&str>,
    fallback: &str,
) -> String {
    if let Some(id) = node_id {
        if let Some(n) = nodes
            .iter()
            .find(|n| n.id == id)
            .or_else(|| nodes.iter().find(|n| n.name == id))
        {
            return n.name.clone();
        }
    }
    fallback.to_string()
}

pub(super) fn resolve_scene_auto_label(
    target_group_id: Option<&str>,
    groups: &[NodeGroup],
) -> String {
    let Some(gid) = target_group_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return "AUTO".to_string();
    };
    if let Some(group) = groups.iter().find(|g| g.id == gid) {
        return group.name.clone();
    }
    crate::service::groups::tag(gid)
}

pub(super) fn resolve_action_outcome(
    action: &RuleAction,
    routing: &RoutingSettings,
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    primary: Option<crate::model::CoreType>,
    active_id: Option<&str>,
) -> (String, String, Option<String>) {
    let active_node_name = || resolve_node_label(nodes, active_id, "PROXY");
    match action {
        RuleAction::Proxy => ("proxy".to_string(), active_node_name(), None),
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
                            resolve_scene_auto_label(scene.target_group_id.as_deref(), groups)
                        ),
                        SceneTargetMode::Node => {
                            let n = resolve_node_label(
                                nodes,
                                scene.target_node_id.as_deref(),
                                &active_node_name(),
                            );
                            format!("{} -> {n}", scene.name)
                        }
                    };
                    let action = match scene.target_mode {
                        SceneTargetMode::Direct => "direct",
                        SceneTargetMode::Block => "block",
                        _ => "scene",
                    };
                    return (action.to_string(), label, None);
                }
            }
            match tag.trim().to_ascii_lowercase().as_str() {
                "direct" => ("direct".to_string(), "DIRECT".to_string(), None),
                "block" | "reject" => ("block".to_string(), "REJECT".to_string(), None),
                "auto" => ("proxy".to_string(), "AUTO".to_string(), None),
                "proxy" => ("proxy".to_string(), active_node_name(), None),
                _ => {
                    if let Some(node) = nodes.iter().find(|node| node.id == *tag) {
                        return ("proxy".to_string(), node.name.clone(), None);
                    }
                    if let Some(group) = groups.iter().find(|g| {
                        if g.is_user_defined {
                            crate::service::groups::tag(&g.id) == *tag || g.id == *tag
                        } else {
                            g.id == *tag
                        }
                    }) {
                        let has_members = crate::service::groups::runnable_member_count(
                            group, nodes, primary, active_id,
                        ) > 0;
                        // Both generators retain an empty imported selector with
                        // DIRECT as its only member. Empty user policies are omitted.
                        if !group.is_user_defined && !has_members {
                            return ("direct".into(), "DIRECT".into(), None);
                        }
                        if group.is_user_defined && !has_members {
                            let active_node_name = active_node_name();
                            return (
                                "proxy".to_string(),
                                active_node_name.clone(),
                                Some(format!(
                                    "Policy group '{}' has no matching nodes; fell back to default proxy '{active_node_name}'",
                                    group.name
                                )),
                            );
                        }
                        return ("proxy".to_string(), group.name.clone(), None);
                    }
                    let active_node_name = active_node_name();
                    (
                        "proxy".to_string(),
                        active_node_name.clone(),
                        Some(format!(
                            "Scene group '{tag}' is inactive; fell back to default proxy '{active_node_name}'"
                        )),
                    )
                }
            }
        }
    }
}

// Keep a bounded working set of small regular expressions. A FIFO of eight
// entries recompiles every expression on every query once a rule list has
// nine distinct patterns. Large expressions retain the normal match limits
// but are evaluated without retaining their automata.
#[derive(Default)]
struct DomainRegexCache {
    entries: std::collections::HashMap<Arc<str>, Option<Arc<Regex>>>,
    order: std::collections::VecDeque<Arc<str>>,
}

const REGEX_CAPACITY: usize = 128;

fn compiled_domain_regex(
    cache: &parking_lot::Mutex<DomainRegexCache>,
    pattern: &str,
) -> Option<Arc<Regex>> {
    if pattern.len() > 4096 {
        return Regex::new(pattern).ok().map(Arc::new);
    }
    if let Some(hit) = cache.lock().entries.get(pattern) {
        return hit.clone();
    }
    // Compile outside the lock. Limit both the retained NFA and lazy DFA.
    let compiled = match regex::RegexBuilder::new(pattern)
        .size_limit(64 * 1024)
        .dfa_size_limit(128 * 1024)
        .build()
    {
        Ok(re) => Some(Arc::new(re)),
        Err(regex::Error::CompiledTooBig(_)) => return Regex::new(pattern).ok().map(Arc::new),
        Err(_) => None,
    };

    let mut cache = cache.lock();
    if let Some(hit) = cache.entries.get(pattern) {
        return hit.clone();
    }
    if cache.order.len() >= REGEX_CAPACITY {
        if let Some(key) = cache.order.pop_front() {
            cache.entries.remove(&key);
        }
    }
    let key: Arc<str> = pattern.into();
    cache.order.push_back(key.clone());
    cache.entries.insert(key, compiled.clone());
    compiled
}

fn domain_regex_matches(pattern: &str, host: &str) -> bool {
    static CACHE: std::sync::OnceLock<parking_lot::Mutex<DomainRegexCache>> =
        std::sync::OnceLock::new();
    compiled_domain_regex(CACHE.get_or_init(Default::default), pattern)
        .is_some_and(|re| re.is_match(host))
}

#[test]
fn domain_regex_reuse_is_bounded_and_preserves_large_valid_patterns() {
    let cache = parking_lot::Mutex::new(DomainRegexCache::default());
    let first = compiled_domain_regex(&cache, "^example$").unwrap();
    for i in 0..100 {
        assert!(compiled_domain_regex(&cache, &format!("^n{i}$")).is_some());
    }
    assert!(Arc::ptr_eq(
        &first,
        &compiled_domain_regex(&cache, "^example$").unwrap()
    ));
    assert!(compiled_domain_regex(&cache, "(").is_none());
    for i in 0..REGEX_CAPACITY {
        assert!(compiled_domain_regex(&cache, &format!("^other{i}$")).is_some());
    }
    assert_eq!(cache.lock().entries.len(), REGEX_CAPACITY);
    assert!(!cache.lock().entries.contains_key("^example$"));
    let large = r"^a{4000}$";
    assert!(compiled_domain_regex(&cache, large)
        .unwrap()
        .is_match(&"a".repeat(4000)));
    assert!(!cache.lock().entries.contains_key(large));
}

pub(super) fn rule_matches_locally(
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
