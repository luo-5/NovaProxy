//! Mihomo (Clash.Meta) YAML configuration generator

use crate::generator::dns::{
    collect_tun_route_exclude_addresses, detect_node_region, generate_mihomo_dns_yaml_with_options,
    is_domestic_or_lan_node, resolve_effective_ipv4_only_dns, resolve_latency_probe_url,
    resolve_target_node,
};
use crate::generator::routing::generate_mihomo_rules_yaml_with_verified_rulesets;
use crate::model::node::{
    MultiplexConfig, ProtocolConfig, ProxyNode, RealityConfig, TlsConfig, TransportConfig,
};
use crate::model::routing::{DnsSettings, RoutingSettings};
use crate::model::settings::{AppSettings, RoutingMode};
use crate::model::subscription::{GroupType, NodeGroup};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MihomoGeneratorError {
    #[error("Node {0} has an invalid configuration for mihomo: {1}")]
    InvalidNodeConfig(String, String),
    #[error("YAML formatting error: {0}")]
    Format(String),
}

fn resolve_mihomo_proxy_names_with_reserved(
    nodes: &[ProxyNode],
    reserved: &HashSet<String>,
) -> HashMap<String, String> {
    let mut used_names: HashSet<String> =
        ["PROXY", "AUTO", "FALLBACK", "DIRECT", "REJECT", "GLOBAL"]
            .iter()
            .map(|s| s.to_string())
            .collect();
    used_names.extend(reserved.iter().cloned());
    let mut id_to_name: HashMap<String, String> = HashMap::with_capacity(nodes.len());

    for node in nodes {
        let base = node.name.trim();
        let base_str = if base.is_empty() {
            format!("{}:{}", node.server, node.port)
        } else {
            base.to_string()
        };
        // Keep generated policy tags in a separate namespace even during hot switches.
        let base_str = if crate::service::groups::is_tag(&base_str) {
            format!("{base_str} (node)")
        } else {
            base_str
        };
        let mut unique = base_str.clone();
        let mut suffix = 2u32;
        while !used_names.insert(unique.clone()) {
            unique = format!("{base_str} ({suffix})");
            suffix += 1;
        }
        id_to_name.insert(node.id.clone(), unique);
    }

    id_to_name
}

fn active_scene_reserved_names(routing: &RoutingSettings) -> HashSet<String> {
    if !routing.scene_routing_enabled {
        return HashSet::new();
    }
    routing
        .scene_groups
        .iter()
        .filter(|g| g.enabled)
        .map(|g| g.id.clone())
        .collect()
}

/// Computes the exact deduplicated Mihomo YAML proxy name mapping (`node.id -> yaml_name`)
/// used during config generation so Clash API hot-switching and latency queries stay in sync.
pub fn resolve_mihomo_proxy_names(nodes: &[ProxyNode]) -> HashMap<String, String> {
    resolve_mihomo_proxy_names_with_reserved(nodes, &HashSet::new())
}

/// Variant of [`resolve_mihomo_proxy_names`] that also reserves enabled scene policy group IDs
/// so a node named e.g. `scene-ai` is disambiguated instead of shadowing the scene group.
pub fn resolve_mihomo_proxy_names_for_routing(
    nodes: &[ProxyNode],
    routing: &RoutingSettings,
) -> HashMap<String, String> {
    let reserved = active_scene_reserved_names(routing);
    resolve_mihomo_proxy_names_with_reserved(nodes, &reserved)
}

pub fn generate_mihomo_config(
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
) -> Result<String, MihomoGeneratorError> {
    generate_mihomo_config_with_resolved_ips(
        nodes,
        groups,
        settings,
        dns,
        routing,
        active_node_id,
        &[],
    )
}

pub fn generate_mihomo_config_with_resolved_ips(
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
    resolved_node_ips: &[std::net::IpAddr],
) -> Result<String, MihomoGeneratorError> {
    generate_mihomo_config_with_verified_rulesets(
        nodes,
        groups,
        settings,
        dns,
        routing,
        active_node_id,
        resolved_node_ips,
        None,
    )
}

/// Generates a Mihomo YAML configuration. When `verified_rulesets` is `Some`, default locked
/// rule-providers emit `type: file` referencing verified local paths, `geox-url` is omitted, and
/// `geo-auto-update: false` is set so Mihomo cannot download unverified rulesets on its own.
#[allow(clippy::too_many_arguments)]
pub fn generate_mihomo_config_with_verified_rulesets(
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
    resolved_node_ips: &[std::net::IpAddr],
    verified_rulesets: Option<&BTreeMap<String, PathBuf>>,
) -> Result<String, MihomoGeneratorError> {
    let mut out = String::with_capacity(2048 + nodes.len() * 240);
    let active_node = resolve_target_node(nodes, active_node_id);
    let active_region = active_node
        .map(|n| detect_node_region(&n.server, resolved_node_ips))
        .unwrap_or(crate::generator::dns::NodeRegion::Unknown);
    let (effective_dns, ipv4_only_egress) =
        resolve_effective_ipv4_only_dns(settings, dns, active_node);
    let dns = &effective_dns;

    // 1. Basic configuration header
    crate::model::settings::validate_allow_lan_settings(settings)
        .map_err(|msg| MihomoGeneratorError::InvalidNodeConfig("inbounds".to_string(), msg))?;
    out.push_str(&format!("mixed-port: {}\n", settings.mixed_port));
    out.push_str(&format!("allow-lan: {}\n", settings.allow_lan));
    if settings.allow_lan {
        let user_pass = format!(
            "{}:{}",
            settings.allow_lan_username.trim(),
            settings.allow_lan_password
        );
        out.push_str("bind-address: \"*\"\n");
        out.push_str("authentication:\n");
        out.push_str(&format!("  - \"{}\"\n", escape_yaml(&user_pass)));
        out.push_str("skip-auth-prefixes:\n");
        out.push_str("  - \"127.0.0.1/8\"\n");
        out.push_str("  - \"::1/128\"\n");
    }
    out.push_str(&format!(
        "mode: {}\n",
        match routing.mode {
            crate::model::settings::RoutingMode::Direct => "direct",
            crate::model::settings::RoutingMode::Global => "global",
            crate::model::settings::RoutingMode::Rule => "rule",
        }
    ));
    let mihomo_log_level = match settings.effective_log_level() {
        crate::model::settings::LogLevel::Trace | crate::model::settings::LogLevel::Debug => {
            "debug"
        }
        crate::model::settings::LogLevel::Info => "info",
        crate::model::settings::LogLevel::Warn => "warning",
        crate::model::settings::LogLevel::Error => "error",
    };
    out.push_str(&format!("log-level: {mihomo_log_level}\n"));
    let allow_ipv6 = !ipv4_only_egress;
    out.push_str(&format!("ipv6: {}\n", allow_ipv6));
    out.push_str("unified-delay: true\n");
    out.push_str(&format!(
        "external-controller: 127.0.0.1:{}\n",
        settings.clash_api_port
    ));
    if let Some(secret) = &settings.clash_api_secret {
        if !secret.is_empty() {
            out.push_str(&format!("secret: \"{}\"\n", escape_yaml(secret)));
        }
    }
    // Never allow Mihomo's cache.db to silently override our generated PROXY/GLOBAL active node.
    out.push_str("profile:\n");
    out.push_str("  store-selected: false\n");
    out.push_str("  store-fake-ip: true\n");
    if verified_rulesets.is_some() {
        // Default locked rulesets and Geo databases are verified locally before startup;
        // disable Mihomo auto-downloads and omit remote geox-url entries.
        out.push_str("geo-auto-update: false\n");
    } else {
        out.push_str("geox-url:\n");
        out.push_str(&format!(
            "  geoip: \"{}\"\n",
            crate::core::rulesets::pinned_url("mihomo-geoip-dat").unwrap_or(
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@c901718ee805682b71574efb09e8114cfe955801/geoip.dat"
            )
        ));
        out.push_str(&format!(
            "  geosite: \"{}\"\n",
            crate::core::rulesets::pinned_url("mihomo-geosite-dat").unwrap_or(
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@c901718ee805682b71574efb09e8114cfe955801/geosite.dat"
            )
        ));
        out.push_str(&format!(
            "  mmdb: \"{}\"\n",
            crate::core::rulesets::pinned_url("mihomo-country-mmdb").unwrap_or(
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@c901718ee805682b71574efb09e8114cfe955801/country.mmdb"
            )
        ));
    }

    if settings.tun_mode {
        out.push_str("tun:\n");
        out.push_str("  enable: true\n");
        out.push_str("  stack: system\n");
        out.push_str(&format!(
            "  device: {}\n",
            crate::system::TunSettings::default().interface_name
        ));
        out.push_str("  auto-route: true\n");
        out.push_str("  auto-detect-interface: true\n");
        out.push_str("  dns-hijack:\n");
        out.push_str("    - any:53\n");
        out.push_str("    - tcp://any:53\n");
        let route_excludes =
            collect_tun_route_exclude_addresses(nodes, active_node_id, resolved_node_ips, dns);
        if !route_excludes.is_empty() {
            out.push_str("  route-exclude-address:\n");
            for cidr in route_excludes {
                out.push_str(&format!("    - {cidr}\n"));
            }
        }
    }

    // 2. DNS section
    out.push_str(&generate_mihomo_dns_yaml_with_options(
        dns,
        routing,
        settings.tun_mode,
    ));

    // 3. Proxies section (ensure unique YAML proxy names, reserving active scene group IDs)
    out.push_str("proxies:\n");
    let scene_reserved = active_scene_reserved_names(routing);
    let id_to_name = resolve_mihomo_proxy_names_with_reserved(nodes, &scene_reserved);
    let candidate_names: Vec<String> = nodes
        .iter()
        .map(|n| {
            id_to_name
                .get(&n.id)
                .cloned()
                .unwrap_or_else(|| n.name.clone())
        })
        .collect();
    let mut used_names: HashSet<String> =
        ["PROXY", "AUTO", "FALLBACK", "DIRECT", "REJECT", "GLOBAL"]
            .iter()
            .map(|s| s.to_string())
            .collect();
    used_names.extend(scene_reserved.iter().cloned());
    used_names.extend(candidate_names.iter().cloned());

    let mut valid_proxy_names = Vec::with_capacity(nodes.len());
    let mut valid_id_to_name = HashMap::with_capacity(nodes.len() + groups.len());
    let valid_supported_ids: HashSet<String> = nodes
        .iter()
        .filter(|n| {
            !matches!(
                n.settings,
                ProtocolConfig::Tailscale(_) | ProtocolConfig::Tor(_)
            ) && !matches!(
                n.transport_kind(),
                crate::model::node::TransportKind::Quic | crate::model::node::TransportKind::Mkcp
            )
        })
        .map(|n| n.id.clone())
        .collect();
    // NP-P0-04: Fail closed if the active node's dialer_proxy chain is broken, cyclic, or unsupported.
    if routing.mode != RoutingMode::Direct {
        if let Err((node_name, reason)) = crate::generator::validate_active_dialer_chain(
            "mihomo",
            nodes,
            active_node_id,
            &valid_supported_ids,
            false,
        ) {
            return Err(MihomoGeneratorError::InvalidNodeConfig(node_name, reason));
        }
    }

    let dialer_edges: HashMap<String, String> = nodes
        .iter()
        .filter(|n| valid_supported_ids.contains(&n.id))
        .filter_map(|n| {
            let trimmed = n.dialer_proxy.as_deref()?.trim();
            if trimmed.is_empty() || trimmed == n.id {
                return None;
            }
            let target_id = if valid_supported_ids.contains(trimmed) {
                Some(trimmed.to_string())
            } else {
                // Deterministic slice-order lookup matching either deduplicated YAML name or raw node name
                nodes
                    .iter()
                    .find(|cand| {
                        valid_supported_ids.contains(&cand.id)
                            && (id_to_name.get(&cand.id).map(String::as_str) == Some(trimmed)
                                || cand.name.trim() == trimmed)
                    })
                    .map(|cand| cand.id.clone())
            };
            let Some(target_id) = target_id else {
                tracing::warn!(
                    target: "novaproxy::generator",
                    node = %n.name,
                    dialer = %trimmed,
                    "Mihomo non-active node dialer_proxy target not found; omitting node or detour"
                );
                return None;
            };
            (target_id != n.id).then_some((n.id.clone(), target_id))
        })
        .collect();

    for (node, yaml_name) in nodes.iter().zip(candidate_names) {
        let is_active = active_node_id == Some(node.id.as_str());
        if let Some(yaml_block) =
            compile_mihomo_proxy_yaml(node, &yaml_name, &id_to_name, &dialer_edges)
        {
            out.push_str(&yaml_block);
            valid_proxy_names.push(yaml_name.clone());
            valid_id_to_name.insert(node.id.clone(), yaml_name);
        } else if is_active && routing.mode != RoutingMode::Direct {
            return Err(MihomoGeneratorError::InvalidNodeConfig(
                node.name.clone(),
                format!(
                    "protocol '{}' / transport '{:?}' is not supported natively by mihomo",
                    node.protocol,
                    node.transport_kind()
                ),
            ));
        }
    }

    if valid_proxy_names.is_empty() {
        // Fallback placeholder proxy so YAML parser does not fail on empty proxies array
        out.push_str("  - name: DIRECT-PLACEHOLDER\n");
        out.push_str("    type: direct\n");
        valid_proxy_names.push("DIRECT-PLACEHOLDER".to_string());
    }

    // 4. Proxy Groups section
    out.push_str("proxy-groups:\n");

    let overseas_candidates: Vec<&str> = nodes
        .iter()
        .filter_map(|node| {
            let yaml_name = valid_id_to_name.get(&node.id)?;
            let ips = if active_node.is_some_and(|a| a.id == node.id) {
                resolved_node_ips
            } else {
                &[][..]
            };
            (!is_domestic_or_lan_node(node, ips)).then_some(yaml_name.as_str())
        })
        .collect();
    let auto_candidates = if overseas_candidates.is_empty() {
        vec!["DIRECT"]
    } else {
        overseas_candidates
    };

    // Disambiguate user group names against built-in groups and proxy names
    let mut group_used = used_names;
    let mut resolved_groups = Vec::with_capacity(groups.len());
    let mut policies = HashMap::new();
    for g in groups {
        let mut members: Vec<_> = crate::service::groups::resolve_group_member_node_ids(g, nodes)
            .iter()
            .filter_map(|id| valid_id_to_name.get(id).cloned())
            .collect();
        if members.is_empty() {
            if g.is_user_defined {
                continue;
            }
            members.push("DIRECT".to_string());
        }
        let mut g_name = if g.is_user_defined {
            let tag = crate::service::groups::tag(&g.id);
            if group_used.contains(&tag) {
                return Err(MihomoGeneratorError::Format(
                    "Duplicate policy group".into(),
                ));
            }
            policies.insert(g.id.as_str(), tag.clone());
            tag
        } else {
            let n = g.name.trim();
            if crate::service::groups::is_tag(n) {
                format!("{n} (subscription)")
            } else {
                n.to_owned()
            }
        };
        if g_name.is_empty() {
            g_name = g.id.clone();
        }
        let orig = g_name.clone();
        let mut suffix = 2u32;
        while !group_used.insert(g_name.clone()) {
            g_name = format!("{orig} ({suffix})");
            suffix += 1;
        }
        resolved_groups.push((g, g_name, members));
    }

    // Top-level PROXY group
    out.push_str("  - name: PROXY\n");
    out.push_str("    type: select\n");
    out.push_str("    proxies:\n");

    let active_yaml_name = active_node_id
        .and_then(|id| valid_id_to_name.get(id))
        .cloned();
    if let Some(ref active_name) = active_yaml_name {
        append_yaml_member(&mut out, active_name);
    }
    out.push_str("      - AUTO\n");
    out.push_str("      - FALLBACK\n");
    for (_, g_name, _) in &resolved_groups {
        append_yaml_member(&mut out, g_name);
    }
    for name in &valid_proxy_names {
        if active_yaml_name.as_deref() == Some(name.as_str()) {
            continue;
        }
        append_yaml_member(&mut out, name);
    }
    out.push_str("      - DIRECT\n");

    // AUTO group (url-test)
    out.push_str("  - name: AUTO\n");
    out.push_str("    type: url-test\n");
    out.push_str(&format!(
        "    url: {}\n",
        crate::monitor::latency::DEFAULT_LATENCY_TEST_URL
    ));
    out.push_str("    interval: 300\n");
    out.push_str("    tolerance: 100\n");
    out.push_str("    proxies:\n");
    for name in &auto_candidates {
        append_yaml_member(&mut out, name);
    }

    // FALLBACK group
    out.push_str("  - name: FALLBACK\n");
    out.push_str("    type: fallback\n");
    out.push_str(&format!(
        "    url: {}\n",
        crate::monitor::latency::DEFAULT_LATENCY_TEST_URL
    ));
    out.push_str("    interval: 300\n");
    out.push_str("    proxies:\n");
    for name in &auto_candidates {
        append_yaml_member(&mut out, name);
    }

    // Custom user groups
    for (g, g_name, members) in &resolved_groups {
        let g_type = match g.group_type {
            GroupType::Selector => "select",
            GroupType::UrlTest => "url-test",
            GroupType::Fallback => "fallback",
            GroupType::LoadBalance => "load-balance",
        };
        out.push_str(&format!("  - name: \"{}\"\n", escape_yaml(g_name)));
        out.push_str(&format!("    type: {}\n", g_type));
        if g.group_type != GroupType::Selector {
            let raw_url = g
                .test_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .unwrap_or(crate::monitor::latency::DEFAULT_LATENCY_TEST_URL);
            let effective_url = resolve_latency_probe_url(
                active_region,
                raw_url,
                crate::monitor::latency::DEFAULT_LATENCY_TEST_URL,
            );
            out.push_str(&format!("    url: \"{}\"\n", escape_yaml(effective_url)));
            out.push_str(&format!(
                "    interval: {}\n",
                g.interval_secs.unwrap_or(300).max(10)
            ));
        }
        if g.group_type == GroupType::UrlTest {
            out.push_str(&format!(
                "    tolerance: {}\n",
                g.tolerance_ms.unwrap_or(50)
            ));
        }
        if g.group_type == GroupType::LoadBalance {
            out.push_str("    strategy: consistent-hashing\n");
        }
        out.push_str("    proxies:\n");
        for m in members {
            append_yaml_member(&mut out, m);
        }
    }

    // Opt-in scene-based policy groups (disabled by default)
    let mut scene_group_names = Vec::new();
    let mut emitted_scene_ids = HashSet::new();
    if routing.scene_routing_enabled {
        for scene in routing.scene_groups.iter().filter(|g| g.enabled) {
            if !emitted_scene_ids.insert(scene.id.clone()) {
                continue;
            }
            let preferred = match scene.target_mode {
                crate::model::routing::SceneTargetMode::Direct => "DIRECT".to_string(),
                crate::model::routing::SceneTargetMode::Block => "REJECT".to_string(),
                crate::model::routing::SceneTargetMode::Auto => {
                    match scene.target_group_id.as_deref() {
                        Some(id) => policies.get(id).cloned().ok_or_else(|| {
                            MihomoGeneratorError::Format("Missing or empty policy group".into())
                        })?,
                        None => "AUTO".to_string(),
                    }
                }
                crate::model::routing::SceneTargetMode::Node => scene
                    .target_node_id
                    .as_deref()
                    .and_then(|nid| valid_id_to_name.get(nid).cloned())
                    .unwrap_or_else(|| "AUTO".to_string()),
            };
            let mut proxies = vec![preferred.as_str()];
            for builtin in ["AUTO", "DIRECT", "REJECT"] {
                if builtin != preferred {
                    proxies.push(builtin);
                }
            }
            for name in valid_proxy_names
                .iter()
                .chain(resolved_groups.iter().map(|(_, tag, _)| tag))
            {
                if name != &preferred {
                    proxies.push(name);
                }
            }
            out.push_str(&format!("  - name: \"{}\"\n", escape_yaml(&scene.id)));
            out.push_str("    type: select\n");
            out.push_str("    proxies:\n");
            for p in proxies {
                append_yaml_member(&mut out, p);
            }
            scene_group_names.push(scene.id.clone());
        }
    }

    // In Global mode, explicitly define `GLOBAL` selector with the active node first so
    // traffic immediately uses the selected node (and hot-switching `GLOBAL` works reliably).
    if routing.mode == RoutingMode::Global {
        out.push_str("  - name: GLOBAL\n");
        out.push_str("    type: select\n");
        out.push_str("    proxies:\n");
        if let Some(ref active_name) = active_yaml_name {
            append_yaml_member(&mut out, active_name);
        }
        out.push_str("      - PROXY\n");
        for name in &valid_proxy_names {
            if active_yaml_name.as_deref() == Some(name.as_str()) {
                continue;
            }
            append_yaml_member(&mut out, name);
        }
        out.push_str("      - DIRECT\n");
    }

    // 5. Rules & Rule Providers
    let mut valid_rule_targets: HashSet<String> = valid_proxy_names.into_iter().collect();
    for (grp, g_name, _) in &resolved_groups {
        valid_rule_targets.insert(g_name.clone());
        valid_id_to_name.insert(grp.id.clone(), g_name.clone());
    }
    for s_name in scene_group_names {
        valid_rule_targets.insert(s_name);
    }
    let rules_yaml = generate_mihomo_rules_yaml_with_verified_rulesets(
        routing,
        "PROXY",
        settings.tun_mode,
        Some(&valid_id_to_name),
        Some(&valid_rule_targets),
        ipv4_only_egress,
        verified_rulesets,
    )
    .map_err(|msg| MihomoGeneratorError::InvalidNodeConfig("rule-providers".to_string(), msg))?;
    out.push_str(&rules_yaml);

    Ok(out)
}

fn parse_go_duration_to_ms(raw: &str, bare_unit_is_ms: bool) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let v = trimmed.parse::<u64>().ok()?;
        return Some(if bare_unit_is_ms {
            v
        } else {
            v.saturating_mul(1000)
        });
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut total_ms: f64 = 0.0;
    let mut matched = false;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start {
            return None;
        }
        let num: f64 = trimmed[num_start..i].parse().ok()?;
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = trimmed[unit_start..i].to_ascii_lowercase();
        let mult = match unit.as_str() {
            "ms" => 1.0,
            "s" => 1000.0,
            "m" => 60_000.0,
            "h" => 3_600_000.0,
            "" => {
                if bare_unit_is_ms {
                    1.0
                } else {
                    1000.0
                }
            }
            _ => return None,
        };
        total_ms += num * mult;
        matched = true;
    }
    (matched && total_ms.is_finite() && total_ms >= 0.0).then_some(total_ms.round() as u64)
}

fn append_yaml_member(out: &mut String, name: &str) {
    out.push_str("      - \"");
    out.push_str(&escape_yaml(name));
    out.push_str("\"\n");
}

fn format_yaml_string_list(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|item| format!("\"{}\"", escape_yaml(item)))
        .collect();
    format!("[{}]", quoted.join(", "))
}

fn compile_mihomo_proxy_yaml(
    node: &ProxyNode,
    yaml_name: &str,
    id_to_name: &HashMap<String, String>,
    dialer_edges: &HashMap<String, String>,
) -> Option<String> {
    if matches!(
        node.transport_kind(),
        crate::model::node::TransportKind::Quic | crate::model::node::TransportKind::Mkcp
    ) {
        return None;
    }
    let mut s = String::with_capacity(256);
    s.push_str(&format!("  - name: \"{}\"\n", escape_yaml(yaml_name)));

    match &node.settings {
        ProtocolConfig::Shadowsocks(ss) => {
            s.push_str("    type: ss\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    cipher: \"{}\"\n", escape_yaml(&ss.method)));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&ss.password)
            ));
            s.push_str("    udp: true\n");
            if ss.uot == Some(true) {
                s.push_str("    udp-over-tcp: true\n");
            }
            if let Some(plugin) = &ss.plugin {
                let mihomo_plugin = match plugin.trim() {
                    "obfs-local" | "simple-obfs" => "obfs",
                    other => other,
                };
                if !mihomo_plugin.is_empty() {
                    s.push_str(&format!("    plugin: \"{}\"\n", escape_yaml(mihomo_plugin)));
                    if let Some(opts) = &ss.plugin_opts {
                        let safe_opts: Vec<(String, String)> =
                            parse_ss_plugin_opts_map(mihomo_plugin, opts)
                                .into_iter()
                                .filter(|(k, _)| is_safe_http_header_key(k))
                                .map(|(k, v)| (k.trim().to_string(), v))
                                .collect();
                        if !safe_opts.is_empty() {
                            s.push_str("    plugin-opts:\n");
                            for (k, v) in safe_opts {
                                let safe_k = escape_yaml(&k);
                                if v == "true" || v == "false" {
                                    s.push_str(&format!("      {safe_k}: {v}\n"));
                                } else {
                                    s.push_str(&format!(
                                        "      {safe_k}: \"{}\"\n",
                                        escape_yaml(&v)
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            append_mihomo_smux_yaml(&mut s, node.multiplex.as_ref());
        }
        ProtocolConfig::ShadowsocksR(ssr) => {
            s.push_str("    type: ssr\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    cipher: \"{}\"\n", escape_yaml(&ssr.method)));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&ssr.password)
            ));
            s.push_str(&format!(
                "    protocol: \"{}\"\n",
                escape_yaml(&ssr.protocol)
            ));
            if let Some(pp) = &ssr.protocol_param {
                s.push_str(&format!("    protocol-param: \"{}\"\n", escape_yaml(pp)));
            }
            s.push_str(&format!("    obfs: \"{}\"\n", escape_yaml(&ssr.obfs)));
            if let Some(op) = &ssr.obfs_param {
                s.push_str(&format!("    obfs-param: \"{}\"\n", escape_yaml(op)));
            }
            s.push_str("    udp: true\n");
        }
        ProtocolConfig::Vmess(vm) => {
            s.push_str("    type: vmess\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    uuid: \"{}\"\n", escape_yaml(&vm.uuid)));
            s.push_str(&format!("    alterId: {}\n", vm.alter_id));
            s.push_str(&format!("    cipher: \"{}\"\n", escape_yaml(&vm.security)));
            if let Some(pe) = &vm.packet_encoding {
                let trimmed = pe.trim();
                if !trimmed.is_empty() {
                    s.push_str(&format!(
                        "    packet-encoding: \"{}\"\n",
                        escape_yaml(trimmed)
                    ));
                }
            }
            s.push_str("    udp: true\n");
            append_mihomo_tls_yaml(&mut s, node.tls.as_ref(), &node.server);
            append_mihomo_transport_yaml(&mut s, node.transport.as_ref());
            append_mihomo_smux_yaml(&mut s, node.multiplex.as_ref());
        }
        ProtocolConfig::Vless(vl) => {
            s.push_str("    type: vless\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    uuid: \"{}\"\n", escape_yaml(&vl.uuid)));
            let is_vision = vl
                .flow
                .as_deref()
                .is_some_and(|f| f.to_ascii_lowercase().contains("vision"));
            if let Some(flow) = &vl.flow {
                let trimmed = flow.trim();
                if !trimmed.is_empty() {
                    s.push_str(&format!("    flow: \"{}\"\n", escape_yaml(trimmed)));
                }
            }
            let enc = vl.encryption.trim();
            if !enc.is_empty() && !enc.eq_ignore_ascii_case("none") {
                s.push_str(&format!("    encryption: \"{}\"\n", escape_yaml(enc)));
            }
            if let Some(pe) = &vl.packet_encoding {
                let trimmed = pe.trim();
                if !trimmed.is_empty() {
                    s.push_str(&format!(
                        "    packet-encoding: \"{}\"\n",
                        escape_yaml(trimmed)
                    ));
                }
            }
            s.push_str("    udp: true\n");
            append_mihomo_tls_yaml(&mut s, node.tls.as_ref(), &node.server);
            append_mihomo_transport_yaml(&mut s, node.transport.as_ref());
            if !is_vision {
                append_mihomo_smux_yaml(&mut s, node.multiplex.as_ref());
            }
        }
        ProtocolConfig::Trojan(tr) => {
            s.push_str("    type: trojan\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&tr.password)
            ));
            s.push_str("    udp: true\n");
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
            append_mihomo_transport_yaml(&mut s, node.transport.as_ref());
            append_mihomo_smux_yaml(&mut s, node.multiplex.as_ref());
        }
        ProtocolConfig::Hysteria(hy) => {
            s.push_str("    type: hysteria\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            if let Some(auth) = &hy.auth_str {
                s.push_str(&format!("    auth-str: \"{}\"\n", escape_yaml(auth)));
            }
            if let Some(proto) = &hy.protocol {
                if !proto.is_empty() {
                    s.push_str(&format!("    protocol: \"{}\"\n", escape_yaml(proto)));
                }
            }
            s.push_str(&format!("    up: \"{} Mbps\"\n", hy.up_mbps));
            s.push_str(&format!("    down: \"{} Mbps\"\n", hy.down_mbps));
            if let Some(obfs) = &hy.obfs {
                if !obfs.is_empty() {
                    s.push_str(&format!("    obfs: \"{}\"\n", escape_yaml(obfs)));
                }
            }
            if let Some(rwc) = hy.recv_window_conn {
                s.push_str(&format!("    recv-window-conn: {}\n", rwc));
            }
            if let Some(rw) = hy.recv_window {
                s.push_str(&format!("    recv-window: {}\n", rw));
            }
            if let Some(dmd) = hy.disable_mtu_discovery {
                s.push_str(&format!("    disable_mtu_discovery: {}\n", dmd));
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::Hysteria2(hy2) => {
            s.push_str("    type: hysteria2\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            if let Some(ports_raw) = &hy2.ports {
                let normalized = ports_raw
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(|p| p.replace(':', "-"))
                    .collect::<Vec<_>>()
                    .join(",");
                if !normalized.is_empty() {
                    s.push_str(&format!("    ports: \"{}\"\n", escape_yaml(&normalized)));
                }
            }
            if let Some(hop) = hy2.hop_interval {
                if hop > 0 {
                    s.push_str(&format!("    hop-interval: {}\n", hop));
                }
            }
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&hy2.password)
            ));
            if let Some(up) = hy2.up_mbps {
                s.push_str(&format!("    up: \"{} Mbps\"\n", up));
            }
            if let Some(down) = hy2.down_mbps {
                s.push_str(&format!("    down: \"{} Mbps\"\n", down));
            }
            if let (Some(ot), Some(op)) = (&hy2.obfs_type, &hy2.obfs_password) {
                s.push_str(&format!("    obfs: \"{}\"\n", escape_yaml(ot)));
                s.push_str(&format!("    obfs-password: \"{}\"\n", escape_yaml(op)));
            }
            if let Some(dmd) = hy2.disable_mtu_discovery {
                s.push_str(&format!("    disable-mtu-discovery: {}\n", dmd));
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::Tuic(tuic) => {
            s.push_str("    type: tuic\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    uuid: \"{}\"\n", escape_yaml(&tuic.uuid)));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&tuic.password)
            ));
            if let Some(cc) = &tuic.congestion_control {
                s.push_str(&format!(
                    "    congestion-controller: \"{}\"\n",
                    escape_yaml(cc)
                ));
            }
            if let Some(mode) = &tuic.udp_relay_mode {
                s.push_str(&format!("    udp-relay-mode: \"{}\"\n", escape_yaml(mode)));
            }
            if let Some(hb) = &tuic.heartbeat {
                if let Some(ms) = parse_go_duration_to_ms(hb, true) {
                    if ms > 0 {
                        s.push_str(&format!("    heartbeat-interval: {}\n", ms));
                    }
                }
            }
            s.push_str(&format!(
                "    reduce-rtt: {}\n",
                tuic.zero_rtt_handshake.unwrap_or(false)
            ));
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::WireGuard(wg) => {
            append_mihomo_wireguard_base(
                &mut s,
                &node.server,
                node.port,
                &wg.local_address,
                &wg.private_key,
                &wg.public_key,
                wg.preshared_key.as_deref(),
                wg.reserved,
                wg.mtu,
                wg.persistent_keepalive,
            );
        }
        ProtocolConfig::AmneziaWg(awg) => {
            append_mihomo_wireguard_base(
                &mut s,
                &node.server,
                node.port,
                &awg.local_address,
                &awg.private_key,
                &awg.public_key,
                awg.preshared_key.as_deref(),
                awg.reserved,
                awg.mtu,
                awg.persistent_keepalive,
            );
            let has_awg_opts = awg.jc.is_some()
                || awg.jmin.is_some()
                || awg.jmax.is_some()
                || awg.s1.is_some()
                || awg.s2.is_some()
                || awg.h1.is_some()
                || awg.h2.is_some()
                || awg.h3.is_some()
                || awg.h4.is_some();
            if has_awg_opts {
                s.push_str("    amnezia-wg-option:\n");
                if let Some(v) = awg.jc {
                    s.push_str(&format!("      jc: {v}\n"));
                }
                if let Some(v) = awg.jmin {
                    s.push_str(&format!("      jmin: {v}\n"));
                }
                if let Some(v) = awg.jmax {
                    s.push_str(&format!("      jmax: {v}\n"));
                }
                if let Some(v) = awg.s1 {
                    s.push_str(&format!("      s1: {v}\n"));
                }
                if let Some(v) = awg.s2 {
                    s.push_str(&format!("      s2: {v}\n"));
                }
                if let Some(v) = awg.h1 {
                    s.push_str(&format!("      h1: {v}\n"));
                }
                if let Some(v) = awg.h2 {
                    s.push_str(&format!("      h2: {v}\n"));
                }
                if let Some(v) = awg.h3 {
                    s.push_str(&format!("      h3: {v}\n"));
                }
                if let Some(v) = awg.h4 {
                    s.push_str(&format!("      h4: {v}\n"));
                }
            }
        }
        ProtocolConfig::AnyTls(atls) => {
            s.push_str("    type: anytls\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&atls.password)
            ));
            if let Some(chk) = &atls.idle_session_check_interval {
                if let Some(ms) = parse_go_duration_to_ms(chk, false) {
                    let secs = (ms / 1000).max(1);
                    s.push_str(&format!("    idle-session-check-interval: {}\n", secs));
                }
            }
            if let Some(timeout) = &atls.idle_session_timeout {
                if let Some(ms) = parse_go_duration_to_ms(timeout, false) {
                    let secs = (ms / 1000).max(1);
                    s.push_str(&format!("    idle-session-timeout: {}\n", secs));
                }
            }
            if let Some(min_idle) = atls.min_idle_session {
                s.push_str(&format!("    min-idle-session: {}\n", min_idle));
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::Snell(snell) => {
            s.push_str("    type: snell\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    psk: \"{}\"\n", escape_yaml(&snell.psk)));
            s.push_str(&format!("    version: {}\n", snell.version));
            if let Some(m) = &snell.obfs_mode {
                if !m.trim().is_empty() {
                    s.push_str("    obfs-opts:\n");
                    s.push_str(&format!("      mode: \"{}\"\n", escape_yaml(m.trim())));
                    if let Some(h) = &snell.obfs_host {
                        if !h.trim().is_empty() {
                            s.push_str(&format!("      host: \"{}\"\n", escape_yaml(h.trim())));
                        }
                    }
                }
            }
        }
        ProtocolConfig::Mieru(mieru) => {
            s.push_str("    type: mieru\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    transport: \"{}\"\n",
                escape_yaml(&mieru.transport)
            ));
            if let Some(pr) = &mieru.port_range {
                if !pr.is_empty() {
                    s.push_str(&format!("    port-range: \"{}\"\n", escape_yaml(pr)));
                }
            }
            if let Some(mux) = &mieru.multiplexing {
                if !mux.is_empty() {
                    s.push_str(&format!("    multiplexing: \"{}\"\n", escape_yaml(mux)));
                }
            }
            s.push_str(&format!(
                "    username: \"{}\"\n",
                escape_yaml(&mieru.username)
            ));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&mieru.password)
            ));
        }
        ProtocolConfig::Ssh(ssh) => {
            s.push_str("    type: ssh\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    username: \"{}\"\n", escape_yaml(&ssh.user)));
            if let Some(p) = &ssh.password {
                s.push_str(&format!("    password: \"{}\"\n", escape_yaml(p)));
            }
            if let Some(pk) = &ssh.private_key {
                s.push_str(&format!("    private-key: \"{}\"\n", escape_yaml(pk)));
            }
            if let Some(pp) = &ssh.private_key_passphrase {
                s.push_str(&format!(
                    "    private-key-passphrase: \"{}\"\n",
                    escape_yaml(pp)
                ));
            }
            if !ssh.host_key.is_empty() {
                s.push_str(&format!(
                    "    host-key: {}\n",
                    format_yaml_string_list(&ssh.host_key)
                ));
            }
            if !ssh.host_key_algorithms.is_empty() {
                s.push_str(&format!(
                    "    host-key-algorithms: {}\n",
                    format_yaml_string_list(&ssh.host_key_algorithms)
                ));
            }
        }
        ProtocolConfig::Socks5(s5) => {
            s.push_str("    type: socks5\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            if let Some(u) = &s5.username {
                if !u.is_empty() {
                    s.push_str(&format!("    username: \"{}\"\n", escape_yaml(u)));
                    if let Some(p) = &s5.password {
                        s.push_str(&format!("    password: \"{}\"\n", escape_yaml(p)));
                    }
                }
            }
            s.push_str(&format!("    udp: {}\n", s5.udp));
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, false);
        }
        ProtocolConfig::Http(http) => {
            s.push_str("    type: http\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            if let Some(u) = &http.username {
                if !u.is_empty() {
                    s.push_str(&format!("    username: \"{}\"\n", escape_yaml(u)));
                    if let Some(p) = &http.password {
                        s.push_str(&format!("    password: \"{}\"\n", escape_yaml(p)));
                    }
                }
            }
            if !http.headers.is_empty() {
                s.push_str("    headers:\n");
                for (k, v) in &http.headers {
                    if is_safe_http_header_key(k) {
                        s.push_str(&format!(
                            "      \"{}\": \"{}\"\n",
                            escape_yaml(k.trim()),
                            escape_yaml(v)
                        ));
                    }
                }
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, false);
        }
        ProtocolConfig::Naive(naive) => {
            // Deliberate HTTP CONNECT + TLS fallback (`type: http`), NOT the NaiveProxy protocol.
            // Kept in sync with generator/singbox.rs and the DEGRADED note in core/capabilities.rs.
            s.push_str("    type: http\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    username: \"{}\"\n",
                escape_yaml(&naive.username)
            ));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&naive.password)
            ));
            if let Some(tls) = &node.tls {
                append_mihomo_tls_fields(&mut s, Some(tls), &node.server, false);
            } else {
                s.push_str("    tls: true\n");
                s.push_str(&format!("    sni: \"{}\"\n", escape_yaml(&node.server)));
            }
            if !naive.extra_headers.is_empty() {
                s.push_str("    headers:\n");
                for (k, v) in &naive.extra_headers {
                    if is_safe_http_header_key(k) {
                        s.push_str(&format!(
                            "      \"{}\": \"{}\"\n",
                            escape_yaml(k.trim()),
                            escape_yaml(v)
                        ));
                    }
                }
            }
        }
        ProtocolConfig::ShadowTls(stls) => {
            let inner_method = stls
                .inner_method
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or("aes-128-gcm");
            let inner_pass = stls
                .inner_password
                .as_deref()
                .filter(|p| !p.is_empty())
                .unwrap_or(&stls.password);
            let host = node
                .tls
                .as_ref()
                .and_then(|t| t.server_name.as_deref())
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .unwrap_or(&node.server);

            s.push_str("    type: ss\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    cipher: \"{}\"\n", escape_yaml(inner_method)));
            s.push_str(&format!("    password: \"{}\"\n", escape_yaml(inner_pass)));
            s.push_str("    udp: true\n");
            s.push_str("    plugin: shadow-tls\n");
            if let Some(fp) = node.tls.as_ref().and_then(|t| t.fingerprint.as_deref()) {
                if !fp.trim().is_empty() {
                    s.push_str(&format!(
                        "    client-fingerprint: \"{}\"\n",
                        escape_yaml(fp.trim())
                    ));
                }
            }
            s.push_str("    plugin-opts:\n");
            s.push_str(&format!("      host: \"{}\"\n", escape_yaml(host)));
            s.push_str(&format!(
                "      password: \"{}\"\n",
                escape_yaml(&stls.password)
            ));
            s.push_str(&format!("      version: {}\n", stls.version));
        }
        ProtocolConfig::TrustTunnel(tt) => {
            s.push_str("    type: trusttunnel\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    username: \"{}\"\n",
                escape_yaml(&tt.username)
            ));
            s.push_str(&format!(
                "    password: \"{}\"\n",
                escape_yaml(&tt.password)
            ));
            s.push_str(&format!("    quic: {}\n", tt.quic));
            if let Some(hc) = tt.health_check {
                s.push_str(&format!("    health-check: {}\n", hc));
            }
            append_mihomo_tls_fields(&mut s, node.tls.as_ref(), &node.server, true);
        }
        ProtocolConfig::Masque(mq) => {
            s.push_str("    type: masque\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!(
                "    private-key: \"{}\"\n",
                escape_yaml(&mq.private_key)
            ));
            s.push_str(&format!(
                "    public-key: \"{}\"\n",
                escape_yaml(&mq.public_key)
            ));
            let ipv4 = mq
                .local_address
                .iter()
                .find(|a| !a.contains(':'))
                .and_then(|a| a.split('/').next())
                .unwrap_or("172.16.0.2");
            s.push_str(&format!("    ip: \"{}\"\n", escape_yaml(ipv4)));
            if let Some(ipv6) = mq
                .local_address
                .iter()
                .find(|a| a.contains(':'))
                .and_then(|a| a.split('/').next())
            {
                s.push_str(&format!("    ipv6: \"{}\"\n", escape_yaml(ipv6)));
            }
            if let Some(mtu) = mq.mtu {
                s.push_str(&format!("    mtu: {}\n", mtu));
            }
            s.push_str("    udp: true\n");
            if let Some(cc) = &mq.congestion_control {
                if !cc.trim().is_empty() {
                    s.push_str(&format!(
                        "    congestion-controller: \"{}\"\n",
                        escape_yaml(cc.trim())
                    ));
                }
            }
        }
        ProtocolConfig::Sudoku(sk) => {
            s.push_str("    type: sudoku\n");
            s.push_str(&format!("    server: \"{}\"\n", escape_yaml(&node.server)));
            s.push_str(&format!("    port: {}\n", node.port));
            s.push_str(&format!("    key: \"{}\"\n", escape_yaml(&sk.key)));
            if let Some(aead) = &sk.aead_method {
                if !aead.trim().is_empty() {
                    s.push_str(&format!(
                        "    aead-method: \"{}\"\n",
                        escape_yaml(aead.trim())
                    ));
                }
            }
            if let Some(pmin) = sk.padding_min {
                s.push_str(&format!("    padding-min: {}\n", pmin));
            }
            if let Some(pmax) = sk.padding_max {
                s.push_str(&format!("    padding-max: {}\n", pmax));
            }
            if let Some(tt) = &sk.table_type {
                if !tt.trim().is_empty() {
                    s.push_str(&format!("    table-type: \"{}\"\n", escape_yaml(tt.trim())));
                }
            }
        }
        ProtocolConfig::Tailscale(_) | ProtocolConfig::Tor(_) => {
            return None;
        }
    }

    if node.ipv4_only_egress == Some(true) {
        s.push_str("    ip-version: ipv4\n");
    }

    if let Some(target_id) = dialer_edges.get(&node.id) {
        if !super::has_dialer_cycle(&node.id, target_id, dialer_edges) {
            if let Some(resolved_name) = id_to_name.get(target_id) {
                s.push_str(&format!(
                    "    dialer-proxy: \"{}\"\n",
                    escape_yaml(resolved_name)
                ));
            }
        }
    }

    Some(s)
}

fn append_mihomo_tls_yaml(s: &mut String, tls: Option<&TlsConfig>, default_sni: &str) {
    append_mihomo_tls_fields(s, tls, default_sni, false);
}

fn append_mihomo_tls_fields(
    s: &mut String,
    tls: Option<&TlsConfig>,
    default_sni: &str,
    implicit_tls: bool,
) {
    let Some(tls) = tls else {
        if implicit_tls {
            s.push_str(&format!("    sni: \"{}\"\n", escape_yaml(default_sni)));
        }
        return;
    };
    if !tls.enabled && !implicit_tls {
        return;
    }
    let sni = tls.server_name.as_deref().unwrap_or(default_sni);
    if implicit_tls {
        s.push_str(&format!("    sni: \"{}\"\n", escape_yaml(sni)));
    } else {
        s.push_str("    tls: true\n");
        s.push_str(&format!("    servername: \"{}\"\n", escape_yaml(sni)));
    }
    if tls.insecure {
        s.push_str("    skip-cert-verify: true\n");
    }
    if !tls.alpn.is_empty() {
        s.push_str(&format!(
            "    alpn: {}\n",
            format_yaml_string_list(&tls.alpn)
        ));
    }
    let effective_fp = tls
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|fp| !fp.is_empty())
        .or(if tls.reality.is_some() {
            Some("chrome")
        } else {
            None
        });
    if let Some(fp) = effective_fp {
        s.push_str(&format!(
            "    client-fingerprint: \"{}\"\n",
            escape_yaml(fp)
        ));
    }
    if let Some(RealityConfig {
        public_key,
        short_id,
        support_x25519mlkem768,
        ..
    }) = &tls.reality
    {
        s.push_str("    reality-opts:\n");
        s.push_str(&format!(
            "      public-key: \"{}\"\n",
            escape_yaml(public_key)
        ));
        s.push_str(&format!("      short-id: \"{}\"\n", escape_yaml(short_id)));
        if *support_x25519mlkem768 == Some(true) {
            s.push_str("      support-x25519mlkem768: true\n");
        }
    }
    if let Some(ech) = &tls.ech_config {
        let trimmed = ech.trim();
        if !trimmed.is_empty() {
            s.push_str("    ech-opts:\n");
            s.push_str("      enable: true\n");
            s.push_str(&format!("      config: \"{}\"\n", escape_yaml(trimmed)));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn append_mihomo_wireguard_base(
    s: &mut String,
    server: &str,
    port: u16,
    local_address: &[String],
    private_key: &str,
    public_key: &str,
    preshared_key: Option<&str>,
    reserved: Option<[u8; 3]>,
    mtu: Option<u16>,
    persistent_keepalive: Option<u16>,
) {
    s.push_str("    type: wireguard\n");
    s.push_str(&format!("    server: \"{}\"\n", escape_yaml(server)));
    s.push_str(&format!("    port: {}\n", port));
    let ipv4 = local_address
        .iter()
        .find(|a| !a.contains(':'))
        .and_then(|a| a.split('/').next())
        .unwrap_or("10.0.0.2");
    s.push_str(&format!("    ip: \"{}\"\n", escape_yaml(ipv4)));
    if let Some(ipv6) = local_address
        .iter()
        .find(|a| a.contains(':'))
        .and_then(|a| a.split('/').next())
    {
        s.push_str(&format!("    ipv6: \"{}\"\n", escape_yaml(ipv6)));
    }
    s.push_str(&format!(
        "    private-key: \"{}\"\n",
        escape_yaml(private_key)
    ));
    s.push_str(&format!(
        "    public-key: \"{}\"\n",
        escape_yaml(public_key)
    ));
    if let Some(psk) = preshared_key {
        if !psk.trim().is_empty() {
            s.push_str(&format!("    pre-shared-key: \"{}\"\n", escape_yaml(psk)));
        }
    }
    if let Some(res) = reserved {
        s.push_str(&format!(
            "    reserved: [{}, {}, {}]\n",
            res[0], res[1], res[2]
        ));
    }
    if let Some(mtu) = mtu {
        s.push_str(&format!("    mtu: {}\n", mtu));
    }
    if let Some(ka) = persistent_keepalive {
        if ka > 0 {
            s.push_str(&format!("    persistent-keepalive: {}\n", ka));
        }
    }
    s.push_str("    udp: true\n");
}

fn append_mihomo_smux_yaml(s: &mut String, multiplex: Option<&MultiplexConfig>) {
    let Some(mux) = multiplex else { return };
    if !mux.enabled {
        return;
    }
    let proto = if mux.protocol.trim().is_empty() {
        "h2mux"
    } else {
        mux.protocol.trim()
    };
    s.push_str("    smux:\n");
    s.push_str("      enabled: true\n");
    s.push_str(&format!("      protocol: \"{}\"\n", escape_yaml(proto)));
    if let Some(mc) = mux.max_connections {
        if mc > 0 {
            s.push_str(&format!("      max-connections: {}\n", mc));
        }
    }
    if let Some(ms) = mux.min_streams {
        if ms > 0 {
            s.push_str(&format!("      min-streams: {}\n", ms));
        }
    }
    if mux.padding {
        s.push_str("      padding: true\n");
    }
    if mux.brutal_up_mbps.is_some() || mux.brutal_down_mbps.is_some() {
        s.push_str("      brutal-opts:\n");
        s.push_str("        enabled: true\n");
        if let Some(up) = mux.brutal_up_mbps {
            s.push_str(&format!("        up: {}\n", up));
        }
        if let Some(down) = mux.brutal_down_mbps {
            s.push_str(&format!("        down: {}\n", down));
        }
    }
}

fn append_mihomo_transport_yaml(s: &mut String, transport: Option<&TransportConfig>) {
    let Some(transport) = transport else { return };
    match transport {
        TransportConfig::Ws {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            s.push_str("    network: ws\n");
            s.push_str("    ws-opts:\n");
            s.push_str(&format!("      path: \"{}\"\n", escape_yaml(path)));
            let mut merged_headers = headers.clone();
            if let Some(h) = host {
                merged_headers.insert("Host".to_string(), h.clone());
            }
            if !merged_headers.is_empty() {
                s.push_str("      headers:\n");
                for (k, v) in merged_headers {
                    if is_safe_http_header_key(&k) {
                        s.push_str(&format!(
                            "        \"{}\": \"{}\"\n",
                            escape_yaml(k.trim()),
                            escape_yaml(&v)
                        ));
                    }
                }
            }
            if let Some(ed) = max_early_data {
                s.push_str(&format!("      max-early-data: {ed}\n"));
            }
            if let Some(eh) = early_data_header_name {
                if !eh.trim().is_empty() {
                    s.push_str(&format!(
                        "      early-data-header-name: \"{}\"\n",
                        escape_yaml(eh.trim())
                    ));
                }
            }
        }
        TransportConfig::Grpc { service_name, .. } => {
            s.push_str("    network: grpc\n");
            s.push_str("    grpc-opts:\n");
            s.push_str(&format!(
                "      grpc-service-name: \"{}\"\n",
                escape_yaml(service_name)
            ));
        }
        TransportConfig::Http { host, path, .. } => {
            s.push_str("    network: h2\n");
            s.push_str("    h2-opts:\n");
            s.push_str(&format!("      path: \"{}\"\n", escape_yaml(path)));
            if !host.is_empty() {
                s.push_str(&format!("      host: {}\n", format_yaml_string_list(host)));
            }
        }
        TransportConfig::HttpUpgrade {
            host,
            path,
            headers,
        } => {
            // Mihomo implements HTTPUpgrade over `network: ws` with `v2ray-http-upgrade: true`
            s.push_str("    network: ws\n");
            s.push_str("    ws-opts:\n");
            s.push_str(&format!("      path: \"{}\"\n", escape_yaml(path)));
            s.push_str("      v2ray-http-upgrade: true\n");
            let mut merged_headers = headers.clone();
            if let Some(h) = host {
                merged_headers.insert("Host".to_string(), h.clone());
            }
            if !merged_headers.is_empty() {
                s.push_str("      headers:\n");
                for (k, v) in merged_headers {
                    if is_safe_http_header_key(&k) {
                        s.push_str(&format!(
                            "        \"{}\": \"{}\"\n",
                            escape_yaml(k.trim()),
                            escape_yaml(&v)
                        ));
                    }
                }
            }
        }
        TransportConfig::Xhttp {
            host, path, mode, ..
        } => {
            s.push_str("    network: xhttp\n");
            s.push_str("    xhttp-opts:\n");
            s.push_str(&format!("      path: \"{}\"\n", escape_yaml(path)));
            if let Some(h) = host {
                if !h.trim().is_empty() {
                    s.push_str(&format!("      host: \"{}\"\n", escape_yaml(h.trim())));
                }
            }
            if let Some(m) = mode {
                if !m.trim().is_empty() {
                    s.push_str(&format!("      mode: \"{}\"\n", escape_yaml(m.trim())));
                }
            }
        }
        TransportConfig::Tcp {
            header_type,
            http_host,
            http_path,
        } if header_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("http")) =>
        {
            s.push_str("    network: http\n");
            s.push_str("    http-opts:\n");
            s.push_str(&format!(
                "      path: [\"{}\"]\n",
                escape_yaml(http_path.as_deref().unwrap_or("/"))
            ));
            if !http_host.is_empty() {
                s.push_str(&format!(
                    "      headers:\n        Host: {}\n",
                    format_yaml_string_list(http_host)
                ));
            }
        }
        _ => {}
    }
}

fn parse_ss_plugin_opts_map(plugin: &str, raw_opts: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in raw_opts.split(';') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match trimmed.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None if trimmed.eq_ignore_ascii_case("tls") && plugin == "v2ray-plugin" => {
                ("tls", "true")
            }
            None => continue,
        };
        let key = match (plugin, raw_k) {
            ("obfs", "obfs") => "mode",
            ("obfs", "obfs-host") => "host",
            _ => raw_k,
        };
        if !key.is_empty() && !raw_v.is_empty() {
            out.push((key.to_string(), raw_v.to_string()));
        }
    }
    out
}

fn is_safe_http_header_key(key: &str) -> bool {
    let t = key.trim();
    !t.is_empty()
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn escape_yaml(s: &str) -> std::borrow::Cow<'_, str> {
    if !s
        .bytes()
        .any(|b| matches!(b, b'\\' | b'"' | b'\n' | b'\r' | b'\t' | 0))
    {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t")
            .replace('\0', ""),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::node::{ShadowsocksConfig, ShadowsocksRConfig};

    #[test]
    fn ordinary_yaml_scalars_are_borrowed() {
        assert!(matches!(
            escape_yaml("节点🌏"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(escape_yaml("a\\\"\n\r\t\0b"), "a\\\\\\\"\\n\\r\\tb");
    }

    #[test]
    fn test_mihomo_config_generation() {
        let node_ss = ProxyNode {
            id: "node-ss".to_string(),
            name: "SS Node".to_string(),
            server: "example.invalid".to_string(),
            port: 8388,
            protocol: crate::model::node::ProtocolType::Shadowsocks,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "2022-blake3-aes-128-gcm".to_string(),
                password: "password123".to_string(),
                plugin: None,
                plugin_opts: None,
                uot: Some(true),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let node_ssr = ProxyNode {
            id: "node-ssr".to_string(),
            name: "SSR Node".to_string(),
            server: "example.invalid".to_string(),
            port: 8389,
            protocol: crate::model::node::ProtocolType::ShadowsocksR,
            tls: None,
            transport: None,
            settings: ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
                method: "aes-256-cfb".to_string(),
                password: "password123".to_string(),
                protocol: "auth_aes128_md5".to_string(),
                protocol_param: None,
                obfs: "tls1.2_ticket_auth".to_string(),
                obfs_param: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 1,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let settings = AppSettings::default();
        let dns = DnsSettings::default();
        let routing = RoutingSettings::default();

        let cfg = generate_mihomo_config(
            &[node_ss, node_ssr],
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-ss"),
        )
        .unwrap();

        assert!(cfg.contains("mixed-port: 7890"));
        assert!(cfg.contains("name: \"SS Node\""));
        assert!(cfg.contains("name: \"SSR Node\""));
        assert!(cfg.contains("name: PROXY"));
        assert!(cfg.contains("profile:\n  store-selected: false\n  store-fake-ip: true\n"));
    }

    #[test]
    fn test_mihomo_auto_group_isolates_domestic_and_ipv4_only_rejects_ipv6() {
        let us_node = ProxyNode {
            id: "us-1".to_string(),
            name: "US-Node-01".to_string(),
            server: "103.226.153.1".to_string(),
            port: 443,
            protocol: crate::model::node::ProtocolType::Shadowsocks,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "password123".to_string(),
                plugin: None,
                plugin_opts: None,
                uot: None,
            }),
            subscription_id: Some("sub-1".to_string()),
            group_id: None,
            latency: Some(120),
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 1,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let cn_node = ProxyNode {
            id: "cn-1".to_string(),
            name: "GZ-CN-01".to_string(),
            server: "8.163.94.138".to_string(),
            port: 8388,
            protocol: crate::model::node::ProtocolType::Shadowsocks,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "password123".to_string(),
                plugin: None,
                plugin_opts: None,
                uot: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: Some(15),
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let settings = AppSettings {
            ipv6: false,
            ..Default::default()
        };
        let dns = DnsSettings::default();
        let routing = RoutingSettings::default();

        let cfg = generate_mihomo_config(
            &[cn_node, us_node],
            &[],
            &settings,
            &dns,
            &routing,
            Some("us-1"),
        )
        .unwrap();

        assert!(cfg.contains("unified-delay: true"));
        assert!(cfg.contains("url: https://www.gstatic.com/generate_204"));
        assert!(cfg.contains("profile:\n  store-selected: false"));
        assert!(cfg.contains("tolerance: 100"));
        assert!(cfg.contains("IP-CIDR6,::/0,REJECT,no-resolve"));

        let auto_section = cfg
            .split("  - name: AUTO\n")
            .nth(1)
            .and_then(|s| s.split("  - name: FALLBACK\n").next())
            .expect("AUTO proxy group section");
        assert!(auto_section.contains("US-Node-01"));
        assert!(!auto_section.contains("GZ-CN-01"));
    }

    #[test]
    fn test_mihomo_allow_lan_mandatory_auth_and_loopback_controller() {
        let dns = DnsSettings::default();
        let routing = RoutingSettings::default();

        let off_cfg =
            generate_mihomo_config(&[], &[], &AppSettings::default(), &dns, &routing, None)
                .unwrap();
        assert!(off_cfg.contains("allow-lan: false\n"));
        assert!(!off_cfg.contains("authentication:\n"));
        assert!(off_cfg.contains("external-controller: 127.0.0.1:"));

        let missing_creds = AppSettings {
            allow_lan: true,
            ..Default::default()
        };
        assert!(generate_mihomo_config(&[], &[], &missing_creds, &dns, &routing, None).is_err());

        let on_settings = AppSettings {
            allow_lan: true,
            allow_lan_username: "lanuser".to_string(),
            allow_lan_password: "p\"w\\secret".to_string(),
            ..Default::default()
        };
        let on_cfg = generate_mihomo_config(&[], &[], &on_settings, &dns, &routing, None).unwrap();
        assert!(on_cfg.contains("allow-lan: true\n"));
        assert!(on_cfg.contains("bind-address: \"*\"\n"));
        assert!(on_cfg.contains("authentication:\n"));
        assert!(on_cfg.contains("skip-auth-prefixes:\n  - \"127.0.0.1/8\"\n  - \"::1/128\"\n"));
        assert!(on_cfg.contains("external-controller: 127.0.0.1:"));
        let parsed: serde_yaml::Value = serde_yaml::from_str(&on_cfg).expect("valid mihomo YAML");
        assert_eq!(
            parsed["authentication"][0].as_str(),
            Some("lanuser:p\"w\\secret")
        );
        assert!(on_cfg.contains(crate::core::rulesets::META_RULES_RELEASE_COMMIT));
        assert!(!on_cfg.contains("@release/"));
    }

    #[test]
    fn test_mihomo_sanitizes_yaml_header_and_rule_injection() {
        let mut headers = std::collections::BTreeMap::new();
        headers.insert("X-Safe-Header".to_string(), "ok".to_string());
        headers.insert(
            "Evil:\n  external-controller: 0.0.0.0:9090\n  X".to_string(),
            "bad".to_string(),
        );

        let node = ProxyNode {
            id: "inj-1".to_string(),
            name: "InjectTest".to_string(),
            protocol: crate::model::ProtocolType::Vless,
            server: "example.com".to_string(),
            port: 443,
            tls: None,
            transport: Some(crate::model::TransportConfig::Ws {
                path: "/ws".to_string(),
                host: None,
                headers,
                max_early_data: None,
                early_data_header_name: None,
            }),
            settings: ProtocolConfig::Vless(crate::model::VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: Some("xtls-rprx-vision\n  - name: evil-flow".to_string()),
                encryption: "none".to_string(),
                packet_encoding: Some("xudp\n  - name: evil-pe".to_string()),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let mut routing = RoutingSettings {
            ruleset_mirror_base: Some(
                "https://mirror.example.invalid/rules\n  evil-key: injected".to_string(),
            ),
            ..Default::default()
        };
        routing.custom_rules.push(crate::model::RuleItem {
            id: "r1".to_string(),
            enabled: true,
            rule_type: crate::model::RuleType::DomainSuffix,
            pattern: "example.com,DIRECT\n  - MATCH,REJECT".to_string(),
            action: crate::model::RuleAction::Proxy,
            description: None,
            sort_order: 0,
        });

        let dns = DnsSettings {
            fake_ip_range: "198.18.0.1/16\n  enable: false".to_string(),
            ..Default::default()
        };

        let cfg = generate_mihomo_config(
            &[node],
            &[],
            &AppSettings::default(),
            &dns,
            &routing,
            Some("inj-1"),
        )
        .unwrap();

        assert!(
            !cfg.contains("external-controller: 0.0.0.0:9090"),
            "malicious header key must not inject top-level YAML"
        );
        assert!(
            cfg.contains("\"X-Safe-Header\""),
            "valid header key should remain safely quoted"
        );
        assert!(
            !cfg.contains("example.com,DIRECT"),
            "rule value with newline/comma injection must be dropped"
        );
        assert!(
            !cfg.contains("\n  - name: evil-flow") && !cfg.contains("\n  - name: evil-pe"),
            "newline payloads in flow/packet_encoding must be escaped inside YAML quotes"
        );
        assert!(
            !cfg.contains("evil-key: injected"),
            "malicious ruleset_mirror_base with newline must be rejected"
        );
        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&cfg).expect("generated Mihomo YAML must parse cleanly");
        assert!(parsed.is_mapping());
    }

    #[test]
    fn test_mihomo_sanitizes_ss_plugin_opts_key_injection() {
        let make_ss_node = |id: &str, name: &str, plugin_opts: &str| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: "example.invalid".to_string(),
            port: 8388,
            protocol: crate::model::node::ProtocolType::Shadowsocks,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "password123".to_string(),
                plugin: Some("obfs-local".to_string()),
                plugin_opts: Some(plugin_opts.to_string()),
                uot: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let mixed = make_ss_node(
            "ss-mixed",
            "SS-Mixed-Injection",
            "obfs=http;obfs-host=cdn.example.com;evil:\n  external-controller: 0.0.0.0:9090\n  x=1",
        );
        let all_bad = make_ss_node(
            "ss-all-bad",
            "SS-All-Bad-Opts",
            "evil:\n  secret: pwned\n  y=1;bad key=2",
        );

        let cfg = generate_mihomo_config(
            &[mixed, all_bad],
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some("ss-mixed"),
        )
        .unwrap();

        assert!(
            !cfg.contains("external-controller: 0.0.0.0:9090"),
            "malicious ss plugin-opts key must not inject top-level YAML"
        );
        assert!(
            !cfg.contains("secret: pwned"),
            "malicious ss plugin-opts key must not inject secret"
        );
        assert!(
            cfg.contains("      mode: \"http\""),
            "safe obfs mode opt should be preserved"
        );
        assert!(
            cfg.contains("      host: \"cdn.example.com\""),
            "safe obfs host opt should be preserved"
        );

        let all_bad_section = cfg
            .split("  - name: \"SS-All-Bad-Opts\"\n")
            .nth(1)
            .and_then(|s| s.split("proxy-groups:").next())
            .expect("all-bad node section");
        assert!(
            !all_bad_section.contains("plugin-opts:"),
            "empty plugin-opts block must not be emitted when all keys are rejected"
        );

        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&cfg).expect("generated Mihomo YAML must parse cleanly");
        assert!(parsed.is_mapping());
    }

    #[test]
    fn test_mihomo_quotes_custom_group_test_url() {
        let node = ProxyNode {
            id: "grp-node-1".to_string(),
            name: "GroupNode".to_string(),
            server: "103.226.153.1".to_string(),
            port: 443,
            protocol: crate::model::node::ProtocolType::Shadowsocks,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "password123".to_string(),
                plugin: None,
                plugin_opts: None,
                uot: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let group = NodeGroup {
            id: "custom-urltest".to_string(),
            name: "CustomUrlTest".to_string(),
            group_type: GroupType::UrlTest,
            node_ids: vec!["grp-node-1".to_string()],
            test_url: Some(
                "https://www.gstatic.com/generate_204\n  evil-key: injected".to_string(),
            ),
            interval_secs: Some(120),
            sort_order: 0,
            ..Default::default()
        };

        let cfg = generate_mihomo_config(
            &[node],
            &[group],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some("grp-node-1"),
        )
        .unwrap();

        assert!(
            !cfg.contains("\n  evil-key: injected"),
            "custom group test_url must not inject YAML lines"
        );
        assert!(
            cfg.contains(
                "    url: \"https://www.gstatic.com/generate_204\\n  evil-key: injected\""
            ),
            "custom group test_url must be quoted and escaped"
        );
        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&cfg).expect("generated Mihomo YAML must parse cleanly");
        assert!(parsed.is_mapping());
    }

    #[test]
    fn test_mihomo_config_with_verified_rulesets_omits_geox_url_and_uses_local_files() {
        let mut verified = BTreeMap::new();
        verified.insert(
            "clash-reject-txt".to_string(),
            PathBuf::from("/var/lib/novaproxy/rulesets/clash-reject-txt.txt"),
        );
        verified.insert(
            "clash-direct-txt".to_string(),
            PathBuf::from("/var/lib/novaproxy/rulesets/clash-direct-txt.txt"),
        );
        verified.insert(
            "clash-cncidr-txt".to_string(),
            PathBuf::from("/var/lib/novaproxy/rulesets/clash-cncidr-txt.txt"),
        );

        let cfg = generate_mihomo_config_with_verified_rulesets(
            &[],
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            None,
            &[],
            Some(&verified),
        )
        .expect("mihomo config with verified rulesets");
        assert!(cfg.contains("external-controller: 127.0.0.1:"));
        assert!(cfg.contains("geo-auto-update: false\n"));
        assert!(!cfg.contains("geox-url:"));
        let parsed: serde_yaml::Value = serde_yaml::from_str(&cfg).expect("valid mihomo YAML");
        for (provider, key) in [
            ("ads-domain", "clash-reject-txt"),
            ("cn-domain", "clash-direct-txt"),
            ("cn-ip", "clash-cncidr-txt"),
        ] {
            let entry = &parsed["rule-providers"][provider];
            assert_eq!(entry["type"].as_str(), Some("file"));
            assert!(entry["url"].is_null());
            assert_eq!(
                entry["path"].as_str(),
                Some(verified[key].to_string_lossy().as_ref())
            );
        }

        // Missing verified key must fail closed
        let empty = BTreeMap::new();
        assert!(generate_mihomo_config_with_verified_rulesets(
            &[],
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            None,
            &[],
            Some(&empty),
        )
        .is_err());
    }

    #[test]
    fn test_mihomo_scene_groups_reserve_names_and_route_direct_block_via_group() {
        let mut scenes = crate::model::routing::default_scene_groups();
        scenes[0].target_mode = crate::model::routing::SceneTargetMode::Direct;
        scenes[1].target_mode = crate::model::routing::SceneTargetMode::Block;
        let routing = RoutingSettings {
            scene_routing_enabled: true,
            scene_groups: scenes,
            ..Default::default()
        };
        // Node named identically to a scene ID must be disambiguated so scene-ai group is never shadowed.
        let node = ProxyNode {
            id: "node-1".to_string(),
            name: "scene-ai".to_string(),
            server: "198.51.100.10".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Trojan(crate::model::TrojanConfig {
                password: "secret".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let cfg = generate_mihomo_config(
            &[node],
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &routing,
            Some("node-1"),
        )
        .unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&cfg).unwrap();
        let proxies = parsed["proxies"].as_sequence().unwrap();
        assert_eq!(proxies[0]["name"].as_str(), Some("scene-ai (2)"));
        let groups = parsed["proxy-groups"].as_sequence().unwrap();
        let ai_group = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("scene-ai"))
            .expect("scene-ai select group must exist");
        assert_eq!(
            ai_group["proxies"].as_sequence().unwrap()[0].as_str(),
            Some("DIRECT")
        );
        let stream_group = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("scene-streaming"))
            .expect("scene-streaming select group must exist");
        assert_eq!(
            stream_group["proxies"].as_sequence().unwrap()[0].as_str(),
            Some("REJECT")
        );
        // Rules for initial Direct/Block scenes still route through their select group so hot-switch works
        assert!(cfg.contains("DOMAIN-SUFFIX,openai.com,scene-ai"));
        assert!(cfg.contains("DOMAIN-SUFFIX,netflix.com,scene-streaming"));
    }
}
