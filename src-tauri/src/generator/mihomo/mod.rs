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

/// Names are only ever added. Resume a duplicate after its last assigned
/// suffix, still checking for literal names such as "pool (3)".
fn reserve_name(
    used: &mut HashSet<String>,
    suffixes: &mut HashMap<String, usize>,
    base: String,
) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let next = suffixes.entry(base.clone()).or_insert(2);
    loop {
        let candidate = format!("{base} ({next})");
        *next += 1;
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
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
    let mut suffixes = HashMap::new();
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
        let unique = reserve_name(&mut used_names, &mut suffixes, base_str);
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

pub(crate) fn is_runnable(n: &ProxyNode) -> bool {
    !matches!(
        n.settings,
        ProtocolConfig::Tailscale(_) | ProtocolConfig::Tor(_)
    ) && !matches!(
        n.transport_kind(),
        crate::model::node::TransportKind::Quic | crate::model::node::TransportKind::Mkcp
    )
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
    // Mihomo's native `mode: global` skips the `rules:` section completely.
    // Whenever Global mode needs `private_direct`, `ipv4_only_egress`, or TUN self-process
    // bypass rules to actually execute, emit `mode: rule` with `MATCH,GLOBAL` so the `GLOBAL`
    // selector still owns hot-switching while those guard rules remain enforced.
    let mihomo_mode = match routing.mode {
        crate::model::settings::RoutingMode::Direct => "direct",
        crate::model::settings::RoutingMode::Global
            if routing.private_direct || ipv4_only_egress || settings.tun_mode =>
        {
            "rule"
        }
        crate::model::settings::RoutingMode::Global => "global",
        crate::model::settings::RoutingMode::Rule => "rule",
    };
    out.push_str(&format!("mode: {mihomo_mode}\n"));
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
    // All generated GeoIP/GeoSite matches use rule providers. Declaring geox-url
    // would force preflight to stage three unrelated databases, even in Global.
    out.push_str("geo-auto-update: false\n");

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
    let graph_nodes = super::dialer_graph_nodes(nodes);
    let valid_supported_ids: HashSet<String> = graph_nodes
        .iter()
        .filter(|n| is_runnable(n))
        .map(|n| n.id.clone())
        .collect();
    // The first runnable node matching either spelling wins, in slice
    // order. Validate the same graph that will be written to the YAML.
    let mut name_to_tag = HashMap::new();
    if graph_nodes
        .iter()
        .filter_map(|n| n.dialer_proxy.as_deref())
        .map(str::trim)
        .any(|target| !target.is_empty() && !valid_supported_ids.contains(target))
    {
        for node in graph_nodes
            .iter()
            .filter(|n| valid_supported_ids.contains(&n.id))
        {
            name_to_tag
                .entry(node.name.trim())
                .or_insert(node.id.as_str());
            if let Some(name) = id_to_name.get(&node.id) {
                name_to_tag.entry(name.as_str()).or_insert(node.id.as_str());
            }
        }
    }

    // NP-P0-04: Fail closed if the active node's dialer_proxy chain is broken, cyclic, or unsupported.
    if routing.mode != RoutingMode::Direct {
        if let Err((node_name, reason)) = crate::generator::validate_active_dialer_chain(
            "mihomo",
            graph_nodes,
            active_node_id,
            &valid_supported_ids,
            &name_to_tag,
            false,
        ) {
            return Err(MihomoGeneratorError::InvalidNodeConfig(node_name, reason));
        }
    }

    let dialer_edges: HashMap<String, String> = graph_nodes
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
                name_to_tag.get(trimmed).copied().map(str::to_owned)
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
    let mut group_suffixes = HashMap::new();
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
        let g_name = reserve_name(&mut group_used, &mut group_suffixes, g_name);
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
    let mut valid_rule_targets = HashSet::new();
    if super::routing::needs_target_index(routing) {
        valid_rule_targets.extend(valid_proxy_names);
        for (grp, g_name, _) in &resolved_groups {
            valid_rule_targets.insert(g_name.clone());
            // As in the simulator, a bare ID selects the node first. A
            // colliding user policy remains addressable by its grp- tag.
            valid_id_to_name
                .entry(grp.id.clone())
                .or_insert_with(|| g_name.clone());
        }
        for s_name in scene_group_names {
            valid_rule_targets.insert(s_name);
        }
    }
    let rules_proxy_tag = if routing.mode == RoutingMode::Global {
        "GLOBAL"
    } else {
        "PROXY"
    };
    let rules_yaml = generate_mihomo_rules_yaml_with_verified_rulesets(
        routing,
        rules_proxy_tag,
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

mod yaml;
pub(crate) use yaml::escape_yaml;
use yaml::{append_yaml_member, format_yaml_string_list, parse_go_duration_to_ms};
mod outbound;
use outbound::compile_mihomo_proxy_yaml;
mod transport;
use transport::{
    append_mihomo_smux_yaml, append_mihomo_tls_fields, append_mihomo_tls_yaml,
    append_mihomo_transport_yaml, append_mihomo_wireguard_base, parse_ss_plugin_opts_map,
};
#[cfg(test)]
mod tests;

use super::is_safe_http_header_key;
