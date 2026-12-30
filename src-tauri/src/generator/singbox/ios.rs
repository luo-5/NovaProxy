//! Memory-bounded sing-box (`Libbox`) configuration generator for iOS `NEPacketTunnelProvider`.
//!
//! Apple's Network Extension enforces a strict 50 MiB physical memory ceiling (Jetsam).
//! This module reuses the primary sing-box 1.14 generator so protocol, TLS/REALITY, WireGuard,
//! DNS, and routing semantics stay identical to desktop/Android while applying deterministic
//! iOS-only hardening:
//! 1. Bounds the emitted outbound table (default: 64 runnable nodes) while always preserving the
//!    active node, its full `dialer_proxy` upstream chain, and active scene/policy targets.
//! 2. Clamps core log verbosity to `warn`/`error` to prevent per-connection memory/disk floods.
//! 3. Adapts `tun-in` for `Libbox` (`stack: "gvisor"`, safe mobile MTU `1280..=1500`,
//!    `strict_route: false`, OS-managed `utun` interface) and strips `process_name` / `process_path`
//!    rules and `auto_detect_interface` unsupported inside the iOS Network Extension sandbox.
//! 4. Disables LAN inbounds and keeps Clash API strictly on `127.0.0.1` for main-app telemetry.

use super::{generate_singbox_config_with_resolved_ips, is_runnable, SingBoxGeneratorError};
use crate::model::node::ProxyNode;
use crate::model::routing::{DnsSettings, RoutingSettings, SceneTargetMode};
use crate::model::settings::{AppSettings, LogLevel, RoutingMode};
use crate::model::subscription::NodeGroup;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Default maximum number of runnable proxy nodes included in an iOS Network Extension config
/// to keep steady-state RSS safely below Apple's 50 MiB Jetsam ceiling.
pub const DEFAULT_IOS_EXTENSION_MAX_OUTBOUNDS: usize = 64;

/// Default mobile-safe TUN MTU for iOS `NEPacketTunnelProvider` (matches cellular + IPv6 headroom).
pub const DEFAULT_IOS_TUN_MTU: u16 = 1400;

/// Options controlling iOS Network Extension (`Libbox`) configuration generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosExtensionConfigOptions {
    /// Soft cap on runnable nodes emitted into the extension config (pinned active/chain/scene
    /// nodes are always retained even if their count exceeds this cap).
    pub max_outbounds: usize,
    /// MTU configured on `tun-in` (clamped to `1280..=1500`).
    pub tun_mtu: u16,
    /// Optional App Group shared cache file path (e.g. `<group-container>/runtime/cache.db`).
    pub cache_file_path: Option<String>,
    /// Whether to keep a loopback-only `mixed-in` listener inside the extension.
    pub include_mixed_inbound: bool,
}

impl Default for IosExtensionConfigOptions {
    fn default() -> Self {
        Self {
            max_outbounds: DEFAULT_IOS_EXTENSION_MAX_OUTBOUNDS,
            tun_mtu: DEFAULT_IOS_TUN_MTU,
            cache_file_path: None,
            include_mixed_inbound: false,
        }
    }
}

/// Result of generating an iOS Network Extension sing-box configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IosExtensionConfigPlan {
    /// Pretty-printed sing-box 1.14 JSON configuration tailored for `Libbox`.
    pub config_json: String,
    /// Number of runnable nodes included in the generated extension config.
    pub included_nodes: usize,
    /// Number of runnable nodes omitted to stay within `max_outbounds`.
    pub omitted_nodes: usize,
    /// Number of nodes excluded because sing-box (`Libbox`) cannot run their protocol/transport.
    pub unsupported_nodes: usize,
    /// Number of process-matching routing rules stripped for iOS sandbox compatibility.
    pub stripped_process_rules: usize,
}

/// Clamps log verbosity for the iOS Network Extension so `info`/`debug`/`trace` per-connection
/// logs cannot exhaust the 50 MiB Jetsam budget or fill the App Group container.
pub fn clamp_ios_extension_log_level(level: LogLevel) -> LogLevel {
    match level {
        LogLevel::Error => LogLevel::Error,
        LogLevel::Warn | LogLevel::Info | LogLevel::Debug | LogLevel::Trace => LogLevel::Warn,
    }
}

fn resolve_dialer_target_id<'a>(
    raw: &str,
    by_id: &HashMap<&'a str, &'a ProxyNode>,
    unique_by_name: &HashMap<&'a str, &'a str>,
) -> Option<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if by_id.contains_key(trimmed) {
        return Some(by_id[trimmed].id.as_str());
    }
    unique_by_name.get(trimmed).copied()
}

fn collect_dialer_chain<'a>(
    start_id: &'a str,
    by_id: &HashMap<&'a str, &'a ProxyNode>,
    unique_by_name: &HashMap<&'a str, &'a str>,
    pinned: &mut HashSet<&'a str>,
) {
    let mut visited = HashSet::new();
    let mut cursor = Some(start_id);
    while let Some(id) = cursor {
        if !visited.insert(id) {
            break;
        }
        pinned.insert(id);
        cursor = by_id
            .get(id)
            .and_then(|node| node.dialer_proxy.as_deref())
            .and_then(|raw| resolve_dialer_target_id(raw, by_id, unique_by_name));
    }
}

struct SelectedIosNodes {
    nodes: Vec<ProxyNode>,
    included_runnable: usize,
    omitted_runnable: usize,
    unsupported_nodes: usize,
}

fn select_ios_extension_nodes(
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
    max_outbounds: usize,
) -> SelectedIosNodes {
    let by_id: HashMap<&str, &ProxyNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut name_counts: HashMap<&str, usize> = HashMap::new();
    for node in nodes {
        let name = node.name.trim();
        if !name.is_empty() {
            *name_counts.entry(name).or_insert(0) += 1;
        }
    }
    let unique_by_name: HashMap<&str, &str> = nodes
        .iter()
        .filter_map(|n| {
            let name = n.name.trim();
            (!name.is_empty() && name_counts.get(name) == Some(&1)).then_some((name, n.id.as_str()))
        })
        .collect();

    let budget = max_outbounds.max(1);
    let mut pinned: HashSet<&str> = HashSet::new();
    let mut preferred_pool: Vec<&str> = Vec::new();

    // 1. Always pin the active node (even if unsupported so the generator fails closed with
    //    the canonical protocol incompatibility error rather than silently falling back).
    if let Some(active) = active_node_id {
        if by_id.contains_key(active) {
            collect_dialer_chain(active, &by_id, &unique_by_name, &mut pinned);
        } else if let Some(group) = groups
            .iter()
            .find(|g| g.id == active || crate::service::groups::tag(&g.id) == active)
        {
            for member_id in crate::service::groups::resolve_group_member_node_ids(group, nodes) {
                if let Some(node) = by_id.get(member_id.as_str()) {
                    if is_runnable(node, active_node_id) {
                        preferred_pool.push(node.id.as_str());
                    }
                }
            }
        }
    }

    // 2. Pin nodes explicitly targeted by enabled scenes and prioritize members of scene groups.
    if routing.scene_routing_enabled {
        for scene in routing.scene_groups.iter().filter(|s| s.enabled) {
            match scene.target_mode {
                SceneTargetMode::Node => {
                    if let Some(target_id) = scene.target_node_id.as_deref() {
                        if let Some(node) = by_id.get(target_id) {
                            if is_runnable(node, active_node_id) {
                                collect_dialer_chain(
                                    node.id.as_str(),
                                    &by_id,
                                    &unique_by_name,
                                    &mut pinned,
                                );
                            }
                        }
                    }
                }
                SceneTargetMode::Auto => {
                    if let Some(group_id) = scene.target_group_id.as_deref() {
                        if let Some(group) = groups.iter().find(|g| g.id == group_id) {
                            let members =
                                crate::service::groups::resolve_group_member_node_ids(group, nodes);
                            let mut ensured_one = false;
                            for member_id in members {
                                if let Some(node) = by_id.get(member_id.as_str()) {
                                    if is_runnable(node, active_node_id) {
                                        if !ensured_one {
                                            collect_dialer_chain(
                                                node.id.as_str(),
                                                &by_id,
                                                &unique_by_name,
                                                &mut pinned,
                                            );
                                            ensured_one = true;
                                        } else {
                                            preferred_pool.push(node.id.as_str());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                SceneTargetMode::Direct | SceneTargetMode::Block => {}
            }
        }
    }

    let mut runnable_nodes: Vec<&ProxyNode> = Vec::new();
    let mut unsupported_nodes = 0usize;
    for node in nodes {
        if is_runnable(node, active_node_id) {
            runnable_nodes.push(node);
        } else {
            unsupported_nodes += 1;
        }
    }

    let mut chosen: HashSet<&str> = pinned.clone();
    let mut chosen_runnable_count = chosen
        .iter()
        .filter(|id| {
            by_id
                .get(**id)
                .is_some_and(|n| is_runnable(n, active_node_id))
        })
        .count();

    // Fill from active/scene group members first, then remaining runnable nodes ranked by lowest
    // positive latency while preserving original order for untested nodes.
    for id in preferred_pool {
        if chosen_runnable_count >= budget {
            break;
        }
        if chosen.contains(id) {
            continue;
        }
        let mut chain = HashSet::new();
        collect_dialer_chain(id, &by_id, &unique_by_name, &mut chain);
        for cid in chain {
            if chosen.insert(cid)
                && by_id
                    .get(cid)
                    .is_some_and(|n| is_runnable(n, active_node_id))
            {
                chosen_runnable_count += 1;
            }
        }
    }

    let mut remaining: Vec<(usize, &ProxyNode)> = runnable_nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !chosen.contains(n.id.as_str()))
        .map(|(idx, n)| (idx, *n))
        .collect();
    remaining.sort_by_key(|(idx, n)| match n.latency {
        Some(ms) if ms > 0 => (0u8, ms as u64, *idx),
        _ => (1u8, u64::MAX, *idx),
    });

    for (_, node) in remaining {
        if chosen_runnable_count >= budget {
            break;
        }
        let mut chain = HashSet::new();
        collect_dialer_chain(node.id.as_str(), &by_id, &unique_by_name, &mut chain);
        let added_runnable = chain
            .iter()
            .filter(|cid| {
                !chosen.contains(**cid)
                    && by_id
                        .get(**cid)
                        .is_some_and(|n| is_runnable(n, active_node_id))
            })
            .count();
        if chosen_runnable_count + added_runnable > budget && chosen_runnable_count > 0 {
            continue;
        }
        for cid in chain {
            if chosen.insert(cid)
                && by_id
                    .get(cid)
                    .is_some_and(|n| is_runnable(n, active_node_id))
            {
                chosen_runnable_count += 1;
            }
        }
    }

    // Preserve deterministic original ordering for the emitted subset.
    let selected: Vec<ProxyNode> = nodes
        .iter()
        .filter(|n| chosen.contains(n.id.as_str()))
        .cloned()
        .collect();
    let included_runnable = selected
        .iter()
        .filter(|n| is_runnable(n, active_node_id))
        .count();
    let omitted_runnable = runnable_nodes.len().saturating_sub(included_runnable);

    SelectedIosNodes {
        nodes: selected,
        included_runnable,
        omitted_runnable,
        unsupported_nodes,
    }
}

fn rule_uses_process_matcher(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    obj.contains_key("process_name")
        || obj.contains_key("process_path")
        || obj.contains_key("process_path_regex")
}

/// Generates a memory-bounded, sandbox-compatible sing-box 1.14 (`Libbox`) configuration for
/// iOS `NEPacketTunnelProvider`.
#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_ios_extension_config(
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    settings: &AppSettings,
    dns: &DnsSettings,
    routing: &RoutingSettings,
    active_node_id: Option<&str>,
    resolved_node_ips: &[IpAddr],
    options: &IosExtensionConfigOptions,
) -> Result<IosExtensionConfigPlan, SingBoxGeneratorError> {
    let selected = select_ios_extension_nodes(
        nodes,
        groups,
        routing,
        active_node_id,
        options.max_outbounds,
    );

    let mut ios_settings = settings.clone();
    ios_settings.tun_mode = true;
    ios_settings.allow_lan = false;
    ios_settings.system_proxy = false;
    ios_settings.socks_port = None;
    ios_settings.http_port = None;
    ios_settings.verbose_diagnostics = false;
    ios_settings.log_level = clamp_ios_extension_log_level(settings.log_level);

    let raw_json = generate_singbox_config_with_resolved_ips(
        &selected.nodes,
        groups,
        &ios_settings,
        dns,
        routing,
        active_node_id,
        resolved_node_ips,
    )?;

    let mut root: Value = serde_json::from_str(&raw_json)?;

    // 1. Harden experimental cache_file for low-memory App Group storage.
    if let Some(cache_file) = root
        .get_mut("experimental")
        .and_then(|exp| exp.get_mut("cache_file"))
        .and_then(Value::as_object_mut)
    {
        cache_file.insert("store_rdrc".to_string(), json!(false));
        if let Some(path) = options
            .cache_file_path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            cache_file.insert("path".to_string(), json!(path));
        }
    }

    // 2. Adapt inbounds for iOS NEPacketTunnelProvider / Libbox.
    let safe_mtu = options.tun_mtu.clamp(1280, 1500);
    if let Some(inbounds) = root.get_mut("inbounds").and_then(Value::as_array_mut) {
        inbounds.retain_mut(|ib| {
            let tag = ib
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            match tag.as_str() {
                "tun-in" => {
                    if let Some(obj) = ib.as_object_mut() {
                        obj.remove("interface_name");
                        obj.insert("mtu".to_string(), json!(safe_mtu));
                        obj.insert("auto_route".to_string(), json!(true));
                        obj.insert("strict_route".to_string(), json!(false));
                        obj.insert("stack".to_string(), json!("gvisor"));
                    }
                    true
                }
                "mixed-in" => {
                    if !options.include_mixed_inbound {
                        return false;
                    }
                    if let Some(obj) = ib.as_object_mut() {
                        obj.insert("listen".to_string(), json!("127.0.0.1"));
                        obj.remove("users");
                    }
                    true
                }
                _ => false,
            }
        });
    }

    // 3. Relax background urltest interval to reduce cellular radio wakeups and heap churn.
    if let Some(outbounds) = root.get_mut("outbounds").and_then(Value::as_array_mut) {
        for ob in outbounds {
            let is_auto = ob.get("tag").and_then(Value::as_str) == Some("auto")
                && ob.get("type").and_then(Value::as_str) == Some("urltest");
            if is_auto {
                if let Some(obj) = ob.as_object_mut() {
                    obj.insert("interval".to_string(), json!("10m"));
                }
            }
        }
    }

    // 4. Strip process-based rules and desktop auto_detect_interface for iOS sandbox safety.
    let mut stripped_process_rules = 0usize;
    if let Some(route) = root.get_mut("route").and_then(Value::as_object_mut) {
        route.insert("auto_detect_interface".to_string(), json!(false));
        if let Some(rules) = route.get_mut("rules").and_then(Value::as_array_mut) {
            let before = rules.len();
            rules.retain(|r| !rule_uses_process_matcher(r));
            stripped_process_rules = before.saturating_sub(rules.len());
        }
    }

    // Note: in Direct mode, active_node_id is not required to be runnable; clamp reported count cleanly.
    let _ = RoutingMode::Direct;

    let config_json = serde_json::to_string_pretty(&root)?;
    Ok(IosExtensionConfigPlan {
        config_json,
        included_nodes: selected.included_runnable,
        omitted_nodes: selected.omitted_runnable,
        unsupported_nodes: selected.unsupported_nodes,
        stripped_process_rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::node::{ProtocolConfig, ProtocolType, ShadowsocksConfig, ShadowsocksRConfig};
    use crate::model::routing::{RuleAction, RuleItem, RuleType, SceneGroup};
    use crate::model::subscription::GroupType;

    fn make_ss_node(id: &str, name: &str, latency: Option<i64>) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: format!("{id}.example.com"),
            port: 443,
            protocol: ProtocolType::Shadowsocks,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "test-password".to_string(),
                plugin: None,
                plugin_opts: None,
                uot: None,
            }),
            subscription_id: None,
            group_id: None,
            latency,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        }
    }

    fn make_ssr_node(id: &str, name: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: "ssr.example.com".to_string(),
            port: 8388,
            protocol: ProtocolType::ShadowsocksR,
            tls: None,
            transport: None,
            settings: ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
                method: "aes-256-cfb".to_string(),
                password: "pw".to_string(),
                protocol: "origin".to_string(),
                protocol_param: None,
                obfs: "plain".to_string(),
                obfs_param: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: Some(20),
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        }
    }

    #[test]
    fn ios_config_caps_large_subscription_and_preserves_active_and_dialer_chain() {
        let mut nodes: Vec<ProxyNode> = (0..180)
            .map(|i| {
                make_ss_node(
                    &format!("n-{i}"),
                    &format!("Node {i}"),
                    Some(200 + i as i64),
                )
            })
            .collect();
        // Slow active node at the tail chaining through another tail node.
        nodes[179].latency = Some(999);
        nodes[179].dialer_proxy = Some("n-178".to_string());
        nodes[178].latency = Some(998);
        // Fast nodes should be preferred over slower non-pinned nodes.
        nodes[5].latency = Some(18);
        nodes[12].latency = Some(25);
        // Unsupported SSR node should be counted and excluded cleanly.
        nodes.push(make_ssr_node("ssr-1", "Legacy SSR"));

        let settings = AppSettings {
            allow_lan: true,
            allow_lan_username: "u".to_string(),
            allow_lan_password: "p".to_string(),
            log_level: LogLevel::Debug,
            verbose_diagnostics: true,
            ..AppSettings::default()
        };
        let dns = DnsSettings::default();
        let mut routing = RoutingSettings::default();
        routing.custom_rules.push(RuleItem {
            id: "r-proc".to_string(),
            rule_type: RuleType::ProcessName,
            pattern: "Safari".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            description: None,
            sort_order: 10,
        });

        let opts = IosExtensionConfigOptions {
            max_outbounds: 16,
            tun_mtu: 9000, // should be clamped to 1500
            cache_file_path: Some(
                "/var/mobile/Containers/Shared/AppGroup/novaproxy/cache.db".into(),
            ),
            include_mixed_inbound: false,
        };

        let plan = generate_singbox_ios_extension_config(
            &nodes,
            &[],
            &settings,
            &dns,
            &routing,
            Some("n-179"),
            &[],
            &opts,
        )
        .expect("iOS config should generate cleanly");

        assert_eq!(plan.included_nodes, 16);
        assert_eq!(plan.omitted_nodes, 164);
        assert_eq!(plan.unsupported_nodes, 1);
        assert!(plan.stripped_process_rules >= 1);

        let parsed: Value = serde_json::from_str(&plan.config_json).unwrap();
        assert_eq!(parsed["log"]["level"], "warn");
        assert_eq!(parsed["route"]["auto_detect_interface"], false);
        assert_eq!(parsed["experimental"]["cache_file"]["store_rdrc"], false);
        assert_eq!(
            parsed["experimental"]["cache_file"]["path"],
            "/var/mobile/Containers/Shared/AppGroup/novaproxy/cache.db"
        );

        let inbounds = parsed["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["tag"], "tun-in");
        assert_eq!(inbounds[0]["stack"], "gvisor");
        assert_eq!(inbounds[0]["mtu"], 1500);
        assert_eq!(inbounds[0]["strict_route"], false);
        assert!(inbounds[0].get("interface_name").is_none());

        let rules = parsed["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| !rule_uses_process_matcher(r)));

        let outbounds = parsed["outbounds"].as_array().unwrap();
        let tags: HashSet<&str> = outbounds
            .iter()
            .filter_map(|o| o.get("tag").and_then(Value::as_str))
            .collect();
        assert!(tags.contains("n-179"), "active node must be kept");
        assert!(
            tags.contains("n-178"),
            "active dialer_proxy hop must be kept"
        );
        assert!(
            tags.contains("n-5"),
            "lowest-latency node should be prioritized"
        );
        assert!(
            tags.contains("n-12"),
            "second lowest-latency node should be prioritized"
        );
        assert!(
            !tags.contains("ssr-1"),
            "unsupported protocol must be excluded"
        );

        let auto_group = outbounds
            .iter()
            .find(|o| o["tag"] == "auto")
            .expect("auto urltest group present");
        assert_eq!(auto_group["interval"], "10m");
    }

    #[test]
    fn ios_config_preserves_scene_targets_and_optional_loopback_mixed_inbound() {
        let nodes: Vec<ProxyNode> = (0..30)
            .map(|i| {
                make_ss_node(
                    &format!("n-{i}"),
                    &format!("Node {i}"),
                    Some(100 + i as i64),
                )
            })
            .collect();
        let group = NodeGroup {
            id: "g-ai".to_string(),
            name: "AI".to_string(),
            group_type: GroupType::UrlTest,
            node_ids: vec!["n-28".to_string(), "n-29".to_string()],
            subscription_id: None,
            sort_order: 0,
            filter_regex: None,
            exclude_regex: None,
            is_user_defined: true,
            test_url: None,
            interval_secs: None,
            tolerance_ms: None,
        };
        let mut routing = RoutingSettings {
            scene_routing_enabled: true,
            ..RoutingSettings::default()
        };
        routing.scene_groups.push(SceneGroup {
            id: "scene-ai".to_string(),
            name: "AI".to_string(),
            enabled: true,
            preset: false,
            target_mode: SceneTargetMode::Auto,
            target_node_id: None,
            target_group_id: Some("g-ai".to_string()),
            builtin_domains: vec!["openai.com".to_string()],
        });
        routing.scene_groups.push(SceneGroup {
            id: "scene-media".to_string(),
            name: "Media".to_string(),
            enabled: true,
            preset: false,
            target_mode: SceneTargetMode::Node,
            target_node_id: Some("n-27".to_string()),
            target_group_id: None,
            builtin_domains: vec!["netflix.com".to_string()],
        });

        let opts = IosExtensionConfigOptions {
            max_outbounds: 8,
            tun_mtu: 1100, // should clamp up to 1280
            cache_file_path: None,
            include_mixed_inbound: true,
        };

        let plan = generate_singbox_ios_extension_config(
            &nodes,
            &[group],
            &AppSettings {
                log_level: LogLevel::Error,
                ..AppSettings::default()
            },
            &DnsSettings::default(),
            &routing,
            Some("n-0"),
            &[],
            &opts,
        )
        .expect("iOS scene config should succeed");

        let parsed: Value = serde_json::from_str(&plan.config_json).unwrap();
        assert_eq!(parsed["log"]["level"], "error");
        let inbounds = parsed["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["mtu"], 1280);
        assert_eq!(inbounds[1]["tag"], "mixed-in");
        assert_eq!(inbounds[1]["listen"], "127.0.0.1");
        assert!(inbounds[1].get("users").is_none());

        let tags: HashSet<&str> = parsed["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.get("tag").and_then(Value::as_str))
            .collect();
        assert!(tags.contains("n-0"));
        assert!(tags.contains("n-27"));
        assert!(tags.contains("n-28"));
    }

    #[test]
    fn ios_config_fails_closed_when_active_node_is_unsupported() {
        let nodes = vec![make_ssr_node("ssr-only", "Only SSR")];
        let err = generate_singbox_ios_extension_config(
            &nodes,
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some("ssr-only"),
            &[],
            &IosExtensionConfigOptions::default(),
        )
        .expect_err("unsupported active node must fail closed");
        assert!(err
            .to_string()
            .contains("not supported natively by sing-box"));
    }

    #[test]
    fn ios_components_health_treats_embedded_libbox_as_ready() {
        let wintun = crate::system::WintunStatus {
            elevated: true,
            wintun_present: true,
            wintun_path: Some("NetworkExtension.NEPacketTunnelProvider".to_string()),
            service_state: crate::system::ServiceState::NotInstalled,
            ready: true,
            message: "iOS NEPacketTunnelProvider (Libbox) ready".to_string(),
            forwarding_interfaces: Vec::new(),
        };
        let health = crate::core::summarize_components_health(Vec::new(), wintun, "ios", "aarch64");
        assert!(health.all_ready);
        assert!(health.missing_components.is_empty());
    }
}
