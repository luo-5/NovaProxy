//! Local prediction using the same rule evaluator, DNS policy and engine planner as startup.
//! Only explicitly requested online checks can contact the destination.
mod online;

use super::{groups, run_blocking, runtime, AppState};
use crate::{
    core::{CoreLifecycleState, CoreManager},
    generator::{
        cn_ip::is_cn_ip,
        dns::{resolve_effective_dns_for_node, resolve_effective_ipv4_only_dns},
        rule_simulator::{simulate_routing_rule, RuleSimulationInput},
    },
    model::{DnsStrategy, ProxyNode, RuleAction, SceneTargetMode},
    storage::Database,
};
use serde_json::{json, Value};
use std::net::IpAddr;

const INVALID: &str = "请输入有效的域名或 IP 地址和非零端口";
const UNAVAILABLE: &str = "无法读取诊断所需的设置";

fn normalize_target(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| INVALID.into());
    }
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty()
        || name.len() > 1024
        || name
            .chars()
            .any(|c| !(c.is_alphanumeric() || matches!(c, '-' | '.')))
    {
        return Err(INVALID.into());
    }
    let Ok(url::Host::Domain(domain)) = url::Host::parse(name) else {
        return Err(INVALID.into());
    };
    if domain.len() > 253
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || uuid::Uuid::parse_str(label).is_ok()
        })
    {
        return Err(INVALID.into());
    }
    Ok(domain)
}

fn resolver_types(entries: &[String]) -> Vec<&'static str> {
    entries
        .iter()
        .map(|s| match s.trim().split_once("://").map(|(k, _)| k) {
            Some("https" | "h3") => "DoH",
            Some("tls") => "DoT",
            Some("quic") => "DoQ",
            Some("tcp") => "TCP",
            Some("udp") | None => "UDP",
            _ => "other",
        })
        .collect()
}

// Only expose protocols. Node names, tags, resolver URLs and rule patterns
// can contain arbitrary imported text, and are never part of this report.
fn chain<'a>(
    mut node: Option<&'a ProxyNode>,
    nodes: &'a [ProxyNode],
) -> (Vec<&'static str>, &'static str) {
    let mut protocols = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while let Some(n) = node {
        if !seen.insert(&n.id) {
            return (protocols, "cycle");
        }
        let Some(hop) = n
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            break;
        };
        node = nodes
            .iter()
            .find(|n| n.id == hop)
            .or_else(|| nodes.iter().rev().find(|n| n.name.trim() == hop));
        let Some(next) = node else {
            return (protocols, "unresolved");
        };
        if protocols.len() >= 32 {
            return (protocols, "depth_limit");
        }
        protocols.push(next.protocol.as_str());
    }
    (protocols, "ok")
}

fn predict(
    db: &Database,
    core: &CoreManager,
    input: &RuleSimulationInput,
    proto: &str,
    cli: bool,
) -> Result<Value, String> {
    let settings = db.get_app_settings_strict().map_err(|_| UNAVAILABLE)?;
    if !cli && !settings.rule_simulator_enabled {
        return Err("Routing rule simulator is disabled".into());
    }
    let mut routing = db.get_routing_settings().map_err(|_| UNAVAILABLE)?;
    routing.mode = settings.routing_mode;
    let dns = db.get_dns_settings().map_err(|_| UNAVAILABLE)?;
    let nodes = db.list_nodes().map_err(|_| UNAVAILABLE)?;
    let policies = db.list_groups().map_err(|_| UNAVAILABLE)?;
    let status = core.status();
    let running = matches!(status.lifecycle, CoreLifecycleState::Running);
    let runtime_id = running
        .then_some(status.runtime_active_node_id.as_deref())
        .flatten();
    let active = runtime::find_target_node(&nodes, &settings, runtime_id);
    let (dns, _, adapted) = resolve_effective_dns_for_node(&dns, active, &[]);
    let (effective, v4) = resolve_effective_ipv4_only_dns(&settings, &dns, active);
    let reason = if !settings.ipv6 {
        Some("ipv6_disabled")
    } else if dns.disable_ipv6 || dns.strategy == DnsStrategy::Ipv4Only {
        Some("dns_ipv4_only")
    } else {
        v4.then_some("node_ipv4_only")
    };
    let result = simulate_routing_rule(input, &routing, &nodes, active.map(|n| n.id.as_str()), v4)
        .map_err(|_| INVALID)?;
    let id = result.matched_rule_id.as_deref();
    let custom = routing.custom_rules.iter().enumerate().find(|(_, r)| {
        result.matched_rule_source.starts_with("custom_rule") && Some(r.id.as_str()) == id
    });
    let tag = custom.and_then(|(_, r)| {
        if let RuleAction::Tag(t) = &r.action {
            Some(t.as_str())
        } else {
            None
        }
    });
    let scene_key = if result.matched_rule_source == "scene_group" {
        id
    } else {
        tag
    };
    let scene = routing.scene_groups.iter().enumerate().find(|(_, g)| {
        routing.scene_routing_enabled && g.enabled && Some(g.id.as_str()) == scene_key
    });
    let group = policies.iter().enumerate().find(|(_, g)| {
        if let Some((_, scene)) = scene {
            scene.target_mode == SceneTargetMode::Auto
                && scene.target_group_id.as_deref() == Some(g.id.as_str())
        } else {
            tag.is_some_and(|t| t == groups::tag(&g.id))
        }
    });
    let explicit = scene.and_then(|(_, s)| {
        (s.target_mode == SceneTargetMode::Node)
            .then_some(s.target_node_id.as_deref())
            .flatten()
    });
    let destination = if matches!(result.final_action.as_str(), "direct" | "block" | "unknown")
        || group.is_some()
        || scene.is_some_and(|(_, g)| g.target_mode != SceneTargetMode::Node)
        || tag.is_some_and(|t| t.eq_ignore_ascii_case("auto"))
    {
        None
    } else if let Some(k) = explicit {
        nodes.iter().find(|n| n.id == k)
    } else {
        active
    };
    let (dialers, chain_state) = chain(destination, &nodes);
    let (primary, upstream) = if running {
        (status.active_core, status.upstream_core)
    } else {
        core.plan_start_request(
            None, None, None, None, &nodes, &policies, &settings, &dns, &routing, None,
        )
        .map(|r| (r.core_type, r.upstream_core_type))
        .unwrap_or_default()
    };
    let ip = input.query.parse::<IpAddr>().ok();
    Ok(json!({
        "target":input.query, "kind":result.detected_kind,"port":input.port,"proto":proto,
        "non_public":ip.map(|ip| !online::public(ip)),"cn_ip":ip.map(is_cn_ip),
        "dns":{"enabled":effective.enabled,"fake_ip":effective.enabled && effective.fake_ip && !(cfg!(target_os="android") && settings.android_root_mode),
            "domestic":resolver_types(&effective.domestic_dns),"remote":resolver_types(&effective.remote_dns),
            "adapted":adapted, "aaaa_suppressed":v4,"reason":reason},
        "route":{"source":result.matched_rule_source,"action":result.final_action,
            "mode":routing.mode, "ads_ruleset":routing.ads_block,"cn_ruleset":routing.cn_direct,
            "rule_index":custom.map(|(i,_)|i+1),"rule_type":custom.map(|(_,r)|r.rule_type.as_str()),
            "scene_index":scene.map(|(i,_)|i+1),"scene_mode":scene.map(|(_,s)|s.target_mode),
            "group_index":group.map(|(i,_)|i+1),
            "group_members":group.map(|(_,g)|groups::resolve_group_member_node_ids(g,&nodes).len()),
            "requires_runtime_ruleset":!result.ruleset_caveats.is_empty(),
            "trace":result.trace.iter().map(|s|json!({"stage":s.stage,"matched":s.matched})).collect::<Vec<_>>()},
        "engines":{"running":running,"plan_available":primary.is_some(),"primary":primary,"upstream":upstream,"protocol":destination.map(|n|n.protocol.as_str()),
            "dialers":dialers,"chain_state":chain_state,"dirty":core.is_config_dirty()},
        "online":null
    }))
}

pub async fn diagnose(
    state: &AppState,
    mut input: RuleSimulationInput,
    proto: &str,
    online: bool,
    cli: bool,
) -> Result<Value, String> {
    if !matches!(proto, "tcp" | "udp")
        || input.port == Some(0)
        || input
            .process_name
            .as_ref()
            .is_some_and(|p| p.len() > 1024 || p.chars().any(char::is_control))
    {
        return Err(INVALID.into());
    }
    let target = normalize_target(&input.query)?;
    let port = input.port.unwrap_or(443);
    input.query = target.clone();
    input.port = Some(port);
    let db = state.db.clone();
    let core = state.core_manager.clone();
    let transport = proto.to_owned();
    let mut report = run_blocking(move || predict(&db, &core, &input, &transport, cli)).await?;
    if online {
        report["online"] = online::check(&target, port, proto).await;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_ip_and_error_contract() {
        assert_eq!(normalize_target("GitHub.com.").unwrap(), "github.com");
        assert_eq!(normalize_target("[::1]").unwrap(), "::1");
        assert!(normalize_target("例子.测试").unwrap().starts_with("xn--"));
        for bad in [
            "",
            "a..b",
            "https://example.org/key",
            "example.org:443",
            "x@y",
        ] {
            assert_eq!(normalize_target(bad).unwrap_err(), INVALID);
        }
    }
    #[test]
    fn preset_matches_without_printing_rule_or_credentials() {
        let tmp = crate::test_support::WorkDir::new();
        let db = Database::open_in_memory().unwrap();
        let core = CoreManager::new(&tmp.0, &tmp.0);
        let preset = crate::service::routing_presets::RoutingPreset::find("dev").unwrap();
        preset.merge(&db, false).unwrap();
        let input = RuleSimulationInput {
            query: "api.github.com".into(),
            port: Some(443),
            process_name: Some("local-only".into()),
        };
        let report = predict(&db, &core, &input, "udp", true).unwrap();
        assert_eq!(report["route"]["source"], "custom_rule");
        assert_eq!(report["route"]["rule_index"], 1);
        assert_eq!(report["proto"], "udp");
        assert!(!report.to_string().contains("local-only"));
        assert!(!db.get_app_settings().unwrap().rule_simulator_enabled);
    }

    #[test]
    fn local_report_has_no_configuration_literals_or_network_by_default() {
        let tmp = crate::test_support::WorkDir::new();
        let db = Database::open_in_memory().unwrap();
        let core = CoreManager::new(&tmp.0, &tmp.0);
        let input = RuleSimulationInput {
            query: "127.0.0.1".into(),
            port: Some(443),
            process_name: None,
        };
        assert!(predict(&db, &core, &input, "tcp", false).is_err());
        let mut settings = db.get_app_settings().unwrap();
        settings.rule_simulator_enabled = true;
        settings.ipv6 = false;
        db.save_app_settings(&settings).unwrap();
        let mut dns = db.get_dns_settings().unwrap();
        dns.remote_dns = vec!["https://dns.example.org/only-for-test".into()];
        db.save_dns_settings(&dns).unwrap();
        db.save_app_settings(&settings).unwrap();
        let report = predict(&db, &core, &input, "tcp", false).unwrap();
        assert_eq!(report["non_public"], true);
        assert_eq!(report["route"]["action"], "direct");
        assert_eq!(report["dns"]["reason"], "ipv6_disabled");
        assert_eq!(report["dns"]["remote"][0], "DoH");
        assert!(!report.to_string().contains("only-for-test"));
        assert!(report["online"].is_null());
    }
}
