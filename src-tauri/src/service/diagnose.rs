//! Local prediction using the same rule evaluator, DNS policy and engine planner as startup.
//! Only explicitly requested online checks can contact the destination.
mod online;

use super::{groups, run_blocking, runtime, AppState};
use crate::{
    core::{CoreLifecycleState, CoreManager},
    generator::{
        cn_ip::is_cn_ip,
        dns::{resolve_effective_dns_for_node, resolve_effective_ipv4_only_dns},
        rule_simulator::{simulate_for_core, RuleSimulationInput},
    },
    model::{
        CoreType, DnsSettings, DnsStrategy, ProxyNode, RoutingMode, RuleAction, SceneTargetMode,
    },
    storage::Database,
};
use serde_json::{json, Value};
use std::net::IpAddr;

const INVALID: &str = "请输入有效的域名或 IP 地址和非零端口";
const UNAVAILABLE: &str = "无法读取诊断所需的设置";

pub(super) fn normalize_target(raw: &str) -> Result<String, String> {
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
        || (!domain.contains('.') && uuid::Uuid::parse_str(&domain).is_ok())
        || domain.split('.').any(|label| {
            label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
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
    engine: Option<CoreType>,
) -> (Vec<&'static str>, &'static str) {
    let mut protocols = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while let Some(n) = node {
        seen.insert(&n.id);
        let Some(hop) = n
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            break;
        };
        if hop.eq_ignore_ascii_case("direct") && engine == Some(CoreType::Xray) {
            break;
        }
        node = nodes.iter().find(|n| n.id == hop).or_else(|| {
            // Mihomo resolves the first matching name. The other generators
            // collect a name map, so the last eligible duplicate wins.
            let mut matches = nodes.iter().filter(|n| n.name.trim() == hop);
            match engine {
                Some(CoreType::Mihomo) => {
                    matches.find(|n| crate::generator::mihomo::is_runnable(n))
                }
                Some(CoreType::SingBox) => {
                    matches.rfind(|n| crate::generator::singbox::is_runnable(n, None))
                }
                Some(CoreType::Xray) => {
                    matches.rfind(|n| crate::generator::xray::is_xray_supported(n))
                }
                None => matches.next_back(),
            }
        });
        let Some(next) = node else {
            return (protocols, "unresolved");
        };
        if seen.contains(&next.id) {
            return (protocols, "cycle");
        }
        if protocols.len() >= 32 {
            return (protocols, "depth_limit");
        }
        protocols.push(next.protocol.as_str());
    }
    (protocols, "ok")
}

fn dns_flags(
    core: Option<CoreType>,
    mode: RoutingMode,
    dns: &DnsSettings,
    tun: bool,
    android_root: bool,
) -> (bool, bool) {
    // sing-box always emits its internal DNS section. Mihomo forces it on
    // for a TUN inbound. Xray has no Fake-IP server in this generator.
    let enabled = match core {
        Some(CoreType::SingBox) => true,
        Some(CoreType::Mihomo) => dns.enabled || tun,
        _ => dns.enabled,
    };
    let fake_ip = enabled
        && dns.fake_ip
        && mode != RoutingMode::Direct
        && !android_root
        && matches!(core, Some(CoreType::Mihomo | CoreType::SingBox));
    (enabled, fake_ip)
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
    let (status, live_dns) = core.diagnostic_snapshot();
    let running = matches!(status.lifecycle, CoreLifecycleState::Running);
    let runtime_id = running
        .then_some(status.runtime_active_node_id.as_deref())
        .flatten();
    let active = runtime::find_target_node(&nodes, &settings, runtime_id);
    if let Some(mode) = live_dns.as_ref().and_then(|d| d.mode) {
        routing.mode = mode;
    }
    let configured = &dns;
    let (dns, _, mut adapted) = resolve_effective_dns_for_node(configured, active, &[]);
    let (mut effective, predicted_v4) = resolve_effective_ipv4_only_dns(&settings, &dns, active);
    let v4 = if let Some(runtime) = &live_dns {
        if runtime.remote != effective.remote_dns {
            adapted = configured.auto_adapt_node_dns && runtime.remote != configured.remote_dns;
            effective.remote_dns.clone_from(&runtime.remote);
        }
        !runtime.ipv6
    } else {
        predicted_v4
    };
    let reason = if !v4 || !predicted_v4 {
        None
    } else if !settings.ipv6 {
        Some("ipv6_disabled")
    } else if dns.disable_ipv6 || dns.strategy == DnsStrategy::Ipv4Only {
        Some("dns_ipv4_only")
    } else {
        v4.then_some("node_ipv4_only")
    };
    let (primary, upstream) = if running {
        (status.active_core, status.upstream_core)
    } else {
        core.plan_start_request(
            None, None, None, None, &nodes, &policies, &settings, &dns, &routing, None,
        )
        .map(|r| (r.core_type, r.upstream_core_type))
        .unwrap_or_default()
    };
    let xray = primary == Some(CoreType::Xray);
    let result = simulate_for_core(
        input,
        &routing,
        &nodes,
        &policies,
        active.map(|n| n.id.as_str()),
        v4,
        primary,
    )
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
    let scene_group = scene.and_then(|(_, s)| {
        (s.target_mode == SceneTargetMode::Auto)
            .then_some(s.target_group_id.as_deref())
            .flatten()
            .map(str::trim)
            .filter(|id| !id.is_empty())
    });
    let group = policies.iter().enumerate().find(|(_, g)| {
        if xray {
            return false;
        }
        if scene.is_some() {
            g.is_user_defined && scene_group == Some(g.id.as_str())
        } else {
            tag.is_some_and(|t| t == g.id || (g.is_user_defined && t == groups::tag(&g.id)))
        }
    });
    let group_members = group.map(|(_, g)| {
        groups::runnable_member_count(g, &nodes, primary, active.map(|n| n.id.as_str()))
    });
    let has_non_empty_group = group_members.is_some_and(|count| count > 0);
    let explicit = scene.and_then(|(_, s)| {
        (s.target_mode == SceneTargetMode::Node)
            .then_some(s.target_node_id.as_deref())
            .flatten()
    });
    // Keep the reason a closed code. The simulator's human-readable trace
    // may include node names, rule patterns and other imported text.
    let route_reason = if result.final_action == "unknown" {
        None
    } else if xray && (scene_group.is_some() || tag.is_some_and(groups::is_tag)) {
        Some("xray_uses_active")
    } else if scene_group.is_some() && group.is_none() {
        Some("missing_scene_group")
    } else if scene_group.is_some() && group_members == Some(0) {
        Some("empty_scene_group")
    } else if group_members == Some(0) {
        Some(if group.is_some_and(|(_, g)| g.is_user_defined) {
            "empty_policy"
        } else {
            "empty_import"
        })
    } else if !xray
        && scene.is_some_and(|(_, s)| s.target_mode == SceneTargetMode::Node)
        && !nodes.iter().any(|n| Some(n.id.as_str()) == explicit)
    {
        Some("scene_node_auto")
    } else if scene.is_none()
        && group.is_none()
        && !xray
        && tag.is_some_and(|t| {
            !matches!(
                t.to_ascii_lowercase().as_str(),
                "direct" | "reject" | "block" | "auto" | "proxy"
            ) && !nodes.iter().any(|n| n.id == t)
        })
    {
        Some("inactive_target")
    } else {
        None
    };
    let destination = if route_reason == Some("scene_node_auto")
        || matches!(result.final_action.as_str(), "direct" | "block" | "unknown")
        || has_non_empty_group
        || scene.is_some_and(|(_, g)| {
            g.target_mode != SceneTargetMode::Node
                && !(xray && g.target_mode == SceneTargetMode::Auto)
        })
        || (!xray && tag.is_some_and(|t| t.eq_ignore_ascii_case("auto")))
    {
        None
    } else if xray {
        // The simulator uses the same supported outbound set as Xray.
        // Resolve the exact selected ID, including disabled or unavailable scene targets.
        let valid_tags = crate::generator::xray::outbound_tags(&nodes);
        let proxy = active.map_or("proxy", |n| n.id.as_str());
        let resolved = if let Some((_, rule)) = custom {
            crate::generator::routing::xray::resolve_target(
                &rule.action,
                &routing,
                proxy,
                Some(&valid_tags),
            )
        } else if let Some((_, g)) = scene {
            crate::generator::routing::xray::resolve_xray_scene_target(g, proxy, Some(&valid_tags))
        } else {
            proxy
        };
        nodes.iter().find(|n| n.id == resolved)
    } else if let Some(k) = explicit {
        nodes.iter().find(|n| n.id == k)
    } else {
        tag.and_then(|t| nodes.iter().find(|n| n.id == t))
            .or(active)
    };
    // In two-tier cooperative relay, `upstream` (e.g. Xray) only drives the active relay node;
    // explicit non-active destination nodes execute directly on `primary` (sing-box / mihomo).
    let dest_engine = if upstream.is_some()
        && destination.is_some()
        && destination.map(|d| d.id.as_str()) == active.map(|a| a.id.as_str())
    {
        upstream
    } else {
        primary
    };
    let (dialers, chain_state) = chain(destination, &nodes, dest_engine);
    let (enabled, fake_ip) = dns_flags(
        primary,
        routing.mode,
        &effective,
        // Android's VPN/root service owns the tunnel outside the engine.
        !cfg!(target_os = "android") && live_dns.as_ref().map_or(settings.tun_mode, |d| d.tun),
        cfg!(target_os = "android") && settings.android_root_mode,
    );
    let ip = input.query.parse::<IpAddr>().ok();
    Ok(json!({
        "target":input.query, "kind":result.detected_kind,"port":input.port,"proto":proto,
        "non_public":ip.map(|ip| !online::public(ip)),"cn_ip":ip.map(is_cn_ip),
        "dns":{"enabled":enabled,"fake_ip":fake_ip,
            "remote_source":if live_dns.is_some() {"runtime"} else {"prediction"},
            "domestic":resolver_types(&effective.domestic_dns),"remote":resolver_types(&effective.remote_dns),
            "adapted":adapted, "aaaa_suppressed":v4,"reason":reason},
        "route":{"source":result.matched_rule_source,"action":result.final_action,
            "mode":routing.mode, "ads_ruleset":routing.ads_block,"cn_ruleset":routing.cn_direct,
            "rule_index":custom.map(|(i,_)|i+1),"rule_type":custom.map(|(_,r)|r.rule_type.as_str()),
            "scene_index":scene.map(|(i,_)|i+1),"scene_mode":scene.map(|(_,s)|s.target_mode),
            "group_index":group.map(|(i,_)|i+1),
            "group_members":group_members, "reason":route_reason,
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
    fn dns_mode_tracks_generated_engine_configuration() {
        let dns = DnsSettings {
            enabled: false,
            fake_ip: true,
            ..Default::default()
        };
        for (core, mode, tun, root, expected) in [
            (
                CoreType::Mihomo,
                RoutingMode::Rule,
                true,
                false,
                (true, true),
            ),
            (
                CoreType::Mihomo,
                RoutingMode::Rule,
                false,
                false,
                (false, false),
            ),
            (
                CoreType::Mihomo,
                RoutingMode::Direct,
                true,
                false,
                (true, false),
            ),
            (
                CoreType::SingBox,
                RoutingMode::Direct,
                false,
                false,
                (true, false),
            ),
            (
                CoreType::SingBox,
                RoutingMode::Rule,
                false,
                true,
                (true, false),
            ),
            (
                CoreType::SingBox,
                RoutingMode::Rule,
                false,
                false,
                (true, true),
            ),
            (
                CoreType::Xray,
                RoutingMode::Rule,
                false,
                false,
                (false, false),
            ),
        ] {
            assert_eq!(dns_flags(Some(core), mode, &dns, tun, root), expected);
        }
        let dns = DnsSettings {
            enabled: true,
            ..dns
        };
        assert_eq!(
            dns_flags(
                Some(CoreType::Xray),
                RoutingMode::Global,
                &dns,
                false,
                false
            ),
            (true, false)
        );
    }

    #[test]
    fn standalone_xray_uses_static_domains_and_dns_only_ipv4_preference() {
        let mut routing = crate::model::RoutingSettings {
            cn_direct: true,
            ads_block: true,
            private_direct: true,
            default_outbound: "proxy".into(),
            ..Default::default()
        };
        for (query, mode, expected) in [
            ("2001:db8::1", RoutingMode::Global, "proxy"),
            ("223.5.5.5", RoutingMode::Rule, "proxy"),
            ("10.1.2.3", RoutingMode::Rule, "direct"),
            ("www.qq.com", RoutingMode::Rule, "direct"),
            ("ads.doubleclick.net", RoutingMode::Rule, "block"),
            ("notqq.com", RoutingMode::Rule, "proxy"),
        ] {
            routing.mode = mode;
            let input = RuleSimulationInput {
                query: query.into(),
                process_name: None,
                port: Some(443),
            };
            let result =
                simulate_for_core(&input, &routing, &[], &[], None, true, Some(CoreType::Xray))
                    .unwrap();
            assert_eq!(result.final_action, expected, "{query}");
            assert!(result.ruleset_caveats.is_empty());
        }
        let mut a = crate::parser::parse_share_link("socks5://a.example.org:1080#first").unwrap();
        a.dialer_proxy = Some("direct".into());
        assert_eq!(chain(Some(&a), &[], Some(CoreType::Xray)).1, "ok");
        a.dialer_proxy = Some(" DIRECT ".into());
        assert_eq!(chain(Some(&a), &[], Some(CoreType::Xray)).1, "ok");
    }

    #[test]
    fn chain_matches_engine_order_and_stops_before_repeating_the_cycle() {
        let mut a = crate::parser::parse_share_link("socks5://a.example.org:1080#first").unwrap();
        let b = crate::parser::parse_share_link("http://b.example.org:8080#same").unwrap();
        let c = crate::parser::parse_share_link("socks5://c.example.org:1080#same").unwrap();
        a.dialer_proxy = Some("same".into());
        let mut nodes = [a.clone(), b, c];
        assert_eq!(
            chain(Some(&a), &nodes, Some(CoreType::Mihomo)),
            (vec!["http"], "ok")
        );
        assert_eq!(
            chain(Some(&a), &nodes, Some(CoreType::SingBox)),
            (vec!["socks5"], "ok")
        );
        nodes[2].dialer_proxy = Some(a.id.clone());
        assert_eq!(
            chain(Some(&a), &nodes, Some(CoreType::SingBox)),
            (vec!["socks5"], "cycle")
        );
        a.dialer_proxy = Some("missing".into());
        assert_eq!(
            chain(Some(&a), &nodes, Some(CoreType::SingBox)),
            (vec![], "unresolved")
        );
    }

    #[test]
    fn imported_policy_counts_only_emitted_members_and_empty_means_direct() {
        let tmp = crate::test_support::WorkDir::new();
        let db = Database::open_in_memory().unwrap();
        let core = CoreManager::new(&tmp.0, &tmp.0);
        let a =
            crate::parser::parse_share_link("socks5://a.example.org:1080#private-name").unwrap();
        let b = crate::parser::parse_share_link(
            "vless://11111111-2222-4333-8444-555555555555@b.example.org:443?type=xhttp#other",
        )
        .unwrap();
        db.upsert_node(&a).unwrap();
        db.upsert_node(&b).unwrap();
        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some(a.id.clone());
        settings.preferred_core = Some(CoreType::SingBox);
        db.save_app_settings(&settings).unwrap();
        let mut group = crate::model::NodeGroup {
            id: "private-group".into(),
            name: "private-label".into(),
            node_ids: vec![a.id.clone(), a.id.clone(), b.id.clone(), "missing".into()],
            ..Default::default()
        };
        db.upsert_group(&group).unwrap();
        db.upsert_routing_rule(&crate::model::RuleItem {
            id: "private-rule".into(),
            enabled: true,
            rule_type: crate::model::RuleType::Domain,
            pattern: "example.test".into(),
            action: RuleAction::Tag(group.id.clone()),
            description: None,
            sort_order: 0,
        })
        .unwrap();
        let query = RuleSimulationInput {
            query: "example.test".into(),
            port: Some(443),
            process_name: None,
        };
        let report = predict(&db, &core, &query, "tcp", true).unwrap();
        assert_eq!(report["route"]["group_index"], 1);
        assert_eq!(report["route"]["group_members"], 1);
        assert!(report["route"]["reason"].is_null());
        group.node_ids = vec![b.id];
        db.upsert_group(&group).unwrap();
        let report = predict(&db, &core, &query, "tcp", true).unwrap();
        assert_eq!(report["route"]["group_members"], 0);
        assert_eq!(report["route"]["action"], "direct");
        assert_eq!(report["route"]["reason"], "empty_import");
        assert!(report["engines"]["protocol"].is_null());
        assert!(!report.to_string().contains("private-"));
    }

    #[test]
    fn explicit_node_tag_reports_its_own_protocol_and_dialers() {
        let tmp = crate::test_support::WorkDir::new();
        let db = Database::open_in_memory().unwrap();
        let core = CoreManager::new(&tmp.0, &tmp.0);
        let a = crate::parser::parse_share_link("socks5://a.example.org:1080#first").unwrap();
        let mut b = crate::parser::parse_share_link("http://b.example.org:8080#second").unwrap();
        b.dialer_proxy = Some(a.id.clone());
        db.upsert_node(&a).unwrap();
        db.upsert_node(&b).unwrap();
        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some(a.id.clone());
        db.save_app_settings(&settings).unwrap();
        let mut routing = db.get_routing_settings().unwrap();
        routing.custom_rules.push(crate::model::RuleItem {
            id: "test".into(),
            enabled: true,
            rule_type: crate::model::RuleType::DomainSuffix,
            pattern: "example.net".into(),
            action: RuleAction::Tag(b.id.clone()),
            description: None,
            sort_order: 0,
        });
        db.upsert_routing_rule(&routing.custom_rules[0]).unwrap();
        let query = RuleSimulationInput {
            query: "service.example.net".into(),
            port: Some(443),
            process_name: None,
        };
        let simulation = crate::generator::rule_simulator::simulate_routing_rule(
            &query,
            &routing,
            &[a.clone(), b.clone()],
            Some(&a.id),
            false,
        )
        .unwrap();
        assert_eq!(simulation.resolved_target_label, "second");
        let report = predict(&db, &core, &query, "tcp", true).unwrap();
        assert_eq!(report["engines"]["protocol"], "http");
        assert_eq!(report["engines"]["dialers"], json!(["socks5"]));
        let text = report.to_string();
        assert!(!text.contains(&b.id) && !text.contains(&a.id));
    }

    #[test]
    fn domain_ip_and_error_contract() {
        assert_eq!(normalize_target("GitHub.com.").unwrap(), "github.com");
        assert_eq!(normalize_target("[::1]").unwrap(), "::1");
        assert!(normalize_target("例子.测试").unwrap().starts_with("xn--"));
        assert_eq!(
            normalize_target("550e8400-e29b-41d4-a716-446655440000.cfargotunnel.com").unwrap(),
            "550e8400-e29b-41d4-a716-446655440000.cfargotunnel.com"
        );
        assert_eq!(
            normalize_target("0123456789abcdef0123456789abcdef.cdn.example.com").unwrap(),
            "0123456789abcdef0123456789abcdef.cdn.example.com"
        );
        for bad in [
            "",
            "a..b",
            "https://example.org/key",
            "example.org:443",
            "x@y",
            "550e8400-e29b-41d4-a716-446655440000",
        ] {
            assert_eq!(normalize_target(bad).unwrap_err(), INVALID, "{bad}");
        }
    }

    #[test]
    fn policy_group_rule_resolves_name_and_empty_group_falls_back_to_active_node() {
        let tmp = crate::test_support::WorkDir::new();
        let db = Database::open_in_memory().unwrap();
        let core = CoreManager::new(&tmp.0, &tmp.0);
        let a = crate::parser::parse_share_link("socks5://a.example.org:1080#HK-01").unwrap();
        db.upsert_node(&a).unwrap();
        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some(a.id.clone());
        db.save_app_settings(&settings).unwrap();

        let live_group = crate::model::NodeGroup {
            id: "g-hk".into(),
            name: "香港自动组".into(),
            group_type: crate::model::GroupType::UrlTest,
            filter_regex: Some("HK".into()),
            is_user_defined: true,
            ..Default::default()
        };
        let empty_group = crate::model::NodeGroup {
            id: "g-empty".into(),
            name: "空策略组".into(),
            group_type: crate::model::GroupType::UrlTest,
            filter_regex: Some("NOMATCH".into()),
            is_user_defined: true,
            sort_order: 1,
            ..Default::default()
        };
        db.save_user_group(&live_group, true).unwrap();
        db.save_user_group(&empty_group, true).unwrap();

        let r_live = crate::model::RuleItem {
            id: "r-live".into(),
            enabled: true,
            rule_type: crate::model::RuleType::DomainSuffix,
            pattern: "live.example.net".into(),
            action: RuleAction::Tag(groups::tag(&live_group.id)),
            description: None,
            sort_order: 0,
        };
        let r_empty = crate::model::RuleItem {
            id: "r-empty".into(),
            enabled: true,
            rule_type: crate::model::RuleType::DomainSuffix,
            pattern: "empty.example.net".into(),
            action: RuleAction::Tag(groups::tag(&empty_group.id)),
            description: None,
            sort_order: 1,
        };
        db.upsert_routing_rule(&r_live).unwrap();
        db.upsert_routing_rule(&r_empty).unwrap();

        let routing = db.get_routing_settings().unwrap();
        let groups_list = db.list_groups().unwrap();
        let nodes_list = db.list_nodes().unwrap();

        let sim_live = simulate_for_core(
            &RuleSimulationInput {
                query: "api.live.example.net".into(),
                port: Some(443),
                process_name: None,
            },
            &routing,
            &nodes_list,
            &groups_list,
            Some(&a.id),
            false,
            Some(CoreType::SingBox),
        )
        .unwrap();
        assert_eq!(sim_live.final_action, "proxy");
        assert_eq!(sim_live.resolved_target_label, "香港自动组");
        assert!(!sim_live.trace.iter().any(|s| s.detail.contains("inactive")));

        let rep_live = predict(
            &db,
            &core,
            &RuleSimulationInput {
                query: "api.live.example.net".into(),
                port: Some(443),
                process_name: None,
            },
            "tcp",
            true,
        )
        .unwrap();
        assert_eq!(rep_live["route"]["group_members"], 1);
        assert!(rep_live["engines"]["protocol"].is_null());

        let rep_empty = predict(
            &db,
            &core,
            &RuleSimulationInput {
                query: "api.empty.example.net".into(),
                port: Some(443),
                process_name: None,
            },
            "tcp",
            true,
        )
        .unwrap();
        assert_eq!(rep_empty["route"]["group_members"], 0);
        assert_eq!(rep_empty["route"]["reason"], "empty_policy");
        assert!(!rep_empty.to_string().contains(&empty_group.name));
        assert_eq!(rep_empty["engines"]["protocol"], "socks5");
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

    #[test]
    fn scene_policy_group_populates_group_index_and_members() {
        let tmp = crate::test_support::WorkDir::new();
        let db = Database::open_in_memory().unwrap();
        let core = CoreManager::new(&tmp.0, &tmp.0);
        let a = crate::parser::parse_share_link("socks5://a.example.org:1080#HK-01").unwrap();
        db.upsert_node(&a).unwrap();
        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some(a.id.clone());
        settings.preferred_core = Some(CoreType::SingBox);
        db.save_app_settings(&settings).unwrap();

        let group = crate::model::NodeGroup {
            id: "g-hk".into(),
            name: "香港自动组".into(),
            group_type: crate::model::GroupType::UrlTest,
            filter_regex: Some("HK".into()),
            is_user_defined: true,
            ..Default::default()
        };
        db.save_user_group(&group, true).unwrap();

        let mut routing = db.get_routing_settings().unwrap();
        routing.scene_routing_enabled = true;
        routing.scene_groups = crate::model::default_scene_groups();
        routing.scene_groups[0].target_mode = SceneTargetMode::Auto;
        routing.scene_groups[0].target_group_id = Some("g-hk".into());
        db.save_routing_settings(&routing).unwrap();

        let report = predict(
            &db,
            &core,
            &RuleSimulationInput {
                query: "api.openai.com".into(),
                port: Some(443),
                process_name: None,
            },
            "tcp",
            true,
        )
        .unwrap();
        assert_eq!(report["route"]["source"], "scene_group");
        assert_eq!(report["route"]["scene_index"], 1);
        assert_eq!(report["route"]["group_index"], 1);
        assert_eq!(report["route"]["group_members"], 1);
    }
}
