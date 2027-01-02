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

#[test]
fn xray_only_resolves_supported_named_rule_and_scene_targets() {
    let mut nodes = sample_nodes();
    // An earlier display name must not shadow the actual Xray outbound ID.
    let mut decoy = nodes[0].clone();
    decoy.id = "decoy".into();
    decoy.name = "other".into();
    nodes.push(decoy);
    let mut other = nodes[0].clone();
    other.id = "other".into();
    other.name = "Other".into();
    nodes.push(other);
    let mut routing = RoutingSettings {
        scene_groups: default_scene_groups(),
        custom_rules: vec![RuleItem {
            id: "test".into(),
            enabled: true,
            rule_type: RuleType::Domain,
            pattern: "test.example".into(),
            action: RuleAction::Tag("other".into()),
            description: None,
            sort_order: 0,
        }],
        ..Default::default()
    };
    let evaluate = |routing: &RoutingSettings| {
        simulate_for_core(
            &RuleSimulationInput {
                query: "test.example".into(),
                process_name: None,
                port: None,
            },
            routing,
            &nodes,
            &[],
            Some("node-us"),
            false,
            Some(crate::model::CoreType::Xray),
        )
        .unwrap()
        .resolved_target_label
    };
    assert_eq!(evaluate(&routing), "Other");
    routing.custom_rules[0].action = RuleAction::Tag("missing".into());
    assert_eq!(evaluate(&routing), "US-West");
    routing.custom_rules.clear();
    routing.scene_routing_enabled = true;
    let scene = &mut routing.scene_groups[0];
    scene.enabled = true;
    scene.builtin_domains = vec!["test.example".into()];
    scene.target_mode = SceneTargetMode::Node;
    scene.target_node_id = Some("other".into());
    assert!(evaluate(&routing).ends_with(" -> Other"));
    routing.scene_groups[0].target_node_id = Some("missing".into());
    assert!(evaluate(&routing).ends_with(" -> US-West"));
}

#[test]
fn global_mode_simulator_respects_private_direct_toggle() {
    let nodes = sample_nodes();
    let lan_query = RuleSimulationInput {
        query: "192.168.42.36:7680".to_string(),
        process_name: None,
        port: None,
    };
    let pub_query = RuleSimulationInput {
        query: "www.gstatic.com".to_string(),
        process_name: None,
        port: Some(443),
    };

    let global_private_on = RoutingSettings {
        mode: RoutingMode::Global,
        private_direct: true,
        ..Default::default()
    };
    let lan_on = simulate_routing_rule(
        &lan_query,
        &global_private_on,
        &nodes,
        Some("node-us"),
        false,
    )
    .unwrap();
    assert_eq!(lan_on.final_action, "direct");
    assert_eq!(lan_on.matched_rule_source, "private_direct");

    let pub_on = simulate_routing_rule(
        &pub_query,
        &global_private_on,
        &nodes,
        Some("node-us"),
        false,
    )
    .unwrap();
    assert_eq!(pub_on.final_action, "proxy");
    assert_eq!(pub_on.matched_rule_source, "mode");

    let global_private_off = RoutingSettings {
        mode: RoutingMode::Global,
        private_direct: false,
        ..Default::default()
    };
    let lan_off = simulate_routing_rule(
        &lan_query,
        &global_private_off,
        &nodes,
        Some("node-us"),
        false,
    )
    .unwrap();
    assert_eq!(lan_off.final_action, "proxy");
    assert_eq!(lan_off.matched_rule_source, "mode");
}
