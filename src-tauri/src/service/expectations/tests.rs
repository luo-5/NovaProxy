use super::*;
use crate::{
    model::{AppSettings, NodeGroup, RoutingMode, RoutingSettings, SceneGroup},
    storage::Database,
};

fn example(target: &str, expected_action: Action) -> RoutingExpectation {
    RoutingExpectation {
        id: "example".into(),
        target: target.into(),
        port: None,
        proto: None,
        expected_action,
        expected_target_group: None,
        note: None,
    }
}

fn rule(id: &str, kind: RuleType, pattern: &str, action: RuleAction) -> RuleItem {
    RuleItem {
        id: id.into(),
        enabled: true,
        rule_type: kind,
        pattern: pattern.into(),
        action,
        description: None,
        sort_order: 1,
    }
}

fn sim() -> Simulator {
    Simulator {
        routing: RoutingSettings::default(),
        nodes: vec![],
        groups: vec![],
        active_id: None,
        ipv4_only: false,
        primary: Some(CoreType::SingBox),
    }
}

#[test]
fn invalid_targets_ports_and_control_characters_are_not_saved() {
    let db = Database::open_in_memory().unwrap();
    for target in [
        "",
        "   ",
        "bad..domain",
        " example.org:443",
        "x/y",
        "https://example.org",
        "alice@host",
        "[bad]",
        "999.0.1.2",
        "corp.example\n",
        "-host.example",
    ] {
        let item = example(target, Action::Proxy);
        assert_eq!(
            db.routing_examples(true, Edit::Add(item)),
            Err(ExpectationError::Invalid),
            "{target:?}"
        );
    }
    let mut item = example("例子.中国", Action::Proxy);
    assert!(item
        .clone()
        .normalized()
        .unwrap()
        .target
        .starts_with("xn--"));
    item.port = Some(0);
    assert!(item.clone().normalized().is_err());
    item.port = Some(65535);
    item.note = Some("用".repeat(257));
    assert!(item.clone().normalized().is_err());
    item.note = None;
    item.expected_target_group = Some("line\nname".into());
    assert!(item.normalized().is_err());
    assert_eq!(
        example("[2001:db8::1]", Action::Proxy)
            .normalized()
            .unwrap()
            .target,
        "2001:db8::1"
    );
    assert!(db.routing_examples(true, Edit::List).unwrap().is_empty());
}

#[test]
fn local_examples_are_opt_in_bounded_and_separate_from_route_edits() {
    let db = Database::open_in_memory().unwrap();
    let before = db.get_routing_settings().unwrap();
    let item = example(" Corp.EXAMPLE. ", Action::Proxy);
    for edit in [
        Edit::List,
        Edit::Add(item.clone()),
        Edit::Remove(item.id.clone()),
    ] {
        assert_eq!(
            db.routing_examples(false, edit),
            Err(ExpectationError::Disabled)
        );
    }
    let first = db
        .routing_examples(true, Edit::Add(item.clone()))
        .unwrap()
        .remove(0);
    assert_ne!(first.id, item.id);
    assert_eq!(first.target, "corp.example");
    assert!(!db.get_app_settings().unwrap().rule_simulator_enabled);
    assert_eq!(before, db.get_routing_settings().unwrap());
    db.save_app_settings(&AppSettings {
        rule_simulator_enabled: true,
        ..Default::default()
    })
    .unwrap();
    for _ in 1..MAX_EXPECTATIONS {
        db.routing_examples(false, Edit::Add(item.clone())).unwrap();
    }
    assert_eq!(
        db.routing_examples(true, Edit::Add(item)),
        Err(ExpectationError::Full)
    );
    assert_eq!(
        db.routing_examples(false, Edit::Remove("1".into())),
        Err(ExpectationError::Missing)
    );
    let rest = db.routing_examples(true, Edit::Remove("1".into())).unwrap();
    assert_eq!(
        db.routing_examples(false, Edit::Remove(first.id)),
        Err(ExpectationError::Missing)
    );
    assert_eq!(rest.len(), MAX_EXPECTATIONS - 1);
    assert_eq!(db.routing_examples(true, Edit::List).unwrap(), rest);
}

#[test]
fn action_mismatch_is_distinct_from_uncertain_geo_or_dns() {
    let mut sim = sim();
    let item = example("corp.example", Action::Direct);
    let uncertain = evaluate(&sim, item.clone());
    assert_eq!(uncertain.verdict, Verdict::Indeterminate);
    assert_eq!(uncertain.actual_action, None);
    assert_eq!(uncertain.reason, Reason::ExternalRuleset);
    assert_eq!(uncertain.actual_source, "geosite");
    sim.routing.custom_rules = vec![
        rule(
            "route",
            RuleType::Domain,
            "corp.example",
            RuleAction::Direct,
        ),
        rule("geo", RuleType::GeoSite, "cn", RuleAction::Block),
    ];
    let matched = evaluate(&sim, item.clone());
    assert_eq!(
        (matched.verdict, matched.actual_action),
        (Verdict::Matched, Some(Action::Direct))
    );
    assert!(matched.offline_only);
    sim.routing.custom_rules.reverse();
    assert_eq!(evaluate(&sim, item.clone()).reason, Reason::ExternalRuleset);
    sim.primary = Some(CoreType::Xray);
    assert_eq!(evaluate(&sim, item.clone()).verdict, Verdict::Matched);
    sim.primary = Some(CoreType::SingBox);
    sim.routing.custom_rules[0] = rule("ip", RuleType::IpCidr, "9.0.0.0/8", RuleAction::Block);
    assert_eq!(evaluate(&sim, item.clone()).reason, Reason::NeedsDns);
    sim.routing.custom_rules[0] = rule("port", RuleType::Port, "443", RuleAction::Block);
    assert_eq!(evaluate(&sim, item.clone()).reason, Reason::MissingContext);
    let mut https = item.clone();
    https.port = Some(443);
    let changed = evaluate(&sim, https);
    assert_eq!(changed.verdict, Verdict::Changed);
    assert_eq!(changed.actual_action, Some(Action::Block));
    sim.routing.custom_rules[0].sort_order = 2;
    assert_eq!(evaluate(&sim, item.clone()).verdict, Verdict::Matched);
    sim.routing.mode = RoutingMode::Global;
    assert_eq!(evaluate(&sim, item).reason, Reason::ActionChanged);
    sim.ipv4_only = true;
    let ipv6 = example("2001:db8::2", Action::Block);
    assert_eq!(evaluate(&sim, ipv6.clone()).verdict, Verdict::Matched);
    sim.primary = Some(CoreType::Xray);
    assert_eq!(evaluate(&sim, ipv6).verdict, Verdict::Changed);
}

#[test]
fn group_and_scene_use_structured_membership_not_a_display_label() {
    let mut sim = sim();
    let node = crate::parser::parse_share_link("socks5://127.0.0.1:1080#Office").unwrap();
    let group = NodeGroup {
        id: "office-policy".into(),
        name: "Office".into(),
        is_user_defined: true,
        node_ids: vec![node.id.clone()],
        ..Default::default()
    };
    sim.active_id = Some(node.id.clone());
    sim.nodes.push(node);
    sim.groups.push(group.clone());
    sim.routing.scene_routing_enabled = true;
    sim.routing.scene_groups.push(SceneGroup {
        id: "work".into(),
        name: "Work -> Office".into(),
        enabled: true,
        preset: false,
        target_mode: SceneTargetMode::Auto,
        target_group_id: Some(group.id.clone()),
        target_node_id: None,
        builtin_domains: vec!["corp.example".into()],
    });
    let mut item = example("corp.example", Action::Proxy);
    for group in ["Office", "work", "office-policy"] {
        item.expected_target_group = Some(group.into());
        let got = evaluate(&sim, item.clone());
        assert_eq!(got.verdict, Verdict::Matched);
        assert_eq!(got.actual_group.as_deref(), Some("Office"));
    }
    sim.routing.custom_rules = vec![rule(
        "custom",
        RuleType::Domain,
        "corp.example",
        RuleAction::Tag(groups::tag(&group.id)),
    )];
    assert_eq!(evaluate(&sim, item.clone()).verdict, Verdict::Matched);
    sim.primary = Some(CoreType::Xray);
    assert_eq!(evaluate(&sim, item.clone()).reason, Reason::GroupChanged);
    sim.primary = Some(CoreType::Mihomo);
    let node_id = sim.nodes[0].id.clone();
    sim.groups[0].id = node_id.clone();
    sim.routing.custom_rules[0].action = RuleAction::Tag(node_id.clone());
    item.expected_target_group = Some(node_id);
    assert_eq!(evaluate(&sim, item.clone()).reason, Reason::GroupChanged);
    sim.groups[0].id = group.id.clone();
    sim.routing.custom_rules[0].action = RuleAction::Tag(groups::tag(&group.id));
    sim.groups[0].node_ids.clear();
    item.expected_target_group = Some("Office".into());
    let result = evaluate(&sim, item);
    assert_eq!(result.actual_group, None);
    assert_eq!(result.reason, Reason::GroupChanged);
    assert_eq!(result.actual_source, "custom_rule");
}
