//! Run alone with cargo test --release --no-default-features --features cli --lib
//! generator::profile::normal_scale -- --ignored --nocapture. No network, database
//! or subprocesses. Compare equal builds on the same idle machine, not across CI runs.
use super::{
    generate_core_config,
    rule_simulator::{simulate_for_core, RuleSimulationInput},
};
use crate::model::*;
use std::{hint::black_box, time::Instant};

fn measure<T>(mut operation: impl FnMut() -> T) -> (f64, f64) {
    for _ in 0..5 {
        black_box(operation());
    }
    let mut samples = [0; 51];
    for elapsed in &mut samples {
        let start = Instant::now();
        let value = black_box(operation());
        *elapsed = start.elapsed().as_nanos();
        drop(value);
    }
    samples.sort_unstable();
    let micros =
        |percent: usize| samples[(samples.len() * percent).div_ceil(100) - 1] as f64 / 1000.0;
    (micros(50), micros(95))
}

#[test]
#[ignore = "manual release timing, not a latency threshold"]
fn normal_scale() {
    let settings = AppSettings::default();
    let dns = DnsSettings::default();
    let groups: Vec<_> = (0..3)
        .map(|i| NodeGroup {
            id: format!("pool-{i}"),
            name: format!("Pool{i}"),
            group_type: GroupType::UrlTest,
            filter_regex: Some(format!("^zone-{i}-")),
            is_user_defined: true,
            ..Default::default()
        })
        .collect();
    let routing = RoutingSettings {
        custom_rules: (0..40)
            .map(|i| RuleItem {
                id: format!("bench-{i}"),
                enabled: true,
                rule_type: RuleType::Domain,
                pattern: format!("r{i}.example.org"),
                action: RuleAction::Block,
                description: None,
                sort_order: i,
            })
            .collect(),
        ..Default::default()
    };
    let input = RuleSimulationInput {
        query: "r39.example.org".into(),
        port: Some(443),
        process_name: None,
    };
    for size in [10, 200, 2000] {
        let nodes: Vec<_> = (0..size)
            .map(|i| {
                let prefix = ["trojan://test-only@", "socks5://", "http://"][i % 3];
                let mut node = crate::parser::parse_share_link(&format!(
                    "{prefix}n{i}.example.org:443#zone-{}-{i}",
                    i % 3
                ))
                .unwrap();
                node.id = format!("node-{i:05}");
                node
            })
            .collect();
        let active = Some(nodes[size - 1].id.as_str());
        for core in [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray] {
            let generate = || {
                generate_core_config(core, &nodes, &groups, &settings, &dns, &routing, active)
                    .unwrap()
            };
            let simulate = || {
                simulate_for_core(&input, &routing, &nodes, &groups, active, false, Some(core))
                    .unwrap()
            };
            let config = generate();
            assert!(config.contains(&nodes[size - 1].server));
            assert_eq!(simulate().matched_rule_id.as_deref(), Some("bench-39"));
            let (g50, g95) = measure(generate);
            let (s50, s95) = measure(simulate);
            println!(
                "us {size} {core} {} {g50:.3} {g95:.3} {s50:.3} {s95:.3}",
                config.len()
            );
        }
    }
}
