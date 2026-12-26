//! Repeat with --nocapture. Limits include slack for unoptimized shared CI runners.
use base64::{engine::general_purpose::STANDARD, Engine};
use novaproxy_lib::{
    core::CoreManager,
    generator::{
        cn_ip::is_cn_ip,
        generate_core_config,
        rule_simulator::{simulate_routing_rule, RuleSimulationInput},
    },
    model::*,
    monitor::{LogRingBuffer, LogStream},
    parser::parse_subscription_content,
    service::{backup::*, groups::resolve_group_member_node_ids},
    storage::Database,
};
use std::{
    fmt::Write,
    time::{Duration, Instant},
};

fn timed<T>(stage: &str, limit: u64, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let value = f();
    let elapsed = start.elapsed();
    println!("scale {stage} {:.2} ms", elapsed.as_secs_f64() * 1000.);
    assert!(
        elapsed < Duration::from_secs(limit),
        "{stage} took {elapsed:?}"
    );
    value
}

#[test]
fn mixed_subscription_scale() {
    let mut yaml = "proxies:\n".to_owned();
    let mut links = String::new();
    for i in 0..2000 {
        let name = format!("zone-{}-{i}", i % 10);
        let host = format!("n{i}.example.org");
        if i % 2 == 0 {
            writeln!(yaml,"  - {{name: {name}, type: trojan, server: {host}, port: 443, password: test-only}}").unwrap();
            writeln!(links, "trojan://test-only@{host}:443#{name}").unwrap();
        } else {
            writeln!(
                yaml,
                "  - {{name: {name}, type: socks5, server: {host}, port: 1080}}"
            )
            .unwrap();
            writeln!(links, "socks5://{host}:1080#{name}").unwrap();
        }
    }
    yaml.push_str("proxy-groups:\n");
    for i in 0..10 {
        writeln!(yaml,"  - {{name: Pool{i}, type: url-test, proxies: [zone-{i}-{i}], url: https://example.org/test, interval: 300}}").unwrap();
    }
    let links = STANDARD.encode(links);
    let report = timed("clash", 15, || parse_subscription_content(&yaml).unwrap());
    let another = timed("base64", 15, || parse_subscription_content(&links).unwrap());
    assert_eq!(
        (report.nodes.len(), report.groups.len(), another.nodes.len()),
        (2000, 10, 2000)
    );
    let db = Database::open_in_memory().unwrap();
    let sub: Subscription = serde_json::from_value(
        serde_json::json!({"id":"large","name":"Large","url":"https://example.org/feed"}),
    )
    .unwrap();
    db.upsert_subscription(&sub).unwrap();
    let incoming = report.nodes.clone();
    let mut first = timed("insert", 20, || {
        db.sync_subscription_nodes(&sub.id, incoming).unwrap()
    });
    assert_eq!(first.len(), 2000);
    first[0].name = "zone-0-custom".into();
    first[0].latency = Some(42);
    first[0].sort_order = 5000;
    db.upsert_node(&first[0]).unwrap();
    let mut refresh = report.nodes;
    refresh[1].port = 8888;
    timed("refresh", 20, || {
        db.sync_subscription_nodes(&sub.id, refresh).unwrap()
    });
    let nodes = timed("decrypt", 10, || db.list_nodes().unwrap());
    assert_eq!(nodes.len(), 2000);
    assert!(nodes.iter().any(|n| n.port == 8888));
    assert_eq!(nodes.last(), Some(&first[0]));
    let groups: Vec<_> = (0..10)
        .map(|i| NodeGroup {
            id: format!("user-{i}"),
            name: format!("Pool{i}"),
            group_type: GroupType::UrlTest,
            filter_regex: Some(format!("^zone-{i}-")),
            subscription_id: Some(sub.id.clone()),
            is_user_defined: true,
            ..Default::default()
        })
        .collect();
    for g in &groups {
        db.upsert_group(g).unwrap();
    }
    timed("match", 5, || {
        for g in &groups {
            assert_eq!(resolve_group_member_node_ids(g, &nodes).len(), 200)
        }
    });
    for core in [CoreType::SingBox, CoreType::Mihomo] {
        let cfg = timed(core.binary_name(), 20, || {
            generate_core_config(
                core,
                &nodes,
                &groups,
                &AppSettings::default(),
                &DnsSettings::default(),
                &RoutingSettings::default(),
                Some(&nodes[0].id),
            )
            .unwrap()
        });
        assert!(cfg.contains("n1999.example.org"));
        assert!(cfg.contains("grp-"));
    }
    let single = timed("single", 2, || db.get_node(&nodes[0].id).unwrap().unwrap());
    assert_eq!(single, nodes[0]);
    let routing = RoutingSettings {
        custom_rules: vec![RuleItem {
            id: "bench".into(),
            enabled: true,
            rule_type: RuleType::DomainRegex,
            pattern: r"^docs[.]example[.]org$".into(),
            action: RuleAction::Block,
            description: None,
            sort_order: 0,
        }],
        ..Default::default()
    };
    let input = RuleSimulationInput {
        query: "docs.example.org".into(),
        process_name: None,
        port: Some(443),
    };
    timed("simulate-1000", 15, || {
        for _ in 0..1000 {
            let result =
                simulate_routing_rule(&input, &routing, &nodes, Some(&nodes[0].id), false).unwrap();
            assert_eq!(result.normalized_host, input.query);
            assert_eq!(result.matched_rule_id.as_deref(), Some("bench"));
        }
    });
    timed("cn-ip-100000", 5, || {
        let mut hits = 0;
        for i in 0..100000u32 {
            let ip = std::net::Ipv4Addr::from(i.wrapping_mul(2654435761));
            hits += usize::from(is_cn_ip(ip.into()));
        }
        assert!((1..100000).contains(&hits));
    });
    let ring = LogRingBuffer::new(2000);
    timed("logs-10000", 15, || {
        for i in 0..10000 {
            let msg = if i % 10 == 0 {
                "password=synthetic-only"
            } else {
                "connection closed normally"
            };
            let row = ring.push(None, LogStream::System, msg);
            assert!(!row.message.contains("synthetic-only"));
        }
    });
    assert_eq!(ring.len(), 2000);
    let pass = "synthetic-test-only";
    let bytes = timed("export", 45, || export_backup(&db, pass).unwrap());
    assert_eq!(
        timed("inspect", 45, || inspect_backup(&bytes, pass).unwrap()).nodes,
        2000
    );
    let fresh = Database::open_in_memory().unwrap();
    let work = std::env::temp_dir().join(format!("nvp-scale-{}", uuid::Uuid::new_v4()));
    let cm = CoreManager::new(&work, &work);
    timed("replace", 60, || {
        restore_backup(&fresh, &cm, &bytes, pass, BackupRestoreMode::Replace).unwrap()
    });
    assert_eq!(fresh.list_nodes().unwrap().len(), 2000);
    assert_eq!(fresh.list_groups().unwrap().len(), 10);
    if work.exists() {
        std::fs::remove_dir_all(work).unwrap();
    }
}
