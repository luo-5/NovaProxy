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
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string("/proc/self/status") {
        if let Some(line) = stat.lines().find(|line| line.starts_with("VmHWM:")) {
            println!("peak {stage} {line}");
        }
    }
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

/// Stress the whole import -> refresh -> simulation -> generation path using an
/// on-disk encrypted profile. Run this test alone for process high-water marks.
#[test]
fn large_profile() {
    use novaproxy_lib::storage::secrets::SecretBox;
    let mut links = String::new();
    for i in 0..5000 {
        let scheme = [
            "trojan://test-only@",
            "socks5://",
            "http://",
            "trojan://test-only@",
        ][i % 4];
        writeln!(links, "{scheme}n{i}.example.org:443#zone-{}-{i}", i % 10).unwrap();
    }
    let encoded = STANDARD.encode(links);
    let mut report = timed("base64-5000", 30, || {
        parse_subscription_content(&encoded).unwrap()
    });
    assert_eq!(report.nodes.len(), 5000);
    let dir = std::env::temp_dir().join(format!("scale-{}", uuid::Uuid::new_v4()));
    let path = dir.join("db.sqlite");
    let key = std::sync::Arc::new(SecretBox::generate().unwrap());
    let open = || Database::open_with_secrets(&path, key.clone()).unwrap();
    let db = timed("new-db", 10, open);
    let sub: Subscription = serde_json::from_value(
        serde_json::json!({"id":"load","name":"load","url":"https://example.org/feed"}),
    )
    .unwrap();
    db.upsert_subscription(&sub).unwrap();
    let initial = report.nodes.clone();
    let first = timed("insert-5000", 60, || {
        db.sync_subscription_nodes(&sub.id, initial).unwrap()
    });
    for n in report.nodes.iter_mut().step_by(10) {
        n.port = 8443;
    }
    let refreshed = timed("refresh-5000", 60, || {
        db.sync_subscription_nodes(&sub.id, report.nodes).unwrap()
    });
    assert!(first
        .iter()
        .map(|n| &n.id)
        .eq(refreshed.iter().map(|n| &n.id)));
    drop(first);
    drop(db);
    let db = timed("reopen-5000", 30, open);
    let nodes = timed("decrypt-5000", 30, || db.list_nodes().unwrap());
    assert_eq!(nodes, refreshed);
    drop(refreshed);
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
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
    let mut routing = RoutingSettings {
        scene_routing_enabled: true,
        scene_groups: default_scene_groups(),
        custom_rules: (0..2000)
            .map(|i| {
                let regex = i % 20 == 0;
                RuleItem {
                    id: format!("bench-{i}"),
                    enabled: true,
                    rule_type: if regex {
                        RuleType::DomainRegex
                    } else {
                        RuleType::Domain
                    },
                    pattern: if regex {
                        format!("^r{i}[.]example[.]org$")
                    } else {
                        format!("r{i}.example.org")
                    },
                    action: RuleAction::Block,
                    description: None,
                    sort_order: i,
                }
            })
            .collect(),
        ..Default::default()
    };
    routing.scene_groups[0].target_group_id = Some(groups[0].id.clone());
    let active = Some(nodes[0].id.as_str());
    for core in [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray] {
        let cfg = timed(&format!("{}-5000", core.binary_name()), 60, || {
            generate_core_config(
                core,
                &nodes,
                &groups,
                &AppSettings::default(),
                &DnsSettings::default(),
                &routing,
                active,
            )
            .unwrap()
        });
        assert!(cfg.contains("n4999.example.org") && cfg.contains("r1999.example.org"));
        if core != CoreType::Xray {
            assert!(cfg.contains("grp-") && cfg.contains("scene-ai"));
        }
    }
    let input = RuleSimulationInput {
        query: "r1999.example.org".into(),
        port: Some(443),
        process_name: None,
    };
    timed("simulate-2000x25", 60, || {
        for _ in 0..25 {
            let outcome = simulate_routing_rule(&input, &routing, &nodes, active, false).unwrap();
            assert_eq!(outcome.matched_rule_id.as_deref(), Some("bench-1999"));
        }
    });
    let mut nodes = nodes;
    for n in &mut nodes[..4999] {
        n.name = "AUTO".into();
    }
    let names = timed("collision-4999", 60, || {
        novaproxy_lib::generator::mihomo::resolve_mihomo_proxy_names(&nodes)
    });
    assert_eq!(names[&nodes[4998].id], "AUTO (5000)");
    drop(names);
    let hop = nodes[4999].name.clone();
    for (i, n) in nodes[..4999].iter_mut().enumerate() {
        n.name = format!("zone-{}-{i}", i % 10);
        n.dialer_proxy = Some(hop.clone());
    }
    let cfg = timed("mihomo-named-dialer-4999", 60, || {
        generate_core_config(
            CoreType::Mihomo,
            &nodes,
            &groups,
            &AppSettings::default(),
            &DnsSettings::default(),
            &routing,
            Some(&nodes[0].id),
        )
        .unwrap()
    });
    assert_eq!(
        cfg.matches(&format!("dialer-proxy: \"{hop}\"")).count(),
        4999
    );
}

#[path = "support/http_request.rs"]
mod http_request;

#[tokio::test]
async fn high_connection_snapshot_and_telemetry() {
    use novaproxy_lib::monitor::{telemetry::TelemetryTracker, try_fetch_clash_connections};
    use tokio::io::AsyncWriteExt;
    let rows = (0..1024)
        .map(|i| {
            serde_json::json!({
                "id": format!("test-{i}"),
                "upload": 123,
                "download": 456,
                "chains": ["PROXY", "test"],
                "metadata": {
                    "sourceIP": "127.0.0.1",
                    "destinationIP": "2001:db8::1",
                    "destinationPort": "443",
                    "network": "tcp",
                    "host": format!("n{i}.example.org")
                },
                "rule": "DomainSuffix"
            })
        })
        .collect::<Vec<_>>();
    let body = serde_json::json!({
        "connections": rows,
        "uploadTotal": 123 * 1024,
        "downloadTotal": 456 * 1024
    })
    .to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let socket = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..10 {
            let (mut stream, _) = socket.accept().await.unwrap();
            let (req, body) = http_request::read(&mut stream).await.unwrap();
            assert!(req.starts_with("GET /connections ") && body.is_empty());
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let start = Instant::now();
    for _ in 0..10 {
        let snapshot = try_fetch_clash_connections(port, None).await.unwrap();
        assert_eq!(snapshot["connections"].as_array().unwrap().len(), 1024);
        assert_eq!(
            snapshot["connections"][1023]["metadata"]["host"],
            "n1023.example.org"
        );
    }
    server.await.unwrap();
    println!("scale loopback-1024x10 {:?}", start.elapsed());
    let telemetry = TelemetryTracker::new();
    timed("telemetry-10000", 10, || {
        for i in 0..10000 {
            if i % 10 == 0 {
                telemetry.record_latency_probe(
                    ProtocolType::Trojan,
                    None,
                    Some("password=synthetic-only"),
                );
            } else {
                telemetry.record_latency_probe(ProtocolType::Trojan, Some(33), None);
            }
        }
    });
    let report = telemetry.summarize(None);
    let metric = &report.latency_by_protocol[0];
    assert_eq!(metric.total, 10_000);
    assert!(!metric
        .last_error
        .as_deref()
        .unwrap()
        .contains("synthetic-only"));
}
