#[path = "../src/test_support.rs"]
mod test_support;

#[path = "support/http_request.rs"]
mod http_request;

use novaproxy_lib::core::hot_reload::{
    try_hot_reload_config, try_hot_switch_proxy, try_smart_hot_switch,
};
use novaproxy_lib::core::CoreManager;
use novaproxy_lib::model::node::{ProtocolConfig, ProtocolType, ProxyNode, VlessConfig};
use novaproxy_lib::monitor::health::HealthMonitor;
use novaproxy_lib::storage::atomic::atomic_write_file;
use novaproxy_lib::storage::Database;
use novaproxy_lib::system::network::NetworkChangeListener;
use novaproxy_lib::system::sysproxy::SystemProxyManager;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn test_atomic_file_write_operations() {
    let temp_dir =
        std::env::temp_dir().join(format!("novaproxy_test_atomic_{}", uuid::Uuid::new_v4()));
    let target_file = temp_dir.join("config").join("runtime.json");

    // 1. Initial write to deeply nested non-existent directory
    let content1 = b"{\"mode\": \"initial\", \"port\": 1080}";
    atomic_write_file(&target_file, content1).expect("Initial atomic write should succeed");

    assert!(target_file.exists());
    let read1 = std::fs::read(&target_file).expect("Read written content");
    assert_eq!(read1, content1);

    // 2. Overwrite existing file atomically
    let content2 = b"{\"mode\": \"updated\", \"port\": 7890}";
    atomic_write_file(&target_file, content2).expect("Atomic overwrite should succeed");

    let read2 = std::fs::read(&target_file).expect("Read overwritten content");
    assert_eq!(read2, content2);

    // 3. Ensure no temporary files were leaked in the parent directory
    let parent = target_file.parent().unwrap();
    let entries: Vec<_> = std::fs::read_dir(parent)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], "runtime.json");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_database_integrity_and_backup_operations() {
    let temp_dir = std::env::temp_dir().join(format!("novaproxy_test_db_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();

    let db_path = temp_dir.join("source.db");
    let backup_path = temp_dir.join("backup.db");

    let db = Database::open(&db_path).expect("Create test database");

    // Verify integrity of fresh database
    let ok = db.check_integrity().expect("Integrity check");
    assert!(ok, "Fresh database must pass integrity check");

    // Insert sample data
    let node = ProxyNode {
        id: "backup-test-node".into(),
        name: "Backup Test Node".into(),
        server: "1.1.1.1".into(),
        port: 443,
        protocol: ProtocolType::Vless,
        tls: None,
        transport: None,
        subscription_id: None,
        group_id: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000099".into(),
            flow: None,
            encryption: "none".into(),
            packet_encoding: None,
        }),
        latency: Some(15),
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };
    db.upsert_node(&node).expect("Insert node");

    // Create online backup
    db.backup_database(&backup_path).expect("Create backup");
    assert!(backup_path.exists());

    // Verify backup database can be opened and contains data
    let backup_db = Database::open(&backup_path).expect("Open backup database");
    let backup_ok = backup_db.check_integrity().expect("Backup integrity check");
    assert!(backup_ok, "Backup database must pass integrity check");

    let retrieved = backup_db
        .get_node("backup-test-node")
        .expect("Query from backup")
        .expect("Node must exist in backup");
    assert_eq!(retrieved.name, "Backup Test Node");
    assert_eq!(retrieved.port, 443);

    drop(db);
    drop(backup_db);
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_hot_reload_offline_graceful_error() {
    let unused_port = 48291;
    let switch_res = try_hot_switch_proxy(unused_port, None, "proxy", "node-x").await;
    assert!(switch_res.is_err());

    let smart_res = try_smart_hot_switch(unused_port, None, "node-id-1", "node-name-1").await;
    assert!(smart_res.is_err());

    let reload_res = try_hot_reload_config(unused_port, None, "C:\\nonexistent\\config.json").await;
    assert!(reload_res.is_err());
}

#[tokio::test]
async fn test_health_monitor_failover_integration() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

    let node1 = ProxyNode {
        id: "fail-1".into(),
        name: "Unhealthy Node 1".into(),
        server: "127.0.0.1".into(),
        port: 48991,
        protocol: ProtocolType::Vless,
        tls: None,
        transport: None,
        subscription_id: None,
        group_id: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            flow: None,
            encryption: "none".into(),
            packet_encoding: None,
        }),
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let node2 = ProxyNode {
        id: "healthy-2".into(),
        name: "Healthy Fallback Node 2".into(),
        server: "103.226.153.2".into(),
        port: 48992,
        protocol: ProtocolType::Vless,
        tls: None,
        transport: None,
        subscription_id: None,
        group_id: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000002".into(),
            flow: None,
            encryption: "none".into(),
            packet_encoding: None,
        }),
        latency: Some(25),
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 1,
        multiplex: None,
        ipv4_only_egress: None,
    };

    db.upsert_node(&node1).unwrap();
    db.upsert_node(&node2).unwrap();

    let mut settings = db.get_app_settings().unwrap();
    settings.active_node_id = Some("fail-1".into());
    settings.auto_failover_enabled = true;
    db.save_app_settings(&settings).unwrap();

    let monitor = HealthMonitor::new(db.clone(), core_manager).with_config(
        Duration::from_millis(10),
        Duration::from_millis(50),
        2,
    );

    // Initial state: 0 failures, no failover
    let initial_failover = monitor.evaluate_failover().await.unwrap();
    assert!(initial_failover.is_none());

    // Single failure: no failover
    let _ = monitor.check_once().await;
    let single_failover = monitor.evaluate_failover().await.unwrap();
    assert!(single_failover.is_none());

    // Second failure: triggers failover
    let _ = monitor.check_once().await;
    let triggered_failover = monitor.evaluate_failover().await.unwrap();
    assert!(triggered_failover.is_some());

    let event = triggered_failover.unwrap();
    assert_eq!(event.previous_node_id, "fail-1");
    assert_eq!(event.new_node_id, "healthy-2");
    assert_eq!(event.preferred_node_id, "fail-1");

    // Preferred node in DB is preserved across temporary failover
    let updated_settings = db.get_app_settings().unwrap();
    assert_eq!(updated_settings.active_node_id, Some("fail-1".into()));
}

#[test]
fn test_network_listener_thread_lifecycle() {
    let sysproxy = SystemProxyManager::new();
    let listener = Arc::new(NetworkChangeListener::new(sysproxy));

    let handle = listener.clone().start().expect("spawn network listener");
    assert!(listener.is_running());

    // stop() also covers a worker that has not yet registered its OS callback.
    listener.stop();
    handle.join().expect("network listener must exit cleanly");
    assert!(!listener.is_running());
}

#[tokio::test]
async fn test_wave3_db_ports_deeplink_telemetry_health_and_hot_switch() {
    use novaproxy_lib::core::{
        resolve_and_patch_core_ports_with_reserved, try_hot_switch_for_core,
    };
    use novaproxy_lib::model::{
        CoreType, GroupType, NodeGroup, ProtocolConfig, ProtocolType, ProxyNode, RoutingMode,
        ShadowsocksConfig, Subscription, WireGuardConfig,
    };
    use novaproxy_lib::monitor::latency::is_udp_only_node;
    use novaproxy_lib::monitor::TelemetryTracker;
    use novaproxy_lib::system::parse_deep_link;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    // 1. A-06: LIKE wildcard escape, delete_node cleans groups.node_ids_json, batch latency + pruning
    let db = Database::open_in_memory().unwrap();
    let sub_a = Subscription {
        id: "sub_a".to_string(),
        name: "Sub A".to_string(),
        url: "https://a.example.invalid/sub".to_string(),
        enabled: true,
        user_agent: None,
        update_interval_mins: None,
        use_proxy: false,
        updated_at: None,
        upload: None,
        download: None,
        total: None,
        expire: None,
        home_url: None,
        sort_order: 0,
        allow_insecure_http: false,
    };
    let sub_b = Subscription {
        id: "subXa".to_string(),
        name: "Sub XA".to_string(),
        url: "https://xa.example.invalid/sub".to_string(),
        enabled: true,
        user_agent: None,
        update_interval_mins: None,
        use_proxy: false,
        updated_at: None,
        upload: None,
        download: None,
        total: None,
        expire: None,
        home_url: None,
        sort_order: 1,
        allow_insecure_http: false,
    };
    db.upsert_subscription(&sub_a).unwrap();
    db.upsert_subscription(&sub_b).unwrap();

    let make_ss = |id: &str, name: &str, sub: Option<&str>| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        server: "198.51.100.1".to_string(),
        port: 8388,
        protocol: ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "aes-128-gcm".to_string(),
            password: format!("pw-{id}"),
            plugin: None,
            plugin_opts: None,
            uot: None,
        }),
        subscription_id: sub.map(str::to_string),
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };
    let n1 = make_ss("n1", "N1", Some("sub_a"));
    let n2 = make_ss("n2", "N2", Some("subXa"));
    db.sync_subscription_nodes("sub_a", vec![n1.clone()])
        .unwrap();
    db.sync_subscription_nodes("subXa", vec![n2.clone()])
        .unwrap();

    // Non-interleaving sort_order across subscriptions
    let listed = db.list_nodes().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed[1].sort_order > listed[0].sort_order);

    // Group with `_` wildcard in sub id must NOT delete `subXa` group
    db.upsert_group(&NodeGroup {
        id: "sub:sub_a:g1".to_string(),
        name: "G1".to_string(),
        group_type: GroupType::Selector,
        node_ids: vec!["n1".to_string(), "n2".to_string()],
        test_url: None,
        interval_secs: None,
        sort_order: 0,
        ..Default::default()
    })
    .unwrap();
    db.upsert_group(&NodeGroup {
        id: "sub:subXa:g2".to_string(),
        name: "G2".to_string(),
        group_type: GroupType::Selector,
        node_ids: vec!["n2".to_string()],
        test_url: None,
        interval_secs: None,
        sort_order: 1,
        ..Default::default()
    })
    .unwrap();
    db.delete_subscription("sub_a").unwrap();
    let remaining_groups = db.list_groups().unwrap();
    assert_eq!(remaining_groups.len(), 1);
    assert_eq!(remaining_groups[0].id, "sub:subXa:g2");

    // delete_node removes node id from groups.node_ids_json
    db.delete_node("n2").unwrap();
    let after_del_groups = db.list_groups().unwrap();
    assert!(after_del_groups[0].node_ids.is_empty());

    // Batch latency write + pruning
    let n3 = make_ss("n3", "N3", None);
    db.upsert_node(&n3).unwrap();
    let batch: Vec<(String, Option<i64>, String, Option<String>)> = (0..10)
        .map(|i| ("n3".to_string(), Some(20 + i), "tcp".to_string(), None))
        .collect();
    db.record_latencies_batch(&batch).unwrap();
    assert_eq!(db.get_latency_history("n3", 50).unwrap().len(), 10);
    db.prune_latency_history(3).unwrap();
    assert_eq!(db.get_latency_history("n3", 50).unwrap().len(), 3);

    // 2. B-08: parse_deep_link rejects file:// and preserves unencoded '&' parameters inside url=
    assert!(parse_deep_link("novaproxy://install-config?url=file:///etc/passwd").is_none());
    let unencoded = parse_deep_link(
        "clash://install-config?url=https://sub.example.invalid/api?token=abc&flag=clash&name=MyAirport",
    )
    .expect("parse unencoded deep link");
    assert_eq!(
        unencoded.subscription_url,
        "https://sub.example.invalid/api?token=abc&flag=clash"
    );
    assert_eq!(unencoded.name.as_deref(), Some("MyAirport"));

    // 3. B-11: reserved_ports & clash_api collision avoidance
    let sb_raw = serde_json::json!({
        "inbounds": [
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 39810 },
            { "type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 39811 }
        ],
        "experimental": {
            "clash_api": { "external_controller": "127.0.0.1:39811" }
        }
    })
    .to_string();
    let res = resolve_and_patch_core_ports_with_reserved(
        CoreType::SingBox,
        &sb_raw,
        39810,
        false,
        true,
        &[39810],
    )
    .expect("resolve with reserved");
    assert_ne!(res.actual_port, 39810);
    let patched: serde_json::Value = serde_json::from_str(&res.config_content).unwrap();
    let http_p = patched["inbounds"][1]["listen_port"].as_u64().unwrap() as u16;
    let api_ctrl = patched["experimental"]["clash_api"]["external_controller"]
        .as_str()
        .unwrap();
    let api_p: u16 = api_ctrl.rsplit_once(':').unwrap().1.parse().unwrap();
    assert_ne!(http_p, res.actual_port);
    assert_ne!(api_p, http_p);
    assert_ne!(api_p, res.actual_port);

    // 4. F-06: Telemetry persistence across restart
    let temp_dir =
        std::env::temp_dir().join(format!("novaproxy_wave3_tel_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let tel_path = temp_dir.join("telemetry.json");
    {
        let t1 = TelemetryTracker::new();
        t1.attach_storage_file(tel_path.clone());
        t1.record_crash(CoreType::SingBox, Some(1), "boom");
        t1.record_failover();
    }
    {
        let t2 = TelemetryTracker::new();
        t2.attach_storage_file(tel_path.clone());
        let summary = t2.summarize(None);
        assert_eq!(summary.crash_count, 1);
        assert_eq!(summary.failover_count, 1);
    }
    let _ = std::fs::remove_dir_all(&temp_dir);

    // 5. F-05: UDP-only protocol detection
    let wg_node = ProxyNode {
        id: "wg1".to_string(),
        name: "WG1".to_string(),
        server: "198.51.100.2".to_string(),
        port: 51820,
        protocol: ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: "a".to_string(),
            public_key: "b".to_string(),
            preshared_key: None,
            local_address: vec!["10.0.0.2/32".to_string()],
            reserved: None,
            mtu: None,
            workers: None,
            persistent_keepalive: None,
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
    assert!(is_udp_only_node(&wg_node));
    assert!(!is_udp_only_node(&n3));

    // 6. D-14: Mihomo Global mode hot-switch targets `GLOBAL` group (not stopping at `PROXY`)
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();
    let hit_paths = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let hit_clone = hit_paths.clone();
    let srv_task = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut sock, _) = mock_listener.accept().await.unwrap();
            let (line, body) = http_request::read(&mut sock).await.unwrap();
            hit_clone.lock().push(line.trim_end().to_string());
            let response = if line.starts_with("PUT ") {
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap()["name"],
                    "NodeA"
                );
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string()
            } else {
                let body = r#"{"now":"NodeA"}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            sock.write_all(response.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        }
    });
    try_hot_switch_for_core(
        CoreType::Mihomo,
        RoutingMode::Global,
        mock_port,
        Some("sec"),
        &["NodeA"],
    )
    .await
    .expect("mihomo global hot switch must succeed");
    tokio::time::timeout(Duration::from_secs(2), srv_task)
        .await
        .unwrap()
        .unwrap();
    let paths = hit_paths.lock().clone();
    assert_eq!(paths.len(), 4);
    assert!(paths[1].starts_with("GET /proxies/GLOBAL "));
    assert!(paths[3].starts_with("GET /proxies/PROXY "));
    assert!(
        paths.iter().any(|p| p.contains("PUT /proxies/GLOBAL")),
        "expected PUT /proxies/GLOBAL, got {paths:?}"
    );

    // 7. F-03: HealthMonitor skips Direct mode without triggering failover
    let mut direct_settings = db.get_app_settings().unwrap();
    direct_settings.routing_mode = RoutingMode::Direct;
    direct_settings.active_node_id = Some("n3".to_string());
    db.save_app_settings(&direct_settings).unwrap();
    let work = crate::test_support::WorkDir::new();
    let cm = CoreManager::new(std::env::temp_dir(), &work.0);
    let hm = HealthMonitor::new(db.clone(), cm);
    let check = hm.check_once().await.unwrap();
    assert!(check.success);
    assert_eq!(check.node_name, "DIRECT");
}

/// Shared loopback destination for scripts/test-multicore.py and the self-test below.
/// Every accepted HTTP request is drained before the response and FIN, including on Winsock.
#[tokio::test]
async fn multicore_http_target() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let request =
                tokio::time::timeout(Duration::from_secs(4), http_request::read(&mut conn)).await;
            let Ok(Ok((line, _))) = request else {
                continue;
            };
            let path = line.split_whitespace().nth(1).unwrap();
            if path == "/delay" {
                // A local response can otherwise round to zero milliseconds.
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let (status, body) = if matches!(path, "/check" | "/delay") {
                ("204 No Content", "")
            } else if path == "/subscription" {
                ("200 OK", "socks5://127.0.0.1:9#fixture\n")
            } else if let Some(nonce) = path.strip_prefix("/echo/") {
                ("200 OK", nonce)
            } else {
                ("404 Not Found", "")
            };
            let mut response = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
            if !body.is_empty() {
                response.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            response.push_str("\r\n");
            response.push_str(body);
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.shutdown().await;
        }
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for (path, code, body) in [
        ("/check", 204, ""),
        ("/delay", 204, ""),
        ("/echo/unique", 200, "unique"),
        ("/subscription", 200, "socks5://127.0.0.1:9#fixture\n"),
        ("/missing", 404, ""),
    ] {
        let result = client
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(result.status().as_u16(), code);
        assert_eq!(result.text().await.unwrap(), body);
    }
    if let Some(cli) = std::env::var_os("NOVAPROXY_MULTICORE_CLI") {
        let status = tokio::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../scripts/test-multicore.py"
            ))
            .arg(cli)
            .arg(addr.port().to_string())
            .env_remove("NOVAPROXY_MULTICORE_CLI")
            .status()
            .await
            .unwrap();
        assert!(status.success(), "multicore loopback scenarios failed");
    }
    serve.abort();
    assert!(serve.await.unwrap_err().is_cancelled());
}
