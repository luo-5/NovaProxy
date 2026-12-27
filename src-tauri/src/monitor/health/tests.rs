use super::*;
use crate::model::node::{ProtocolConfig, ProtocolType, ProxyNode, VlessConfig};
use crate::model::subscription::Subscription;
use std::sync::atomic::AtomicUsize;

pub(super) fn insert_test_sub(db: &Database, id: &str) {
    db.upsert_subscription(&Subscription {
        id: id.to_string(),
        name: id.to_string(),
        url: format!("https://example.invalid/{id}"),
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
    })
    .unwrap();
}

fn make_test_node(
    id: &str,
    name: &str,
    server: &str,
    latency: Option<i64>,
    sub_id: Option<&str>,
) -> ProxyNode {
    ProxyNode {
        id: id.into(),
        name: name.into(),
        server: server.into(),
        port: 443,
        protocol: ProtocolType::Vless,
        tls: None,
        transport: None,
        subscription_id: sub_id.map(str::to_string),
        group_id: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            flow: None,
            encryption: "none".into(),
            packet_encoding: None,
        }),
        latency,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    }
}

#[tokio::test]
async fn stopped_health_monitor_exits_even_before_its_first_poll() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&work.0, &work.0);
    let monitor = Arc::new(HealthMonitor::new(db.clone(), mgr));
    for before_first_poll in [true, false] {
        let task = monitor.clone().start();
        if !before_first_poll {
            tokio::task::yield_now().await;
            let mut settings = db.get_app_settings().unwrap();
            settings.auto_failover_enabled = true;
            db.save_app_settings(&settings).unwrap();
            tokio::task::yield_now().await;
        }
        monitor.stop();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(monitor.get_last_result().is_none());
        assert!(!monitor.is_running());
    }
}

#[tokio::test]
async fn test_health_monitor_default_disabled_emits_alert_without_switching() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

    insert_test_sub(&db, "sub-1");
    let node1 = make_test_node(
        "node-1",
        "US Node",
        "103.226.153.1",
        Some(120),
        Some("sub-1"),
    );
    let node2 = make_test_node(
        "node-2",
        "JP Node",
        "103.226.153.2",
        Some(42),
        Some("sub-1"),
    );
    db.upsert_node(&node1).unwrap();
    db.upsert_node(&node2).unwrap();

    let mut settings = db.get_app_settings().unwrap();
    assert!(!settings.auto_failover_enabled);
    assert_eq!(settings.failover_failure_threshold, 4);
    settings.active_node_id = Some("node-1".into());
    db.save_app_settings(&settings).unwrap();

    let alert_count = Arc::new(AtomicUsize::new(0));
    let alert_count_cb = alert_count.clone();
    let monitor = HealthMonitor::new(db.clone(), core_manager)
        .with_config(Duration::from_millis(50), Duration::from_millis(100), 4)
        .with_health_alert_callback(move |_ev| {
            alert_count_cb.fetch_add(1, Ordering::SeqCst);
        });

    monitor.consecutive_failures.store(4, Ordering::SeqCst);
    let failover = monitor.evaluate_failover().await.unwrap();
    assert!(failover.is_none());
    assert_eq!(alert_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        monitor.get_consecutive_failures(),
        0,
        "passive alert evaluation must reset streak so monitor returns to zero-timer idle"
    );

    let current_settings = db.get_app_settings().unwrap();
    assert_eq!(current_settings.active_node_id, Some("node-1".into()));
}

#[tokio::test]
async fn test_health_monitor_failover_strict_region_isolation_and_preserves_preferred() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

    insert_test_sub(&db, "sub-a");
    insert_test_sub(&db, "sub-b");
    // Overseas active node (US)
    let us_node = make_test_node("us-1", "US Node", "103.226.153.1", Some(160), Some("sub-a"));
    // Domestic low-latency ChinaMainland node must NEVER be picked for Overseas failover
    let cn_node = make_test_node("cn-1", "GZ WG", "8.163.94.138", Some(15), None);
    // Same-subscription overseas node should win over other-subscription overseas node
    let jp_same_sub = make_test_node(
        "jp-1",
        "JP SameSub",
        "103.226.153.2",
        Some(90),
        Some("sub-a"),
    );
    let sg_other_sub = make_test_node(
        "sg-1",
        "SG OtherSub",
        "103.226.153.3",
        Some(50),
        Some("sub-b"),
    );

    db.upsert_node(&us_node).unwrap();
    db.upsert_node(&cn_node).unwrap();
    db.upsert_node(&jp_same_sub).unwrap();
    db.upsert_node(&sg_other_sub).unwrap();

    let mut settings = db.get_app_settings().unwrap();
    settings.active_node_id = Some("us-1".into());
    settings.auto_failover_enabled = true;
    settings.failover_failure_threshold = 4;
    db.save_app_settings(&settings).unwrap();

    let monitor = HealthMonitor::new(db.clone(), core_manager).with_config(
        Duration::from_millis(50),
        Duration::from_millis(100),
        4,
    );

    // Below threshold (3 < 4): must not failover
    monitor.consecutive_failures.store(3, Ordering::SeqCst);
    assert!(monitor.evaluate_failover().await.unwrap().is_none());

    // Reach threshold 4 -> failover to jp-1 (same sub, overseas), NEVER cn-1
    monitor.consecutive_failures.store(4, Ordering::SeqCst);
    let failover = monitor.evaluate_failover().await.unwrap();
    let event = failover.expect("expected failover event");
    assert_eq!(event.previous_node_id, "us-1");
    assert_eq!(event.new_node_id, "jp-1");
    assert_eq!(event.preferred_node_id, "us-1");
    assert!(!event.is_failback);

    // DB active_node_id MUST remain us-1 (preferred node never overwritten)
    let current_settings = db.get_app_settings().unwrap();
    assert_eq!(current_settings.active_node_id, Some("us-1".into()));
    assert_eq!(monitor.get_consecutive_failures(), 0);
}

#[tokio::test]
async fn test_health_monitor_overseas_refuses_only_domestic_candidate() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

    insert_test_sub(&db, "sub-a");
    let us_node = make_test_node("us-1", "US Node", "103.226.153.1", Some(160), Some("sub-a"));
    let cn_node = make_test_node("cn-1", "GZ WG", "8.163.94.138", Some(12), None);
    db.upsert_node(&us_node).unwrap();
    db.upsert_node(&cn_node).unwrap();

    let mut settings = db.get_app_settings().unwrap();
    settings.active_node_id = Some("us-1".into());
    settings.auto_failover_enabled = true;
    db.save_app_settings(&settings).unwrap();

    let alerts = Arc::new(AtomicUsize::new(0));
    let count = alerts.clone();
    let monitor = HealthMonitor::new(db.clone(), core_manager)
        .with_config(Duration::from_millis(50), Duration::from_millis(100), 4)
        .with_health_alert_callback(move |ev| {
            assert!(ev.reason.contains("备用节点"));
            assert_eq!(ev.node_id, "us-1");
            count.fetch_add(1, Ordering::SeqCst);
        });
    for _ in 0..2 {
        monitor.consecutive_failures.store(4, Ordering::SeqCst);
        let err = monitor.evaluate_failover().await.unwrap_err();
        assert!(matches!(err, HealthError::NoHealthyNode));
        assert_eq!(monitor.get_consecutive_failures(), 0);
    }
    assert_eq!(alerts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_health_monitor_cooldown_and_suppression_prevent_flapping() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

    let node1 = make_test_node("flap-1", "Flap Node 1", "103.226.153.1", Some(100), None);
    let node2 = make_test_node("flap-2", "Flap Node 2", "103.226.153.2", Some(20), None);
    db.upsert_node(&node1).unwrap();
    db.upsert_node(&node2).unwrap();

    let mut settings = db.get_app_settings().unwrap();
    settings.active_node_id = Some("flap-1".into());
    settings.auto_failover_enabled = true;
    db.save_app_settings(&settings).unwrap();

    let monitor = HealthMonitor::new(db, core_manager)
        .with_config(Duration::from_millis(50), Duration::from_millis(100), 4)
        .with_cooldown(Duration::from_secs(60));

    // Suppression window blocks failover and resets failure streak
    monitor.consecutive_failures.store(4, Ordering::SeqCst);
    monitor.notify_network_or_resume_event("test_network_change");
    assert!(monitor.is_suppressed());
    assert!(monitor.evaluate_failover().await.unwrap().is_none());

    // Clear suppression manually to test cooldown
    monitor
        .suppress_failover_until_ms
        .store(0, Ordering::SeqCst);
    monitor.consecutive_failures.store(4, Ordering::SeqCst);
    let first = monitor.evaluate_failover().await.unwrap();
    assert!(first.is_some());

    // Immediate subsequent failure spike within cooldown must not flap again
    monitor.consecutive_failures.store(5, Ordering::SeqCst);
    let second = monitor.evaluate_failover().await.unwrap();
    assert!(second.is_none());
}

#[test]
fn test_is_failover_region_compatible_matrix() {
    assert!(is_failover_region_compatible(
        NodeRegion::Overseas,
        NodeRegion::Overseas
    ));
    assert!(is_failover_region_compatible(
        NodeRegion::Overseas,
        NodeRegion::Unknown
    ));
    assert!(!is_failover_region_compatible(
        NodeRegion::Overseas,
        NodeRegion::ChinaMainland
    ));

    assert!(is_failover_region_compatible(
        NodeRegion::ChinaMainland,
        NodeRegion::ChinaMainland
    ));
    assert!(!is_failover_region_compatible(
        NodeRegion::ChinaMainland,
        NodeRegion::Overseas
    ));
    assert!(!is_failover_region_compatible(
        NodeRegion::ChinaMainland,
        NodeRegion::Unknown
    ));

    assert!(is_failover_region_compatible(
        NodeRegion::Unknown,
        NodeRegion::Unknown
    ));
    assert!(is_failover_region_compatible(
        NodeRegion::Unknown,
        NodeRegion::Overseas
    ));
    assert!(!is_failover_region_compatible(
        NodeRegion::Unknown,
        NodeRegion::ChinaMainland
    ));
}

#[test]
fn test_resolve_health_probe_urls_adapts_by_region() {
    let mut cn_node = make_test_node("cn-1", "GZ WG", "8.163.94.138", None, None);
    let cn_urls = resolve_health_probe_urls(&cn_node, &[]);
    assert_eq!(
        cn_urls.0,
        crate::generator::dns::DEFAULT_CN_LATENCY_TEST_URL
    );
    assert_eq!(cn_urls.1, DEFAULT_SECONDARY_CN_PROBE_URL);

    cn_node.server = "103.226.153.1".into();
    let overseas_urls = resolve_health_probe_urls(&cn_node, &[]);
    assert_eq!(overseas_urls.0, DEFAULT_LATENCY_TEST_URL);
    assert_eq!(overseas_urls.1, DEFAULT_SECONDARY_OVERSEAS_PROBE_URL);
}

#[tokio::test]
async fn test_deleted_runtime_node_increments_failure_instead_of_stalling_health_monitor() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);
    let remaining = make_test_node("node-keep", "Keep Node", "103.226.153.2", Some(45), None);
    db.upsert_node(&remaining).unwrap();

    let mut settings = db.get_app_settings().unwrap();
    settings.active_node_id = Some("node-deleted".into());
    settings.auto_failover_enabled = true;
    settings.failover_failure_threshold = 2;
    db.save_app_settings(&settings).unwrap();

    let monitor = HealthMonitor::new(db, core_manager).with_config(
        Duration::from_millis(50),
        Duration::from_millis(100),
        2,
    );

    let r1 = monitor
        .check_once()
        .await
        .expect("deleted runtime node should yield failure result, not stall with Err");
    assert!(!r1.success);
    assert_eq!(monitor.get_consecutive_failures(), 1);

    let r2 = monitor.check_once().await.unwrap();
    assert!(!r2.success);
    assert_eq!(monitor.get_consecutive_failures(), 2);

    // Threshold met -> failover selects the remaining healthy candidate
    let ev = monitor
        .evaluate_failover()
        .await
        .unwrap()
        .expect("should failover away from deleted node");
    assert_eq!(ev.previous_node_id, "node-deleted");
    assert_eq!(ev.new_node_id, "node-keep");
}

#[tokio::test]
async fn failures_do_not_follow_a_manual_selection_between_probe_and_evaluation() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&work.0, &work.0);
    let alerts = Arc::new(AtomicUsize::new(0));
    let counter = alerts.clone();
    let monitor = HealthMonitor::new(db.clone(), manager).with_health_alert_callback(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
    });
    let mut settings = db.get_app_settings().unwrap();
    settings.active_node_id = Some("removed".into());
    db.save_app_settings(&settings).unwrap();
    for _ in 0..settings.failover_failure_threshold {
        assert!(!monitor.check_once().await.unwrap().success);
    }
    db.upsert_node(&make_test_node("new", "New", "127.0.0.1", None, None))
        .unwrap();
    settings.active_node_id = Some("new".into());
    db.save_app_settings(&settings).unwrap();
    monitor.evaluate_failover().await.unwrap();
    assert_eq!(alerts.load(Ordering::SeqCst), 0);
    assert_eq!(monitor.get_consecutive_failures(), 0);
}

#[tokio::test]
async fn network_cooldown_includes_a_removed_active_node() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    db.save_app_settings(&crate::model::AppSettings {
        active_node_id: Some("removed".into()),
        ..Default::default()
    })
    .unwrap();
    let monitor = HealthMonitor::new(db, CoreManager::new(&work.0, &work.0));
    monitor.notify_network_or_resume_event("test");
    let result = monitor.check_once().await.unwrap();
    assert_eq!(monitor.get_consecutive_failures(), 0);
    assert!(result.success && result.latency_ms.is_none());
    assert!(monitor.get_last_result().is_none());
}

#[tokio::test]
async fn restarting_monitor_cannot_revive_the_previous_worker() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let monitor = Arc::new(HealthMonitor::new(db, CoreManager::new(&work.0, &work.0)));
    // There is no scheduling point between these three calls.
    let first = monitor.clone().run_loop();
    monitor.stop();
    let second = monitor.clone().run_loop();
    tokio::select! {
        biased;
        _ = first => {}
        _ = std::future::ready(()) => panic!("the retired worker is waiting for new probes"),
    }
    assert!(monitor.is_running());
    drop(second);
    assert!(
        !monitor.is_running(),
        "a dropped worker cannot report running"
    );
}
