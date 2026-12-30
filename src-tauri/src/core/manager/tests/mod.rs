use super::planning::should_disable_fake_ip_for_android_root;
use super::runtime_io::{
    format_startup_exit_reason, normalize_and_truncate_detail, STARTUP_FAILURE_DETAIL_MAX_CHARS,
};
use super::supervisor::record_crash_in_sliding_window;
use super::*;
use crate::model::{
    DnsSettings, ProtocolConfig, RoutingMode, RoutingSettings, ShadowsocksRConfig, TransportConfig,
    VlessConfig,
};
mod planning;
mod runtime;

#[test]
fn scene_group_targets_only_use_engine_specific_tags() {
    let mut node = crate::parser::parse_share_link("socks5://example.org:1080").unwrap();
    node.name = "AUTO".to_owned();
    let mut routing = RoutingSettings {
        scene_routing_enabled: true,
        scene_groups: crate::model::default_scene_groups(),
        ..Default::default()
    };
    routing.scene_groups[1].target_mode = crate::model::SceneTargetMode::Direct;
    routing.scene_groups[2].target_mode = crate::model::SceneTargetMode::Node;
    routing.scene_groups[2].target_node_id = Some(node.id.clone());
    for (core, expected) in [
        (CoreType::Mihomo, ["AUTO", "DIRECT", "AUTO (2)"]),
        (CoreType::SingBox, ["auto", "direct", node.id.as_str()]),
    ] {
        let targets = CoreManager::build_scene_reconcile_targets(
            core,
            &routing,
            std::slice::from_ref(&node),
            None,
        );
        assert_eq!(targets.len(), 3);
        for (target, tag) in targets.iter().zip(expected) {
            assert_eq!(target.expected_candidates, [tag]);
        }
    }
}

#[test]
fn test_lifecycle_state_machine_transitions() {
    let mut state = CoreLifecycleState::Stopped;

    // Stopped -> Running directly is invalid (must go through Starting)
    assert!(!state.can_transition_to(&CoreLifecycleState::Running));
    assert!(state.transition_to(CoreLifecycleState::Running).is_err());

    // Valid happy path: Stopped -> Starting -> Running -> Stopping -> Stopped
    state.transition_to(CoreLifecycleState::Starting).unwrap();
    state.transition_to(CoreLifecycleState::Running).unwrap();
    state.transition_to(CoreLifecycleState::Stopping).unwrap();
    state.transition_to(CoreLifecycleState::Stopped).unwrap();

    // Crash path: Stopped -> Starting -> Running -> Crashed -> Starting -> Running
    state.transition_to(CoreLifecycleState::Starting).unwrap();
    state.transition_to(CoreLifecycleState::Running).unwrap();
    state
        .transition_to(CoreLifecycleState::Crashed {
            exit_code: Some(1),
            reason: "unexpected exit".to_string(),
        })
        .unwrap();
    state.transition_to(CoreLifecycleState::Starting).unwrap();
    state.transition_to(CoreLifecycleState::Running).unwrap();
}

#[test]
fn test_auto_heal_sliding_window_circuit_breaks_periodic_crashes() {
    let mut history = std::collections::VecDeque::new();
    // Crashes spaced 61s apart evade a naive 60s gap reset, but must trip the 10-minute cap (>6).
    for i in 0..6i64 {
        let (c1m, c10m, allow) = record_crash_in_sliding_window(&mut history, i * 61_000);
        assert_eq!(c1m, 1);
        assert_eq!(c10m, (i + 1) as usize);
        assert!(allow, "crash #{i} should still allow recovery");
    }
    let (c1m, c10m, allow) = record_crash_in_sliding_window(&mut history, 6 * 61_000);
    assert_eq!(c1m, 1);
    assert_eq!(c10m, 7);
    assert!(
        !allow,
        "7th crash within 10 minutes must trip auto-heal circuit breaker"
    );
}

#[tokio::test]
async fn status_wakes_each_observer_even_when_subscribed_before_first_wait() {
    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&work.0, &work.0);
    let mut first = mgr.status_changes();
    let mut second = mgr.status_changes();
    assert!(!first.has_changed().unwrap());
    mgr.update_lifecycle(CoreLifecycleState::Starting).unwrap();
    assert!(first.has_changed().unwrap() && second.has_changed().unwrap());
    first.changed().await.unwrap();
    second.changed().await.unwrap();
    assert_eq!(mgr.status().lifecycle, CoreLifecycleState::Starting);
    assert!(!second.has_changed().unwrap());
}

#[tokio::test]
async fn idle_traffic_recorder_registers_once_and_releases_subscription_on_stop() {
    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&work.0, &work.0);
    let db = crate::storage::Database::open_in_memory().unwrap();
    let recorder = crate::monitor::TrafficStatsRecorder::new(db);
    for _ in 0..2 {
        recorder.start_loop(mgr.clone());
        recorder.start_loop(mgr.clone());
        assert_eq!(mgr.status_changed.receiver_count(), 1);
        recorder.stop();
        tokio::time::timeout(Duration::from_secs(1), async {
            while mgr.status_changed.receiver_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("idle recorder must exit without waiting for its 3s timer");
    }
}

#[tokio::test]
async fn health_monitor_responds_to_setting_changes_without_restart() {
    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&work.0, &work.0);
    let db = crate::storage::Database::open_in_memory().unwrap();
    let mut settings = db.get_app_settings().unwrap();
    settings.active_node_id = Some("missing".into());
    db.save_app_settings(&settings).unwrap();
    mgr.update_lifecycle(CoreLifecycleState::Starting).unwrap();
    mgr.update_lifecycle(CoreLifecycleState::Running).unwrap();
    let monitor = Arc::new(
        crate::monitor::health::HealthMonitor::new(db.clone(), mgr).with_config(
            Duration::from_millis(1),
            Duration::from_millis(10),
            100,
        ),
    );
    let task = monitor.clone().start();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(monitor.get_last_result().is_none());
    settings.auto_failover_enabled = true;
    db.save_app_settings(&settings).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while monitor.get_last_result().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("settings should arm the health timer");
    monitor.stop();
    task.await.unwrap();
}

#[test]
fn test_core_status_supports_clash_api_tracks_active_core() {
    let mut status = CoreStatusInfo::default();
    assert!(status.active_core.is_none());
    assert!(!status.supports_clash_api);

    for (core, expected) in [
        (CoreType::SingBox, true),
        (CoreType::Mihomo, true),
        (CoreType::Xray, false),
        (CoreType::SingBox, true),
    ] {
        status.active_core = Some(core);
        status.sync_supports_clash_api();
        assert_eq!(status.supports_clash_api, expected, "core={core:?}");
    }

    // The field is backward compatible for payloads emitted before it existed.
    let mut legacy_value =
        serde_json::to_value(CoreStatusInfo::default()).expect("serialize default status");
    legacy_value
        .as_object_mut()
        .expect("CoreStatusInfo serializes to an object")
        .remove("supports_clash_api");
    let parsed: CoreStatusInfo =
        serde_json::from_value(legacy_value).expect("legacy CoreStatusInfo");
    assert!(!parsed.supports_clash_api);
}

#[test]
fn test_cleanup_runtime_configs_removes_only_runtime_configs() {
    let root = std::env::temp_dir().join(format!(
        "novaproxy_test_cleanup_runtime_{}",
        uuid::Uuid::new_v4()
    ));
    let cores_dir = root.join("cores");
    let work_dir = root.join("work");
    std::fs::create_dir_all(&cores_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    let runtime_configs = [
        "runtime_sing-box.json",
        "runtime_mihomo.yaml",
        "runtime_xray.json",
        "runtime_upstream_xray.json",
        "runtime_upstream_mihomo.yaml.tmp.orphaned",
    ];
    for name in runtime_configs {
        std::fs::write(work_dir.join(name), b"{\"password\":\"secret\"}").unwrap();
    }
    for name in ["cache.db", "singbox_selector_state.json", "telemetry.json"] {
        std::fs::write(work_dir.join(name), b"non-secret-state").unwrap();
    }

    CoreManager::new(cores_dir, work_dir.clone()).cleanup_runtime_configs();

    for name in runtime_configs {
        assert!(
            !work_dir.join(name).exists(),
            "{name} should have been removed"
        );
    }
    for name in ["cache.db", "singbox_selector_state.json", "telemetry.json"] {
        assert_eq!(
            std::fs::read(work_dir.join(name)).unwrap(),
            b"non-secret-state"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_core_manager_new_cleans_stale_runtime_configs() {
    let root = std::env::temp_dir().join(format!(
        "novaproxy_test_new_cleanup_runtime_{}",
        uuid::Uuid::new_v4()
    ));
    let cores_dir = root.join("cores");
    let work_dir = root.join("work");
    std::fs::create_dir_all(&cores_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    let runtime_configs = [
        "runtime_sing-box.json",
        "runtime_mihomo.yaml",
        "runtime_xray.json",
        "runtime_upstream_xray.json",
    ];
    for name in runtime_configs {
        std::fs::write(work_dir.join(name), b"{\"password\":\"secret\"}").unwrap();
    }
    for name in ["cache.db", "singbox_selector_state.json"] {
        std::fs::write(work_dir.join(name), b"keep-state").unwrap();
    }

    let _mgr = CoreManager::new(cores_dir, work_dir.clone());

    for name in runtime_configs {
        assert!(
            !work_dir.join(name).exists(),
            "{name} should have been removed on CoreManager::new"
        );
    }
    for name in ["cache.db", "singbox_selector_state.json"] {
        assert_eq!(std::fs::read(work_dir.join(name)).unwrap(), b"keep-state");
    }

    let _ = std::fs::remove_dir_all(&root);
}
#[test]
fn test_android_root_disables_runtime_fake_ip() {
    let mut settings = AppSettings::default();
    assert!(!should_disable_fake_ip_for_android_root(&settings, true));

    settings.android_root_mode = true;
    settings.android_per_app_mode = crate::model::settings::AndroidProxyAppMode::All;
    assert!(should_disable_fake_ip_for_android_root(&settings, true));
    assert!(!should_disable_fake_ip_for_android_root(&settings, false));

    settings.android_per_app_mode = crate::model::settings::AndroidProxyAppMode::Only;
    assert!(should_disable_fake_ip_for_android_root(&settings, true));

    settings.android_per_app_mode = crate::model::settings::AndroidProxyAppMode::Bypass;
    assert!(should_disable_fake_ip_for_android_root(&settings, true));

    settings.android_root_mode = false;
    assert!(!should_disable_fake_ip_for_android_root(&settings, true));
}

#[tokio::test]
async fn listener_readiness_distinguishes_closed_and_listening_sockets() {
    use super::lifecycle::{listener_ready, listeners_ready};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    assert!(listener_ready(port, Duration::from_secs(2)).await);
    // TCP port zero cannot be a listening port. No race with another test's bind.
    assert!(!listener_ready(0, Duration::from_millis(40)).await);

    // Simulate sing-box binding mixed-in first and Clash API in PostStart after a delay.
    let reserve = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let delayed_clash_port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let done = Arc::new(Notify::new());
    let done_bg = done.clone();
    let bind_later = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(180)).await;
        let _clash = std::net::TcpListener::bind(("127.0.0.1", delayed_clash_port)).unwrap();
        done_bg.notified().await;
    });
    assert_eq!(
        listeners_ready(port, Some(delayed_clash_port), Duration::from_secs(3)).await,
        Ok(())
    );
    done.notify_one();
    let _ = bind_later.await;

    assert_eq!(
        listeners_ready(port, Some(0), Duration::from_millis(40)).await,
        Err(("Clash API port", 0))
    );
}

#[tokio::test]
async fn failed_manual_start_cancels_crashed_session_retries() {
    let root = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&root.0, root.0.join("runtime"));
    {
        let mut state = mgr.state.lock();
        state.status.lifecycle = CoreLifecycleState::Crashed {
            exit_code: Some(1),
            reason: "fixture".into(),
        };
        state.active_instance_id = 45;
        state.last_start_request = Some(CoreStartRequest::default());
        state.crash_timestamps.push_back(100);
    }
    // A missing replacement binary fails *after* entering Starting. The
    // old supervisor must no longer match this new Crashed state.
    let result = mgr
        .start(CoreStartRequest {
            core_type: Some(CoreType::Xray),
            config_json: Some(r#"{"inbounds":[],"outbounds":[]}"#.into()),
            ..Default::default()
        })
        .await;
    assert!(matches!(
        result,
        Err(ManagerError::Process(ProcessError::BinaryNotFound(_)))
    ));
    let state = mgr.state.lock();
    assert!(matches!(
        state.status.lifecycle,
        CoreLifecycleState::Crashed { .. }
    ));
    assert_ne!(state.active_instance_id, 45);
    assert!(state.crash_timestamps.is_empty());
}

#[tokio::test]
async fn stopping_crashed_relay_resets_session_and_pending_recovery() {
    let root = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&root.0, root.0.join("runtime"));
    {
        let mut state = mgr.state.lock();
        state.status.lifecycle = CoreLifecycleState::Crashed {
            exit_code: None,
            reason: "fixture".into(),
        };
        state.status.started_at = Some(100);
        state.status.upstream_core = Some(CoreType::Xray);
        state.status.relay_port = Some(9988);
        state.status.runtime_active_node_id = Some("fixture".into());
        state.status.actual_clash_api_port = Some(9999);
        state.active_instance_id = 45;
        state.last_start_request = Some(CoreStartRequest::default());
        state.active_clash_api_secret = Some("fixture-only".into());
        state.crash_timestamps.push_back(100);
    }
    let status = mgr.stop().await.unwrap();
    assert_eq!(status.lifecycle, CoreLifecycleState::Stopped);
    assert!(status.started_at.is_none() && status.runtime_active_node_id.is_none());
    assert!(status.relay_port.is_none() && status.upstream_core.is_none());
    assert!(status.actual_clash_api_port.is_none() && mgr.active_clash_api_secret().is_none());
    let state = mgr.state.lock();
    assert_eq!(state.active_instance_id, 0);
    assert!(state.last_start_request.is_none() && state.crash_timestamps.is_empty());
}

#[test]
fn diagnostic_dns_snapshot_belongs_to_the_running_session() {
    let temp = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&temp.0, &temp.0);
    let remote = vec!["tls://resolver.example.org".to_owned()];
    {
        let mut state = manager.state.lock();
        state.active_effective_remote_dns = Some(remote.clone());
        state.active_effective_ipv6 = false;
        state.active_routing_mode = Some(RoutingMode::Direct);
        state.status.lifecycle = CoreLifecycleState::Running;
        state.last_start_request = Some(CoreStartRequest {
            tun_mode: Some(true),
            ..Default::default()
        });
    }
    let (status, dns) = manager.diagnostic_snapshot();
    assert_eq!(status.lifecycle, CoreLifecycleState::Running);
    let dns = dns.unwrap();
    assert!(dns.remote == remote && dns.tun && !dns.ipv6);
    assert_eq!(dns.mode, Some(RoutingMode::Direct));
    manager.state.lock().status.lifecycle = CoreLifecycleState::Stopped;
    assert!(manager.diagnostic_snapshot().1.is_none());
}

#[tokio::test]
async fn health_alert_listener_waits_for_core_warning_without_auto_failover() {
    let work = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&work.0, &work.0);
    let db = crate::storage::Database::open_in_memory().unwrap();
    let mut settings = db.get_app_settings().unwrap();
    assert!(!settings.auto_failover_enabled);
    settings.active_node_id = Some("deleted".into());
    settings.routing_mode = RoutingMode::Direct;
    db.save_app_settings(&settings).unwrap();
    let alert = Arc::new(Notify::new());
    let signal = alert.clone();
    let monitor = Arc::new(
        crate::monitor::health::HealthMonitor::new(db.clone(), manager.clone())
            .with_config(Duration::from_millis(1), Duration::from_millis(10), 1)
            .with_health_alert_callback(move |_| signal.notify_one()),
    );
    manager
        .update_lifecycle(CoreLifecycleState::Starting)
        .unwrap();
    manager
        .update_lifecycle(CoreLifecycleState::Running)
        .unwrap();
    let task = monitor.clone().start();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(monitor.get_last_result().is_none());
    settings.routing_mode = RoutingMode::Rule;
    db.save_app_settings(&settings).unwrap();
    // Twenty probe periods without user traffic must stay idle. Only the
    // actual engine stream can trigger the independent confirmation probe.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(monitor.get_last_result().is_none());
    manager.logs_buffer().push_with_level(
        Some(CoreType::SingBox),
        LogStream::Stderr,
        LogLevel::Warn,
        "connection failed",
    );
    tokio::time::timeout(Duration::from_secs(2), alert.notified())
        .await
        .expect("an alert subscriber should receive a failed health check");
    monitor.stop();
    task.await.unwrap();
    assert!(!monitor.get_last_result().unwrap().success);
    assert!(!manager.status().is_failover_active);
    assert_eq!(
        db.get_app_settings().unwrap().active_node_id,
        settings.active_node_id
    );
}

#[test]
fn reserved_mihomo_selector_names_cannot_match_an_unrelated_group() {
    let root = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&root.0, &root.0);
    let mut node = crate::parser::parse_share_link("socks5://example.org:1080").unwrap();
    node.name = "AUTO".to_owned();
    let request = manager
        .plan_start_request(
            Some(CoreType::Mihomo),
            None,
            None,
            None,
            std::slice::from_ref(&node),
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some(&node.id),
        )
        .unwrap();
    assert_eq!(request.expected_proxy_tags, ["AUTO (2)"]);
}

#[test]
fn live_listener_uses_launched_lan_settings_and_never_serializes_credentials() {
    let root = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&root.0, &root.0);
    let node = crate::parser::parse_share_link("socks5://example.org:1080").unwrap();
    let settings = AppSettings {
        allow_lan: true,
        allow_lan_username: "  user%40@local  ".into(),
        allow_lan_password: "probe:fixture%20".into(),
        http_port: Some(1081),
        system_proxy: true,
        ..Default::default()
    };
    let req = manager
        .plan_start_request(
            Some(CoreType::Xray),
            None,
            None,
            None,
            std::slice::from_ref(&node),
            &[],
            &settings,
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some(&node.id),
        )
        .unwrap();
    {
        let mut guard = manager.state.lock();
        guard.last_start_request = Some(req);
        guard.status.lifecycle = CoreLifecycleState::Running;
        guard.status.active_core = Some(CoreType::Xray);
        guard.status.actual_mixed_port = Some(17891);
    }
    let (status, listener) = manager.status_with_listener();
    assert!(!serde_json::to_string(&status)
        .unwrap()
        .contains("probe:fixture%20"));
    let url = crate::service::runtime::build_updater_proxy_url(&status, listener.as_ref());
    assert_eq!(
        url.as_deref(),
        Some("socks5h://user%2540%40local:probe%3Afixture%2520@127.0.0.1:17891")
    );
    manager.state.lock().status.lifecycle = CoreLifecycleState::Stopped;
    assert!(manager.status_with_listener().1.is_none());
}
