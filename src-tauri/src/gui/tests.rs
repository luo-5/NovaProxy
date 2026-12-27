use super::*;
use crate::model;

fn sample_sub(update_interval_mins: Option<u32>, updated_at: Option<i64>) -> model::Subscription {
    model::Subscription {
        id: "sub-1".to_string(),
        name: "Sample".to_string(),
        url: "https://example.com/sub".to_string(),
        enabled: true,
        user_agent: None,
        update_interval_mins,
        use_proxy: false,
        updated_at,
        upload: None,
        download: None,
        total: None,
        expire: None,
        home_url: None,
        sort_order: 0,
        allow_insecure_http: false,
    }
}

#[test]
fn test_subscription_refresh_modes_and_seconds_unit() {
    let now = 1_800_000_000i64;

    // Manual (None or Some(0)) never auto-refreshes
    for mode in [None, Some(model::SUBSCRIPTION_REFRESH_MANUAL)] {
        let sub = sample_sub(mode, Some(0));
        assert!(!should_auto_refresh_subscription(&sub, now, true));
        assert!(!should_auto_refresh_subscription(&sub, now, false));
    }

    // Startup-only (Some(1)) refreshes only on startup pass
    let startup_sub = sample_sub(Some(model::SUBSCRIPTION_REFRESH_ON_STARTUP), Some(now));
    assert!(should_auto_refresh_subscription(&startup_sub, now, true));
    assert!(!should_auto_refresh_subscription(&startup_sub, now, false));

    // Disabled or local subscriptions never auto-refresh
    let mut disabled = sample_sub(Some(model::SUBSCRIPTION_REFRESH_ON_STARTUP), Some(0));
    disabled.enabled = false;
    assert!(!should_auto_refresh_subscription(&disabled, now, true));
    let mut local = sample_sub(Some(60), Some(0));
    local.url = format!("{}local.yaml", crate::parser::LOCAL_CONFIG_URL_PREFIX);
    assert!(!should_auto_refresh_subscription(&local, now, false));

    // Periodic (Some(720)): respects second-level timestamps (fixes ms vs s 5-min storm bug)
    let fresh_periodic = sample_sub(Some(720), Some(now - 300));
    assert!(!should_auto_refresh_subscription(
        &fresh_periodic,
        now,
        true
    ));
    assert!(!should_auto_refresh_subscription(
        &fresh_periodic,
        now,
        false
    ));

    let due_periodic = sample_sub(Some(720), Some(now - 720 * 60));
    assert!(should_auto_refresh_subscription(&due_periodic, now, false));

    // Legacy millisecond timestamps are normalized to seconds
    let fresh_ms = sample_sub(Some(720), Some((now - 300) * 1000));
    assert!(!should_auto_refresh_subscription(&fresh_ms, now, false));
    let due_ms = sample_sub(Some(720), Some((now - 720 * 60) * 1000));
    assert!(should_auto_refresh_subscription(&due_ms, now, false));
}

#[test]
fn test_resolve_cores_dir_prefers_portable_exe_sibling() {
    let root =
        std::env::temp_dir().join(format!("novaproxy_cores_dir_test_{}", uuid::Uuid::new_v4()));
    let bin = model::CoreType::SingBox.binary_name();

    // Scenario A: portable exe sibling contains core binary, no resource_dir
    let exe_a = root.join("case_a").join("exe");
    let exe_a_cores = exe_a.join("resources").join("cores");
    std::fs::create_dir_all(&exe_a_cores).unwrap();
    std::fs::write(exe_a_cores.join(bin), b"stub").unwrap();
    let manifest_a = root.join("case_a").join("manifest");
    assert_eq!(
        resolve_cores_dir_from_candidates(Some(&exe_a), None, &manifest_a),
        exe_a_cores
    );

    // Scenario B: both exe sibling and resource_dir contain core binary -> exe sibling wins
    let exe_b = root.join("case_b").join("exe");
    let exe_b_cores = exe_b.join("resources").join("cores");
    let res_b = root.join("case_b").join("res");
    let res_b_cores = res_b.join("resources").join("cores");
    std::fs::create_dir_all(&exe_b_cores).unwrap();
    std::fs::create_dir_all(&res_b_cores).unwrap();
    std::fs::write(exe_b_cores.join(bin), b"portable").unwrap();
    std::fs::write(res_b_cores.join(bin), b"system").unwrap();
    let manifest_b = root.join("case_b").join("manifest");
    assert_eq!(
        resolve_cores_dir_from_candidates(Some(&exe_b), Some(&res_b), &manifest_b),
        exe_b_cores
    );

    // Scenario C: empty exe sibling dir does not shadow resource_dir with real binary
    let exe_c = root.join("case_c").join("exe");
    let exe_c_cores = exe_c.join("resources").join("cores");
    let res_c = root.join("case_c").join("res");
    let res_c_cores = res_c.join("resources").join("cores");
    std::fs::create_dir_all(&exe_c_cores).unwrap();
    std::fs::create_dir_all(&res_c_cores).unwrap();
    std::fs::write(res_c_cores.join(bin), b"system").unwrap();
    let manifest_c = root.join("case_c").join("manifest");
    assert_eq!(
        resolve_cores_dir_from_candidates(Some(&exe_c), Some(&res_c), &manifest_c),
        res_c_cores
    );

    // Scenario D: neither exe_dir nor resource_dir exists -> falls back to manifest_dir
    let exe_d = root.join("case_d").join("missing_exe");
    let res_d = root.join("case_d").join("missing_res");
    let manifest_d = root.join("case_d").join("manifest");
    assert_eq!(
        resolve_cores_dir_from_candidates(Some(&exe_d), Some(&res_d), &manifest_d),
        manifest_d.join("resources").join("cores")
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn desktop_shutdown_signals_pending_work_and_flushes_queued_logs() {
    let root = crate::test_support::WorkDir::new();
    let db = Database::open_in_memory().unwrap();
    let state = AppState {
        core_manager: CoreManager::new(&root.0, root.0.join("runtime")),
        sysproxy_manager: SystemProxyManager::new(),
        traffic_stats: TrafficStatsRecorder::new(db.clone()),
        db,
        app_data_dir: root.0.clone(),
        app_update_cancel: Default::default(),
        app_update_in_progress: Default::default(),
        exit_check_cancel: Default::default(),
        deep_link_tickets: Default::default(),
    };
    let probe = state.exit_check_cancel.start_new();
    let logs = root.0.join("logs");
    state
        .core_manager
        .attach_log_writer(PersistentLogWriter::open(&logs).unwrap());
    state
        .core_manager
        .logs_buffer()
        .push(None, monitor::LogStream::System, "退出前最后一条日志");
    shutdown_managed_runtime(&state);
    assert!(probe.is_cancelled());
    assert!(state.app_update_cancel.load(Ordering::SeqCst));
    let text = std::fs::read_to_string(logs.join("novaproxy.log")).unwrap();
    assert!(text.contains("退出前最后一条日志"));
}
