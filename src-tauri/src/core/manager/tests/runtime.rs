use super::*;

#[tokio::test]
async fn test_core_manager_start_stop_and_realtime_logs() {
    let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores");
    if !cores_dir.join(CoreType::SingBox.binary_name()).exists() {
        return;
    }

    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(cores_dir, &work.0);

    let port = find_available_port(29890, false).unwrap();
    let status = mgr
        .start(CoreStartRequest {
            core_type: Some(CoreType::SingBox),
            config_json: Some(default_minimal_singbox_config(port)),
            mixed_port: Some(port),
            allow_lan: Some(false),
            auto_port_fallback: Some(true),
            ..Default::default()
        })
        .await
        .expect("start sing-box minimal config");

    assert_eq!(status.lifecycle, CoreLifecycleState::Running);
    assert_eq!(status.active_core, Some(CoreType::SingBox));
    assert_eq!(status.actual_mixed_port, Some(port));
    assert!(status.pid.unwrap_or(0) > 0);

    // The manager emits its own running record synchronously before start resolves.
    assert!(!mgr.is_config_dirty());
    assert!(!mgr.logs(None, None).is_empty());

    let stopped = mgr.stop().await.expect("stop sing-box");
    assert_eq!(stopped.lifecycle, CoreLifecycleState::Stopped);
    assert!(stopped.pid.is_none());
}

#[tokio::test]
async fn test_core_manager_multi_core_relay_start_and_stop() {
    let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores");
    if !cores_dir.join(CoreType::SingBox.binary_name()).exists()
        || !cores_dir.join(CoreType::Xray.binary_name()).exists()
    {
        return;
    }

    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(cores_dir, &work.0);

    let mixed_port = find_available_port(29910, false).unwrap();
    let api_port = find_available_port(29960, false).unwrap();
    let mut settings = AppSettings {
        mixed_port,
        clash_api_port: api_port,
        ..Default::default()
    };
    settings.tun_mode = false;
    let dns = DnsSettings {
        fake_ip: false,
        ..Default::default()
    };
    let routing = RoutingSettings {
        ads_block: false,
        cn_direct: false,
        ..Default::default()
    };

    let xhttp_node = ProxyNode {
        id: "relay-live-xhttp".to_string(),
        name: "Live XHTTP Relay".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: crate::model::ProtocolType::Vless,
        tls: Some(crate::model::TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            ..Default::default()
        }),
        transport: Some(TransportConfig::Xhttp {
            host: Some("cdn.example.invalid".to_string()),
            path: "/xhttp".to_string(),
            mode: Some("auto".to_string()),
            extra: None,
        }),
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: None,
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

    let req = mgr
        .plan_start_request(
            None,
            Some(mixed_port),
            Some(false),
            Some(true),
            &[xhttp_node],
            &[],
            &settings,
            &dns,
            &routing,
            Some("relay-live-xhttp"),
        )
        .expect("plan relay start");

    // A subscription may commit after rendering but before launch (e.g. while
    // the installer verifies the second core). Those edits are not in req.
    assert!(serde_json::to_value(&req)
        .unwrap()
        .get("planned_generation")
        .is_none());
    mgr.mark_config_dirty();
    let status = mgr.start(req).await.expect("start dual-core relay");
    let dirty = mgr.is_config_dirty();
    assert_eq!(status.lifecycle, CoreLifecycleState::Running);
    assert_eq!(status.active_core, Some(CoreType::SingBox));
    assert_eq!(status.upstream_core, Some(CoreType::Xray));
    assert!(status.pid.unwrap_or(0) > 0);
    assert!(status.upstream_pid.unwrap_or(0) > 0);

    tokio::time::sleep(Duration::from_millis(350)).await;
    let still_running = mgr.status();
    assert_eq!(
        still_running.lifecycle,
        CoreLifecycleState::Running,
        "both sing-box and xray must stay alive past startup: logs={:?}",
        mgr.logs(None, None)
    );

    let stopped = mgr.stop().await.expect("stop dual-core relay");
    assert_eq!(stopped.lifecycle, CoreLifecycleState::Stopped);
    assert!(stopped.pid.is_none());
    assert!(stopped.upstream_pid.is_none());
    assert!(
        dirty,
        "launching an old plan silently acknowledged a later edit"
    );
}
fn sleeping_child() -> tokio::process::Child {
    #[cfg(target_os = "windows")]
    let child = tokio::process::Command::new("ping")
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn dummy ping child");
    #[cfg(not(target_os = "windows"))]
    let child = tokio::process::Command::new("sleep")
        .arg("30")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn dummy sleep child");

    child
}

#[tokio::test]
async fn test_running_child_drop_terminates_live_subprocess() {
    let child = sleeping_child();
    let pid = child.id().expect("child should have pid");
    let job = JobObject::new().expect("create job object");
    let _ = job.assign_pid(pid);
    {
        let _guard = RunningChild {
            instance_id: 1,
            child: PrimaryChild::Local(Box::new(child)),
            upstream_child: None,
            upstream_core: None,
            _job: job,
        };
        // Drop _guard immediately without calling stop()
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Verify process is no longer alive (best-effort OS check)
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output();
        if let Ok(output) = out {
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(
                !text.contains(&pid.to_string()),
                "child pid {pid} should have been terminated on RunningChild drop"
            );
        }
    }
}

#[tokio::test]
async fn test_collect_startup_exit_detail_drains_pipe_and_prioritizes_fatal() {
    use tokio::io::AsyncWriteExt;

    let test_root = std::env::temp_dir().join(format!(
        "novaproxy_test_startup_detail_{}",
        uuid::Uuid::new_v4()
    ));
    let mgr = CoreManager::new(test_root.join("cores"), test_root.join("work"));
    let since_seq = mgr.logs.latest_seq();

    let (mut writer, reader) = tokio::io::duplex(4096);
    let handle = mgr.spawn_pipe_log_reader(CoreType::SingBox, LogStream::Stderr, reader);
    writer
        .write_all(
            b"INFO starting core\n\
WARN something non-fatal\n\
FATAL[0000] start service:   reality verification\tfailed\n\
INFO trailing shutdown line\n",
        )
        .await
        .expect("write simulated stderr");
    writer.shutdown().await.expect("close writer");
    drop(writer);

    let detail = mgr
        .collect_startup_exit_detail(CoreType::SingBox, since_seq, vec![handle])
        .await
        .expect("should extract FATAL detail");
    assert_eq!(
        detail,
        "FATAL[0000] start service: reality verification failed"
    );
    let reason = format_startup_exit_reason(
        "Core sing-box exited prematurely during startup (exit code: Some(1))".to_string(),
        Some(detail),
    );
    assert!(reason.contains("reality verification failed"));

    // Verify safe truncation on long multi-byte Chinese text without panicking
    let long_cn = "致命错误".repeat(100);
    let truncated = normalize_and_truncate_detail(&long_cn).expect("truncated detail");
    assert!(truncated.ends_with("..."));
    assert_eq!(
        truncated.chars().count(),
        STARTUP_FAILURE_DETAIL_MAX_CHARS + 3
    );
    let _ = std::fs::remove_dir_all(&test_root);
}

#[tokio::test]
async fn stop_cancels_inflight_ruleset_refill_and_closes_authenticated_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&tmp.0, &tmp.0);
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    {
        let mut guard = mgr.state.lock();
        guard.active_instance_id = 17;
        guard.status.instance_id = Some(17);
        guard.status.begin_rulesets(vec!["ads".into()]);
        guard.status.lifecycle = CoreLifecycleState::Running;
        guard.status.active_core = Some(CoreType::SingBox);
        guard.status.actual_mixed_port = Some(proxy.local_addr().unwrap().port());
        guard.active_routing_mode = Some(RoutingMode::Rule);
        guard.last_start_request = Some(CoreStartRequest {
            allow_lan: Some(true),
            allow_lan_username: Some("mock".into()),
            allow_lan_password: Some("test".into()),
            ..Default::default()
        });
    }
    *mgr.child_holder.lock().await = Some(RunningChild {
        instance_id: 17,
        child: PrimaryChild::Local(Box::new(sleeping_child())),
        upstream_child: None,
        upstream_core: None,
        _job: JobObject::new().unwrap(),
    });
    let monitor = mgr.clone();
    let task = tokio::spawn(async move {
        monitor
            .monitor_child_exit(
                17,
                CoreType::SingBox,
                crate::core::rulesets::StartupRulesets::pending_for_test(),
            )
            .await;
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        let (mut socket, _) = proxy.accept().await.unwrap();
        let (line, headers, _) = crate::http_request::read_with_headers(&mut socket)
            .await
            .unwrap();
        assert!(line.starts_with("CONNECT testingcf.jsdelivr.net:443 "));
        assert!(headers
            .to_ascii_lowercase()
            .contains("proxy-authorization: basic "));
        mgr.stop().await.unwrap();
        task.await.unwrap();
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        let _ = socket.shutdown().await;
        assert!(mgr.ruleset_warning().is_none());
        assert!(!tmp.0.join("rulesets").exists());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn refill_changes_only_the_active_instances_pending_state() {
    let tmp = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&tmp.0, &tmp.0);
    #[derive(Default)]
    struct Events {
        detail: Mutex<Option<RulesetPhase>>,
        lifecycle: AtomicU64,
    }
    impl CoreEventSink for Events {
        fn on_log(&self, _: &CoreLogEntry) {}
        fn on_status_change(&self, _: &CoreStatusInfo) {
            self.lifecycle.fetch_add(1, Ordering::Relaxed);
        }
        fn on_runtime_detail(&self, status: &CoreStatusInfo) {
            *self.detail.lock() = status.ruleset_phase;
        }
    }
    let events = Arc::new(Events::default());
    mgr.set_event_sink(events.clone());
    let start_session = |id, items| {
        let mut state = mgr.state.lock();
        state.active_instance_id = id;
        state.active_routing_mode = Some(RoutingMode::Rule);
        state.status.lifecycle = CoreLifecycleState::Running;
        state.status.pid = Some(42); // A PID may be reused.
        state.status.instance_id = Some(id);
        state.status.begin_rulesets(items);
    };
    start_session(1, vec!["ads".into()]);
    let mut changes = mgr.status_changes();
    assert_eq!(
        mgr.status().ruleset_phase,
        Some(RulesetPhase::FallbackRefilling)
    );
    mgr.finish_refill(1, CoreType::SingBox, 1, 1);
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    let pending = mgr.status();
    assert_eq!(pending.pid, Some(42));
    assert_eq!(pending.instance_id, Some(1));
    assert_eq!(
        pending.ruleset_phase,
        Some(RulesetPhase::RefilledPendingRestart)
    );
    assert!(pending.ruleset_requires_restart);
    assert_eq!(*events.detail.lock(), pending.ruleset_phase);
    assert_eq!(events.lifecycle.load(Ordering::Relaxed), 0);
    assert_eq!(pending.ruleset_degraded_items.unwrap(), ["ads"]);
    assert!(pending.ruleset_warning.unwrap().contains("重启"));
    mgr.finish_refill(1, CoreType::SingBox, 0, 1);
    assert!(!changes.has_changed().unwrap());

    start_session(2, vec!["cn-ip".into(), "cn-domain".into()]);
    mgr.finish_refill(1, CoreType::SingBox, 1, 1);
    assert!(!changes.has_changed().unwrap());
    mgr.finish_refill(2, CoreType::SingBox, 1, 2);
    let failed = mgr.status();
    assert_eq!(failed.ruleset_phase, Some(RulesetPhase::FallbackFailed));
    assert!(!failed.ruleset_requires_restart);
    assert!(failed.ruleset_warning.unwrap().contains("部分"));

    start_session(3, vec![]);
    assert_eq!(mgr.status().ruleset_phase, Some(RulesetPhase::Complete));
    assert!(mgr.status().ruleset_degraded_items.is_none());
    assert!(mgr.ruleset_warning().is_none());
    start_session(4, vec!["custom".into()]);
    mgr.finish_refill(4, CoreType::SingBox, 1, 1);
    let stopped = mgr.stop().await.unwrap();
    mgr.finish_refill(4, CoreType::SingBox, 1, 1);
    assert_eq!(stopped.ruleset_phase, None);
    assert_eq!(mgr.status().instance_id, None);
    assert!(!mgr.status().ruleset_requires_restart);
    assert!(mgr.status().ruleset_warning.is_none());
}

// Companion to tests/core_intent_matrix_test.rs. Cache rewriting and the
// transition into the running state are deliberately private to the manager.
#[tokio::test]
async fn cold_start_intent_and_phase() {
    use crate::core::rulesets::StartupRulesets;
    use serde_json::{json, Value};
    let tmp = crate::test_support::WorkDir::new();
    let hop = crate::parser::parse_share_link("socks5://192.0.2.2:1080#hop").unwrap();
    let offline_cidrs = json!(crate::generator::cn_ip::cn_cidrs());
    assert!(!offline_cidrs.as_array().unwrap().is_empty());
    for core in [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray] {
        let raw = crate::generator::generate_core_config(
            core,
            std::slice::from_ref(&hop),
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some(&hop.id),
        )
        .unwrap();
        let mut startup = StartupRulesets::offline_for_test();
        let config = startup.prepare(core, &raw, &tmp.0).await.unwrap();
        let mut status = CoreStatusInfo::default();
        let mut items = startup.degraded_items();
        items.sort();
        status.begin_rulesets(items.clone());
        assert!(!status.ruleset_requires_restart);

        if core == CoreType::Xray {
            // Standalone Xray has no downloadable default providers.
            assert_eq!(config, raw);
            assert_eq!(status.ruleset_phase, Some(RulesetPhase::Complete));
            assert!(status.ruleset_degraded_items.is_none());
            continue;
        }
        assert_eq!(items, ["ads", "cn-domain", "cn-ip"]);
        assert_eq!(status.ruleset_phase, Some(RulesetPhase::FallbackRefilling));
        assert_eq!(status.ruleset_degraded_items, Some(items));
        assert_eq!(startup.wait, Duration::ZERO);
        if core == CoreType::SingBox {
            let root: Value = serde_json::from_str(&config).unwrap();
            let sets = root["route"]["rule_set"].as_array().unwrap();
            assert_eq!(sets.len(), 2);
            assert!(sets.iter().all(|s| s["type"] == "inline"));
            let entry = |name: &str| sets.iter().find(|s| s["tag"] == name).unwrap();
            assert_eq!(
                entry("geosite-cn")["rules"][0]["domain_suffix"],
                json!(["cn"])
            );
            assert_eq!(entry("geoip-cn")["rules"][0]["ip_cidr"], offline_cidrs);
            let rules = root["route"]["rules"].as_array().unwrap();
            assert!(rules
                .iter()
                .any(|r| r["rule_set"] == json!(["geosite-cn", "geoip-cn"])
                    && r["outbound"] == "direct"));
            assert!(!config.contains("geosite-ads"));
        } else {
            let root: Value = serde_yaml::from_str(&config).unwrap();
            let providers = &root["rule-providers"];
            assert_eq!(providers.as_object().unwrap().len(), 2);
            assert_eq!(providers["cn-domain"]["type"], "inline");
            assert_eq!(providers["cn-domain"]["payload"], json!(["+.cn"]));
            assert_eq!(providers["cn-ip"]["type"], "inline");
            assert_eq!(providers["cn-ip"]["payload"], offline_cidrs);
            assert!(root["rules"]
                .as_array()
                .unwrap()
                .contains(&json!("RULE-SET,cn-ip,DIRECT,no-resolve")));
            assert!(!config.contains("ads-domain"));
        }
    }
}

#[tokio::test]
async fn cancelled_stop_finishes_even_if_child_holder_was_busy() {
    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&work.0, &work.0);
    for retry in [true, false] {
        mgr.update_lifecycle(CoreLifecycleState::Starting).unwrap();
        mgr.update_lifecycle(CoreLifecycleState::Running).unwrap();
        let holder = mgr.child_holder.lock().await;
        let mut stop = Box::pin(mgr.stop());
        tokio::select! {
            biased;
            _ = &mut stop => panic!("child holder is still locked"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(mgr.status().lifecycle, CoreLifecycleState::Stopping);
        let mut changes = mgr.status_changes();
        drop(stop);
        drop(holder);
        tokio::time::timeout(Duration::from_secs(3), async {
            if retry {
                mgr.stop()
                    .await
                    .expect("shutdown must be able to resume an interrupted stop");
            }
            while mgr.status().lifecycle != CoreLifecycleState::Stopped {
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("interrupted stop should finish without another command");
    }
}

#[test]
fn hot_switch_and_runtime_warnings_emit_detail_only_without_lifecycle_status_change() {
    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&work.0, &work.0);
    #[derive(Default)]
    struct Sink {
        lifecycle_calls: AtomicU64,
        detail_calls: AtomicU64,
    }
    impl CoreEventSink for Sink {
        fn on_log(&self, _: &CoreLogEntry) {}
        fn on_status_change(&self, _: &CoreStatusInfo) {
            self.lifecycle_calls.fetch_add(1, Ordering::SeqCst);
        }
        fn on_runtime_detail(&self, _: &CoreStatusInfo) {
            self.detail_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    {
        let mut guard = mgr.state.lock();
        guard.status.lifecycle = CoreLifecycleState::Running;
        guard.active_effective_ipv6 = true;
    }
    let sink = Arc::new(Sink::default());
    mgr.set_event_sink(sink.clone());

    mgr.record_hot_switch(CoreType::SingBox, "node-a", CoreStartRequest::default());
    mgr.record_failover_hot_switch(
        CoreType::SingBox,
        "node-a",
        "node-b",
        "probe timeout",
        CoreStartRequest::default(),
    );
    mgr.clear_deleted_preferred_failover("node-b");
    mgr.inspect_core_output_line("WARN ipv4 forwarding is enabled on eth0");
    for _ in 0..3 {
        mgr.inspect_core_output_line("ERROR remote error: no ipv4 address available");
    }

    assert_eq!(sink.lifecycle_calls.load(Ordering::SeqCst), 0);
    assert_eq!(sink.detail_calls.load(Ordering::SeqCst), 5);
    let snap = mgr.status();
    assert_eq!(snap.preferred_node_id.as_deref(), Some("node-b"));
    assert!(!snap.is_failover_active);
    assert!(snap.tun_routing_warning.is_some());
    assert!(snap.ipv6_egress_warning.is_some());
}
