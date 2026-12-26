use super::*;
use std::path::PathBuf;

fn locate_singbox_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores")
        .join(CoreType::SingBox.binary_name())
}

#[test]
fn test_port_conflict_and_auto_fallback() {
    // Bind a temporary listener on an available port to simulate port conflict
    let occupied_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    let occupied_port = occupied_listener.local_addr().unwrap().port();

    assert!(!is_port_available(occupied_port, false));

    let raw_cfg = default_minimal_singbox_config(occupied_port);

    // When auto_fallback is disabled, should return PortInUse error
    let err = resolve_and_patch_config_port(&raw_cfg, occupied_port, false, false).unwrap_err();
    assert!(matches!(err, ProcessError::PortInUse(p) if p == occupied_port));

    // When auto_fallback is enabled, should reassign to a free port and rewrite JSON
    let res = resolve_and_patch_config_port(&raw_cfg, occupied_port, false, true).unwrap();
    assert_eq!(res.requested_port, occupied_port);
    assert!(res.reassigned);
    assert_ne!(res.actual_port, occupied_port);
    assert!(res
        .config_content
        .contains(&format!("\"listen_port\": {}", res.actual_port)));
}

#[tokio::test]
async fn test_singbox_config_check_valid_and_invalid() {
    let bin = locate_singbox_binary();
    if !bin.exists() {
        return;
    }

    let temp_dir =
        std::env::temp_dir().join(format!("novaproxy_test_cfg_check_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();

    let valid_path = temp_dir.join("valid_sb.json");
    std::fs::write(&valid_path, default_minimal_singbox_config(17890)).unwrap();

    check_core_config(CoreType::SingBox, &bin, &valid_path, &temp_dir)
        .await
        .expect("valid minimal sing-box config should pass check");

    let invalid_path = temp_dir.join("invalid_sb.json");
    std::fs::write(&invalid_path, r#"{"inbounds": [{"type": "non_existent"}]}"#).unwrap();

    let err = check_core_config(CoreType::SingBox, &bin, &invalid_path, &temp_dir)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ProcessError::ConfigCheckFailed {
            core: CoreType::SingBox,
            ..
        }
    ));
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn test_job_object_kills_child_on_drop() {
    let bin = locate_singbox_binary();
    if !bin.exists() {
        return;
    }

    let temp_dir =
        std::env::temp_dir().join(format!("novaproxy_test_job_obj_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();

    let free_port = find_available_port(28900, false).unwrap();
    let cfg_path = temp_dir.join("job_test_sb.json");
    std::fs::write(&cfg_path, default_minimal_singbox_config(free_port)).unwrap();

    let job = JobObject::new().expect("create Windows JobObject");
    let mut cmd = build_core_run_command(CoreType::SingBox, &bin, &cfg_path, &temp_dir);
    let mut child = cmd.spawn().expect("spawn sing-box");
    let pid = child.id().expect("child pid");
    job.assign_pid(pid).expect("assign pid to JobObject");

    // Wait up to 2s for sing-box to bind the listening port
    let mut bound = false;
    for _ in 0..40 {
        if !is_port_available(free_port, false) {
            bound = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(bound, "sing-box should bind listening port");
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "child must still be running before JobObject drop"
    );

    // Dropping the JobObject simulates the parent UI process dying and closing its handles
    drop(job);

    // Child must exit almost immediately once the JobObject handle is closed
    let _status = tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .expect("child process should be terminated by JobObject")
        .expect("wait result");
    assert!(is_port_available(free_port, false));
}

#[test]
fn test_mihomo_yaml_port_and_controller_fallback() {
    let mixed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_mixed = mixed_listener.local_addr().unwrap().port();
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_ctrl = ctrl_listener.local_addr().unwrap().port();

    let yaml_cfg = format!(
        "mixed-port: {}\nallow-lan: false\nexternal-controller: \"127.0.0.1:{}\"\nmode: rule\n",
        occupied_mixed, occupied_ctrl
    );

    let res =
        resolve_and_patch_core_ports(CoreType::Mihomo, &yaml_cfg, occupied_mixed, false, true)
            .expect("mihomo yaml fallback");
    assert!(res.reassigned);
    assert_ne!(res.actual_port, occupied_mixed);
    assert!(res
        .config_content
        .contains(&format!("mixed-port: {}", res.actual_port)));

    let new_api_port = extract_clash_api_port(CoreType::Mihomo, &res.config_content)
        .expect("extract mihomo clash api port");
    assert_ne!(new_api_port, occupied_ctrl);
    assert_ne!(new_api_port, res.actual_port);
}

#[test]
fn test_patch_relay_outbound_port_singbox_and_mihomo() {
    let sb_cfg = r#"{
  "outbounds": [
    { "type": "socks", "tag": "relay-node", "server": "127.0.0.1", "server_port": 18889 },
    { "type": "direct", "tag": "direct" }
  ]
}"#;
    let patched_sb = patch_relay_outbound_port(CoreType::SingBox, sb_cfg, 18889, 18999);
    assert!(patched_sb.contains("18999"));
    assert!(!patched_sb.contains("18889"));

    let mh_cfg = "proxies:\n  - name: relay-node\n    type: socks5\n    server: 127.0.0.1\n    port: 18889\n";
    let patched_mh = patch_relay_outbound_port(CoreType::Mihomo, mh_cfg, 18889, 18999);
    assert!(patched_mh.contains("port: 18999"));
    assert!(!patched_mh.contains("port: 18889"));
}

#[test]
fn test_singbox_tun_first_inbound_does_not_block_mixed_port_fallback() {
    let mixed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_mixed = mixed_listener.local_addr().unwrap().port();
    let cfg = serde_json::json!({
        "inbounds": [
            { "type": "tun", "tag": "tun-in" },
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": occupied_mixed }
        ],
        "experimental": {
            "clash_api": { "external_controller": "127.0.0.1:0" }
        }
    });
    let raw = serde_json::to_string(&cfg).unwrap();
    let res = resolve_and_patch_core_ports(CoreType::SingBox, &raw, occupied_mixed, false, true)
        .expect("tun + occupied mixed port should reassign mixed port");
    assert!(res.reassigned);
    assert_ne!(res.actual_port, occupied_mixed);
    let parsed: serde_json::Value = serde_json::from_str(&res.config_content).unwrap();
    assert_eq!(
        parsed["inbounds"][1]["listen_port"].as_u64(),
        Some(u64::from(res.actual_port))
    );
}

#[test]
fn disabled_fallback_rejects_secondary_inbound_and_controller_conflicts() {
    let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let busy = occupied.local_addr().unwrap().port();
    let mixed = find_available_port(23000, false).unwrap();
    let sb = serde_json::json!({
        "inbounds":[{"listen_port":mixed}],
        "experimental":{"clash_api":{"external_controller": format!("127.0.0.1:{busy}")}}
    });
    let yaml = format!("mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{busy}\n");
    let xr = serde_json::json!({"inbounds":[{"port":mixed},{"port":busy}]});
    for (core, cfg) in [
        (CoreType::SingBox, sb.to_string()),
        (CoreType::Mihomo, yaml),
        (CoreType::Xray, xr.to_string()),
    ] {
        assert!(
            matches!(resolve_and_patch_core_ports(core, &cfg,mixed,false,false),
            Err(ProcessError::PortInUse(p)) if p == busy)
        );
    }
}

#[test]
fn secondary_ports_avoid_reserved_upstream_and_each_other() {
    let mixed = find_available_port(24000, false).unwrap();
    let relay = mixed.wrapping_add(1);
    let cfg = serde_json::json!({
        "inbounds":[{"listen_port":mixed},{"listen_port":relay}],
        "experimental":{"clash_api":{"external_controller":format!("127.0.0.1:{relay}")}}
    })
    .to_string();
    let resolve = |fallback| {
        resolve_and_patch_core_ports_with_reserved(
            CoreType::SingBox,
            &cfg,
            mixed,
            false,
            fallback,
            &[relay],
        )
    };
    assert!(matches!(resolve(false), Err(ProcessError::PortInUse(p)) if p == relay));
    let patched = resolve(true).unwrap();
    let parsed: Value = serde_json::from_str(&patched.config_content).unwrap();
    let second = parsed["inbounds"][1]["listen_port"].as_u64().unwrap();
    let api = extract_clash_api_port(CoreType::SingBox, &patched.config_content).unwrap();
    assert!(![u64::from(relay), u64::from(mixed), u64::from(api)].contains(&second));
    assert!(![mixed, relay].contains(&api));
}
