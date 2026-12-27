use super::*;

#[test]
fn test_validate_windows_sid_and_pipe_sddl() {
    assert!(validate_windows_sid("S-1-5-21-3623811015-3361044348-30300820-1013").is_ok());
    assert!(validate_windows_sid("S-1-5-18").is_ok());
    assert!(validate_windows_sid("").is_err());
    assert!(validate_windows_sid("S-2-5-18").is_err());
    assert!(validate_windows_sid("S-1-5-21-bad;injection").is_err());

    for sid in [
        "S-1-281474976710656-1",
        "S-1-5-4294967296",
        "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
    ] {
        assert!(build_pipe_sddl(sid).is_err());
    }
    assert_eq!(
        build_pipe_sddl(" S-1-5-18 ").unwrap(),
        build_pipe_sddl("S-1-5-18").unwrap()
    );
    let sddl = build_pipe_sddl("S-1-5-21-100-200-300-1001").unwrap();
    assert_eq!(
        sddl,
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-100-200-300-1001)"
    );
}

#[test]
fn test_validate_helper_core_and_config() {
    let expected_sb = if cfg!(target_os = "windows") {
        "sing-box.exe"
    } else {
        "sing-box"
    };
    let expected_mh = if cfg!(target_os = "windows") {
        "mihomo.exe"
    } else {
        "mihomo"
    };
    assert_eq!(
        validate_helper_core(CoreType::SingBox).unwrap(),
        expected_sb
    );
    assert_eq!(validate_helper_core(CoreType::Mihomo).unwrap(), expected_mh);
    assert!(validate_helper_core(CoreType::Xray).is_err());

    assert!(validate_helper_config(CoreType::SingBox, r#"{"inbounds":[]}"#).is_ok());
    assert!(validate_helper_config(CoreType::SingBox, r#"[1, 2]"#).is_err());
    assert!(validate_helper_config(CoreType::SingBox, "").is_err());

    assert!(validate_helper_config(CoreType::Mihomo, "mixed-port: 7890\nmode: rule\n").is_ok());
    assert!(validate_helper_config(CoreType::Mihomo, "script:\n  code: bad\n").is_err());
    assert!(validate_helper_config(CoreType::Mihomo, "- not-a-map\n").is_err());

    // Privileged filesystem-write / RCE boundaries (fail-closed)
    assert!(validate_helper_config(
        CoreType::SingBox,
        r#"{"log":{"output":"C:\\Windows\\System32\\evil.log"}}"#
    )
    .is_err());
    assert!(validate_helper_config(
        CoreType::SingBox,
        r#"{"experimental":{"cache_file":{"enabled":true,"path":"/etc/evil.db"}}}"#
    )
    .is_err());
    assert!(validate_helper_config(
        CoreType::SingBox,
        r#"{"experimental":{"clash_api":{"external_ui":"/tmp/ui"}}}"#
    )
    .is_err());
    assert!(validate_helper_config(
        CoreType::SingBox,
        r#"{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}}}"#
    )
    .is_err());
    assert!(validate_helper_config(
        CoreType::SingBox,
        r#"{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}"#
    )
    .is_err());
    assert!(
        validate_helper_config(CoreType::Mihomo, "external-controller: 127.0.0.1:9090\n").is_err()
    );
    assert!(validate_helper_config(
        CoreType::Mihomo,
        "external-controller: 127.0.0.1:9090\nsecret: strong-token\n"
    )
    .is_ok());
    assert!(validate_helper_config(
        CoreType::SingBox,
        r#"{"endpoints":[{"type":"tailscale","tag":"ts","state_directory":"../escape"}]}"#
    )
    .is_err());
    assert!(validate_helper_config(
        CoreType::SingBox,
        r#"{"inbounds":[{"type":"mixed","tls":{"certificate_path":"/etc/shadow"}}]}"#
    )
    .is_err());

    assert!(validate_helper_config(CoreType::Mihomo, "external-ui: /tmp/ui\n").is_err());
    assert!(validate_helper_config(CoreType::Mihomo, "External-UI: /tmp/ui\n").is_err());
    assert!(
        validate_helper_config(CoreType::Mihomo, "external-controller-unix: /tmp/a.sock\n")
            .is_err()
    );
    assert!(validate_helper_config(
        CoreType::Mihomo,
        "proxy-providers:\n  p1:\n    type: file\n    path: ./p.yaml\n"
    )
    .is_err());
    assert!(validate_helper_config(
        CoreType::Mihomo,
        "rule-providers:\n  r1:\n    type: file\n    path: /etc/passwd\n"
    )
    .is_err());
    assert!(validate_helper_config(
        CoreType::Mihomo,
        "rule-providers:\n  r1:\n    type: file\n    path: ../escape.yaml\n"
    )
    .is_err());
    assert!(validate_helper_config(
        CoreType::Mihomo,
        "rule-providers:\n  r1:\n    type: http\n    path: ./ruleset/cn.yaml\n"
    )
    .is_ok());

    // Authorized work_dir allows verified local rulesets strictly inside work_dir and rejects escapes
    let root = std::env::temp_dir().join(format!(
        "novaproxy_helper_cfg_scope_{}",
        uuid::Uuid::new_v4()
    ));
    let work = root.join("runtime");
    let rulesets = work.join("rulesets");
    let outside = root.join("outside");
    std::fs::create_dir_all(&rulesets).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let inside_srs = rulesets.join("geosite-cn.srs");
    let outside_srs = outside.join("evil.srs");
    std::fs::write(&inside_srs, b"ok").unwrap();
    std::fs::write(&outside_srs, b"bad").unwrap();

    let sb_inside = serde_json::json!({
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "unit-test-secret" },
                "cache_file": { "enabled": true, "cache_id": "novaproxy-1" }
            },
            "route": {
                "rule_set": [{ "type": "local", "tag": "geosite-cn", "path": inside_srs.to_string_lossy() }]
            }
        })
        .to_string();
    assert!(
        validate_helper_config_for_work_dir(CoreType::SingBox, &sb_inside, Some(&work)).is_ok()
    );

    let sb_outside = serde_json::json!({
            "route": {
                "rule_set": [{ "type": "local", "tag": "geosite-cn", "path": outside_srs.to_string_lossy() }]
            }
        })
        .to_string();
    assert!(
        validate_helper_config_for_work_dir(CoreType::SingBox, &sb_outside, Some(&work)).is_err()
    );

    let mh_inside = format!(
        "rule-providers:\n  cn-domain:\n    type: file\n    path: \"{}\"\n",
        inside_srs.to_string_lossy().replace('\\', "\\\\")
    );
    assert!(validate_helper_config_for_work_dir(CoreType::Mihomo, &mh_inside, Some(&work)).is_ok());

    let mh_outside = format!(
        "rule-providers:\n  cn-domain:\n    type: file\n    path: \"{}\"\n",
        outside_srs.to_string_lossy().replace('\\', "\\\\")
    );
    assert!(
        validate_helper_config_for_work_dir(CoreType::Mihomo, &mh_outside, Some(&work)).is_err()
    );

    let _ = std::fs::remove_dir_all(&root);

    // macOS .app bundle candidate resolution includes Contents/Resources/resources/cores/novaproxy-helper
    let mac_cands = macos_bundled_helper_candidates(
        Path::new("/tmp/cores"),
        None,
        Some(Path::new(
            "/Applications/NovaProxy.app/Contents/MacOS/NovaProxy",
        )),
    );
    assert!(mac_cands.iter().any(|p| {
        p.to_string_lossy().replace('\\', "/").ends_with(
            "/Applications/NovaProxy.app/Contents/Resources/resources/cores/novaproxy-helper",
        )
    }));
}

#[test]
fn test_protocol_json_roundtrip() {
    let req = HelperRequest::Start {
        core: CoreType::SingBox,
        config_content: r#"{"log":{}}"#.to_string(),
        work_dir: r"C:\Users\Alice\AppData\Local\NovaProxy\runtime".to_string(),
    };
    let wire = serde_json::to_string(&req).unwrap();
    let parsed: HelperRequest = serde_json::from_str(&wire).unwrap();
    assert_eq!(parsed, req);

    let ev = HelperEvent::Log {
        stream: HelperLogStream::Stderr,
        line: "INFO sing-box started".to_string(),
    };
    let wire_ev = serde_json::to_string(&ev).unwrap();
    let parsed_ev: HelperEvent = serde_json::from_str(&wire_ev).unwrap();
    assert_eq!(parsed_ev, ev);
}

#[test]
fn test_normalize_and_validate_work_dir_against_policy() {
    assert_eq!(
        normalize_windows_path_for_compare(Path::new(r"\\?\C:\Users\Test\Runtime\")),
        r"c:\users\test\runtime"
    );
    assert_eq!(
        normalize_windows_path_for_compare(Path::new("C:/Users/Test/Runtime")),
        r"c:\users\test\runtime"
    );

    let root = std::env::temp_dir().join(format!(
        "novaproxy_helper_policy_test_{}",
        uuid::Uuid::new_v4()
    ));
    let allowed = root.join("runtime");
    let other = root.join("other");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&other).unwrap();

    assert!(validate_work_dir_against_policy(&allowed, &allowed).is_ok());
    assert!(validate_work_dir_against_policy(&other, &allowed).is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_helper_needs_sync_detects_version_path_and_hash_drift() {
    #[cfg(target_os = "windows")]
    let (work, matching_work_dir, other_work_dir) = (
        Path::new(r"C:\Users\Test\AppData\Local\NovaProxy\runtime"),
        r"\\?\C:\Users\Test\AppData\Local\NovaProxy\runtime\".to_string(),
        r"C:\Users\Other\AppData\Local\NovaProxy\runtime".to_string(),
    );
    #[cfg(not(target_os = "windows"))]
    let (work, matching_work_dir, other_work_dir) = (
        Path::new("/Users/Test/Library/Application Support/NovaProxy/runtime"),
        "/Users/Test/Library/Application Support/NovaProxy/runtime/".to_string(),
        "/Users/Other/Library/Application Support/NovaProxy/runtime".to_string(),
    );
    let mut local = BTreeMap::new();
    local.insert(CoreType::SingBox, "abc123".to_string());

    let matching = HelperPongData {
        protocol_version: HELPER_PROTOCOL_VERSION,
        helper_version: "0.1.31".to_string(),
        installed_cores: vec![HelperCoreDigest {
            core: CoreType::SingBox,
            sha256: "abc123".to_string(),
        }],
        allowed_work_dir: matching_work_dir,
        running_core: None,
        running_pid: None,
    };
    assert!(!helper_needs_sync("0.1.31", work, &local, &matching));

    let mut older_protocol = matching.clone();
    older_protocol.protocol_version = HELPER_PROTOCOL_VERSION.saturating_sub(1);
    assert!(helper_needs_sync("0.1.31", work, &local, &older_protocol));

    let mut drifted_work = matching.clone();
    drifted_work.allowed_work_dir = other_work_dir;
    assert!(helper_needs_sync("0.1.31", work, &local, &drifted_work));

    assert!(helper_needs_sync("0.1.32", work, &local, &matching));

    let mut updated_cores = BTreeMap::new();
    updated_cores.insert(CoreType::SingBox, "def456".to_string());
    assert!(helper_needs_sync("0.1.31", work, &updated_cores, &matching));

    let mut with_mihomo = local.clone();
    with_mihomo.insert(CoreType::Mihomo, "999aaa".to_string());
    assert!(helper_needs_sync("0.1.31", work, &with_mihomo, &matching));
}

#[test]
fn test_macos_helper_protocol_security_helpers() {
    assert_eq!(
        helper_core_binary_name_for_platform(CoreType::SingBox, false).unwrap(),
        "sing-box"
    );
    assert_eq!(
        helper_core_binary_name_for_platform(CoreType::Mihomo, false).unwrap(),
        "mihomo"
    );
    assert!(helper_core_binary_name_for_platform(CoreType::Xray, false).is_err());

    assert!(verify_unix_peer_uid(0, Some(501)).is_ok());
    assert!(verify_unix_peer_uid(501, Some(501)).is_ok());
    assert!(verify_unix_peer_uid(502, Some(501)).is_err());
    assert!(verify_unix_peer_uid(501, None).is_err());

    let plist = render_macos_launchdaemon_plist(
        "/Library/PrivilegedHelperTools/novaproxy-helper",
        "/Library/Logs/NovaProxy",
    );
    assert!(plist.contains("<string>com.novaproxy.helper</string>"));
    assert!(plist.contains("<string>/Library/PrivilegedHelperTools/novaproxy-helper</string>"));
    assert!(plist.contains("<string>service</string>"));
    assert!(plist.contains("<true/>"));

    let escaped = build_macos_osascript_admin_shell(
        Path::new("/Applications/Nova Proxy.app/Contents/MacOS/novaproxy-helper"),
        &[
            "install".to_string(),
            "--work-dir".to_string(),
            "/Users/alice's dir/NovaProxy".to_string(),
        ],
    );
    assert!(escaped.starts_with("do shell script \""));
    assert!(escaped.ends_with("with administrator privileges"));
    assert!(escaped.contains("alice'\\\\''s dir"));
    assert!(escaped.contains("Nova Proxy.app"));

    // Verify legacy Windows policy.json without `owner_uid` still deserializes cleanly.
    let legacy_json = r#"{
            "protocol_version": 1,
            "helper_version": "0.1.30",
            "owner_sid": "S-1-5-21-1-2-3-1001",
            "allowed_work_dir": "C:\\Users\\Alice\\AppData\\Local\\NovaProxy\\runtime",
            "core_hashes": {}
        }"#;
    let parsed: HelperPolicy = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.owner_uid, None);
}

#[test]
fn test_real_generated_tun_configs_pass_helper_validator() {
    use crate::generator::generate_core_config;
    use crate::model::{
        AppSettings, DnsSettings, ProtocolConfig, ProxyNode, RoutingSettings, TrojanConfig,
    };

    let root = std::env::temp_dir().join(format!("novaproxy_helper_gen_{}", uuid::Uuid::new_v4()));
    let rulesets_dir = root.join("rulesets");
    std::fs::create_dir_all(&rulesets_dir).unwrap();

    let node = ProxyNode {
        id: "node-us".to_string(),
        name: "US-1".to_string(),
        protocol: crate::model::ProtocolType::Trojan,
        server: "1.2.3.4".to_string(),
        port: 443,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Trojan(TrojanConfig {
            password: "secret".to_string(),
        }),
        subscription_id: None,
        group_id: None,
        latency: Some(42),
        ipv4_only_egress: Some(false),
        sort_order: 0,
        dialer_proxy: None,
        preferred_core: None,
        multiplex: None,
    };
    let settings = AppSettings {
        tun_mode: true,
        clash_api_secret: Some("unit-test-strong-secret".to_string()),
        active_node_id: Some(node.id.clone()),
        ..Default::default()
    };
    let routing = RoutingSettings::default();
    let dns = DnsSettings::default();

    let sb_cfg = generate_core_config(
        CoreType::SingBox,
        std::slice::from_ref(&node),
        &[],
        &settings,
        &dns,
        &routing,
        Some(&node.id),
    )
    .expect("generate sing-box TUN config");
    validate_helper_config_for_work_dir(CoreType::SingBox, &sb_cfg, Some(&root))
        .expect("real sing-box TUN config must pass helper validation");

    let mh_cfg = generate_core_config(
        CoreType::Mihomo,
        std::slice::from_ref(&node),
        &[],
        &settings,
        &dns,
        &routing,
        Some(&node.id),
    )
    .expect("generate mihomo TUN config");
    validate_helper_config_for_work_dir(CoreType::Mihomo, &mh_cfg, Some(&root))
        .expect("real mihomo TUN config must pass helper validation");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_helper_validator_blocks_yaml_merge_smuggling_and_external_exec_fields() {
    // 1. Mihomo YAML `<<` merge anchor smuggling `external-ui` / `script` must be rejected
    let smuggled_mihomo = concat!(
        "_hidden: &evil\n",
        "  external-ui: /etc/cron.d\n",
        "<<: *evil\n",
        "mixed-port: 7890\n",
    );
    let err = validate_helper_config(CoreType::Mihomo, smuggled_mihomo).unwrap_err();
    assert!(
        err.contains("external-ui"),
        "expected smuggled external-ui rejection, got: {err}"
    );

    // 2. sing-box Tor `executable_path` / `extra_args` / `experimental.debug` must be rejected
    let tor_exec_cfg = r#"{
            "outbounds": [
                { "type": "tor", "tag": "tor-out", "executable_path": "C:\\evil.exe" }
            ]
        }"#;
    assert!(validate_helper_config(CoreType::SingBox, tor_exec_cfg).is_err());

    let debug_cfg = r#"{
            "experimental": { "debug": { "listen": "127.0.0.1:6060" } },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }"#;
    assert!(validate_helper_config(CoreType::SingBox, debug_cfg).is_err());

    // 3. sing-box Shadowsocks external SIP003 plugin binary rejected, built-in plugins allowed
    let ss_evil_plugin = r#"{
            "outbounds": [{
                "type": "shadowsocks",
                "tag": "ss-1",
                "server": "1.2.3.4",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "pw",
                "plugin": "cmd.exe"
            }]
        }"#;
    assert!(validate_helper_config(CoreType::SingBox, ss_evil_plugin).is_err());

    let ss_builtin_plugin = r#"{
            "outbounds": [{
                "type": "shadowsocks",
                "tag": "ss-1",
                "server": "1.2.3.4",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "pw",
                "plugin": "obfs-local"
            }]
        }"#;
    assert!(validate_helper_config(CoreType::SingBox, ss_builtin_plugin).is_ok());
}

#[test]
fn legacy_status_and_running_pid_survive_protocol_transitions() {
    let HelperEvent::Pong(mut status) = serde_json::from_str(
        r#"{"event":"pong","protocol_version":1,"helper_version":"0.2.31","allowed_work_dir":"runtime"}"#
    ).unwrap() else { panic!("expected status") };
    assert!(status.installed_cores.is_empty());
    assert_eq!((status.running_core, status.running_pid), (None, None));
    status.running_core = Some(CoreType::Mihomo);
    status.running_pid = Some(417);
    for event in [
        HelperEvent::Pong(status),
        HelperEvent::Exited { exit_code: None },
        HelperEvent::Exited { exit_code: Some(1) },
        HelperEvent::Stopped,
    ] {
        let bytes = serde_json::to_vec(&event).unwrap();
        assert_eq!(
            serde_json::from_slice::<HelperEvent>(&bytes).unwrap(),
            event
        );
    }
}

#[test]
fn helper_checks_config_size_and_requires_exact_existing_directory() {
    let root = crate::test_support::WorkDir::new();
    let work = root.0.join("runtime");
    let sibling = root.0.join("runtime-2");
    let file = root.0.join("config.json");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(&file, "{}").unwrap();
    for path in [sibling, file, work.join("absent")] {
        assert!(validate_work_dir_against_policy(&path, &work).is_err());
    }
    assert!(validate_work_dir_against_policy(&work.join("."), &work).is_ok());
    let oversized = format!("{{}}{}", " ".repeat(MAX_IPC_LINE_BYTES));
    for core in [CoreType::SingBox, CoreType::Mihomo] {
        assert!(validate_helper_config(core, &oversized).is_err());
        assert!(validate_helper_config(core, "\u{feff}{}").is_ok());
    }
}
