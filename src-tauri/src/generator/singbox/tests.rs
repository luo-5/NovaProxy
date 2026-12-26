use super::*;
use crate::model::node::{VlessConfig, WireGuardConfig};

#[test]
fn test_singbox_config_generation() {
    let node_vless = ProxyNode {
        id: "node-vless".to_string(),
        name: "VLESS Reality".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: crate::model::node::ProtocolType::Vless,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec!["h2".to_string()],
            fingerprint: Some("chrome".to_string()),
            reality: Some(RealityConfig {
                public_key: "dGVzdC1wdWJsaWMta2V5LTAwMDAwMDAwMDAwMDAwMDA".to_string(),
                short_id: "01234567".to_string(),
                spider_x: None,
                support_x25519mlkem768: None,
            }),
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000001".to_string(),
            flow: Some("xtls-rprx-vision".to_string()),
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

    let node_wg = ProxyNode {
        id: "node-wg".to_string(),
        name: "WireGuard".to_string(),
        server: "198.51.100.1".to_string(),
        port: 51820,
        protocol: crate::model::node::ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
            public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
            preshared_key: None,
            local_address: vec!["10.0.0.2/32".to_string()],
            reserved: None,
            mtu: Some(1408),
            workers: None,
            persistent_keepalive: None,
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 1,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let settings = AppSettings::default();
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    let cfg = generate_singbox_config(
        &[node_vless, node_wg],
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-vless"),
    )
    .unwrap();

    assert!(cfg.contains("\"mixed-in\""));
    assert!(cfg.contains("\"node-vless\""));
    assert!(cfg.contains("\"endpoints\""));
    assert!(cfg.contains("\"node-wg\""));
    assert!(cfg.contains("\"store_fakeip\": true"));
    assert!(cfg.contains("\"cache_id\": \"novaproxy-1\""));
    assert!(cfg.contains("\"interrupt_exist_connections\": true"));
}

#[test]
fn test_wireguard_psk_field_name() {
    let node_wg = ProxyNode {
        id: "node-wg".to_string(),
        name: "WireGuard".to_string(),
        server: "198.51.100.1".to_string(),
        port: 51820,
        protocol: crate::model::node::ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
            public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
            preshared_key: Some("Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=".to_string()),
            local_address: vec!["10.0.0.2/32".to_string()],
            reserved: None,
            mtu: Some(1408),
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

    let cfg = generate_singbox_config(
        &[node_wg],
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        Some("node-wg"),
    )
    .unwrap();

    assert!(cfg.contains("\"pre_shared_key\""));
    assert!(!cfg.contains("\"preshared_key\""));
}

#[test]
fn test_singbox_auto_group_isolates_domestic_and_adds_tolerance() {
    let us_node = ProxyNode {
        id: "us-1".to_string(),
        name: "US Node".to_string(),
        server: "103.226.153.1".to_string(),
        port: 443,
        protocol: crate::model::node::ProtocolType::Vless,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: None,
        }),
        subscription_id: Some("sub-1".to_string()),
        group_id: None,
        latency: Some(120),
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 1,
        multiplex: None,
        ipv4_only_egress: None,
    };
    let cn_node = ProxyNode {
        id: "cn-wg".to_string(),
        name: "GZ-WG".to_string(),
        server: "8.163.94.138".to_string(),
        port: 41820,
        protocol: crate::model::node::ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
            public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
            preshared_key: None,
            local_address: vec!["10.0.0.2/32".to_string()],
            reserved: None,
            mtu: Some(1408),
            workers: None,
            persistent_keepalive: None,
        }),
        subscription_id: None,
        group_id: None,
        latency: Some(15),
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let cfg_str = generate_singbox_config(
        &[cn_node, us_node],
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        Some("us-1"),
    )
    .unwrap();

    let cfg: serde_json::Value = serde_json::from_str(&cfg_str).unwrap();
    let outbounds = cfg["outbounds"].as_array().unwrap();
    let auto_group = outbounds
        .iter()
        .find(|o| o["tag"] == "auto" && o["type"] == "urltest")
        .expect("auto urltest outbound");
    let auto_members: Vec<&str> = auto_group["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(auto_members, vec!["us-1"]);
    assert_eq!(auto_group["tolerance"].as_u64(), Some(100));
    assert_eq!(
        auto_group["interrupt_exist_connections"].as_bool(),
        Some(false)
    );
}

#[test]
fn test_singbox_ipv4_only_and_hysteria2_real_binary_check() {
    use crate::model::node::{Hysteria2Config, TlsConfig};

    let hy2_node = ProxyNode {
        id: "hy2-1".to_string(),
        name: "US-Hy2".to_string(),
        server: "198.51.100.20".to_string(),
        port: 443,
        protocol: crate::model::node::ProtocolType::Hysteria2,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("hy2.example.invalid".to_string()),
            insecure: false,
            alpn: vec!["h3".to_string()],
            fingerprint: None,
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Hysteria2(Hysteria2Config {
            password: "secret".to_string(),
            ports: Some("20000-30000".to_string()),
            hop_interval: Some(30),
            up_mbps: Some(100),
            down_mbps: Some(500),
            obfs_type: None,
            obfs_password: None,
            disable_mtu_discovery: None,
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

    let settings = AppSettings {
        ipv6: false,
        ..Default::default()
    };
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    let cfg_str =
        generate_singbox_config(&[hy2_node], &[], &settings, &dns, &routing, Some("hy2-1"))
            .unwrap();

    let cfg: serde_json::Value = serde_json::from_str(&cfg_str).unwrap();
    let outbounds = cfg["outbounds"].as_array().unwrap();
    let hy2_out = outbounds
        .iter()
        .find(|o| o["tag"] == "hy2-1")
        .expect("hy2 outbound");
    assert_eq!(hy2_out["up_mbps"].as_u64(), Some(100));
    assert_eq!(hy2_out["down_mbps"].as_u64(), Some(500));
    assert_eq!(hy2_out["hop_interval"].as_str(), Some("30s"));
    assert_eq!(
        hy2_out["server_ports"]
            .as_array()
            .unwrap()
            .first()
            .and_then(|v| v.as_str()),
        Some("20000:30000")
    );

    let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
    assert!(dns_rules.iter().any(|r| {
        r["query_type"]
            .as_array()
            .is_some_and(|a| a.iter().any(|q| q == "AAAA"))
            && r["action"] == "predefined"
            && r["rcode"] == "NOERROR"
    }));
    let route_rules = cfg["route"]["rules"].as_array().unwrap();
    assert!(route_rules
        .iter()
        .any(|r| r["ip_version"] == 6 && r["action"] == "reject"));

    let singbox_bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores")
        .join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
    if singbox_bin.exists() {
        let tmp_path = std::env::temp_dir().join(format!(
            "novaproxy_test_sb_check_{}.json",
            std::process::id()
        ));
        std::fs::write(&tmp_path, &cfg_str).unwrap();
        let output = std::process::Command::new(&singbox_bin)
            .args(["check", "-c", tmp_path.to_string_lossy().as_ref()])
            .output()
            .expect("run sing-box check");
        let _ = std::fs::remove_file(&tmp_path);
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success(),
            "sing-box check failed: {}",
            combined
        );
        assert!(
            !combined.contains("WARN"),
            "sing-box check emitted warnings: {}",
            combined
        );
    }
}

#[test]
fn test_singbox_remote_ruleset_uses_direct_http_client_and_passes_check() {
    let node = ProxyNode {
        id: "vless-1".to_string(),
        name: "US-Reality".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        protocol: crate::model::node::ProtocolType::Vless,
        tls: None,
        transport: None,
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
    let settings = AppSettings::default();
    let dns = DnsSettings::default();

    // 1. Rule mode with remote rule-sets emits direct http_clients without detour
    let rule_cfg_str = generate_singbox_config(
        std::slice::from_ref(&node),
        &[],
        &settings,
        &dns,
        &RoutingSettings::default(),
        Some("vless-1"),
    )
    .unwrap();
    let rule_cfg: Value = serde_json::from_str(&rule_cfg_str).unwrap();
    assert_eq!(
        rule_cfg["route"]["default_http_client"],
        json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG)
    );
    let clients = rule_cfg["http_clients"]
        .as_array()
        .expect("http_clients should be present in rule mode");
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0]["tag"], json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG));
    assert!(
        clients[0].get("detour").is_none(),
        "direct http_client must omit detour field"
    );

    // 2. Global and Direct modes omit http_clients and default_http_client
    for mode in [RoutingMode::Global, RoutingMode::Direct] {
        let mode_routing = RoutingSettings {
            mode,
            ..Default::default()
        };
        let cfg_str = generate_singbox_config(
            std::slice::from_ref(&node),
            &[],
            &settings,
            &dns,
            &mode_routing,
            Some("vless-1"),
        )
        .unwrap();
        let cfg: Value = serde_json::from_str(&cfg_str).unwrap();
        assert!(cfg.get("http_clients").is_none());
        assert!(cfg["route"].get("default_http_client").is_none());
    }

    // 3. Real sing-box binary check passes with zero warnings
    let singbox_bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores")
        .join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
    if singbox_bin.exists() {
        let tmp_path =
            std::env::temp_dir().join(format!("novaproxy_test_sb_hc_{}.json", std::process::id()));
        std::fs::write(&tmp_path, &rule_cfg_str).unwrap();
        let output = std::process::Command::new(&singbox_bin)
            .args(["check", "-c", tmp_path.to_string_lossy().as_ref()])
            .output()
            .expect("run sing-box check");
        let _ = std::fs::remove_file(&tmp_path);
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success(),
            "sing-box check failed: {}",
            combined
        );
        assert!(
            !combined.contains("WARN"),
            "sing-box check emitted warnings: {}",
            combined
        );
    }
}

#[test]
fn test_singbox_forces_tls_and_server_name_fallback_for_tls_required_protocols() {
    use crate::model::ProtocolType;
    let disabled_tls = Some(TlsConfig {
        enabled: false,
        server_name: Some("   ".to_string()),
        insecure: true,
        alpn: vec![],
        fingerprint: None,
        reality: None,
        ech_config: None,
        fragment: None,
    });
    let base_node = |id: &str, proto: ProtocolType, settings: ProtocolConfig| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        server: "tls-fallback.example.com".to_string(),
        port: 443,
        protocol: proto,
        tls: disabled_tls.clone(),
        transport: None,
        settings,
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let nodes = vec![
        base_node(
            "hy1",
            ProtocolType::Hysteria,
            ProtocolConfig::Hysteria(crate::model::HysteriaConfig {
                auth_str: Some("a".to_string()),
                protocol: None,
                up_mbps: 10,
                down_mbps: 20,
                obfs: None,
                recv_window_conn: None,
                recv_window: None,
                disable_mtu_discovery: None,
            }),
        ),
        base_node(
            "hy2",
            ProtocolType::Hysteria2,
            ProtocolConfig::Hysteria2(crate::model::Hysteria2Config {
                password: "pw".to_string(),
                up_mbps: None,
                down_mbps: None,
                obfs_type: None,
                obfs_password: None,
                ports: None,
                hop_interval: None,
                disable_mtu_discovery: None,
            }),
        ),
        base_node(
            "tuic",
            ProtocolType::Tuic,
            ProtocolConfig::Tuic(crate::model::TuicConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                password: "pw".to_string(),
                congestion_control: None,
                udp_relay_mode: None,
                zero_rtt_handshake: None,
                heartbeat: None,
            }),
        ),
        base_node(
            "anytls",
            ProtocolType::AnyTls,
            ProtocolConfig::AnyTls(crate::model::AnyTlsConfig {
                password: "pw".to_string(),
                idle_session_check_interval: None,
                idle_session_timeout: None,
                min_idle_session: None,
            }),
        ),
    ];

    let cfg_str = generate_singbox_config(
        &nodes,
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        Some("hy2"),
    )
    .expect("generate singbox config");
    let parsed: Value = serde_json::from_str(&cfg_str).unwrap();
    let outbounds = parsed["outbounds"].as_array().unwrap();
    for tag in ["hy1", "hy2", "tuic", "anytls"] {
        let ob = outbounds
            .iter()
            .find(|o| o.get("tag").and_then(Value::as_str) == Some(tag))
            .unwrap_or_else(|| panic!("missing outbound {tag}"));
        assert_eq!(
            ob["tls"]["enabled"],
            json!(true),
            "{tag} must force tls.enabled=true"
        );
        assert_eq!(
            ob["tls"]["server_name"],
            json!("tls-fallback.example.com"),
            "{tag} must fallback blank server_name to node.server"
        );
        assert_eq!(
            ob["tls"]["insecure"],
            json!(true),
            "{tag} must preserve insecure flag"
        );
    }
}

#[test]
fn test_singbox_allow_lan_mandatory_auth_and_loopback_sysproxy() {
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    let off_settings = AppSettings {
        allow_lan: false,
        system_proxy: true,
        ..Default::default()
    };
    let off_cfg: Value = serde_json::from_str(
        &generate_singbox_config(&[], &[], &off_settings, &dns, &routing, None).unwrap(),
    )
    .unwrap();
    let off_mixed = off_cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "mixed-in")
        .unwrap();
    assert_eq!(off_mixed["listen"], "127.0.0.1");
    assert!(off_mixed.get("users").is_none());
    assert!(off_cfg["experimental"]["clash_api"]["external_controller"]
        .as_str()
        .unwrap()
        .starts_with("127.0.0.1:"));

    let missing_creds = AppSettings {
        allow_lan: true,
        ..Default::default()
    };
    assert!(generate_singbox_config(&[], &[], &missing_creds, &dns, &routing, None).is_err());

    let on_settings = AppSettings {
        allow_lan: true,
        allow_lan_username: "lanadmin".to_string(),
        allow_lan_password: "secret-password".to_string(),
        socks_port: Some(7891),
        http_port: Some(7892),
        system_proxy: true,
        ..Default::default()
    };
    let on_cfg: Value = serde_json::from_str(
        &generate_singbox_config(&[], &[], &on_settings, &dns, &routing, None).unwrap(),
    )
    .unwrap();
    let inbounds = on_cfg["inbounds"].as_array().unwrap();
    for tag in ["mixed-in", "socks-in", "http-in"] {
        let inb = inbounds.iter().find(|i| i["tag"] == tag).unwrap();
        assert_eq!(inb["listen"], "0.0.0.0");
        assert_eq!(
            inb["users"],
            json!([{ "username": "lanadmin", "password": "secret-password" }])
        );
    }
    assert!(on_cfg["experimental"]["clash_api"]["external_controller"]
        .as_str()
        .unwrap()
        .starts_with("127.0.0.1:"));
    let local_sp = inbounds
        .iter()
        .find(|i| i["tag"] == crate::generator::LOCAL_SYSPROXY_INBOUND_TAG);
    if !cfg!(any(target_os = "android", target_os = "ios")) {
        let local_sp = local_sp.expect("desktop loopback sysproxy inbound");
        assert_eq!(local_sp["listen"], "127.0.0.1");
        assert!(local_sp.get("users").is_none());
        assert_ne!(local_sp["listen_port"], 7890);
        assert_ne!(local_sp["listen_port"], 7891);
        assert_ne!(local_sp["listen_port"], 7892);
    } else {
        assert!(local_sp.is_none());
    }
}

#[test]
fn test_singbox_prevents_duplicate_scene_and_node_outbound_tags() {
    let mut routing = RoutingSettings {
        scene_routing_enabled: true,
        scene_groups: crate::model::routing::default_scene_groups(),
        ..Default::default()
    };
    // Inject a duplicate scene ID and a colliding node ID
    routing.scene_groups.push(routing.scene_groups[0].clone());
    let colliding_node = ProxyNode {
        id: "scene-streaming".to_string(),
        name: "Colliding Node".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        protocol: crate::model::ProtocolType::Trojan,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Trojan(crate::model::TrojanConfig {
            password: "secret".to_string(),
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
    let cfg: Value = serde_json::from_str(
        &generate_singbox_config(
            &[colliding_node],
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &routing,
            Some("scene-streaming"),
        )
        .unwrap(),
    )
    .unwrap();
    let tags: Vec<&str> = cfg["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o.get("tag").and_then(|t| t.as_str()))
        .collect();
    let unique: HashSet<&str> = tags.iter().copied().collect();
    assert_eq!(
        tags.len(),
        unique.len(),
        "sing-box outbounds must never contain duplicate tags: {tags:?}"
    );
}
