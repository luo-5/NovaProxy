use super::*;
use crate::model::node::{TlsConfig, VlessConfig};

#[test]
fn test_xray_config_generation() {
    let node_xhttp = ProxyNode {
        id: "node-xhttp".to_string(),
        name: "VLESS XHTTP Reality".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: crate::model::node::ProtocolType::Vless,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec![],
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
        transport: Some(TransportConfig::Xhttp {
            host: Some("example.invalid".to_string()),
            path: "/xhttp".to_string(),
            mode: Some("auto".to_string()),
            extra: None,
        }),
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

    let settings = AppSettings::default();
    let routing = RoutingSettings::default();

    let cfg = generate_xray_config(&[node_xhttp], &settings, &routing, Some("node-xhttp")).unwrap();

    assert!(cfg.contains("\"protocol\": \"vless\""));
    assert!(cfg.contains("\"network\": \"xhttp\""));
    assert!(cfg.contains("\"security\": \"reality\""));
    assert!(cfg.contains("\"xhttpSettings\""));
    let config: Value = serde_json::from_str(&cfg).unwrap();
    let block = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "block")
        .unwrap();
    assert_eq!(block["protocol"], "blackhole");
}

#[test]
fn ws_normalizes_legacy_host_and_preserves_other_headers() {
    let mut node = crate::parser::parse_share_link("trojan://sample@example.org:443").unwrap();
    for (host, expected) in [(None, "old.example"), (Some("new.example"), "new.example")] {
        node.transport = Some(TransportConfig::Ws {
            path: "/socket".into(),
            headers: [
                ("hOsT".into(), "old.example".into()),
                ("X-Test".into(), "keep".into()),
            ]
            .into(),
            host: host.map(str::to_string),
            max_early_data: None,
            early_data_header_name: None,
        });
        let stream = compile_xray_stream_settings(&node, None);
        assert_eq!(
            stream["wsSettings"],
            json!({
                "path": "/socket", "host": expected, "headers": {"X-Test": "keep"}
            })
        );
    }
}

#[test]
fn test_xray_http_headers_sanitization_and_empty_fingerprint() {
    let mut headers = std::collections::BTreeMap::new();
    headers.insert("X-Safe".to_string(), "ok".to_string());
    headers.insert("Bad\r\nHeader".to_string(), "evil".to_string());
    headers.insert("X-Evil-Val".to_string(), "a\r\nb".to_string());
    let http_node = ProxyNode {
        id: "node-http".to_string(),
        name: "HttpHdr".to_string(),
        server: "example.invalid".to_string(),
        port: 8080,
        protocol: crate::model::ProtocolType::Http,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Http(crate::model::HttpConfig {
            username: Some("u".to_string()),
            password: Some("p".to_string()),
            headers,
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
    let reality_blank_fp = ProxyNode {
        id: "node-reality".to_string(),
        name: "RealityBlankFp".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: crate::model::ProtocolType::Vless,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec![],
            fingerprint: Some("   ".to_string()),
            reality: Some(RealityConfig {
                public_key: "pub".to_string(),
                short_id: "sid".to_string(),
                spider_x: None,
                support_x25519mlkem768: None,
            }),
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000002".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: None,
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

    let cfg_str = generate_xray_config(
        &[http_node, reality_blank_fp],
        &AppSettings::default(),
        &RoutingSettings::default(),
        Some("node-http"),
    )
    .unwrap();
    let cfg: Value = serde_json::from_str(&cfg_str).unwrap();
    let obs = cfg["outbounds"].as_array().unwrap();
    let http_ob = obs
        .iter()
        .find(|o| o["protocol"] == "http")
        .expect("http outbound");
    assert_eq!(http_ob["settings"]["headers"], json!({ "X-Safe": "ok" }));

    let vless_ob = obs
        .iter()
        .find(|o| o["protocol"] == "vless")
        .expect("vless outbound");
    assert_eq!(
        vless_ob["streamSettings"]["realitySettings"]["fingerprint"],
        json!("chrome"),
        "blank REALITY fingerprint must fall back to chrome"
    );
}

#[test]
fn test_xray_hysteria2_udphop_emitted_under_finalmask_udp() {
    let hy2_node = ProxyNode {
        id: "node-hy2-hop".to_string(),
        name: "Hy2Hop".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: crate::model::ProtocolType::Hysteria2,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec!["h3".to_string()],
            fingerprint: None,
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Hysteria2(crate::model::Hysteria2Config {
            password: "pw".to_string(),
            up_mbps: Some(50),
            down_mbps: Some(100),
            obfs_type: Some("salamander".to_string()),
            obfs_password: Some("obfs-pw".to_string()),
            ports: Some("20000:20099, 30000-30050".to_string()),
            hop_interval: Some(3),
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

    let cfg_str = generate_xray_config(
        &[hy2_node],
        &AppSettings::default(),
        &RoutingSettings::default(),
        Some("node-hy2-hop"),
    )
    .unwrap();
    let cfg: Value = serde_json::from_str(&cfg_str).unwrap();
    let ob = cfg["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["protocol"] == "hysteria")
        .expect("hysteria outbound");
    assert!(
        ob["streamSettings"]["hysteriaSettings"]
            .get("udphop")
            .is_none(),
        "legacy hysteriaSettings.udphop must not be emitted for Xray 26.x"
    );
    let udp_masks = ob["streamSettings"]["finalmask"]["udp"]
        .as_array()
        .expect("finalmask.udp array");
    assert_eq!(udp_masks.len(), 2);
    assert_eq!(udp_masks[0]["type"], json!("salamander"));
    assert_eq!(udp_masks[0]["settings"]["password"], json!("obfs-pw"));
    assert_eq!(udp_masks[1]["type"], json!("udphop"));
    assert_eq!(udp_masks[1]["settings"]["mode"], json!("intervalremote"));
    assert_eq!(
        udp_masks[1]["settings"]["remotePorts"],
        json!("20000-20099,30000-30050")
    );
    assert_eq!(
        udp_masks[1]["settings"]["interval"],
        json!(5),
        "non-zero hop interval must be clamped to >= 5s for Xray v26.11.9"
    );
}

#[test]
fn test_xray_allow_lan_mandatory_auth_and_loopback_sysproxy() {
    let routing = RoutingSettings::default();

    let off_cfg: Value = serde_json::from_str(
        &generate_xray_config(&[], &AppSettings::default(), &routing, None).unwrap(),
    )
    .unwrap();
    let off_mixed = off_cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "mixed-in")
        .unwrap();
    assert_eq!(off_mixed["listen"], "127.0.0.1");
    assert!(off_mixed["settings"].get("accounts").is_none());

    let missing_creds = AppSettings {
        allow_lan: true,
        ..Default::default()
    };
    assert!(generate_xray_config(&[], &missing_creds, &routing, None).is_err());

    let on_settings = AppSettings {
        allow_lan: true,
        allow_lan_username: "xrayuser".to_string(),
        allow_lan_password: "xray-secret".to_string(),
        socks_port: Some(7891),
        http_port: Some(7892),
        system_proxy: true,
        ..Default::default()
    };
    let on_cfg: Value =
        serde_json::from_str(&generate_xray_config(&[], &on_settings, &routing, None).unwrap())
            .unwrap();
    let inbounds = on_cfg["inbounds"].as_array().unwrap();
    let expected_accounts = json!([{ "user": "xrayuser", "pass": "xray-secret" }]);

    let mixed_in = inbounds.iter().find(|i| i["tag"] == "mixed-in").unwrap();
    assert_eq!(mixed_in["listen"], "0.0.0.0");
    assert_eq!(mixed_in["settings"]["auth"], "password");
    assert_eq!(mixed_in["settings"]["accounts"], expected_accounts);

    let socks_in = inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap();
    assert_eq!(socks_in["listen"], "0.0.0.0");
    assert_eq!(socks_in["settings"]["auth"], "password");
    assert_eq!(socks_in["settings"]["accounts"], expected_accounts);

    let http_in = inbounds.iter().find(|i| i["tag"] == "http-in").unwrap();
    assert_eq!(http_in["listen"], "0.0.0.0");
    assert_eq!(http_in["settings"]["accounts"], expected_accounts);

    let local_sp = inbounds
        .iter()
        .find(|i| i["tag"] == crate::generator::LOCAL_SYSPROXY_INBOUND_TAG);
    if !cfg!(any(target_os = "android", target_os = "ios")) {
        let local_sp = local_sp.expect("desktop loopback sysproxy inbound");
        assert_eq!(local_sp["listen"], "127.0.0.1");
        assert_eq!(local_sp["protocol"], "http");
        assert!(local_sp["settings"].get("accounts").is_none());
    } else {
        assert!(local_sp.is_none());
    }
}

#[test]
fn test_xray_26_flat_outbound_settings_roundtrip_and_redaction() {
    use crate::model::{
        HttpConfig, ProtocolType, ShadowsocksConfig, Socks5Config, TrojanConfig, VmessConfig,
    };
    use crate::monitor::redact_json_value;
    use crate::parser::xray_json::parse_xray_config;
    use std::collections::BTreeMap;

    let mut headers = BTreeMap::new();
    headers.insert("X-Audit".to_string(), "ok".to_string());

    let nodes = vec![
        ProxyNode {
            id: "flat-vless".to_string(),
            name: "VLESS".to_string(),
            server: "vless.example.invalid".to_string(),
            port: 443,
            protocol: ProtocolType::Vless,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("vless.example.invalid".to_string()),
                ..TlsConfig::default()
            }),
            transport: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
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
        },
        ProxyNode {
            id: "flat-vmess".to_string(),
            name: "VMess".to_string(),
            server: "vmess.example.invalid".to_string(),
            port: 443,
            protocol: ProtocolType::Vmess,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("vmess.example.invalid".to_string()),
                ..TlsConfig::default()
            }),
            transport: None,
            settings: ProtocolConfig::Vmess(VmessConfig {
                uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                alter_id: 2,
                security: "auto".to_string(),
                global_padding: None,
                authenticated_length: None,
                packet_encoding: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 1,
            multiplex: None,
            ipv4_only_egress: None,
        },
        ProxyNode {
            id: "flat-trojan".to_string(),
            name: "Trojan".to_string(),
            server: "trojan.example.invalid".to_string(),
            port: 443,
            protocol: ProtocolType::Trojan,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("trojan.example.invalid".to_string()),
                ..TlsConfig::default()
            }),
            transport: None,
            settings: ProtocolConfig::Trojan(TrojanConfig {
                password: "trojan-secret-pw".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 2,
            multiplex: None,
            ipv4_only_egress: None,
        },
        ProxyNode {
            id: "flat-ss".to_string(),
            name: "Shadowsocks".to_string(),
            server: "ss.example.invalid".to_string(),
            port: 8388,
            protocol: ProtocolType::Shadowsocks,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "ss-secret-pw".to_string(),
                plugin: None,
                plugin_opts: None,
                uot: Some(true),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 3,
            multiplex: None,
            ipv4_only_egress: None,
        },
        ProxyNode {
            id: "flat-socks".to_string(),
            name: "SOCKS5".to_string(),
            server: "socks.example.invalid".to_string(),
            port: 1080,
            protocol: ProtocolType::Socks5,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Socks5(Socks5Config {
                username: Some("s5user".to_string()),
                password: Some("s5-secret-pass".to_string()),
                udp: true,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 4,
            multiplex: None,
            ipv4_only_egress: None,
        },
        ProxyNode {
            id: "flat-http".to_string(),
            name: "HTTP".to_string(),
            server: "http.example.invalid".to_string(),
            port: 8080,
            protocol: ProtocolType::Http,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Http(HttpConfig {
                username: Some("huser".to_string()),
                password: Some("http-secret-pass".to_string()),
                headers,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 5,
            multiplex: None,
            ipv4_only_egress: None,
        },
    ];

    let cfg_str = generate_xray_config(
        &nodes,
        &AppSettings::default(),
        &RoutingSettings::default(),
        Some("flat-ss"),
    )
    .expect("generate xray config for all 6 protocols");
    let mut cfg: Value = serde_json::from_str(&cfg_str).unwrap();
    let obs = cfg["outbounds"].as_array().unwrap();
    for proto in ["vless", "vmess", "trojan", "shadowsocks", "socks", "http"] {
        let ob = obs
            .iter()
            .find(|o| o["protocol"] == proto)
            .unwrap_or_else(|| panic!("missing outbound for {proto}"));
        let settings = ob["settings"].as_object().unwrap();
        assert!(
            !settings.contains_key("vnext"),
            "{proto} must not emit vnext"
        );
        assert!(
            !settings.contains_key("servers"),
            "{proto} must not emit servers"
        );
        assert!(settings.contains_key("address"), "{proto} missing address");
        assert!(settings.contains_key("port"), "{proto} missing port");
    }

    let http_ob = obs.iter().find(|o| o["protocol"] == "http").unwrap();
    assert_eq!(http_ob["settings"]["headers"], json!({ "X-Audit": "ok" }));
    assert_eq!(http_ob["settings"]["pass"], json!("http-secret-pass"));
    let vmess_ob = obs.iter().find(|o| o["protocol"] == "vmess").unwrap();
    assert_eq!(vmess_ob["settings"]["alterId"], json!(2));

    let (parsed, warnings) = parse_xray_config(cfg.as_object().unwrap()).unwrap();
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert_eq!(parsed.len(), 6);
    assert!(parsed.iter().any(|n| matches!(
        &n.settings,
        ProtocolConfig::Shadowsocks(ss) if ss.password == "ss-secret-pw" && ss.uot == Some(true)
    )));
    assert!(parsed.iter().any(|n| matches!(
        &n.settings,
        ProtocolConfig::Socks5(s5) if s5.username.as_deref() == Some("s5user") && s5.password.as_deref() == Some("s5-secret-pass")
    )));
    assert!(parsed.iter().any(|n| matches!(
        &n.settings,
        ProtocolConfig::Http(h) if h.username.as_deref() == Some("huser") && h.password.as_deref() == Some("http-secret-pass")
    )));
    assert!(parsed.iter().any(|n| matches!(
        &n.settings,
        ProtocolConfig::Vmess(vm) if vm.alter_id == 2 && vm.uuid == "22222222-2222-2222-2222-222222222222"
    )));

    redact_json_value(&mut cfg);
    let redacted_str = serde_json::to_string(&cfg).unwrap();
    for secret in [
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
        "trojan-secret-pw",
        "ss-secret-pw",
        "s5-secret-pass",
        "http-secret-pass",
    ] {
        assert!(
            !redacted_str.contains(secret),
            "redacted JSON leaked secret {secret}"
        );
    }
}
