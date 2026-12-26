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
