#[path = "support/generator_nodes.rs"]
mod generator_nodes;
use generator_nodes::{advanced_nodes, naive_node, sample_test_nodes};

use novaproxy_lib::core::process::check_core_config;
use novaproxy_lib::generator::{generate_core_config, generate_multi_core_relay};
use novaproxy_lib::model::node::{
    AmneziaWgConfig, CoreType, Hysteria2Config, MultiplexConfig, ProtocolConfig, ProtocolType,
    ProxyNode, RealityConfig, ShadowTlsConfig, ShadowsocksConfig, TlsConfig, TransportConfig,
    TuicConfig, VlessConfig, VmessConfig, WireGuardConfig,
};
use novaproxy_lib::model::routing::{DnsSettings, RoutingSettings, RuleAction, RuleItem, RuleType};
use novaproxy_lib::model::settings::{AppSettings, LogLevel, RoutingMode};
use novaproxy_lib::model::subscription::{GroupType, NodeGroup};
use std::collections::BTreeMap;

#[path = "support/core_binary.rs"]
mod core_binary;
use core_binary::locate_core;

fn seed_mihomo_test_rulesets(work_dir: &std::path::Path) {
    let ruleset_dir = work_dir.join("ruleset");
    let _ = std::fs::create_dir_all(&ruleset_dir);
    let domain_payload = "payload:\n  - '+.example.com'\n";
    let ip_payload = "payload:\n  - '1.1.1.0/24'\n";
    for name in ["ads-domain.yaml", "cn-domain.yaml", "geosite-openai.yaml"] {
        let _ = std::fs::write(ruleset_dir.join(name), domain_payload);
    }
    for name in ["cn-ip.yaml", "geoip-telegram.yaml"] {
        let _ = std::fs::write(ruleset_dir.join(name), ip_payload);
    }
}

#[tokio::test]
async fn test_singbox_config_generation_and_binary_check() {
    let bin = locate_core(CoreType::SingBox);
    if !bin.exists() {
        eprintln!(
            "sing-box binary not found at {}, skipping test",
            bin.display()
        );
        return;
    }

    let temp_dir = std::env::temp_dir().join("novaproxy_test_sb_check");
    std::fs::create_dir_all(&temp_dir).unwrap();

    let nodes = sample_test_nodes();
    let groups = vec![NodeGroup {
        id: "group-auto".to_string(),
        name: "Auto Group".to_string(),
        group_type: GroupType::UrlTest,
        node_ids: vec!["node-ss".to_string(), "node-vless".to_string()],
        test_url: Some("https://www.gstatic.com/generate_204".to_string()),
        interval_secs: Some(300),
        sort_order: 0,
        ..Default::default()
    }];

    let settings = AppSettings {
        mixed_port: 17890,
        clash_api_port: 19090,
        ..Default::default()
    };

    let mut routing = RoutingSettings::default();
    routing.custom_rules.push(RuleItem {
        id: "r1".to_string(),
        enabled: true,
        rule_type: RuleType::DomainSuffix,
        pattern: "google.com".to_string(),
        action: RuleAction::Proxy,
        description: None,
        sort_order: 0,
    });
    routing.custom_rules.push(RuleItem {
        id: "r2".to_string(),
        enabled: true,
        rule_type: RuleType::IpCidr,
        pattern: "192.168.0.0/16".to_string(),
        action: RuleAction::Direct,
        description: None,
        sort_order: 1,
    });

    let dns = DnsSettings::default();

    let cfg_str = generate_core_config(
        CoreType::SingBox,
        &nodes,
        &groups,
        &settings,
        &dns,
        &routing,
        Some("node-vless"),
    )
    .expect("generate singbox config");

    let cfg_path = temp_dir.join("singbox_gen_test.json");
    std::fs::write(&cfg_path, cfg_str.as_bytes()).unwrap();

    check_core_config(CoreType::SingBox, &bin, &cfg_path, &temp_dir)
        .await
        .expect("sing-box configuration check must pass!");
}

#[tokio::test]
async fn test_mihomo_config_generation_and_binary_check() {
    let bin = locate_core(CoreType::Mihomo);
    if !bin.exists() {
        eprintln!(
            "mihomo binary not found at {}, skipping test",
            bin.display()
        );
        return;
    }

    let temp_dir = std::env::temp_dir().join("novaproxy_test_mihomo_check");
    std::fs::create_dir_all(&temp_dir).unwrap();
    seed_mihomo_test_rulesets(&temp_dir);

    let nodes = sample_test_nodes();
    let groups = vec![NodeGroup {
        id: "group-auto".to_string(),
        name: "Auto Group".to_string(),
        group_type: GroupType::UrlTest,
        node_ids: vec![
            "node-ss".to_string(),
            "node-ssr".to_string(),
            "node-vless".to_string(),
        ],
        test_url: Some("https://www.gstatic.com/generate_204".to_string()),
        interval_secs: Some(300),
        sort_order: 0,
        ..Default::default()
    }];

    let settings = AppSettings {
        mixed_port: 27890,
        clash_api_port: 29090,
        ..Default::default()
    };

    let routing = RoutingSettings::default();
    let dns = DnsSettings::default();

    let cfg_str = generate_core_config(
        CoreType::Mihomo,
        &nodes,
        &groups,
        &settings,
        &dns,
        &routing,
        Some("node-ss"),
    )
    .expect("generate mihomo config");

    let cfg_path = temp_dir.join("mihomo_gen_test.yaml");
    std::fs::write(&cfg_path, cfg_str.as_bytes()).unwrap();

    check_core_config(CoreType::Mihomo, &bin, &cfg_path, &temp_dir)
        .await
        .expect("mihomo configuration check must pass!");
}

#[tokio::test]
async fn test_xray_config_generation_and_binary_check() {
    let bin = locate_core(CoreType::Xray);
    if !bin.exists() {
        eprintln!("xray binary not found at {}, skipping test", bin.display());
        return;
    }

    let temp_dir = std::env::temp_dir().join("novaproxy_test_xray_check");
    std::fs::create_dir_all(&temp_dir).unwrap();

    // VLESS with XHTTP
    let node_xhttp = ProxyNode {
        id: "node-xhttp".to_string(),
        name: "VLESS-XHTTP-Reality".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Vless,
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

    let settings = AppSettings {
        mixed_port: 37890,
        ..Default::default()
    };

    let routing = RoutingSettings::default();
    let dns = DnsSettings::default();

    let cfg_str = generate_core_config(
        CoreType::Xray,
        std::slice::from_ref(&node_xhttp),
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-xhttp"),
    )
    .expect("generate xray config");

    let cfg_path = temp_dir.join("xray_gen_test.json");
    std::fs::write(&cfg_path, cfg_str.as_bytes()).unwrap();

    check_core_config(CoreType::Xray, &bin, &cfg_path, &temp_dir)
        .await
        .expect("xray configuration check must pass!");
}

#[tokio::test]
async fn test_multi_core_relay_cooperative_generation() {
    let sb_bin = locate_core(CoreType::SingBox);
    let xray_bin = locate_core(CoreType::Xray);
    if !sb_bin.exists() || !xray_bin.exists() {
        return;
    }

    let temp_dir = std::env::temp_dir().join("novaproxy_test_relay_check");
    std::fs::create_dir_all(&temp_dir).unwrap();

    let upstream_xhttp = ProxyNode {
        id: "xray-upstream-1".to_string(),
        name: "Upstream Xray XHTTP".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Vless,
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
        preferred_core: Some(CoreType::Xray),
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let settings = AppSettings::default();
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    let relay_bundle = generate_multi_core_relay(
        CoreType::SingBox,
        CoreType::Xray,
        &upstream_xhttp,
        std::slice::from_ref(&upstream_xhttp),
        &[],
        &settings,
        &dns,
        &routing,
        18889,
    )
    .expect("generate multi-core relay");

    assert_eq!(relay_bundle.relay_port, 18889);
    assert_eq!(relay_bundle.primary_core, CoreType::SingBox);
    assert_eq!(relay_bundle.upstream_core, CoreType::Xray);

    // Validate upstream Xray config with Xray binary
    let xray_cfg_path = temp_dir.join("upstream_xray.json");
    std::fs::write(&xray_cfg_path, relay_bundle.upstream_config.as_bytes()).unwrap();
    check_core_config(CoreType::Xray, &xray_bin, &xray_cfg_path, &temp_dir)
        .await
        .expect("relay upstream Xray check must pass");

    // Validate primary sing-box config with sing-box binary
    let sb_cfg_path = temp_dir.join("primary_singbox.json");
    std::fs::write(&sb_cfg_path, relay_bundle.primary_config.as_bytes()).unwrap();
    check_core_config(CoreType::SingBox, &sb_bin, &sb_cfg_path, &temp_dir)
        .await
        .expect("relay primary sing-box check must pass");
}

#[tokio::test]
async fn test_hysteria2_port_hopping_all_transports_and_naive_check() {
    let sb_bin = locate_core(CoreType::SingBox);
    let mh_bin = locate_core(CoreType::Mihomo);
    let xray_bin = locate_core(CoreType::Xray);
    if !sb_bin.exists() || !mh_bin.exists() || !xray_bin.exists() {
        return;
    }

    let temp_dir = std::env::temp_dir().join("novaproxy_test_hy2_transports");
    std::fs::create_dir_all(&temp_dir).unwrap();
    seed_mihomo_test_rulesets(&temp_dir);

    // Hysteria2 with port hopping (ports + hop_interval)
    let hy2_hop = ProxyNode {
        id: "node-hy2-hop".to_string(),
        name: "Hy2-Hop".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Hysteria2,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec![],
            fingerprint: None,
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Hysteria2(Hysteria2Config {
            password: "hy2_hop_password".to_string(),
            ports: Some("20000-50000".to_string()),
            hop_interval: Some(30),
            up_mbps: Some(50),
            down_mbps: Some(200),
            obfs_type: Some("salamander".to_string()),
            obfs_password: Some("obfs_pass".to_string()),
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

    // Transports shared across sing-box + mihomo + xray
    let make_vmess = |id: &str, transport: TransportConfig| ProxyNode {
        id: id.to_string(),
        name: format!("VMess-{id}"),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Vmess,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec![],
            fingerprint: None,
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: Some(transport),
        settings: ProtocolConfig::Vmess(VmessConfig {
            uuid: "00000000-0000-0000-0000-000000000002".to_string(),
            alter_id: 0,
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
    };

    let t_tcp_http = make_vmess(
        "t-tcp-http",
        TransportConfig::Tcp {
            header_type: Some("http".to_string()),
            http_host: vec!["cdn.example.invalid".to_string()],
            http_path: Some("/video".to_string()),
        },
    );
    let t_ws = make_vmess(
        "t-ws",
        TransportConfig::Ws {
            path: "/ws".to_string(),
            host: Some("cdn.example.invalid".to_string()),
            headers: [
                ("hOsT".into(), "old.example".into()),
                ("X-Example".into(), "keep".into()),
            ]
            .into(),
            max_early_data: Some(2048),
            early_data_header_name: Some("Sec-WebSocket-Protocol".to_string()),
        },
    );
    let t_grpc = make_vmess(
        "t-grpc",
        TransportConfig::Grpc {
            service_name: "grpc.tun".to_string(),
            multi_mode: true,
            authority: Some("example.invalid".to_string()),
        },
    );
    let t_http = make_vmess(
        "t-http",
        TransportConfig::Http {
            host: vec!["example.invalid".to_string()],
            path: "/h2".to_string(),
            method: Some("PUT".to_string()),
            headers: BTreeMap::new(),
        },
    );
    let t_httpupgrade = make_vmess(
        "t-up",
        TransportConfig::HttpUpgrade {
            host: Some("example.invalid".to_string()),
            path: "/up".to_string(),
            headers: [
                ("hOsT".into(), "old.example".into()),
                ("X-Example".into(), "keep".into()),
            ]
            .into(),
        },
    );
    let t_quic = make_vmess(
        "t-quic",
        TransportConfig::Quic {
            security: Some("none".to_string()),
            key: None,
            header_type: Some("none".to_string()),
        },
    );
    let t_mkcp = make_vmess(
        "t-mkcp",
        TransportConfig::Mkcp {
            seed: Some("seed123".to_string()),
            header_type: Some("wechat-video".to_string()),
            mtu: Some(1350),
            tti: Some(50),
            uplink_capacity: Some(10),
            downlink_capacity: Some(50),
            congestion: false,
        },
    );

    let settings = AppSettings::default();
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    // sing-box: Hy2 port hopping + Tcp/Ws/Grpc/Http/HttpUpgrade/Quic
    let sb_nodes = vec![
        novaproxy_lib::parser::parse_share_link(
            "hy://192.0.2.1:443?auth=sample&up=20&down=120&recv_window_conn=3145728&recv_window=12582912&disable_mtu_discovery=1",
        ).unwrap(),
        hy2_hop.clone(),
        t_tcp_http.clone(),
        t_ws.clone(),
        t_grpc.clone(),
        t_http.clone(),
        t_httpupgrade.clone(),
        t_quic.clone(),
    ];
    let sb_cfg = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-hy2-hop"),
    )
    .expect("generate sing-box hy2+transports");
    assert!(sb_cfg.contains("\"recv_window_conn\": 3145728"));
    assert!(sb_cfg.contains("\"recv_window\": 12582912"));
    assert!(sb_cfg.contains("\"disable_mtu_discovery\": true"));
    assert!(sb_cfg.contains("\"server_ports\""));
    assert!(sb_cfg.contains("20000:50000"));
    assert!(sb_cfg.contains("\"hop_interval\": \"30s\""));
    let sb_path = temp_dir.join("hy2_transports_sb.json");
    std::fs::write(&sb_path, sb_cfg.as_bytes()).unwrap();
    check_core_config(CoreType::SingBox, &sb_bin, &sb_path, &temp_dir)
        .await
        .expect("sing-box check for hy2 port-hopping & transports must pass");

    // mihomo: Hy2 port hopping + Tcp-HTTP/Ws/Grpc/Http/HttpUpgrade/Quic
    let mh_cfg = generate_core_config(
        CoreType::Mihomo,
        &sb_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-hy2-hop"),
    )
    .expect("generate mihomo hy2+transports");
    assert!(mh_cfg.contains("ports: \"20000-50000\""));
    assert!(mh_cfg.contains("hop-interval: 30"));
    let mh_path = temp_dir.join("hy2_transports_mh.yaml");
    std::fs::write(&mh_path, mh_cfg.as_bytes()).unwrap();
    check_core_config(CoreType::Mihomo, &mh_bin, &mh_path, &temp_dir)
        .await
        .expect("mihomo check for hy2 port-hopping & transports must pass");

    // xray: Tcp-HTTP obfs, Ws, Grpc, HttpUpgrade, Mkcp
    let xray_nodes = vec![t_tcp_http, t_ws, t_grpc, t_httpupgrade, t_mkcp];
    let xr_cfg = generate_core_config(
        CoreType::Xray,
        &xray_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("t-tcp-http"),
    )
    .expect("generate xray transports");
    assert!(xr_cfg.contains("\"tcpSettings\""));
    let xr_path = temp_dir.join("transports_xray.json");
    std::fs::write(&xr_path, xr_cfg.as_bytes()).unwrap();
    check_core_config(CoreType::Xray, &xray_bin, &xr_path, &temp_dir)
        .await
        .expect("xray check for tcpSettings/ws/grpc/httpupgrade/mkcp must pass");

    // Naive translates to HTTP/2 over TLS with uTLS & extra headers so sing-box runs without external libcronet.dll
    let naive_node = naive_node();
    let naive_cfg = generate_core_config(
        CoreType::SingBox,
        std::slice::from_ref(&naive_node),
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-naive"),
    )
    .expect("generate naive sing-box config");
    assert!(naive_cfg.contains("\"type\": \"http\""));
    assert!(naive_cfg.contains("\"username\": \"naiveuser\""));
    assert!(naive_cfg.contains("\"h2\""));
    assert!(naive_cfg.contains("\"User-Agent\": \"Mozilla/5.0\""));
    let naive_path = temp_dir.join("naive_sb.json");
    std::fs::write(&naive_path, naive_cfg.as_bytes()).unwrap();
    check_core_config(CoreType::SingBox, &sb_bin, &naive_path, &temp_dir)
        .await
        .expect("sing-box check for naive config must pass");
}

#[tokio::test]
async fn test_routing_modes_fakeip_custom_geosite_geoip_and_unsupported_error_guard() {
    let sb_bin = locate_core(CoreType::SingBox);
    let mh_bin = locate_core(CoreType::Mihomo);
    if !sb_bin.exists() || !mh_bin.exists() {
        return;
    }

    let temp_dir = std::env::temp_dir().join("novaproxy_test_routing_guard");
    std::fs::create_dir_all(&temp_dir).unwrap();
    seed_mihomo_test_rulesets(&temp_dir);

    let nodes = sample_test_nodes();
    let settings = AppSettings {
        tun_mode: true,
        ipv6: true,
        ..AppSettings::default()
    };
    let dns = DnsSettings {
        fake_ip: true,
        fake_ip_range: "198.18.0.0/15".to_string(),
        disable_ipv6: false,
        ..DnsSettings::default()
    };

    for mode in [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct] {
        let routing = RoutingSettings {
            mode,
            custom_rules: vec![
                RuleItem {
                    id: "r-geosite".to_string(),
                    rule_type: RuleType::GeoSite,
                    pattern: "openai".to_string(),
                    action: RuleAction::Proxy,
                    enabled: true,
                    sort_order: 0,
                    description: None,
                },
                RuleItem {
                    id: "r-geoip".to_string(),
                    rule_type: RuleType::GeoIp,
                    pattern: "telegram".to_string(),
                    action: RuleAction::Proxy,
                    enabled: true,
                    sort_order: 1,
                    description: None,
                },
            ],
            ..RoutingSettings::default()
        };

        let sb_cfg = generate_core_config(
            CoreType::SingBox,
            &nodes,
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-vless"),
        )
        .expect("generate sing-box routing mode config");

        let sb_path = temp_dir.join(format!("sb_mode_{mode:?}.json"));
        std::fs::write(&sb_path, sb_cfg.as_bytes()).unwrap();
        check_core_config(CoreType::SingBox, &sb_bin, &sb_path, &temp_dir)
            .await
            .expect("sing-box routing mode check must pass");

        let mh_cfg = generate_core_config(
            CoreType::Mihomo,
            &nodes,
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-ss"),
        )
        .expect("generate mihomo routing mode config");

        let mh_path = temp_dir.join(format!("mh_mode_{mode:?}.yaml"));
        std::fs::write(&mh_path, mh_cfg.as_bytes()).unwrap();
        check_core_config(CoreType::Mihomo, &mh_bin, &mh_path, &temp_dir)
            .await
            .expect("mihomo routing mode check must pass");
    }

    // Verify unsupported active nodes fail loudly rather than silent "direct" fallback
    let rule_routing = RoutingSettings::default();
    let sb_ssr_err = generate_core_config(
        CoreType::SingBox,
        &nodes,
        &[],
        &settings,
        &dns,
        &rule_routing,
        Some("node-ssr"),
    );
    assert!(
        sb_ssr_err.is_err(),
        "sing-box must reject SSR as active node instead of emitting direct"
    );

    // ShadowTLS is now supported in mihomo
    let mh_st_ok = generate_core_config(
        CoreType::Mihomo,
        &nodes,
        &[],
        &settings,
        &dns,
        &rule_routing,
        Some("node-shadowtls"),
    );
    assert!(
        mh_st_ok.is_ok(),
        "mihomo must support ShadowTLS as active node"
    );

    // Hysteria2 is now supported in xray
    let xr_hy2_ok = generate_core_config(
        CoreType::Xray,
        &nodes,
        &[],
        &settings,
        &dns,
        &rule_routing,
        Some("node-hy2"),
    );
    assert!(
        xr_hy2_ok.is_ok(),
        "xray must support Hysteria2 as active node"
    );

    // Xray still rejects SSR as active node
    let xr_ssr_err = generate_core_config(
        CoreType::Xray,
        &nodes,
        &[],
        &settings,
        &dns,
        &rule_routing,
        Some("node-ssr"),
    );
    assert!(xr_ssr_err.is_err(), "xray must reject SSR as active node");
}

#[tokio::test]
async fn test_mihomo_ss_obfs_map_duplicate_multiline_names_and_singbox_port_range() {
    let sb_bin = locate_core(CoreType::SingBox);
    let mh_bin = locate_core(CoreType::Mihomo);

    let temp_dir = std::env::temp_dir().join("novaproxy_test_fixes_regressions");
    std::fs::create_dir_all(&temp_dir).unwrap();
    seed_mihomo_test_rulesets(&temp_dir);

    let ss_obfs_a = ProxyNode {
        id: "dup-ss-11111111".to_string(),
        name: "SameName\nEvil".to_string(),
        server: "ss.example.invalid".to_string(),
        port: 8388,
        protocol: ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "aes-128-gcm".to_string(),
            password: "pw".to_string(),
            plugin: Some("obfs-local".to_string()),
            plugin_opts: Some("obfs=http;obfs-host=cdn.example.invalid".to_string()),
            uot: Some(false),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: Some("missing-dialer-id".to_string()),
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };
    let ss_obfs_b = ProxyNode {
        id: "dup-ss-22222222".to_string(),
        name: "SameName\nEvil".to_string(),
        server: "ss2.example.invalid".to_string(),
        port: 8389,
        dialer_proxy: None,
        sort_order: 1,
        ..ss_obfs_a.clone()
    };

    let mh_nodes = vec![ss_obfs_a.clone(), ss_obfs_b.clone()];
    let resolved = novaproxy_lib::generator::mihomo::resolve_mihomo_proxy_names(&mh_nodes);
    assert_ne!(
        resolved.get(&ss_obfs_a.id),
        resolved.get(&ss_obfs_b.id),
        "duplicate display names must be disambiguated for mihomo"
    );

    let routing = RoutingSettings {
        mode: RoutingMode::Rule,
        custom_rules: vec![
            RuleItem {
                id: "r-port-range".to_string(),
                rule_type: RuleType::Port,
                pattern: "8000-9000, 10000".to_string(),
                action: RuleAction::Proxy,
                enabled: true,
                sort_order: 0,
                description: None,
            },
            RuleItem {
                id: "r-empty".to_string(),
                rule_type: RuleType::Domain,
                pattern: "   ".to_string(),
                action: RuleAction::Block,
                enabled: true,
                sort_order: 1,
                description: None,
            },
        ],
        ..RoutingSettings::default()
    };

    // NP-P0-04: Activating a node whose dialer_proxy is missing must fail closed (no silent direct downgrade).
    let mh_err = generate_core_config(
        CoreType::Mihomo,
        &mh_nodes,
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &routing,
        Some(&ss_obfs_a.id),
    )
    .expect_err("active node with missing dialer_proxy must fail closed in mihomo");
    assert!(mh_err.to_string().contains("missing-dialer-id"));

    // Activating ss_obfs_b (which has no broken dialer_proxy) still succeeds while omitting inactive broken dialers.
    let mh_cfg = generate_core_config(
        CoreType::Mihomo,
        &mh_nodes,
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &routing,
        Some(&ss_obfs_b.id),
    )
    .expect("generate mihomo ss obfs yaml");
    let yaml: serde_yaml::Value = serde_yaml::from_str(&mh_cfg).expect("valid Mihomo YAML");
    let ss = yaml["proxies"]
        .as_sequence()
        .expect("proxy list")
        .iter()
        .find(|proxy| proxy["server"] == ss_obfs_b.server.as_str())
        .expect("active Shadowsocks proxy");
    assert_eq!(ss["plugin"], "obfs");
    assert_eq!(ss["plugin-opts"]["mode"], "http");
    assert_eq!(ss["plugin-opts"]["host"], "cdn.example.invalid");
    assert!(!mh_cfg.contains("missing-dialer-id"));

    if mh_bin.exists() {
        let mh_path = temp_dir.join("mh_ss_obfs_fix.yaml");
        std::fs::write(&mh_path, mh_cfg.as_bytes()).unwrap();
        check_core_config(CoreType::Mihomo, &mh_bin, &mh_path, &temp_dir)
            .await
            .expect("mihomo -t must accept SS obfs plugin-opts map + multiline escaped name");
    }

    let mut sb_nodes = sample_test_nodes();
    sb_nodes
        .iter_mut()
        .find(|node| node.id == "node-vless")
        .expect("VLESS fixture")
        .dialer_proxy = Some("missing-dialer-id".to_string());
    let sb_err = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &routing,
        Some("node-vless"),
    )
    .expect_err("active node with missing dialer_proxy must fail closed in sing-box");
    assert!(sb_err.to_string().contains("missing-dialer-id"));

    let xray_err = generate_core_config(
        CoreType::Xray,
        &sb_nodes,
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &routing,
        Some("node-vless"),
    )
    .expect_err("active node with missing dialer_proxy must fail closed in xray");
    assert!(xray_err.to_string().contains("missing-dialer-id"));

    let sb_cfg = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &routing,
        Some("node-vmess"),
    )
    .expect("generate sing-box port range rule");
    assert!(sb_cfg.contains("8000:9000"));
    assert!(!sb_cfg.contains("missing-dialer-id"));

    if sb_bin.exists() {
        let sb_path = temp_dir.join("sb_port_range_fix.json");
        std::fs::write(&sb_path, sb_cfg.as_bytes()).unwrap();
        check_core_config(CoreType::SingBox, &sb_bin, &sb_path, &temp_dir)
            .await
            .expect("sing-box check must accept normalized port_range 8000:9000");
    }
}

#[tokio::test]
async fn test_new_protocols_multiplex_ech_fragment_and_hy2_binary_checks() {
    let sb_bin = locate_core(CoreType::SingBox);
    let mh_bin = locate_core(CoreType::Mihomo);
    let xray_bin = locate_core(CoreType::Xray);

    let temp_dir = std::env::temp_dir().join("novaproxy_test_new_protocols_check");
    std::fs::create_dir_all(&temp_dir).unwrap();
    seed_mihomo_test_rulesets(&temp_dir);

    let mux_cfg = Some(MultiplexConfig {
        enabled: true,
        protocol: "h2mux".to_string(),
        max_connections: Some(4),
        min_streams: Some(2),
        padding: true,
        brutal_up_mbps: Some(100),
        brutal_down_mbps: Some(200),
    });

    let node_vless_mux_ech = ProxyNode {
        id: "node-vless-mux-ech".to_string(),
        name: "VLESS-Mux-ECH-Frag".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Vless,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec!["h2".to_string()],
            fingerprint: Some("chrome".to_string()),
            reality: None,
            ech_config: Some("AEn+DQBFKwAgACABWIHU".to_string()),
            fragment: Some(true),
        }),
        transport: Some(TransportConfig::Ws {
            path: "/ws".to_string(),
            host: Some("example.invalid".to_string()),
            headers: BTreeMap::new(),
            max_early_data: None,
            early_data_header_name: None,
        }),
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000010".to_string(),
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
        multiplex: mux_cfg.clone(),
        ipv4_only_egress: None,
    };

    let [node_tailscale, node_tor, node_awg, node_trusttunnel, node_masque, node_sudoku] =
        advanced_nodes();

    let node_shadowtls = ProxyNode {
        id: "node-stls-mh".to_string(),
        name: "ShadowTLS-Mihomo".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::ShadowTls,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("gateway.icloud.com".to_string()),
            insecure: false,
            alpn: vec![],
            fingerprint: Some("chrome".to_string()),
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::ShadowTls(ShadowTlsConfig {
            version: 3,
            password: "shadowtls_secret_pass".to_string(),
            inner_protocol: Some("shadowsocks".to_string()),
            inner_method: Some("2022-blake3-aes-128-gcm".to_string()),
            inner_password: Some("YWJjZGVmZ2hpamtsbW5vcA==".to_string()),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 7,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let node_vless_xhttp_mh = ProxyNode {
        id: "node-vless-xhttp-mh".to_string(),
        name: "VLESS-XHTTP-Mihomo".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Vless,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec![],
            fingerprint: Some("chrome".to_string()),
            reality: None,
            ech_config: Some("AEn+DQBFKwAgACABWIHU".to_string()),
            fragment: None,
        }),
        transport: Some(TransportConfig::Xhttp {
            host: Some("example.invalid".to_string()),
            path: "/xh".to_string(),
            mode: Some("auto".to_string()),
            extra: None,
        }),
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000020".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: None,
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 8,
        multiplex: mux_cfg,
        ipv4_only_egress: None,
    };

    let node_hy2_xray = ProxyNode {
        id: "node-hy2-xray".to_string(),
        name: "Hy2-Xray-Hop".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Hysteria2,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec!["h3".to_string()],
            fingerprint: None,
            reality: None,
            ech_config: Some("AEn+DQBFKwAgACABWIHU".to_string()),
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Hysteria2(Hysteria2Config {
            password: "xray-hy2-pass".to_string(),
            up_mbps: Some(50),
            down_mbps: Some(100),
            obfs_type: None,
            obfs_password: None,
            ports: Some("20000-50000".to_string()),
            hop_interval: Some(30),
            disable_mtu_discovery: None,
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: Some("direct".to_string()),
        preferred_core: None,
        sort_order: 9,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let settings = AppSettings::default();
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    // 1. sing-box: D-01 skips inactive tailscale/tor when active node is VLESS so trimmed sing-box passes directly
    let sb_nodes = vec![
        node_vless_mux_ech.clone(),
        node_tailscale.clone(),
        node_tor.clone(),
    ];
    let sb_cfg = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-vless-mux-ech"),
    )
    .expect("generate sing-box new protocols");
    assert!(!sb_cfg.contains("\"type\": \"tailscale\""));
    assert!(!sb_cfg.contains("\"type\": \"tor\""));
    assert!(sb_cfg.contains("\"multiplex\""));
    assert!(sb_cfg.contains("\"brutal\""));
    assert!(sb_cfg.contains("\"ech\""));
    assert!(sb_cfg.contains("\"fragment\": true"));
    assert!(sb_cfg.contains("\"cache_file\""));
    assert!(!sb_cfg.contains("download_detour"));
    assert!(sb_cfg.contains(
        "testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc"
    ));

    // Active tailscale / tor nodes ARE emitted when explicitly selected
    let sb_ts_active = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-tailscale"),
    )
    .expect("generate active tailscale config");
    assert!(sb_ts_active.contains("\"type\": \"tailscale\""));

    let sb_tor_active = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-tor"),
    )
    .expect("generate active tor config");
    assert!(sb_tor_active.contains("\"type\": \"tor\""));
    // NP-P0-01 defense in depth: generator must never emit executable_path or extra_args.
    assert!(!sb_tor_active.contains("\"executable_path\""));
    assert!(!sb_tor_active.contains("\"extra_args\""));
    assert!(sb_tor_active.contains("\"ExitNodes\""));

    if sb_bin.exists() {
        let sb_path = temp_dir.join("sb_new_protocols.json");
        std::fs::write(&sb_path, sb_cfg.as_bytes()).unwrap();
        check_core_config(CoreType::SingBox, &sb_bin, &sb_path, &temp_dir)
            .await
            .expect("trimmed sing-box check must pass even when inactive tailscale/tor exist");
    }

    // 2. mihomo: AWG + TrustTunnel + Masque + Sudoku + ShadowTLS + XHTTP + ECH + SMUX
    let mh_nodes = vec![
        node_awg,
        node_trusttunnel,
        node_masque,
        node_sudoku,
        node_shadowtls,
        node_vless_xhttp_mh,
    ];
    let mh_cfg = generate_core_config(
        CoreType::Mihomo,
        &mh_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-awg"),
    )
    .expect("generate mihomo new protocols");
    assert!(mh_cfg.contains("amnezia-wg-option:"));
    assert!(mh_cfg.contains("type: trusttunnel"));
    assert!(mh_cfg.contains("type: masque"));
    assert!(mh_cfg.contains("type: sudoku"));
    assert!(mh_cfg.contains("plugin: shadow-tls"));
    assert!(mh_cfg.contains("network: xhttp"));
    assert!(mh_cfg.contains("ech-opts:"));
    assert!(mh_cfg.contains("smux:"));
    assert!(mh_cfg.contains("brutal-opts:"));
    if mh_bin.exists() {
        let mh_path = temp_dir.join("mh_new_protocols.yaml");
        std::fs::write(&mh_path, mh_cfg.as_bytes()).unwrap();
        check_core_config(CoreType::Mihomo, &mh_bin, &mh_path, &temp_dir)
            .await
            .expect(
                "mihomo -t for awg/trusttunnel/masque/sudoku/shadowtls/xhttp/ech/smux must pass",
            );
    }

    // Mihomo rejects Tailscale/Tor as active node
    assert!(generate_core_config(
        CoreType::Mihomo,
        std::slice::from_ref(&node_tailscale),
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-tailscale"),
    )
    .is_err());
    assert!(generate_core_config(
        CoreType::Mihomo,
        std::slice::from_ref(&node_tor),
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-tor"),
    )
    .is_err());

    // 3. xray: Hysteria2 + udphop + ECH + Fragment + dialerProxy
    let xr_nodes = vec![node_hy2_xray, node_vless_mux_ech];
    let xr_cfg = generate_core_config(
        CoreType::Xray,
        &xr_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-hy2-xray"),
    )
    .expect("generate xray hy2/fragment/ech/dialer");
    assert!(xr_cfg.contains("\"protocol\": \"hysteria\""));
    assert!(xr_cfg.contains("\"udphop\""));
    assert!(xr_cfg.contains("\"echConfigList\""));
    assert!(xr_cfg.contains("\"finalmask\""));
    assert!(xr_cfg.contains("\"dialerProxy\": \"direct\""));
    if xray_bin.exists() {
        let xr_path = temp_dir.join("xray_new_protocols.json");
        std::fs::write(&xr_path, xr_cfg.as_bytes()).unwrap();
        check_core_config(CoreType::Xray, &xray_bin, &xr_path, &temp_dir)
            .await
            .expect("xray check for hy2/udphop/ech/fragment/dialerProxy must pass");
    }
}

#[test]
fn test_log_level_mapping_mihomo_singbox_xray() {
    let nodes = sample_test_nodes();
    let routing = RoutingSettings::default();
    let dns = DnsSettings::default();

    for (level, expected_mihomo) in [
        (LogLevel::Debug, "log-level: debug"),
        (LogLevel::Warn, "log-level: warning"),
    ] {
        let settings = AppSettings {
            log_level: level,
            ..Default::default()
        };

        let mh_cfg = generate_core_config(
            CoreType::Mihomo,
            &nodes,
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-ss"),
        )
        .expect("generate mihomo config");
        assert!(
            mh_cfg.contains(expected_mihomo),
            "expected '{expected_mihomo}' in mihomo config for {level:?}"
        );

        let sb_cfg = generate_core_config(
            CoreType::SingBox,
            &nodes,
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-ss"),
        )
        .expect("generate singbox config");
        let sb_json: serde_json::Value =
            serde_json::from_str(&sb_cfg).expect("singbox config must be valid JSON");
        assert!(sb_json.get("log").is_some());

        let xr_cfg = generate_core_config(
            CoreType::Xray,
            &nodes,
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-ss"),
        )
        .expect("generate xray config");
        let xr_json: serde_json::Value =
            serde_json::from_str(&xr_cfg).expect("xray config must be valid JSON");
        assert!(xr_json.get("log").is_some());
    }
}

#[tokio::test]
async fn test_auto_adapt_node_dns_with_singbox_check() {
    use novaproxy_lib::core::CoreManager;
    use novaproxy_lib::model::WireGuardConfig;

    let temp_dir = std::env::temp_dir().join("novaproxy_auto_dns_check");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let singbox_bin = locate_core(CoreType::SingBox);
    let cores_dir = singbox_bin.parent().unwrap();
    let mgr = CoreManager::new(cores_dir, &temp_dir);

    let cn_wg = ProxyNode {
        id: "node-cn-wg".to_string(),
        name: "CN-GZ-WG".to_string(),
        server: "8.163.94.138".to_string(),
        port: 41820,
        protocol: ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
            public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
            preshared_key: None,
            local_address: vec!["10.66.66.2/32".to_string()],
            reserved: None,
            mtu: Some(1420),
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
    let overseas_vless = ProxyNode {
        id: "node-overseas".to_string(),
        name: "Overseas-Tokyo".to_string(),
        server: "103.226.153.1".to_string(),
        port: 443,
        protocol: ProtocolType::Vless,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec![],
            fingerprint: None,
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000001".to_string(),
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

    let nodes = vec![cn_wg, overseas_vless];
    let settings = AppSettings {
        tun_mode: false,
        ..Default::default()
    };
    let routing = RoutingSettings::default();
    let default_dns = DnsSettings::default();

    let cn_planned = mgr
        .plan_start_request(
            Some(CoreType::SingBox),
            None,
            None,
            None,
            &nodes,
            &[],
            &settings,
            &default_dns,
            &routing,
            Some("node-cn-wg"),
        )
        .expect("plan CN WG config");
    assert_eq!(
        cn_planned
            .effective_remote_dns
            .as_ref()
            .and_then(|v| v.first())
            .map(String::as_str),
        Some("https://223.5.5.5/dns-query")
    );
    let cn_cfg_str = cn_planned.config_json.expect("CN config JSON");
    let cn_json: serde_json::Value = serde_json::from_str(&cn_cfg_str).unwrap();
    let cn_remote_srv = cn_json["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "dns-remote")
        .unwrap();
    assert_eq!(cn_remote_srv["server"], "223.5.5.5");
    if singbox_bin.exists() {
        let p = temp_dir.join("cn_auto_dns.json");
        std::fs::write(&p, cn_cfg_str.as_bytes()).unwrap();
        check_core_config(CoreType::SingBox, &singbox_bin, &p, &temp_dir)
            .await
            .expect("sing-box check for auto-adapted CN DNS must pass");
    }

    let preset_cn_dns = DnsSettings {
        remote_dns: vec![
            "https://223.5.5.5/dns-query".to_string(),
            "https://1.12.12.12/dns-query".to_string(),
        ],
        ..Default::default()
    };
    let overseas_planned = mgr
        .plan_start_request(
            Some(CoreType::SingBox),
            None,
            None,
            None,
            &nodes,
            &[],
            &settings,
            &preset_cn_dns,
            &routing,
            Some("node-overseas"),
        )
        .expect("plan overseas config");
    assert_eq!(
        overseas_planned
            .effective_remote_dns
            .as_ref()
            .and_then(|v| v.first())
            .map(String::as_str),
        Some("https://8.8.8.8/dns-query")
    );
    let os_cfg_str = overseas_planned.config_json.expect("overseas config JSON");
    let os_json: serde_json::Value = serde_json::from_str(&os_cfg_str).unwrap();
    let os_remote_srv = os_json["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "dns-remote")
        .unwrap();
    assert_eq!(os_remote_srv["server"], "8.8.8.8");
    if singbox_bin.exists() {
        let p = temp_dir.join("overseas_auto_dns.json");
        std::fs::write(&p, os_cfg_str.as_bytes()).unwrap();
        check_core_config(CoreType::SingBox, &singbox_bin, &p, &temp_dir)
            .await
            .expect("sing-box check for auto-restored overseas DNS must pass");
    }

    // Verify TUN mode route_exclude_address & IPv4-only WireGuard suppresses IPv6 TUN address
    let tun_settings = AppSettings {
        tun_mode: true,
        ipv6: true,
        ..Default::default()
    };
    let tun_planned = mgr
        .plan_start_request(
            Some(CoreType::SingBox),
            None,
            None,
            None,
            &nodes,
            &[],
            &tun_settings,
            &default_dns,
            &routing,
            Some("node-cn-wg"),
        )
        .expect("plan CN WG TUN config");
    let tun_cfg_str = tun_planned.config_json.expect("TUN config JSON");
    let tun_json: serde_json::Value = serde_json::from_str(&tun_cfg_str).unwrap();
    let tun_in = tun_json["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "tun-in")
        .unwrap();
    let tun_addrs = tun_in["address"].as_array().unwrap();
    assert_eq!(tun_addrs.len(), 1);
    assert_eq!(tun_addrs[0], "172.19.0.1/30");
    let excludes: Vec<&str> = tun_in["route_exclude_address"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(excludes.contains(&"8.163.94.138/32"));
    assert!(excludes.contains(&"223.5.5.5/32"));
    assert_eq!(tun_json["dns"]["strategy"], "ipv4_only");
    let tun_remote_dns = tun_json["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "dns-remote")
        .unwrap();
    assert_eq!(tun_remote_dns["server"], "223.5.5.5");
    assert!(tun_remote_dns.get("detour").is_none());
    let bypass_rule = tun_json["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r.get("process_name").is_some())
        .unwrap();
    assert_eq!(bypass_rule["inbound"], serde_json::json!(["tun-in"]));
    if singbox_bin.exists() {
        let p = temp_dir.join("cn_wg_tun.json");
        std::fs::write(&p, tun_cfg_str.as_bytes()).unwrap();
        check_core_config(CoreType::SingBox, &singbox_bin, &p, &temp_dir)
            .await
            .expect("sing-box check for CN WG TUN with route_exclude_address must pass");
    }

    // Verify unencoded '+' in wg:// query base64 publicKey is preserved instead of turning into ' '
    let raw_wg_uri = "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@8.163.94.138:41820?publicKey=nu+kgN+3EFomenp+P5+6HkragmBk2j1gLzLF/h34WR4=&address=10.66.66.3/32&mtu=1380#friend-dev2";
    let parsed_wg = novaproxy_lib::parser::parse_share_link(raw_wg_uri).expect("parse wg:// link");
    if let novaproxy_lib::model::ProtocolConfig::WireGuard(wg) = parsed_wg.settings {
        assert_eq!(
            wg.public_key,
            "nu+kgN+3EFomenp+P5+6HkragmBk2j1gLzLF/h34WR4="
        );
    } else {
        panic!("expected WireGuard config");
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_wave2_generator_fixes_d02_to_d13_with_binary_checks() {
    let temp_dir = std::env::temp_dir().join(format!("novaproxy_wave2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let singbox_bin = locate_core(CoreType::SingBox);

    // 1. D-02 (duration units), D-05 (mixed port + port_range), D-06 (ss plugin obfs -> obfs-local),
    //    D-07 (custom DoH port/path + FakeIP inet6_range), D-10 (default_outbound + bare IP rule),
    //    D-12 (TCP-HTTP transport), D-13 (WG persistent_keepalive + single-stack allowed_ips + cycle guard)
    let mut hop_a = ProxyNode {
        id: "node-ss-obfs".to_string(),
        name: "SS-Obfs".to_string(),
        server: "198.51.100.11".to_string(),
        port: 8388,
        protocol: ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "aes-128-gcm".to_string(),
            password: "secret".to_string(),
            plugin: Some("obfs".to_string()),
            plugin_opts: Some("obfs=http;obfs-host=www.bing.com".to_string()),
            uot: Some(true),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: Some("node-tuic-dur".to_string()),
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };
    let hop_b = ProxyNode {
        id: "node-tuic-dur".to_string(),
        name: "TUIC-Dur".to_string(),
        server: "198.51.100.12".to_string(),
        port: 443,
        protocol: ProtocolType::Tuic,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("tuic.example.invalid".to_string()),
            alpn: vec!["h3".to_string()],
            insecure: false,
            fingerprint: None,
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: None,
        settings: ProtocolConfig::Tuic(TuicConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            password: "pass".to_string(),
            congestion_control: Some("bbr".to_string()),
            udp_relay_mode: Some("native".to_string()),
            zero_rtt_handshake: Some(false),
            heartbeat: Some("10000".to_string()),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: Some("node-ss-obfs".to_string()), // intentional 2-hop cycle A <-> B
        preferred_core: None,
        sort_order: 1,
        multiplex: None,
        ipv4_only_egress: None,
    };
    let wg_keepalive = ProxyNode {
        id: "node-wg-ka".to_string(),
        name: "WG-Keepalive".to_string(),
        server: "198.51.100.13".to_string(),
        port: 51820,
        protocol: ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
            public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
            preshared_key: None,
            local_address: vec!["10.66.66.2/32".to_string()],
            reserved: None,
            mtu: Some(1380),
            workers: Some(2),
            persistent_keepalive: Some(25),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 2,
        multiplex: None,
        ipv4_only_egress: None,
    };
    let vless_tcp_http = ProxyNode {
        id: "node-vless-http".to_string(),
        name: "VLESS-TCP-HTTP".to_string(),
        server: "198.51.100.14".to_string(),
        port: 80,
        protocol: ProtocolType::Vless,
        tls: None,
        transport: Some(TransportConfig::Tcp {
            header_type: Some("http".to_string()),
            http_host: vec!["fake.example.invalid".to_string()],
            http_path: Some("/video".to_string()),
        }),
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: Some("xudp".to_string()),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 3,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let rules = vec![
        RuleItem {
            id: "r-mixed-port".to_string(),
            enabled: true,
            rule_type: RuleType::Port,
            pattern: "80, 8000-9000".to_string(),
            action: RuleAction::Direct,
            description: Some("MixedPorts".to_string()),
            sort_order: 0,
        },
        RuleItem {
            id: "r-bare-ip".to_string(),
            enabled: true,
            rule_type: RuleType::IpCidr,
            pattern: "198.51.100.55".to_string(),
            action: RuleAction::Direct,
            description: Some("BareIP".to_string()),
            sort_order: 1,
        },
    ];

    let settings = AppSettings {
        ipv6: true,
        ..Default::default()
    };
    let dns = DnsSettings {
        remote_dns: vec!["https://dns.nextdns.io:8443/abc123".to_string()],
        fake_ip: true,
        ..Default::default()
    };
    let routing = RoutingSettings {
        default_outbound: "direct".to_string(),
        custom_rules: rules.clone(),
        ..Default::default()
    };

    let sb_nodes = vec![
        hop_a.clone(),
        hop_b.clone(),
        wg_keepalive.clone(),
        vless_tcp_http.clone(),
    ];
    let sb_cfg = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-vless-http"),
    )
    .expect("generate wave2 singbox config");
    // NP-P0-04: Activating cyclic dialer_proxy hop_a must fail closed.
    let cyclic_err = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-ss-obfs"),
    )
    .expect_err("activating cyclic dialer_proxy must fail closed");
    assert!(cyclic_err.to_string().contains("cycle"));
    let sb_json: serde_json::Value = serde_json::from_str(&sb_cfg).unwrap();

    // D-02: TUIC heartbeat normalized to "10000ms"
    assert!(sb_cfg.contains("\"heartbeat\": \"10000ms\""));
    // D-06: SS plugin obfs mapped to obfs-local
    assert!(sb_cfg.contains("\"plugin\": \"obfs-local\""));
    // D-05: Mixed port rule uses only port_range (no port + port_range AND bug)
    let mixed_rule = sb_json["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r.get("port_range").is_some())
        .expect("mixed port rule must exist");
    assert!(mixed_rule.get("port").is_none());
    // D-07: Custom DoH port & path + FakeIP inet6_range
    let dns_remote = sb_json["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "dns-remote")
        .unwrap();
    assert_eq!(dns_remote["server"], "dns.nextdns.io");
    assert_eq!(dns_remote["server_port"], 8443);
    assert_eq!(dns_remote["path"], "/abc123");
    let fakeip_srv = sb_json["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "dns-fakeip")
        .unwrap();
    assert_eq!(fakeip_srv["inet6_range"], "fc00::/18");

    // Single-stack WG active node automatically suppresses FakeIP inet6_range & blocks AAAA
    let sb_wg_cfg = generate_core_config(
        CoreType::SingBox,
        &sb_nodes,
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-wg-ka"),
    )
    .expect("generate single-stack wg singbox config");
    let sb_wg_json: serde_json::Value = serde_json::from_str(&sb_wg_cfg).unwrap();
    let wg_fakeip_srv = sb_wg_json["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "dns-fakeip")
        .unwrap();
    assert!(wg_fakeip_srv.get("inet6_range").is_none());
    assert!(sb_wg_json["dns"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| {
            r["query_type"]
                .as_array()
                .is_some_and(|a| a.iter().any(|q| q == "AAAA"))
                && r["action"] == "predefined"
                && r["rcode"] == "NOERROR"
        }));
    // D-10: default_outbound direct + bare IP normalized to /32
    assert_eq!(sb_json["route"]["final"], "direct");
    assert!(sb_cfg.contains("198.51.100.55/32"));
    // D-12 & E-02: TCP-HTTP transport + WG persistent_keepalive_interval + single-stack allowed_ips
    assert!(sb_cfg.contains("\"persistent_keepalive_interval\": 25"));
    assert!(sb_cfg.contains("\"workers\": 2"));
    assert!(
        sb_cfg.contains("\"allowed_ips\": [\n            \"0.0.0.0/0\"\n          ]")
            || sb_cfg.contains("\"0.0.0.0/0\"")
    );
    assert!(
        !sb_cfg.contains("\"::/0\""),
        "single-stack WG must not add ::/0"
    );
    // D-13: cyclic detour A<->B must be broken (neither emits cyclic detour)
    let ss_ob = sb_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "node-ss-obfs")
        .unwrap();
    assert!(
        ss_ob.get("detour").is_none(),
        "cyclic detour must be omitted"
    );

    if singbox_bin.exists() {
        let p = temp_dir.join("wave2_sb.json");
        std::fs::write(&p, sb_cfg.as_bytes()).unwrap();
        check_core_config(CoreType::SingBox, &singbox_bin, &p, &temp_dir)
            .await
            .expect("sing-box check for wave2 config must pass");
    }

    // 2. D-04 (Xray xhttp.extra JSON object) + D-11 (standalone Xray HTTP inbound + DNS + CN rules + Hy2 finalmask + WG IPv6)
    let xray_xhttp_node = ProxyNode {
        id: "node-xray-xhttp".to_string(),
        name: "Xray-XHTTP".to_string(),
        server: "198.51.100.20".to_string(),
        port: 443,
        protocol: ProtocolType::Vless,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("xhttp.example.invalid".to_string()),
            alpn: vec![],
            insecure: false,
            fingerprint: Some("chrome".to_string()),
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: Some(TransportConfig::Xhttp {
            path: "/xhttp".to_string(),
            host: Some("xhttp.example.invalid".to_string()),
            mode: Some("auto".to_string()),
            extra: Some(r#"{"xPaddingBytes":"100-1000"}"#.to_string()),
        }),
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: Some("xtls-rprx-vision".to_string()), // must be stripped for non-raw-TCP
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
    let xray_settings = AppSettings {
        system_proxy: true,
        ..Default::default()
    };
    let xray_routing = RoutingSettings {
        custom_rules: rules.clone(),
        ..Default::default()
    };
    let xray_cfg = generate_core_config(
        CoreType::Xray,
        &[xray_xhttp_node],
        &[],
        &xray_settings,
        &DnsSettings::default(),
        &xray_routing,
        Some("node-xray-xhttp"),
    )
    .expect("generate standalone xray config");
    let xray_json: serde_json::Value = serde_json::from_str(&xray_cfg).unwrap();
    let xhttp_extra = &xray_json["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"];
    assert!(
        xhttp_extra.is_object(),
        "D-04: extra must be JSON object, got {xhttp_extra}"
    );
    assert_eq!(xhttp_extra["xPaddingBytes"], "100-1000");
    // D-11: vision flow stripped for xhttp, DNS present, HTTP inbound on mixed_port present
    assert!(xray_json["outbounds"][0]["settings"].get("vnext").is_none());
    assert!(xray_json["outbounds"][0]["settings"].get("flow").is_none());
    assert!(xray_json.get("dns").is_some());
    assert!(xray_json["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["protocol"] == "http"));

    // 3. D-08 + D-09 + D-10: Mihomo DNS #PROXY, Global mode no +.cn, TUN AND(IN-TYPE,TUN), H2 & HttpUpgrade
    let mh_settings = AppSettings {
        tun_mode: true,
        ..Default::default()
    };
    let mh_routing = RoutingSettings {
        mode: RoutingMode::Global,
        custom_rules: rules,
        ..Default::default()
    };
    let mh_dns = DnsSettings {
        enabled: false, // TUN must force dns.enable: true
        ..Default::default()
    };
    hop_a.dialer_proxy = None;
    let mh_cfg = generate_core_config(
        CoreType::Mihomo,
        &[hop_a.clone(), wg_keepalive],
        &[],
        &mh_settings,
        &mh_dns,
        &mh_routing,
        Some("node-ss-obfs"),
    )
    .expect("generate mihomo wave2 config");
    assert!(
        mh_cfg.contains("  enable: true\n"),
        "D-08: TUN must force mihomo dns enabled"
    );
    assert!(
        mh_cfg.contains("#PROXY"),
        "D-08: overseas nameserver must attach #PROXY"
    );
    assert!(
        !mh_cfg.contains("'+.cn'"),
        "D-08: Global mode must not leak +.cn"
    );
    assert!(
        mh_cfg.contains("AND,((IN-TYPE,TUN),(PROCESS-NAME,"),
        "D-09: TUN bypass must scope IN-TYPE,TUN"
    );
    assert!(mh_cfg.contains("udp-over-tcp: true"), "D-13: Mihomo SS uot");
    assert!(
        mh_cfg.contains("persistent-keepalive: 25"),
        "E-02: Mihomo WG keepalive"
    );
    assert!(
        mh_cfg.contains("  - name: GLOBAL\n"),
        "D-14 prep: Mihomo GLOBAL group in Global mode"
    );

    // 4. D-03: Multi-core relay clears relay_node.dialer_proxy and propagates upstream single-stack WG IPv6 suppression
    let awg_upstream = ProxyNode {
        id: "node-awg-relay".to_string(),
        name: "AWG-Relay".to_string(),
        server: "198.51.100.30".to_string(),
        port: 51820,
        protocol: ProtocolType::AmneziaWg,
        tls: None,
        transport: None,
        settings: ProtocolConfig::AmneziaWg(AmneziaWgConfig {
            private_key: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".to_string(),
            public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".to_string(),
            preshared_key: None,
            local_address: vec!["10.8.0.2/32".to_string()],
            reserved: None,
            mtu: Some(1280),
            persistent_keepalive: Some(25),
            jc: Some(4),
            jmin: Some(40),
            jmax: Some(70),
            s1: Some(15),
            s2: Some(18),
            h1: Some(1),
            h2: Some(2),
            h3: Some(3),
            h4: Some(4),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: Some("node-ss-obfs".to_string()),
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };
    let relay_plan = generate_multi_core_relay(
        CoreType::SingBox,
        CoreType::Mihomo,
        &awg_upstream,
        &[awg_upstream.clone(), hop_a],
        &[],
        &mh_settings,
        &DnsSettings::default(),
        &RoutingSettings::default(),
        18999,
    )
    .expect("generate cooperative relay config");
    assert!(
        relay_plan.upstream_config.contains("SS-Obfs"),
        "D-03: upstream config must include dialer_proxy hop node"
    );
    let primary_json: serde_json::Value = serde_json::from_str(&relay_plan.primary_config).unwrap();
    let relay_ob = primary_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "relay-node-awg-relay")
        .unwrap();
    assert!(
        relay_ob.get("detour").is_none(),
        "D-03: primary relay node must not copy dialer_proxy"
    );
    assert_eq!(
        primary_json["dns"]["strategy"], "ipv4_only",
        "D-03: primary core must preserve upstream IPv4-only AWG IPv6 suppression"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_verbose_diagnostics_elevates_all_three_cores_log_level() {
    let nodes = sample_test_nodes();
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    // 1. Default settings: verbose_diagnostics = false -> info across all 3 cores
    let normal_settings = AppSettings::default();
    assert!(!normal_settings.verbose_diagnostics);
    assert_eq!(normal_settings.log_level, LogLevel::Info);

    let sb_normal: serde_json::Value = serde_json::from_str(
        &generate_core_config(
            CoreType::SingBox,
            &nodes,
            &[],
            &normal_settings,
            &dns,
            &routing,
            Some("node-vless"),
        )
        .expect("singbox normal"),
    )
    .unwrap();
    assert_eq!(sb_normal["log"]["level"], "info");

    let mh_normal = generate_core_config(
        CoreType::Mihomo,
        &nodes,
        &[],
        &normal_settings,
        &dns,
        &routing,
        Some("node-ss"),
    )
    .expect("mihomo normal");
    assert!(mh_normal.contains("log-level: info\n"));

    let xr_normal: serde_json::Value = serde_json::from_str(
        &generate_core_config(
            CoreType::Xray,
            &nodes,
            &[],
            &normal_settings,
            &dns,
            &routing,
            Some("node-vless"),
        )
        .expect("xray normal"),
    )
    .unwrap();
    assert_eq!(xr_normal["log"]["loglevel"], "info");

    // 2. verbose_diagnostics = true while log_level stays info -> effective debug across all 3 cores
    let verbose_settings = AppSettings {
        verbose_diagnostics: true,
        ..AppSettings::default()
    };
    assert_eq!(verbose_settings.log_level, LogLevel::Info);

    let sb_verbose: serde_json::Value = serde_json::from_str(
        &generate_core_config(
            CoreType::SingBox,
            &nodes,
            &[],
            &verbose_settings,
            &dns,
            &routing,
            Some("node-vless"),
        )
        .expect("singbox verbose"),
    )
    .unwrap();
    assert_eq!(sb_verbose["log"]["level"], "debug");

    let mh_verbose = generate_core_config(
        CoreType::Mihomo,
        &nodes,
        &[],
        &verbose_settings,
        &dns,
        &routing,
        Some("node-ss"),
    )
    .expect("mihomo verbose");
    assert!(mh_verbose.contains("log-level: debug\n"));

    let xr_verbose: serde_json::Value = serde_json::from_str(
        &generate_core_config(
            CoreType::Xray,
            &nodes,
            &[],
            &verbose_settings,
            &dns,
            &routing,
            Some("node-vless"),
        )
        .expect("xray verbose"),
    )
    .unwrap();
    assert_eq!(xr_verbose["log"]["loglevel"], "debug");
}

#[tokio::test]
async fn relay_resolves_user_filters_and_scene_targets_only_on_the_primary() {
    use novaproxy_lib::model::{default_scene_groups, SceneTargetMode};
    let nodes = sample_test_nodes();
    let node = nodes.iter().find(|n| n.id == "node-ssr").unwrap();
    let group = NodeGroup {
        id: "policy".into(),
        name: "测试策略组".into(),
        is_user_defined: true,
        filter_regex: Some("^SSR-Node$".into()),
        ..Default::default()
    };
    let mut routing = RoutingSettings {
        scene_routing_enabled: true,
        scene_groups: default_scene_groups(),
        ..Default::default()
    };
    routing.scene_groups[0].target_mode = SceneTargetMode::Auto;
    routing.scene_groups[0].target_group_id = Some(group.id.clone());
    routing.scene_groups[1].target_mode = SceneTargetMode::Node;
    routing.scene_groups[1].target_node_id = Some(node.id.clone());
    routing.custom_rules.push(RuleItem {
        id: "custom".into(),
        enabled: true,
        rule_type: RuleType::Domain,
        pattern: "example.test".into(),
        action: RuleAction::Tag(node.id.clone()),
        description: None,
        sort_order: 0,
    });
    let bundle = generate_multi_core_relay(
        CoreType::SingBox,
        CoreType::Mihomo,
        node,
        std::slice::from_ref(node),
        &[group],
        &AppSettings::default(),
        &DnsSettings::default(),
        &routing,
        18889,
    )
    .unwrap();
    assert!(!bundle.upstream_config.contains(&routing.scene_groups[0].id));
    let config: serde_json::Value = serde_json::from_str(&bundle.primary_config).unwrap();
    let outbound = |id: &str| {
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == id)
            .unwrap()
    };
    let policy = outbound(&routing.scene_groups[0].id)["default"]
        .as_str()
        .unwrap();
    assert_eq!(outbound(policy)["outbounds"][0], bundle.primary_active_tag);
    assert_eq!(
        outbound(&routing.scene_groups[1].id)["default"],
        bundle.primary_active_tag
    );
    assert!(config["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["domain"][0] == "example.test" && r["outbound"] == bundle.primary_active_tag));
    let work = std::env::temp_dir().join(format!("nvp-relay-scene-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&work).unwrap();
    seed_mihomo_test_rulesets(&work);
    for (core, file, content) in [
        (CoreType::SingBox, "primary.json", bundle.primary_config),
        (CoreType::Mihomo, "upstream.yaml", bundle.upstream_config),
    ] {
        let bin = locate_core(core);
        if bin.is_file() {
            let path = work.join(file);
            std::fs::write(&path, content).unwrap();
            check_core_config(core, &bin, &path, &work).await.unwrap();
        }
    }
    std::fs::remove_dir_all(work).unwrap();
}

#[tokio::test]
async fn test_custom_resolver_ports_and_yaml_controls_with_locked_cores() {
    let mut node = novaproxy_lib::parser::parse_share_link(
        "trojan://pass%1Bword%E2%80%A8final@192.0.2.55:443?sni=example.org#native",
    )
    .unwrap();
    node.name = "测试\x1b\u{85}\u{2028}节点".into();
    let routing = RoutingSettings {
        cn_direct: false,
        ads_block: false,
        ..Default::default()
    };
    let dns = DnsSettings {
        domestic_dns: vec!["tls://dns.example.org:8853".into()],
        remote_dns: vec!["tcp://[2001:db8::2]:9953".into(), "192.0.2.1:5300".into()],
        fallback_dns: vec!["192.0.2.10:5353".into()],
        auto_adapt_node_dns: false,
        ..Default::default()
    };
    let work = std::env::temp_dir().join(format!("nvp-dns-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&work).unwrap();
    for (core, file) in [
        (CoreType::SingBox, "singbox.json"),
        (CoreType::Mihomo, "mihomo.yaml"),
        (CoreType::Xray, "xray.json"),
    ] {
        let content = generate_core_config(
            core,
            std::slice::from_ref(&node),
            &[],
            &AppSettings::default(),
            &dns,
            &routing,
            Some(&node.id),
        )
        .unwrap();
        assert!(content.contains("9953"), "{core} lost the custom TCP port");
        let bin = locate_core(core);
        if bin.is_file() {
            let path = work.join(file);
            std::fs::write(&path, content).unwrap();
            check_core_config(core, &bin, &path, &work).await.unwrap();
        }
    }
    std::fs::remove_dir_all(work).unwrap();
}
