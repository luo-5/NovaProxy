use super::*;

#[test]
fn test_plan_start_request_auto_and_multi_core_relay() {
    let test_root =
        std::env::temp_dir().join(format!("novaproxy_test_plan_cores_{}", std::process::id()));
    let cores_dir = test_root.join("cores");
    let work_dir = test_root.join("work");
    std::fs::create_dir_all(&cores_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    for core in [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray] {
        let p = cores_dir.join(core.binary_name());
        if !p.exists() {
            std::fs::write(&p, b"stub").unwrap();
        }
    }
    let mgr = CoreManager::new(cores_dir, work_dir);

    let xhttp_node = ProxyNode {
        id: "node-xhttp".to_string(),
        name: "VLESS XHTTP".to_string(),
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

    let ssr_node = ProxyNode {
        id: "node-ssr".to_string(),
        name: "SSR Node".to_string(),
        server: "ssr.example.invalid".to_string(),
        port: 8388,
        protocol: crate::model::ProtocolType::ShadowsocksR,
        tls: None,
        transport: None,
        settings: ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
            method: "aes-256-cfb".to_string(),
            password: "dummy-password".to_string(),
            protocol: "origin".to_string(),
            protocol_param: None,
            obfs: "plain".to_string(),
            obfs_param: None,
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
    let routing = RoutingSettings {
        mode: RoutingMode::Rule,
        ..Default::default()
    };

    // 1. XHTTP in auto mode relays via sing-box primary + xray upstream
    let req_xhttp = mgr
        .plan_start_request(
            None,
            None,
            None,
            None,
            &[xhttp_node.clone(), ssr_node.clone()],
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-xhttp"),
        )
        .expect("plan xhttp relay");
    assert_eq!(req_xhttp.core_type, Some(CoreType::SingBox));
    assert_eq!(req_xhttp.upstream_core_type, Some(CoreType::Xray));
    let running = |req: &CoreStartRequest| CoreStatusInfo {
        active_core: req.core_type,
        upstream_core: req.upstream_core_type,
        selection_reason: req.selection_reason.clone(),
        lifecycle: CoreLifecycleState::Running,
        ..Default::default()
    };
    assert_eq!(
        running(&req_xhttp).selection_notice().as_deref(),
        Some("sing-box 负责分流，已启用 Xray 上游中继")
    );
    assert!(req_xhttp.upstream_config_json.is_some());
    assert!(req_xhttp.relay_port.is_some());
    assert!(req_xhttp.scene_reconcile_targets.is_empty());

    let mut routing_scenes = routing.clone();
    routing_scenes.scene_routing_enabled = true;
    routing_scenes.scene_groups = crate::model::routing::default_scene_groups();
    routing_scenes.scene_groups[0].target_mode = crate::model::SceneTargetMode::Node;
    routing_scenes.scene_groups[0].target_node_id = Some(xhttp_node.id.clone());
    let req_xhttp_scenes = mgr
        .plan_start_request(
            None,
            None,
            None,
            None,
            &[xhttp_node.clone(), ssr_node.clone()],
            &[],
            &settings,
            &dns,
            &routing_scenes,
            Some("node-xhttp"),
        )
        .expect("plan xhttp relay with scene routing");
    assert_eq!(req_xhttp_scenes.core_type, Some(CoreType::SingBox));
    assert_eq!(req_xhttp_scenes.upstream_core_type, Some(CoreType::Xray));
    assert!(
        !req_xhttp_scenes.scene_reconcile_targets.is_empty(),
        "relay starts must still reconcile enabled scene selectors"
    );

    assert_eq!(
        req_xhttp_scenes.scene_reconcile_targets[0].expected_candidates,
        ["relay-node-xhttp"]
    );
    let rendered: serde_json::Value =
        serde_json::from_str(req_xhttp_scenes.config_json.as_deref().unwrap()).unwrap();
    let selector = rendered["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == routing_scenes.scene_groups[0].id)
        .unwrap();
    assert_eq!(selector["default"], "relay-node-xhttp");
    let targets = CoreManager::build_scene_reconcile_targets(
        CoreType::Mihomo,
        &routing_scenes,
        std::slice::from_ref(&xhttp_node),
        Some((&xhttp_node.id, CoreType::Xray)),
    );
    assert_eq!(
        targets[0].expected_candidates,
        ["VLESS XHTTP (Relay via xray)"]
    );

    // 2. XHTTP with explicit Xray and TUN=false runs solo Xray
    let req_xray_solo = mgr
        .plan_start_request(
            Some(CoreType::Xray),
            None,
            None,
            None,
            std::slice::from_ref(&xhttp_node),
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-xhttp"),
        )
        .expect("plan solo xray");
    assert_eq!(req_xray_solo.core_type, Some(CoreType::Xray));
    assert_eq!(req_xray_solo.upstream_core_type, None);
    assert_eq!(running(&req_xray_solo).selection_notice(), None);

    // 3. XHTTP with explicit Xray + TUN=true upgrades to sing-box primary + xray upstream
    let mut tun_settings = settings.clone();
    tun_settings.tun_mode = true;
    let req_xray_tun = mgr
        .plan_start_request(
            Some(CoreType::Xray),
            None,
            None,
            None,
            &[xhttp_node],
            &[],
            &tun_settings,
            &dns,
            &routing,
            Some("node-xhttp"),
        )
        .expect("plan xhttp under TUN");
    assert_eq!(req_xray_tun.core_type, Some(CoreType::SingBox));
    assert_eq!(req_xray_tun.upstream_core_type, Some(CoreType::Xray));

    // 4. SSR in auto mode switches directly to Mihomo
    let req_ssr = mgr
        .plan_start_request(
            None,
            None,
            None,
            None,
            std::slice::from_ref(&ssr_node),
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-ssr"),
        )
        .expect("plan ssr mihomo");
    assert_eq!(req_ssr.core_type, Some(CoreType::Mihomo));
    assert_eq!(req_ssr.upstream_core_type, None);

    // 5. SSR with explicit SingBox primary relays via SingBox + Mihomo
    let req_ssr_relay = mgr
        .plan_start_request(
            Some(CoreType::SingBox),
            None,
            None,
            None,
            &[ssr_node],
            &[],
            &settings,
            &dns,
            &routing,
            Some("node-ssr"),
        )
        .expect("plan ssr relay via sing-box");
    assert_eq!(req_ssr_relay.core_type, Some(CoreType::SingBox));
    assert_eq!(req_ssr_relay.upstream_core_type, Some(CoreType::Mihomo));
    let mut status = running(&req_ssr_relay);
    assert_eq!(
        status.selection_notice().as_deref(),
        Some("首选内核 sing-box 不支持此节点的协议或传输配置，已启用 Mihomo 上游中继")
    );
    status.lifecycle = CoreLifecycleState::Stopped;
    assert_eq!(status.selection_notice(), None);
}
#[test]
fn test_plan_start_request_missing_active_node_fails_closed() {
    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(std::env::temp_dir(), &work.0);
    let nodes = vec![ProxyNode {
        id: "node-jp".to_string(),
        name: "JP-Node".to_string(),
        server: "198.51.100.10".to_string(),
        port: 28881,
        protocol: crate::model::ProtocolType::Vless,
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
    }];
    let err = mgr
        .plan_start_request(
            Some(CoreType::SingBox),
            Some(17890),
            Some(false),
            Some(true),
            &nodes,
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some("deleted-us-node-id"),
        )
        .expect_err("explicit missing active_node_id must NOT silently fall back to nodes.first()");
    assert!(
        matches!(err, ManagerError::MissingActiveNode(ref id) if id == "deleted-us-node-id"),
        "unexpected error: {err:?}"
    );
}
#[tokio::test]
async fn test_manager_rejects_allow_lan_without_credentials() {
    let test_root =
        std::env::temp_dir().join(format!("novaproxy_lan_auth_mgr_{}", uuid::Uuid::new_v4()));
    let mgr = CoreManager::new(test_root.join("cores"), test_root.join("work"));
    let settings = AppSettings {
        allow_lan: true,
        ..Default::default()
    };
    let err = mgr
        .plan_start_request(
            Some(CoreType::SingBox),
            Some(17890),
            Some(true),
            Some(true),
            &[],
            &[],
            &settings,
            &DnsSettings::default(),
            &RoutingSettings::default(),
            None,
        )
        .expect_err("plan_start_request must reject allow_lan without creds");
    assert!(matches!(err, ManagerError::InvalidConfig(_)));

    let start_err = mgr
        .start(CoreStartRequest {
            core_type: Some(CoreType::SingBox),
            allow_lan: Some(true),
            ..Default::default()
        })
        .await
        .expect_err("start must reject allow_lan without creds");
    assert!(matches!(start_err, ManagerError::InvalidConfig(_)));
    assert!(matches!(
        mgr.status().lifecycle,
        CoreLifecycleState::Stopped
    ));

    let ok_settings = AppSettings {
        allow_lan: true,
        allow_lan_username: "lanuser".to_string(),
        allow_lan_password: "lanpassword".to_string(),
        ..Default::default()
    };
    let req = mgr
        .plan_start_request(
            Some(CoreType::SingBox),
            Some(17890),
            Some(true),
            Some(true),
            &[],
            &[],
            &ok_settings,
            &DnsSettings::default(),
            &RoutingSettings::default(),
            None,
        )
        .expect("plan_start_request should succeed with valid LAN creds");
    assert_eq!(req.allow_lan, Some(true));
    assert_eq!(req.allow_lan_username.as_deref(), Some("lanuser"));
    assert_eq!(req.allow_lan_password.as_deref(), Some("lanpassword"));
    let _ = std::fs::remove_dir_all(&test_root);
}

#[test]
fn relay_reserves_the_effective_primary_port_and_controller() {
    let root = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&root.0, root.0.join("runtime"));
    let node = crate::parser::parse_share_link(
        "ssr://MTkyLjAuMi4xOjQ0MzpvcmlnaW46YWVzLTI1Ni1jZmI6cGxhaW46ZEdWemRBLz8",
    )
    .unwrap();
    let mixed = find_available_port(18889, false).unwrap();
    let settings = AppSettings {
        mixed_port: 7890,
        clash_api_port: u16::MAX,
        auto_port_fallback: false,
        ..Default::default()
    };
    let req = mgr
        .plan_start_request(
            Some(CoreType::SingBox),
            Some(mixed),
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
    assert_ne!(req.relay_port.unwrap(), mixed);
    let upstream = req.upstream_config_json.unwrap();
    let controller = extract_clash_api_port(CoreType::Mihomo, &upstream).unwrap();
    assert_ne!(controller, settings.clash_api_port);
    assert_ne!(controller, mixed);
    let primary: serde_json::Value = serde_json::from_str(&req.config_json.unwrap()).unwrap();
    assert_eq!(primary["inbounds"][0]["listen_port"], mixed);
}

#[test]
fn hot_switch_replaces_selection_reason_even_when_pid_is_unchanged() {
    use crate::core::SelectionReason;
    let work = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&work.0, &work.0);
    {
        let mut state = mgr.state.lock();
        state.status.active_core = Some(CoreType::Mihomo);
        state.status.lifecycle = CoreLifecycleState::Running;
    }
    let req = CoreStartRequest {
        selection_reason: Some(SelectionReason::FallbackToAvailableCore {
            primary_unavailable: CoreType::Xray,
        }),
        ..Default::default()
    };
    mgr.record_hot_switch(CoreType::Mihomo, "a", req);
    assert_eq!(
        mgr.status().selection_notice().as_deref(),
        Some("内核 Xray 不可用，已自动切换至 Mihomo")
    );
    mgr.record_failover_hot_switch(
        CoreType::Mihomo,
        "a",
        "b",
        "timeout",
        CoreStartRequest::default(),
    );
    assert_eq!(mgr.status().selection_notice(), None);
}
