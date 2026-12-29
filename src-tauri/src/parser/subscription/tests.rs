use super::*;

#[test]
fn test_import_local_clash_yaml_and_overwrite() {
    let db = crate::storage::Database::open_in_memory().expect("open in-memory db");

    let yaml_v1 = r#"
proxies:
  - name: "HK-01"
    type: ss
    server: hk1.example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: "pass1"
proxy-groups:
  - name: "Auto"
    type: url-test
    proxies:
      - "HK-01"
"#;

    let res1 = import_local_config_into_db(&db, "/tmp/my-provider.yaml", yaml_v1)
        .expect("initial local import");
    assert!(!res1.replaced_existing);
    assert!(res1.subscription.id.starts_with("sub-local-"));
    assert!(
        res1.subscription
            .url
            .starts_with("local://my-provider.yaml#"),
        "unexpected local url: {}",
        res1.subscription.url
    );
    assert_eq!(res1.subscription.name, "my-provider");
    assert_eq!(res1.report.nodes.len(), 1);
    assert_eq!(res1.report.groups.len(), 1);

    let settings = db.get_app_settings().expect("get settings");
    assert_eq!(
        settings.active_node_id.as_deref(),
        Some(res1.report.nodes[0].id.as_str())
    );

    let yaml_v2 = r#"
proxies:
  - name: "HK-01"
    type: ss
    server: hk1.example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: "pass1"
  - name: "JP-02"
    type: ss
    server: jp2.example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: "pass2"
"#;

    let res2 = import_local_config_into_db(&db, "/tmp/my-provider.yaml", yaml_v2)
        .expect("overwrite same-path local import");
    assert!(res2.replaced_existing);
    assert_eq!(res2.subscription.id, res1.subscription.id);
    assert_eq!(res2.report.nodes.len(), 2);
    assert_eq!(db.list_subscriptions().expect("list subs").len(), 1);

    // Same basename from a different directory must NOT overwrite the previous local config (NP-P1-06)
    let res3 = import_local_config_into_db(&db, "/other/my-provider.yaml", yaml_v1)
        .expect("distinct-dir local import");
    assert!(!res3.replaced_existing);
    assert_ne!(res3.subscription.id, res1.subscription.id);
    assert_ne!(res3.subscription.url, res1.subscription.url);
    assert_eq!(db.list_subscriptions().expect("list subs").len(), 2);
}

#[test]
fn test_merge_subscription_nodes_preserves_id_and_user_metadata() {
    use crate::model::node::{ProtocolConfig, ProtocolType, VlessConfig};

    let make_node = |id: &str, name: &str, server: &str, port: u16| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        server: server.to_string(),
        port,
        protocol: ProtocolType::Vless,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: None,
        }),
        subscription_id: Some("sub-1".to_string()),
        group_id: Some("grp-1".to_string()),
        latency: Some(88),
        dialer_proxy: Some("relay-1".to_string()),
        preferred_core: Some(crate::model::CoreType::SingBox),
        sort_order: 3,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let existing = vec![make_node(
        "stable-uuid-1",
        "US-Reality-01",
        "198.51.100.1",
        443,
    )];

    // Provider rotates server IP/port while keeping node name
    let mut incoming_node = make_node("fresh-uuid-99", "US-Reality-01", "198.51.100.2", 8443);
    incoming_node.latency = None;
    incoming_node.sort_order = 0;
    incoming_node.preferred_core = None;

    let merged = merge_subscription_nodes("sub-1", &existing, vec![incoming_node]);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].id, "stable-uuid-1");
    assert_eq!(merged[0].server, "198.51.100.2");
    assert_eq!(merged[0].port, 8443);
    // Stale latency MUST be cleared when endpoint IP/port changes
    assert_eq!(merged[0].latency, None);
    assert_eq!(merged[0].sort_order, 3);
    assert_eq!(merged[0].dialer_proxy.as_deref(), Some("relay-1"));
    assert_eq!(
        merged[0].preferred_core,
        Some(crate::model::CoreType::SingBox)
    );

    // Unchanged endpoint MUST preserve existing latency
    let mut same_ep = make_node("fresh-uuid-100", "US-Reality-01", "198.51.100.1", 443);
    same_ep.latency = None;
    let merged_same = merge_subscription_nodes("sub-1", &existing, vec![same_ep]);
    assert_eq!(merged_same[0].latency, Some(88));
}

#[test]
fn test_dual_node_clash_and_singbox_docking_fidelity() {
    use crate::generator::dns::node_lacks_ipv6;
    use crate::generator::mihomo::generate_mihomo_config;
    use crate::generator::routing::{
        generate_mihomo_rules_yaml_with_egress, generate_singbox_route_with_egress,
    };
    use crate::model::{AppSettings, DnsSettings, RoutingSettings};

    let clash_yaml = r#"
proxies:
  - name: "US-LA Reality"
    type: vless
    server: "203.0.113.20"
    port: 443
    uuid: "11111111-1111-1111-1111-111111111111"
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: "us.example.invalid"
    client-fingerprint: chrome
    packet-encoding: xudp
    ip-version: ipv4
    reality-opts:
      public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      short-id: "11223344"
      support-x25519mlkem768: true
  - name: "JP-TK Reality"
    type: vless
    server: "198.51.100.10"
    port: 28881
    uuid: "22222222-2222-2222-2222-222222222222"
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: "www.sony.jp"
    client-fingerprint: chrome
    packet-encoding: xudp
    reality-opts:
      public-key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
      short-id: "55667788"
      support-x25519mlkem768: true
  - name: "US-LA Hy2"
    type: hysteria2
    server: "203.0.113.20"
    port: 443
    ports: "20000-50000"
    hop-interval: 45
    password: "hy2-test-password"
    obfs: salamander
    obfs-password: "obfs-test-password"
    sni: "203-0-113-20.sslip.io"
    alpn: [h3]
    disable-mtu-discovery: true
    ip-version: ipv4
"#;
    let report = parse_subscription_content(clash_yaml).expect("parse clash yaml");
    assert_eq!(report.nodes.len(), 3);
    let us_r = &report.nodes[0];
    let jp_r = &report.nodes[1];
    let us_h = &report.nodes[2];

    assert!(
        node_lacks_ipv6(us_r),
        "US node with ip-version: ipv4 must set ipv4_only_egress"
    );
    assert!(
        !node_lacks_ipv6(jp_r),
        "JP IPv4-literal dual-stack node must NOT be marked IPv4-only"
    );
    assert!(node_lacks_ipv6(us_h));

    let mihomo_yaml = generate_mihomo_config(
        &report.nodes,
        &report.groups,
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        Some(&us_r.id),
    )
    .expect("generate mihomo yaml");
    assert!(mihomo_yaml.contains("support-x25519mlkem768: true"));
    assert!(mihomo_yaml.contains("packet-encoding: \"xudp\""));
    assert!(mihomo_yaml.contains("disable-mtu-discovery: true"));
    assert!(mihomo_yaml.contains("ip-version: ipv4"));

    // Sing-box JSON with selector/urltest groups + reversed server_ports + domain_resolver ipv4_only
    let sb_json = r#"{
          "outbounds": [
            {
              "type": "selector",
              "tag": "Stealth",
              "outbounds": ["US-LA Hy2"]
            },
            {
              "type": "hysteria2",
              "tag": "US-LA Hy2",
              "server": "203.0.113.20",
              "server_ports": ["20000:50000", "443:443"],
              "hop_interval": "45s",
              "password": "pw",
              "disable_mtu_discovery": true,
              "domain_resolver": { "server": "dns_direct", "strategy": "ipv4_only" },
              "tls": { "enabled": true, "server_name": "203-0-113-20.sslip.io", "alpn": ["h3"] }
            }
          ]
        }"#;
    let sb_rep = parse_subscription_content(sb_json).expect("parse singbox json");
    assert_eq!(sb_rep.nodes.len(), 1);
    assert_eq!(sb_rep.groups.len(), 1);
    assert_eq!(sb_rep.groups[0].name, "Stealth");
    assert_eq!(sb_rep.nodes[0].port, 443);
    assert_eq!(sb_rep.nodes[0].ipv4_only_egress, Some(true));
    if let crate::model::ProtocolConfig::Hysteria2(ref h2) = sb_rep.nodes[0].settings {
        assert_eq!(h2.ports.as_deref(), Some("20000-50000"));
        assert_eq!(h2.disable_mtu_discovery, Some(true));
    } else {
        panic!("expected hysteria2");
    }

    // Single-port server_ports (["443:443"]) should set main port 443 and leave hop ports None
    let sb_single_port = r#"{
          "outbounds": [
            {
              "type": "hysteria2",
              "tag": "SinglePort-Hy2",
              "server": "203.0.113.20",
              "server_ports": ["443:443"],
              "password": "pw"
            }
          ]
        }"#;
    let sb_single_rep =
        parse_subscription_content(sb_single_port).expect("parse single-port singbox json");
    assert_eq!(sb_single_rep.nodes[0].port, 443);
    if let crate::model::ProtocolConfig::Hysteria2(ref h2) = sb_single_rep.nodes[0].settings {
        assert_eq!(h2.ports, None);
    } else {
        panic!("expected hysteria2");
    }

    // Custom ruleset mirror base URL
    let custom_routing = RoutingSettings {
        ruleset_mirror_base: Some("https://panel.example.invalid/hy2-panel/rulesets".to_string()),
        ..Default::default()
    };
    let sb_route = generate_singbox_route_with_egress(&custom_routing, "proxy", false, None, true);
    assert!(sb_route
        .to_string()
        .contains("https://panel.example.invalid/hy2-panel/rulesets/geosite-cn.srs"));
    let mh_rules =
        generate_mihomo_rules_yaml_with_egress(&custom_routing, "PROXY", false, None, None, true);
    assert!(mh_rules.contains("https://panel.example.invalid/hy2-panel/rulesets/geosite-cn.mrs"));
    assert!(mh_rules.contains("format: mrs"));
}

#[test]
fn test_import_local_config_overwrite_replaces_stale_active_node_id() {
    let db = crate::storage::Database::open_in_memory().expect("open in-memory db");
    let yaml_v1 = r#"
proxies:
  - name: "Old-Node-A"
    type: trojan
    server: 198.51.100.1
    port: 443
    password: pw1
"#;
    let first = import_local_config_into_db(&db, "local-test.yaml", yaml_v1).expect("import v1");
    let old_id = first.report.nodes[0].id.clone();
    assert_eq!(
        db.get_app_settings().unwrap().active_node_id.as_deref(),
        Some(old_id.as_str())
    );

    // Overwrite same local config with a completely different node
    let yaml_v2 = r#"
proxies:
  - name: "New-Node-B"
    type: trojan
    server: 203.0.113.2
    port: 8443
    password: pw2
"#;
    let second = import_local_config_into_db(&db, "local-test.yaml", yaml_v2).expect("import v2");
    assert!(second.replaced_existing);
    let new_id = second.report.nodes[0].id.clone();
    assert_ne!(old_id, new_id);
    assert_eq!(
        db.get_app_settings().unwrap().active_node_id.as_deref(),
        Some(new_id.as_str()),
        "stale active_node_id removed by local config overwrite must be updated to a valid node"
    );
}

#[test]
fn test_is_fake_ip_addr_strictly_matches_fake_ip_ranges() {
    let parse = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    // Fake-IP ranges that must match
    assert!(is_fake_ip_addr(parse("198.18.0.28")));
    assert!(is_fake_ip_addr(parse("198.19.255.254")));
    assert!(is_fake_ip_addr(parse("fc00::1")));
    assert!(is_fake_ip_addr(parse("fc3f:ffff::1")));
    assert!(is_fake_ip_addr(parse("::ffff:198.18.0.28")));

    // Private/loopback/metadata/adjacent ranges that must stay blocked
    assert!(!is_fake_ip_addr(parse("127.0.0.1")));
    assert!(!is_fake_ip_addr(parse("10.0.0.1")));
    assert!(!is_fake_ip_addr(parse("192.168.1.1")));
    assert!(!is_fake_ip_addr(parse("169.254.169.254")));
    assert!(!is_fake_ip_addr(parse("198.20.0.1")));
    assert!(!is_fake_ip_addr(parse("198.17.255.254")));
    assert!(!is_fake_ip_addr(parse("fd00::1")));
    assert!(!is_fake_ip_addr(parse("fc40::1")));
}

#[test]
fn test_evaluate_resolved_subscription_ips_handles_mixed_fake_ip_and_ssrf() {
    let parse = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let public_v4 = parse("1.1.1.1");
    let public_v6 = parse("2606:4700:4700::1111");
    let fake_v4 = parse("198.18.0.28");
    let loopback = parse("127.0.0.1");

    // 1. Pure public -> direct
    assert_eq!(
        evaluate_resolved_subscription_ips("sub.example.com", &[public_v4, public_v6], None),
        HostDnsGuardAction::Direct
    );

    // 2. Pure Fake-IP with proxy -> route via proxy; without proxy -> reject
    assert_eq!(
        evaluate_resolved_subscription_ips("sub.example.com", &[fake_v4], Some(7890)),
        HostDnsGuardAction::RouteViaProxy(7890)
    );
    assert!(matches!(
        evaluate_resolved_subscription_ips("sub.example.com", &[fake_v4], None),
        HostDnsGuardAction::Reject(msg) if msg.contains("Fake-IP")
    ));

    // 3. Mixed Fake-IP + public IPv6 with proxy -> route via proxy; without proxy -> reject
    assert_eq!(
        evaluate_resolved_subscription_ips("sub.example.com", &[fake_v4, public_v6], Some(7890)),
        HostDnsGuardAction::RouteViaProxy(7890)
    );
    assert!(matches!(
        evaluate_resolved_subscription_ips("sub.example.com", &[fake_v4, public_v6], None),
        HostDnsGuardAction::Reject(msg) if msg.contains("Fake-IP")
    ));

    // 4. Mixed Fake-IP + loopback even WITH proxy -> always hard reject SSRF
    assert!(matches!(
        evaluate_resolved_subscription_ips(
            "sub.example.com",
            &[fake_v4, loopback],
            Some(7890)
        ),
        HostDnsGuardAction::Reject(msg) if msg.contains("private/loopback")
    ));
}

#[test]
fn test_resolve_redirect_target_blocks_ssrf_and_handles_relative_urls() {
    let base = reqwest::Url::parse("https://sub.example.com/api/v1/client?token=abc").unwrap();

    for blocked in [
        "http://127.0.0.1:8080/sub",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
        "file:///etc/passwd",
    ] {
        assert!(
            resolve_redirect_target(&base, blocked, false, false).is_err(),
            "redirect target {blocked} must be blocked"
        );
    }

    let rel = resolve_redirect_target(&base, "/next?a=1", false, false)
        .expect("relative redirect should resolve cleanly");
    assert_eq!(rel.as_str(), "https://sub.example.com/next?a=1");
}

#[tokio::test]
async fn test_resolve_and_guard_subscription_hop_fail_closed_on_dns_error() {
    let nxdomain = reqwest::Url::parse("https://nonexistent.novaproxy-test.invalid/sub").unwrap();
    let err = resolve_and_guard_subscription_hop(&nxdomain, false, false, false, None)
        .await
        .expect_err("DNS lookup failure must fail-closed");
    assert!(
        err.to_string().contains("fail-closed") || err.to_string().contains("Fake-IP"),
        "unexpected error message: {err}"
    );

    let loopback = reqwest::Url::parse("http://127.0.0.1:8080/sub").unwrap();
    assert!(
        resolve_and_guard_subscription_hop(&loopback, false, true, false, None)
            .await
            .is_err(),
        "loopback URL must be rejected when allow_private_hosts=false"
    );
    assert!(
        resolve_and_guard_subscription_hop(&loopback, false, true, true, Some(7890))
            .await
            .is_err(),
        "loopback URL must also be rejected even when force_proxy=true"
    );
}

#[tokio::test]
async fn test_fetch_subscription_manual_redirect_enforces_hop_limit_and_ssrf_guard() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..20 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let (req, _) = crate::http_request::read(&mut sock).await.unwrap();
            let path = req.split_whitespace().nth(1).unwrap_or("/");

            let resp = if let Some(step) = path.strip_prefix("/loop/") {
                let next = step.parse::<usize>().unwrap_or(0) + 1;
                format!(
                        "HTTP/1.1 302 Found\r\nLocation: /loop/{next}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
            } else if path == "/ok-redirect" {
                "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
            } else if path == "/final" {
                let body = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@203.0.113.10:8388#Redirected-SS";
                format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSubscription-Userinfo: upload=1; download=2; total=100\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let make_sub = |path: &str| Subscription {
        id: "sub-test".to_string(),
        name: "Test".to_string(),
        url: format!("http://127.0.0.1:{port}{path}"),
        enabled: true,
        use_proxy: false,
        user_agent: None,
        update_interval_mins: None,
        upload: None,
        download: None,
        total: None,
        expire: None,
        updated_at: None,
        home_url: None,
        sort_order: 0,
        allow_insecure_http: true,
    };

    let loop_err =
        fetch_and_parse_subscription_with_options(&make_sub("/loop/0"), None, 5, 1, true)
            .await
            .expect_err("6+ redirect hops must fail");
    assert!(
        loop_err.to_string().contains("Too many redirects (max 5)"),
        "unexpected redirect loop error: {loop_err}"
    );

    let (report, info) =
        fetch_and_parse_subscription_with_options(&make_sub("/ok-redirect"), None, 5, 1, true)
            .await
            .expect("single valid redirect should succeed");
    assert_eq!(report.nodes.len(), 1);
    assert_eq!(report.nodes[0].name, "Redirected-SS");
    assert_eq!(info.total, Some(100));

    server.abort();
}

#[test]
fn test_validate_subscription_url_https_default_and_ssrf_guard() {
    // Default rejects plaintext HTTP even for public hosts
    assert!(validate_public_http_url("http://example.com/sub", false).is_err());
    assert!(validate_subscription_url_with_options("http://example.com/sub", false).is_err());

    // HTTPS succeeds by default
    assert!(validate_public_http_url("https://example.com/sub?token=abc", false).is_ok());
    assert!(
        validate_subscription_url_with_options("https://example.com/sub?token=abc", false).is_ok()
    );

    // Opt-in allows public HTTP while still rejecting loopback, RFC1918 private, and metadata IPs
    assert!(validate_subscription_url_with_options("http://example.com/sub", true).is_ok());
    assert!(validate_subscription_url_with_options("http://127.0.0.1/sub", true).is_err());
    assert!(validate_subscription_url_with_options("http://192.168.1.1/sub", true).is_err());
    assert!(validate_subscription_url_with_options(
        "http://169.254.169.254/latest/meta-data/",
        true
    )
    .is_err());

    // Non-HTTP(S) schemes remain rejected even with opt-in
    assert!(validate_subscription_url_with_options("file:///etc/passwd", true).is_err());
    assert!(validate_subscription_url_with_options("ftp://example.com/sub", true).is_err());
}

#[test]
fn test_parse_subscription_userinfo_rejects_non_finite_and_out_of_range() {
    let info = parse_subscription_userinfo("upload=NaN; download=inf; total=1e30; expire=-1e30");
    assert_eq!(info.upload, None);
    assert_eq!(info.download, None);
    assert_eq!(info.total, None);
    assert_eq!(info.expire, None);

    let valid =
        parse_subscription_userinfo("upload=12.5; download=34; total=100; expire=1700000000");
    assert_eq!(valid.upload, Some(12));
    assert_eq!(valid.download, Some(34));
    assert_eq!(valid.total, Some(100));
    assert_eq!(valid.expire, Some(1700000000));
}

#[test]
fn refresh_matches_exact_and_named_endpoints_before_weak_matches() {
    let node = |secret: &str, name: &str| {
        parse_share_link(&format!("trojan://{secret}@shared.example:443#{name}")).unwrap()
    };
    let mut saved = node("kept", "用户名称");
    saved.latency = Some(47);
    saved.preferred_core = Some(crate::model::CoreType::Xray);
    saved.dialer_proxy = Some("relay".into());
    saved.group_id = Some("personal".into());
    saved.sort_order = 7;
    let mut rotated = node("old", "stable");
    rotated.sort_order = 8;
    let existing = [saved, rotated];
    let inserted = node("new", "new");
    let inserted_id = inserted.id.clone();
    let refreshed = merge_subscription_nodes(
        "example",
        &existing,
        vec![
            inserted,
            node("rotated", "stable"),
            node("kept", "provider"),
        ],
    );
    assert_eq!(
        refreshed[0].compute_fingerprint(),
        existing[0].compute_fingerprint()
    );
    assert_eq!(refreshed[0].id, existing[0].id);
    assert_eq!(refreshed[0].name, existing[0].name);
    assert_eq!(refreshed[0].latency, Some(47));
    assert_eq!(refreshed[0].group_id, existing[0].group_id);
    assert_eq!(refreshed[0].dialer_proxy, existing[0].dialer_proxy);
    assert_eq!(refreshed[0].preferred_core, existing[0].preferred_core);
    assert_eq!(refreshed[1].id, existing[1].id);
    assert_eq!(
        refreshed[1].compute_fingerprint(),
        node("rotated", "stable").compute_fingerprint()
    );
    assert_eq!(refreshed[2].id, inserted_id);
    assert_eq!(refreshed[2].sort_order, 9);
    assert_eq!(refreshed[2].latency, None);
}

#[test]
fn mixed_links_recover_from_broken_prefix_and_keep_warnings_private() {
    let valid =
        "vless://id@[2001:db8::5]:443?FLOW=vision&PACKETENCODING=xudp&TYPE=ws&PATH=%252Fapi#%20";
    for prefix in ["[invalid]", "{broken", "proxies: not-a-list", "bad-token"] {
        let text = format!("{prefix}\nhttps://source.test/down?token=hidden\n{valid}");
        let encoded = crate::parser::base64::encode_base64_url_nopad(text.as_bytes());
        for input in [text, encoded] {
            let report = parse_subscription_content(&input).unwrap();
            assert_eq!(report.nodes.len(), 1);
            let node = &report.nodes[0];
            assert_eq!(node.name, "[2001:db8::5]:443");
            let crate::model::ProtocolConfig::Vless(v) = &node.settings else {
                panic!()
            };
            assert_eq!(v.flow.as_deref(), Some("vision"));
            assert_eq!(v.packet_encoding.as_deref(), Some("xudp"));
            assert!(
                matches!(&node.transport, Some(crate::model::TransportConfig::Ws { path, .. }) if path == "%2Fapi")
            );
            assert_eq!(report.warnings.len(), 2);
            assert!(!report
                .warnings
                .iter()
                .any(|w| w.contains("hidden") || w.contains("bad-token")));
        }
    }
}

#[test]
fn mixed_json_dispatches_each_record_independently_of_first_item() {
    let input = r#"[
        null,
        {"server":"[2001:db8::1]","server_port":443,"method":"aes-256-gcm","password":"fixture"},
        {"type":"socks","server":"proxy.test","server_port":1080},
        {"protocol":"vless","settings":{"address":"x.test","port":8443,"id":"test"}},
        {"type":"socks","server":"bad.test","server_port":65536},
        {"server":"bad.test","server_port":0,"method":"aes-256-gcm","password":"fixture"}
    ]"#;
    let report = parse_subscription_content(input).unwrap();
    assert_eq!(
        report.nodes.iter().map(|n| n.port).collect::<Vec<_>>(),
        [443, 1080, 8443]
    );
    assert_eq!(report.warnings.len(), 3);
    assert_eq!(report.nodes[0].name, "[2001:db8::1]:443");
    assert_eq!(report.nodes[0].server, "2001:db8::1");
}

#[test]
fn default_ports_mixed_case_and_ipv6_survive_link_lists() {
    let (nodes, warnings) = parse_multiline_links(
        "http://[2001:db8::1]:80?type=tcp&security=none#http\nhttps://edge.test:443?type=tcp#https\nhttps://web.test:443/renew\nhttps://web.test:443?token=opaque&type=tcp#sub\nhttps://web.test:443\nsS://aes-256-gcm:fixture@edge.test:8080\nvmess://id@edge.test:443?ALTERID=7&ScY=aes-128-gcm",
    );
    assert_eq!(
        nodes.iter().map(|n| n.port).collect::<Vec<_>>(),
        [80, 443, 8080, 443]
    );
    assert_eq!(warnings.len(), 3);
    let crate::model::ProtocolConfig::Vmess(v) = &nodes[3].settings else {
        panic!()
    };
    assert_eq!(v.alter_id, 7);
    assert_eq!(v.security, "aes-128-gcm");
}

#[test]
fn port_overflow_does_not_silently_become_hysteria_default() {
    let input = r#"{"outbounds":[
        {"type":"hysteria2","server":"h.test","server_port":65536,"password":"fixture"},
        {"type":"socks","server":"[2001:db8::8]","server_port":1080}
    ]}"#;
    let report = parse_subscription_content(input).unwrap();
    assert_eq!(report.nodes.len(), 1);
    assert_eq!(report.nodes[0].name, "[2001:db8::8]:1080");
    assert_eq!(report.warnings.len(), 1);
}

#[test]
fn empty_ipv6_names_are_unambiguous_across_import_formats() {
    let vmess = format!(
        "vmess://{}",
        crate::parser::base64::encode_base64_url_nopad(
            br#"{"add":"2001:db8::5","port":"443","id":"test","ps":" "}"#
        )
    );
    for input in [
        vmess.as_str(),
        "proxies:\n  - {type: socks5, server: '2001:db8::5', port: 443}",
        r#"{"outbounds":[{"protocol":"socks","settings":{"address":"2001:db8::5","port":443}}]}"#,
    ] {
        let report = parse_subscription_content(input).unwrap();
        assert_eq!(report.nodes[0].server, "2001:db8::5");
        assert_eq!(report.nodes[0].name, "[2001:db8::5]:443");
    }
}

#[tokio::test]
async fn subscription_reuses_authenticated_http_and_xray_socks_listeners() {
    use crate::core::{CoreLifecycleState, CoreStatusInfo};
    use crate::model::{AppSettings, CoreType};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let sub: Subscription = serde_json::from_value(serde_json::json!({
        "id":"source","name":"test","url":"http://source.invalid/list","use_proxy":true,
        "allow_insecure_http":true
    }))
    .unwrap();
    for core in [CoreType::SingBox, CoreType::Xray] {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let status = CoreStatusInfo {
            lifecycle: CoreLifecycleState::Running,
            active_core: Some(core),
            actual_mixed_port: Some(port),
            ..Default::default()
        };
        let settings = AppSettings {
            allow_lan: core == CoreType::SingBox,
            allow_lan_username: "fixture".into(),
            allow_lan_password: "example".into(),
            system_proxy: false,
            ..Default::default()
        };
        let proxy =
            crate::service::runtime::build_updater_proxy_url(&status, Some(&settings)).unwrap();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) = socket.accept().await.unwrap();
            if core == CoreType::Xray {
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 5];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[5, 1, 0, 3]);
                let mut address = vec![0; request[4] as usize + 2];
                stream.read_exact(&mut address).await.unwrap();
                assert_eq!(&address[..address.len() - 2], b"source.invalid");
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();
            }
            let (_, headers, _) = crate::http_request::read_with_headers(&mut stream)
                .await
                .unwrap();
            let text = headers.to_ascii_lowercase();
            if core == CoreType::SingBox {
                assert!(text.contains("proxy-authorization: basic "));
            } else {
                assert!(!text.contains("proxy-authorization"));
            }
            let body = "socks5://edge.invalid:1080";
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let result = fetch_with_runtime_proxy(&sub, Some(&proxy), 3, 1).await;
        tokio::time::timeout(Duration::from_secs(5), fixture)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.unwrap().0.nodes.len(), 1);
    }
}

#[test]
fn merge_subscription_nodes_pins_same_subscription_dialer_ids_and_rotates_replaced_relays() {
    let yaml_a = r#"
proxies:
  - { name: "Relay", type: socks5, server: 198.51.100.10, port: 1080 }
  - { name: "Exit-A", type: socks5, server: 198.51.100.11, port: 1080, dialer-proxy: "Relay" }
"#;
    let yaml_b = r#"
proxies:
  - { name: "Relay", type: socks5, server: 203.0.113.10, port: 1080 }
  - { name: "Exit-B", type: socks5, server: 203.0.113.11, port: 1080, dialer-proxy: "Relay" }
"#;
    let rep_a = parse_subscription_content(yaml_a).unwrap();
    let rep_b = parse_subscription_content(yaml_b).unwrap();
    let merged_a = merge_subscription_nodes("sub-a", &[], rep_a.nodes);
    let merged_b = merge_subscription_nodes("sub-b", &[], rep_b.nodes);

    let relay_a = merged_a.iter().find(|n| n.name == "Relay").unwrap();
    let exit_a = merged_a.iter().find(|n| n.name == "Exit-A").unwrap();
    let relay_b = merged_b.iter().find(|n| n.name == "Relay").unwrap();
    let exit_b = merged_b.iter().find(|n| n.name == "Exit-B").unwrap();
    assert_ne!(relay_a.id, relay_b.id);
    assert_eq!(exit_a.dialer_proxy.as_deref(), Some(relay_a.id.as_str()));
    assert_eq!(exit_b.dialer_proxy.as_deref(), Some(relay_b.id.as_str()));

    let mut combined = merged_a.clone();
    combined.extend(merged_b);
    crate::service::nodes::normalize_chains(&mut combined)
        .expect("pinned same-subscription relay IDs must not collide across subscriptions");

    // Provider rotates Relay -> Relay-2 in a subsequent refresh of sub-a
    let yaml_a_v2 = r#"
proxies:
  - { name: "Relay-2", type: socks5, server: 198.51.100.99, port: 1081 }
  - { name: "Exit-A", type: socks5, server: 198.51.100.11, port: 1080, dialer-proxy: "Relay-2" }
"#;
    let rep_a_v2 = parse_subscription_content(yaml_a_v2).unwrap();
    let refreshed_a = merge_subscription_nodes("sub-a", &merged_a, rep_a_v2.nodes);
    let relay_a2 = refreshed_a.iter().find(|n| n.name == "Relay-2").unwrap();
    let exit_a2 = refreshed_a.iter().find(|n| n.name == "Exit-A").unwrap();
    assert_eq!(exit_a2.id, exit_a.id);
    assert_eq!(exit_a2.dialer_proxy.as_deref(), Some(relay_a2.id.as_str()));
}
