use novaproxy_lib::model::{
    MultiplexConfig, ProtocolConfig, ProtocolType, ProxyNode, ShadowsocksRConfig, TlsConfig,
    TransportConfig, VmessConfig,
};
use novaproxy_lib::parser::base64::encode_base64_standard;
use novaproxy_lib::parser::qrcode::encode_node_qr_svg;
use novaproxy_lib::parser::{
    node_to_share_link, parse_share_link, parse_subscription_content, parse_subscription_userinfo,
    SubscriptionFormat,
};
use novaproxy_lib::storage::Database;
use std::collections::BTreeMap;

#[path = "support/http_request.rs"]
mod http_request;

#[tokio::test]
async fn mock_request_consumes_fragmented_headers_and_body_before_reply() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Smaller than a single header. A one-read server would reply prematurely.
    let (mut client, mut server) = tokio::io::duplex(11);
    let request = format!(
        "POST /sub HTTP/1.1\r\nX-Long: {}\r\ncontent-length: 5\r\n\r\nhello",
        "x".repeat(4096)
    );
    tokio::join!(
        async {
            client.write_all(request.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert_eq!(response, "HTTP/1.1 204 No Content\r\n\r\n");
        },
        async {
            let (line, body) = http_request::read(&mut server).await.unwrap();
            assert_eq!(line, "POST /sub HTTP/1.1\r\n");
            assert_eq!(body, b"hello");
            server
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            server.shutdown().await.unwrap();
        }
    );
}

const SHARE_LINKS_FIXTURE: &str = include_str!("fixtures/share_links.txt");
const CLASH_YAML_FIXTURE: &str = include_str!("fixtures/clash_subscription.yaml");
const SINGBOX_JSON_FIXTURE: &str = include_str!("fixtures/singbox_subscription.json");
const SIP008_JSON_FIXTURE: &str = include_str!("fixtures/sip008_subscription.json");
const WIREGUARD_CONF_FIXTURE: &str = include_str!("fixtures/wireguard_sample.conf");
const NEW_PROTOCOL_LINKS_FIXTURE: &str = include_str!("fixtures/new_protocol_links.txt");
const AMNEZIAWG_CONF_FIXTURE: &str = include_str!("fixtures/amneziawg_sample.conf");
const CLASH_NEW_TYPES_FIXTURE: &str = include_str!("fixtures/clash_new_types.yaml");
const SINGBOX_ENDPOINTS_FIXTURE: &str = include_str!("fixtures/singbox_endpoints.json");
const XRAY_CONFIG_FIXTURE: &str = include_str!("fixtures/xray_config.json");

fn assert_node_roundtrip(node: &ProxyNode) {
    let uri = node_to_share_link(node).expect("serialize node to URI");
    let reparsed = parse_share_link(&uri)
        .unwrap_or_else(|e| panic!("failed to reparse generated URI '{uri}': {e}"));

    assert_eq!(
        reparsed.protocol, node.protocol,
        "protocol mismatch for {uri}"
    );
    assert_eq!(reparsed.server, node.server, "server mismatch for {uri}");
    assert_eq!(reparsed.port, node.port, "port mismatch for {uri}");
    assert_eq!(reparsed.name, node.name, "name mismatch for {uri}");
    assert_eq!(
        reparsed.transport_kind(),
        node.transport_kind(),
        "transport kind mismatch for {uri}"
    );
    assert_eq!(
        reparsed.compute_fingerprint(),
        node.compute_fingerprint(),
        "fingerprint mismatch for {uri}"
    );
}

#[test]
fn test_all_share_links_fixture_roundtrip() {
    let report = parse_subscription_content(SHARE_LINKS_FIXTURE).expect("parse share_links.txt");
    assert_eq!(report.format, SubscriptionFormat::PlainLinks);
    assert!(
        report.warnings.is_empty(),
        "unexpected warnings in share_links.txt: {:?}",
        report.warnings
    );
    // 6 VLESS + 5 Trojan + 5 SS + 5 Hy2 + 5 Hy1 + 5 TUIC + 5 WG = 36 links
    assert_eq!(report.nodes.len(), 36);

    for node in &report.nodes {
        assert_node_roundtrip(node);
    }
}

#[test]
fn test_vmess_five_samples_and_roundtrip() {
    let samples = vec![
        // 1. Standard TCP + TLS + Chinese/Emoji
        ProxyNode {
            id: "vm-1".into(),
            name: "🇭🇰 香港 VMess-TCP-TLS 01".into(),
            server: "vm1.example.com".into(),
            port: 443,
            protocol: ProtocolType::Vmess,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("vm1.example.com".into()),
                insecure: false,
                alpn: vec!["h2".into(), "http/1.1".into()],
                fingerprint: Some("chrome".into()),
                reality: None,
                ech_config: None,
                fragment: None,
            }),
            transport: None,
            settings: ProtocolConfig::Vmess(VmessConfig {
                uuid: "11111111-2222-3333-4444-555555550001".into(),
                alter_id: 0,
                security: "auto".into(),
                global_padding: None,
                authenticated_length: None,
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
        // 2. IPv6 + WebSocket + TLS
        ProxyNode {
            id: "vm-2".into(),
            name: "🇯🇵 东京 VMess-IPv6-WS 02".into(),
            server: "2001:db8::8802".into(),
            port: 8443,
            protocol: ProtocolType::Vmess,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("ws.example.com".into()),
                insecure: true,
                alpn: Vec::new(),
                fingerprint: Some("firefox".into()),
                reality: None,
                ech_config: None,
                fragment: None,
            }),
            transport: Some(TransportConfig::Ws {
                path: "/vmess-ws?ed=2048".into(),
                host: Some("ws.example.com".into()),
                headers: {
                    let mut h = BTreeMap::new();
                    h.insert("Host".into(), "ws.example.com".into());
                    h
                },
                max_early_data: None,
                early_data_header_name: None,
            }),
            settings: ProtocolConfig::Vmess(VmessConfig {
                uuid: "11111111-2222-3333-4444-555555550002".into(),
                alter_id: 0,
                security: "aes-128-gcm".into(),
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
        // 3. gRPC multi-mode + TLS
        ProxyNode {
            id: "vm-3".into(),
            name: "🇺🇸 纽约 VMess-gRPC 03".into(),
            server: "vm3.example.com".into(),
            port: 443,
            protocol: ProtocolType::Vmess,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("vm3.example.com".into()),
                insecure: false,
                alpn: vec!["h2".into()],
                fingerprint: None,
                reality: None,
                ech_config: None,
                fragment: None,
            }),
            transport: Some(TransportConfig::Grpc {
                service_name: "vmess-grpc-service".into(),
                multi_mode: true,
                authority: Some("auth.example.com".into()),
            }),
            settings: ProtocolConfig::Vmess(VmessConfig {
                uuid: "11111111-2222-3333-4444-555555550003".into(),
                alter_id: 0,
                security: "chacha20-poly1305".into(),
                global_padding: None,
                authenticated_length: None,
                packet_encoding: None,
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
        // 4. mKCP + seed + no TLS
        ProxyNode {
            id: "vm-4".into(),
            name: "VMess-mKCP-04".into(),
            server: "vm4.example.com".into(),
            port: 29999,
            protocol: ProtocolType::Vmess,
            tls: None,
            transport: Some(TransportConfig::Mkcp {
                seed: Some("kcp-seed-secret".into()),
                header_type: Some("utp".into()),
                mtu: None,
                tti: None,
                uplink_capacity: None,
                downlink_capacity: None,
                congestion: false,
            }),
            settings: ProtocolConfig::Vmess(VmessConfig {
                uuid: "11111111-2222-3333-4444-555555550004".into(),
                alter_id: 16,
                security: "auto".into(),
                global_padding: None,
                authenticated_length: None,
                packet_encoding: None,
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
        // 5. HTTPUpgrade + minimal fields
        ProxyNode {
            id: "vm-5".into(),
            name: "vm5.example.com:8080".into(),
            server: "vm5.example.com".into(),
            port: 8080,
            protocol: ProtocolType::Vmess,
            tls: None,
            transport: Some(TransportConfig::HttpUpgrade {
                host: Some("cdn.example.com".into()),
                path: "/up".into(),
                headers: BTreeMap::new(),
            }),
            settings: ProtocolConfig::Vmess(VmessConfig {
                uuid: "11111111-2222-3333-4444-555555550005".into(),
                alter_id: 0,
                security: "auto".into(),
                global_padding: None,
                authenticated_length: None,
                packet_encoding: None,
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
    ];

    for node in &samples {
        assert_node_roundtrip(node);
    }

    // Also test URL-style vmess://uuid@host:port?type=ws#name
    let url_vmess = "vmess://11111111-2222-3333-4444-555555550099@vm-url.example.com:443?type=ws&security=tls&sni=vm-url.example.com&path=%2Fws#URL-Style-VMess";
    let parsed_url_vmess = parse_share_link(url_vmess).expect("parse URL-style vmess");
    assert_eq!(parsed_url_vmess.protocol, ProtocolType::Vmess);
    assert_eq!(parsed_url_vmess.name, "URL-Style-VMess");
    assert_node_roundtrip(&parsed_url_vmess);
}

#[test]
fn test_ssr_five_samples_and_roundtrip() {
    let cases = [
        (
            "ssr1.example.com",
            8388,
            "origin",
            "aes-256-cfb",
            "plain",
            "pass-01",
            None,
            None,
            "🇭🇰 香港 SSR 01",
        ),
        (
            "2001:db8::9002",
            8389,
            "auth_aes128_md5",
            "chacha20-ietf",
            "tls1.2_ticket_auth",
            "pass:02!@#",
            Some("cdn.example.com"),
            Some("1001:key"),
            "🇯🇵 东京 SSR IPv6 02",
        ),
        (
            "ssr3.example.com",
            9003,
            "auth_sha1_v4",
            "rc4-md5",
            "http_simple",
            "pass-03",
            Some("download.example.com"),
            None,
            "🇸🇬 新加坡 SSR 03",
        ),
        (
            "ssr4.example.com",
            9004,
            "auth_chain_a",
            "none",
            "plain",
            "pass-04",
            None,
            Some("proto-param-04"),
            "🇺🇸 美国 SSR 04",
        ),
        (
            "ssr5.example.com",
            9005,
            "origin",
            "aes-128-ctr",
            "tls1.2_ticket_auth",
            "pass-05",
            None,
            None,
            "ssr5.example.com:9005",
        ),
    ];

    for (idx, (server, port, proto, method, obfs, pass, obfs_p, proto_p, name)) in
        cases.iter().enumerate()
    {
        let node = ProxyNode {
            id: format!("ssr-{idx}"),
            name: (*name).to_string(),
            server: (*server).to_string(),
            port: *port,
            protocol: ProtocolType::ShadowsocksR,
            tls: None,
            transport: None,
            settings: ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
                method: (*method).to_string(),
                password: (*pass).to_string(),
                protocol: (*proto).to_string(),
                protocol_param: proto_p.map(ToString::to_string),
                obfs: (*obfs).to_string(),
                obfs_param: obfs_p.map(ToString::to_string),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: idx as i32,
            multiplex: None,
            ipv4_only_egress: None,
        };
        assert_node_roundtrip(&node);
    }
}

#[test]
fn test_extra_protocols_roundtrip() {
    let extra_links = [
        "anytls://any-pass-01@any1.example.com:443?sni=any1.example.com&fp=chrome#AnyTLS-01",
        "shadowtls://stls-pass-01@stls1.example.com:443?version=3&sni=stls1.example.com#ShadowTLS-01",
        "naive+https://naiveuser:naivepass@naive1.example.com:443?sni=naive1.example.com#Naive-HTTPS-01",
        "naive+quic://naiveuser:naivepass@[2001:db8::99]:443?sni=naive2.example.com#Naive-QUIC-IPv6-02",
        "snell://snell-psk-01@snell1.example.com:9443?version=4&obfs=tls&obfs-host=snell1.example.com#Snell-01",
        "mieru://muser:mpass@mieru1.example.com:10443?transport=TCP&multiplexing=MULTIPLEXING_HIGH#Mieru-01",
        "ssh://sshuser:sshpass@ssh1.example.com:22#SSH-01",
        "socks5://suser:spass@socks1.example.com:1080#SOCKS5-01",
        "https://huser:hpass@http1.example.com:8443#HTTPS-Proxy-01",
    ];

    for link in extra_links {
        let node = parse_share_link(link).unwrap_or_else(|e| panic!("failed to parse {link}: {e}"));
        assert_node_roundtrip(&node);
    }
}

#[test]
fn test_clash_yaml_and_base64_and_json_subscriptions() {
    // 1. Clash YAML fixture (16 valid nodes + 1 broken node skipped with warning)
    let clash_report = parse_subscription_content(CLASH_YAML_FIXTURE).expect("parse clash yaml");
    assert_eq!(clash_report.format, SubscriptionFormat::ClashYaml);
    assert_eq!(clash_report.nodes.len(), 16);
    assert_eq!(clash_report.warnings.len(), 1);
    assert!(clash_report.warnings[0].contains("Broken Node Should Be Skipped"));

    // 2. Base64-encoded subscription (with UTF-8 BOM and CRLF)
    let b64_payload = format!(
        "\u{feff}{}\r\n",
        encode_base64_standard(SHARE_LINKS_FIXTURE.as_bytes())
    );
    let b64_report = parse_subscription_content(&b64_payload).expect("parse base64 subscription");
    assert_eq!(b64_report.format, SubscriptionFormat::Base64Links);
    assert_eq!(b64_report.nodes.len(), 36);

    // 3. sing-box JSON subscription
    let sb_report = parse_subscription_content(SINGBOX_JSON_FIXTURE).expect("parse sing-box json");
    assert_eq!(sb_report.format, SubscriptionFormat::SingBoxOrSip008Json);
    assert_eq!(sb_report.nodes.len(), 4);

    // 4. SIP008 JSON subscription
    let sip_report = parse_subscription_content(SIP008_JSON_FIXTURE).expect("parse SIP008 json");
    assert_eq!(sip_report.format, SubscriptionFormat::SingBoxOrSip008Json);
    assert_eq!(sip_report.nodes.len(), 2);

    // 5. WireGuard .conf INI subscription
    let wg_report = parse_subscription_content(WIREGUARD_CONF_FIXTURE).expect("parse wg conf");
    assert_eq!(wg_report.format, SubscriptionFormat::WireGuardConf);
    assert_eq!(wg_report.nodes.len(), 1);
    assert_eq!(wg_report.nodes[0].name, "🇨🇦 WireGuard 配置文件示例 01");
    assert_node_roundtrip(&wg_report.nodes[0]);
}

#[test]
fn test_unsupported_scheme_and_malformed_inputs_never_panic() {
    assert!(parse_share_link("").is_err());
    assert!(parse_share_link("   ").is_err());
    assert!(parse_share_link("ftp://example.com:21").is_err());
    assert!(parse_share_link("unknown-proto://abc@example.com:443").is_err());
    assert!(parse_share_link("vless://@example.com:443").is_err());
    assert!(parse_share_link("vmess://not-valid-base64-or-url").is_err());
    assert!(parse_subscription_content("not a valid subscription").is_err());
}

#[test]
fn test_subscription_userinfo_and_incremental_sync_preserves_custom_name_and_order() {
    let header = "upload=1073741824; download=5368709120; total=107374182400; expire=1893456000";
    let info = parse_subscription_userinfo(header);
    assert_eq!(info.upload, Some(1_073_741_824));
    assert_eq!(info.download, Some(5_368_709_120));
    assert_eq!(info.total, Some(107_374_182_400));
    assert_eq!(info.expire, Some(1_893_456_000));

    let db = Database::open_in_memory().expect("open in-memory db");
    let sub = novaproxy_lib::model::Subscription {
        id: "sub-sync-1".into(),
        name: "My Sub".into(),
        url: "https://example.com/sub".into(),
        enabled: true,
        user_agent: None,
        update_interval_mins: Some(60),
        use_proxy: false,
        updated_at: None,
        upload: None,
        download: None,
        total: None,
        expire: None,
        home_url: None,
        sort_order: 0,
        allow_insecure_http: false,
    };
    db.upsert_subscription(&sub).unwrap();

    let n1 = parse_share_link("trojan://pass1@n1.example.com:443#Original-Name-1").unwrap();
    let n2 = parse_share_link("trojan://pass2@n2.example.com:443#Original-Name-2").unwrap();
    let initial = db
        .sync_subscription_nodes("sub-sync-1", vec![n1, n2])
        .unwrap();
    assert_eq!(initial.len(), 2);

    // Simulate user customizing node 1's name, sort_order, and recording latency
    let mut customized_n1 = initial[0].clone();
    customized_n1.name = "⭐ 用户自定义置顶名称".to_string();
    customized_n1.sort_order = 10;
    db.upsert_node(&customized_n1).unwrap();
    db.record_latency(&customized_n1.id, Some(28), "tcp", None)
        .unwrap();

    // Now subscription refreshes: n1 is still present (with old server remark), n2 is removed, n3 is added
    let refresh_n1 =
        parse_share_link("trojan://pass1@n1.example.com:443#Server-Renamed-1").unwrap();
    let refresh_n3 = parse_share_link("trojan://pass3@n3.example.com:443#New-Node-3").unwrap();

    let synced = db
        .sync_subscription_nodes("sub-sync-1", vec![refresh_n1, refresh_n3])
        .unwrap();
    assert_eq!(synced.len(), 2);

    let kept_n1 = synced
        .iter()
        .find(|n| n.server == "n1.example.com")
        .expect("n1 should be preserved");
    assert_eq!(kept_n1.id, customized_n1.id);
    assert_eq!(kept_n1.name, "⭐ 用户自定义置顶名称");
    assert_eq!(kept_n1.sort_order, 10);
    assert_eq!(kept_n1.latency, Some(28));
}

#[test]
fn test_qrcode_encode_and_decode_roundtrip() {
    let uri = "vless://11111111-1111-1111-1111-111111111101@vless1.example.com:443?encryption=none&type=tcp&security=reality&sni=www.example.com&pbk=DummyRealityPubKey01#QR-Test-Node";
    let node = parse_share_link(uri).unwrap();

    let svg = encode_node_qr_svg(&node).expect("encode SVG QR");
    assert!(svg.contains("<svg"));

    #[cfg(all(feature = "gui", not(any(target_os = "android", target_os = "ios"))))]
    {
        use novaproxy_lib::parser::qrcode::{decode_qr_from_image_bytes, encode_qr_png_bytes};
        let png_bytes = encode_qr_png_bytes(uri).expect("encode PNG QR");
        let decoded_list = decode_qr_from_image_bytes(&png_bytes).expect("decode PNG QR");
        assert_eq!(decoded_list, vec![uri.to_string()]);
    }
    #[cfg(feature = "cli")]
    {
        let qr = novaproxy_lib::parser::qrcode::encode_qr_terminal(uri).unwrap();
        assert!(qr.contains('█') && !qr.contains(uri));
    }
}

#[tokio::test]
async fn test_fetch_and_parse_subscription_http_headers_and_retry() {
    use novaproxy_lib::model::Subscription;
    use novaproxy_lib::parser::{
        apply_userinfo_to_subscription, fetch_and_parse_subscription,
        fetch_and_parse_subscription_with_options, redact_url_query, validate_public_http_url,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let addr = listener.local_addr().unwrap();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_count_srv = Arc::clone(&hit_count);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let count = hit_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let (_, req_str, _) = http_request::read_with_headers(&mut socket).await.unwrap();

            // Verify custom User-Agent is sent
            assert!(
                req_str.contains("User-Agent: clash.meta/custom-test")
                    || req_str.contains("user-agent: clash.meta/custom-test"),
                "Expected custom User-Agent in request: {req_str}"
            );

            if count == 1 {
                // First attempt returns 502 to test retry logic
                let resp =
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                socket.write_all(resp.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            } else {
                let body = encode_base64_standard(SHARE_LINKS_FIXTURE.as_bytes());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/plain; charset=utf-8\r\n\
                     Subscription-Userinfo: upload=1024; download=2048; total=10485760; expire=1900000000\r\n\
                     Profile-Update-Interval: 12\r\n\
                     Profile-Web-Page-Url: https://panel.example.com\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
                break;
            }
        }
    });

    let mut sub = Subscription {
        id: "sub-http-1".into(),
        name: "Mock Remote Sub".into(),
        url: format!("http://127.0.0.1:{}/sub", addr.port()),
        enabled: true,
        user_agent: Some("clash.meta/custom-test".into()),
        update_interval_mins: None,
        use_proxy: false,
        updated_at: None,
        upload: None,
        download: None,
        total: None,
        expire: None,
        home_url: None,
        sort_order: 0,
        // Local loopback mock server in test uses plaintext HTTP; SSRF test below still rejects it
        // because allow_private_hosts defaults to false.
        allow_insecure_http: true,
    };

    // NP-P0-06: Production subscription fetcher must reject loopback/private/metadata SSRF targets
    assert!(
        fetch_and_parse_subscription(&sub, None, 5, 1)
            .await
            .is_err(),
        "default subscription fetcher must block 127.0.0.1 SSRF"
    );
    assert!(validate_public_http_url("http://169.254.169.254/latest/meta-data/", false).is_err());
    assert!(validate_public_http_url("http://10.0.0.1/sub", false).is_err());
    assert!(validate_public_http_url("http://[::ffff:127.0.0.1]/sub", false).is_err());
    assert!(validate_public_http_url("http://example.com/sub", false).is_err());
    assert!(validate_public_http_url("https://example.com/sub?token=secret", false).is_ok());
    assert!(!redact_url_query("https://example.com/sub?token=secret123").contains("secret123"));

    let (report, user_info) = fetch_and_parse_subscription_with_options(&sub, None, 5, 3, true)
        .await
        .expect("fetch_and_parse_subscription_with_options should succeed on retry");

    assert_eq!(hit_count.load(Ordering::SeqCst), 2);
    assert_eq!(report.format, SubscriptionFormat::Base64Links);
    assert_eq!(report.nodes.len(), 36);

    apply_userinfo_to_subscription(&mut sub, &user_info);
    assert_eq!(sub.upload, Some(1024));
    assert_eq!(sub.download, Some(2048));
    assert_eq!(sub.total, Some(10_485_760));
    assert_eq!(sub.expire, Some(1_900_000_000));
    assert_eq!(sub.update_interval_mins, Some(720));
    assert_eq!(sub.home_url.as_deref(), Some("https://panel.example.com"));
    assert!(sub.updated_at.is_some());

    server_task.await.unwrap();
}

#[test]
fn test_hysteria2_port_hopping_singbox_json_and_clash_groups_dedup() {
    use novaproxy_lib::model::subscription::GroupType;
    use novaproxy_lib::parser::{node_to_share_link, parse_share_link};

    // 1. Hysteria2 URI with mport + hop-interval + pinSHA256 must NOT put pinSHA256 into TLS fingerprint
    let hy2_uri = "hysteria2://testpass@example.invalid:443?mport=20000-50000&hop-interval=30s&sni=example.invalid&pinSHA256=AA:BB:CC:DD&insecure=1#Hy2Hop";
    let parsed_hy2 = parse_share_link(hy2_uri).expect("parse hy2 port-hop uri");
    assert_eq!(
        parsed_hy2
            .tls
            .as_ref()
            .and_then(|t| t.fingerprint.as_deref()),
        None
    );
    match &parsed_hy2.settings {
        novaproxy_lib::model::ProtocolConfig::Hysteria2(h) => {
            assert_eq!(h.ports.as_deref(), Some("20000-50000"));
            assert_eq!(h.hop_interval, Some(30));
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    let reencoded = node_to_share_link(&parsed_hy2).expect("re-encode hy2");
    assert!(reencoded.contains("mport=20000-50000"));
    assert!(reencoded.contains("hop_interval=30"));

    // 2. sing-box JSON hysteria2 with omitted server_port + server_ports + hop_interval
    let sb_hy2_json = r#"{
        "outbounds": [
            {
                "type": "hysteria2",
                "tag": "SB-Hy2-Hop",
                "server": "example.invalid",
                "server_ports": ["20000:30000", "40000:45000"],
                "hop_interval": "45s",
                "password": "secret",
                "tls": { "enabled": true, "server_name": "example.invalid" }
            }
        ]
    }"#;
    let sb_report = parse_subscription_content(sb_hy2_json).expect("parse singbox hy2 json");
    assert_eq!(sb_report.nodes.len(), 1);
    assert_eq!(sb_report.nodes[0].port, 20000);
    match &sb_report.nodes[0].settings {
        novaproxy_lib::model::ProtocolConfig::Hysteria2(h) => {
            assert_eq!(h.ports.as_deref(), Some("20000-30000,40000-45000"));
            assert_eq!(h.hop_interval, Some(45));
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    // 3. Clash YAML proxy-groups (url-test, fallback, select with duplicate proxy fingerprint)
    let clash_groups_yaml = r#"
proxies:
  - name: NodeA
    type: ss
    server: s1.example.invalid
    port: 8388
    cipher: aes-128-gcm
    password: pw1
  - name: NodeA-Duplicate
    type: ss
    server: s1.example.invalid
    port: 8388
    cipher: aes-128-gcm
    password: pw1
  - name: NodeB
    type: hysteria2
    server: s2.example.invalid
    port: 443
    mport: 20000-50000
    hop_interval: 30s
    password: pw2
    sni: s2.example.invalid
proxy-groups:
  - name: Auto-Fast
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 180
    proxies:
      - NodeA
      - NodeB
  - name: Failover
    type: fallback
    url: http://cp.cloudflare.com/generate_204
    interval: 60
    proxies:
      - NodeA-Duplicate
      - NodeB
  - name: Select-Main
    type: select
    proxies:
      - Auto-Fast
      - DIRECT
rules:
  - MATCH,Select-Main
"#;
    let report = parse_subscription_content(clash_groups_yaml).expect("parse clash yaml groups");
    assert_eq!(report.format, SubscriptionFormat::ClashYaml);
    // Duplicate NodeA-Duplicate deduplicated away -> 2 surviving nodes
    assert_eq!(report.nodes.len(), 2);
    assert_eq!(report.groups.len(), 3);

    let valid_ids: std::collections::HashSet<&str> =
        report.nodes.iter().map(|n| n.id.as_str()).collect();
    for grp in &report.groups {
        assert!(!grp.node_ids.is_empty());
        for nid in &grp.node_ids {
            assert!(
                valid_ids.contains(nid.as_str()),
                "group {} contains dangling node_id {nid}",
                grp.name
            );
        }
    }
    assert_eq!(report.groups[0].group_type, GroupType::UrlTest);
    assert_eq!(report.groups[0].interval_secs, Some(180));
    assert_eq!(report.groups[1].group_type, GroupType::Fallback);
    assert_eq!(report.groups[2].group_type, GroupType::Selector);
}

#[test]
fn test_fingerprint_distinguishes_cdn_sni_and_ws_path_variants() {
    let sub = "\
vless://11111111-1111-1111-1111-111111111111@cdn.example.invalid:443?encryption=none&security=tls&type=ws&sni=node1.example.invalid&path=%2Fws-a#Edge-A
vless://11111111-1111-1111-1111-111111111111@cdn.example.invalid:443?encryption=none&security=tls&type=ws&sni=node2.example.invalid&path=%2Fws-b#Edge-B
";
    let report = parse_subscription_content(sub).expect("parse cdn variants");
    assert_eq!(report.nodes.len(), 2);
    assert_ne!(
        report.nodes[0].compute_fingerprint(),
        report.nodes[1].compute_fingerprint()
    );
}

#[test]
fn test_socks5_http_tls_and_anytls_mieru_variants_roundtrip() {
    let socks_tls =
        "socks5://user:pass@proxy.example.invalid:1080?security=tls&sni=tls.example.invalid&allowInsecure=1#SocksTLS";
    let node_s = parse_share_link(socks_tls).expect("parse socks5 tls");
    assert_eq!(node_s.tls.as_ref().map(|t| t.enabled), Some(true));
    let exported_s = node_to_share_link(&node_s).expect("export socks5 tls");
    let reparsed_s = parse_share_link(&exported_s).expect("reparse socks5 tls");
    assert_eq!(reparsed_s.tls, node_s.tls);

    let https_node = parse_share_link(
        "https://u:p@https.example.invalid:8443?sni=web.example.invalid&fp=chrome#WebProxy",
    )
    .expect("parse https with params");
    let exported_h = node_to_share_link(&https_node).expect("export https");
    let reparsed_h = parse_share_link(&exported_h).expect("reparse https");
    assert_eq!(reparsed_h.tls, https_node.tls);

    let anytls_userpass = parse_share_link(
        "anytls://user:topsecret@any.example.invalid:443?sni=any.example.invalid#AnyUP",
    )
    .expect("parse anytls colon password");
    match anytls_userpass.settings {
        ProtocolConfig::AnyTls(c) => assert_eq!(c.password, "user:topsecret"),
        other => panic!("unexpected settings: {other:?}"),
    }

    let anytls_query = parse_share_link(
        "anytls://any.example.invalid:443?password=qsecret&sni=any.example.invalid#AnyQ",
    )
    .expect("parse anytls ?password=");
    match anytls_query.settings {
        ProtocolConfig::AnyTls(c) => assert_eq!(c.password, "qsecret"),
        other => panic!("unexpected settings: {other:?}"),
    }

    let mieru = parse_share_link(
        "mieru://alice:pw123@m.example.invalid:8080?transport=TCP&port-range=8000-8010#Mieru",
    )
    .expect("parse mieru port-range");
    match mieru.settings {
        ProtocolConfig::Mieru(c) => assert_eq!(c.port_range.as_deref(), Some("8000-8010")),
        other => panic!("unexpected settings: {other:?}"),
    }
}

#[test]
fn test_clash_yaml_wireguard_peers_and_reserved() {
    let yaml = r#"
proxies:
  - name: WG-Peers
    type: wireguard
    private-key: "privkey=="
    ip: 10.0.0.2
    mtu: 1420
    peers:
      - server: wg.example.invalid
        port: 51820
        public-key: "pubkey=="
        pre-shared-key: "psk=="
        reserved: [12, 34, 56]
"#;
    let report = parse_subscription_content(yaml).expect("parse clash wireguard peers");
    assert_eq!(report.nodes.len(), 1);
    let wg = &report.nodes[0];
    assert_eq!(wg.server, "wg.example.invalid");
    assert_eq!(wg.port, 51820);
    match &wg.settings {
        ProtocolConfig::WireGuard(c) => {
            assert_eq!(c.public_key, "pubkey==");
            assert_eq!(c.preshared_key.as_deref(), Some("psk=="));
            assert_eq!(c.reserved, Some([12, 34, 56]));
        }
        other => panic!("expected WireGuard, got {other:?}"),
    }
}

fn node_by_name<'a>(nodes: &'a [ProxyNode], name: &str) -> &'a ProxyNode {
    nodes
        .iter()
        .find(|n| n.name == name)
        .unwrap_or_else(|| panic!("node '{name}' not found"))
}

fn expected_mux(
    protocol: &str,
    max_connections: Option<u32>,
    min_streams: Option<u32>,
    padding: bool,
    brutal: Option<(u32, u32)>,
) -> MultiplexConfig {
    MultiplexConfig {
        enabled: true,
        protocol: protocol.to_string(),
        max_connections,
        min_streams,
        padding,
        brutal_up_mbps: brutal.map(|b| b.0),
        brutal_down_mbps: brutal.map(|b| b.1),
    }
}

#[test]
fn test_new_protocol_share_links_fixture_roundtrip() {
    let report =
        parse_subscription_content(NEW_PROTOCOL_LINKS_FIXTURE).expect("parse new protocol links");
    assert_eq!(report.format, SubscriptionFormat::PlainLinks);
    assert!(
        report.warnings.is_empty(),
        "unexpected warnings: {:?}",
        report.warnings
    );
    assert_eq!(report.nodes.len(), 13);

    for node in &report.nodes {
        assert_node_roundtrip(node);
        // Serialized links must be re-parseable into an identical node (fingerprint-wise)
        let uri = node_to_share_link(node).expect("serialize");
        let again = parse_share_link(&uri).expect("reparse");
        assert_eq!(again.settings, node.settings, "settings mismatch for {uri}");
        assert_eq!(
            again.multiplex, node.multiplex,
            "multiplex mismatch for {uri}"
        );
        assert_eq!(again.tls, node.tls, "tls mismatch for {uri}");
    }

    let protocols: Vec<ProtocolType> = report.nodes.iter().map(|n| n.protocol).collect();
    for expected in [
        ProtocolType::AmneziaWg,
        ProtocolType::Masque,
        ProtocolType::TrustTunnel,
        ProtocolType::Tailscale,
        ProtocolType::Tor,
        ProtocolType::Sudoku,
    ] {
        assert!(protocols.contains(&expected), "missing {expected}");
    }

    // AmneziaWG share link
    match &node_by_name(&report.nodes, "AmneziaWG-01").settings {
        ProtocolConfig::AmneziaWg(c) => {
            assert_eq!(c.jc, Some(4));
            assert_eq!((c.jmin, c.jmax), (Some(40), Some(70)));
            assert_eq!((c.s1, c.s2), (Some(15), Some(18)));
            assert_eq!(c.h4, Some(1234567894));
            assert_eq!(c.reserved, Some([1, 2, 3]));
            assert_eq!(c.mtu, Some(1280));
            assert!(c.preshared_key.is_some());
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    // MASQUE
    match &node_by_name(&report.nodes, "MASQUE-01").settings {
        ProtocolConfig::Masque(c) => {
            assert_eq!(c.local_address.len(), 2);
            assert_eq!(c.congestion_control.as_deref(), Some("bbr"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    // TrustTunnel
    let tt = node_by_name(&report.nodes, "TrustTunnel-01");
    match &tt.settings {
        ProtocolConfig::TrustTunnel(c) => {
            assert_eq!(c.password, "tt@pass");
            assert!(c.quic);
            assert_eq!(c.health_check, Some(true));
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    assert_eq!(
        tt.tls.as_ref().and_then(|t| t.server_name.as_deref()),
        Some("tt1.example.com")
    );

    // Headscale: default port 443 and derived control URL
    let hs = node_by_name(&report.nodes, "Headscale-02");
    assert_eq!(hs.protocol, ProtocolType::Tailscale);
    assert_eq!(hs.port, 443);
    match &hs.settings {
        ProtocolConfig::Tailscale(c) => {
            assert_eq!(c.control_url.as_deref(), Some("https://hs.example.com:443"));
            assert_eq!(c.auth_key.as_deref(), Some("hs-preauth-key"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    // Tor defaults and custom settings
    let tor_default = node_by_name(&report.nodes, "Tor-Default-01");
    assert_eq!(tor_default.server, "127.0.0.1");
    assert_eq!(tor_default.port, 9050);
    match &node_by_name(&report.nodes, "Tor-Custom-02").settings {
        ProtocolConfig::Tor(c) => {
            // NP-P0-01: Untrusted executable_path & extra_args must be stripped.
            assert_eq!(c.executable_path, None);
            assert!(c.extra_args.is_empty());
            assert_eq!(c.torrc.get("ExitNodes").map(String::as_str), Some("{us}"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    // Sudoku
    match &node_by_name(&report.nodes, "Sudoku-01").settings {
        ProtocolConfig::Sudoku(c) => {
            assert_eq!(c.key, "sudoku-secret-key");
            assert_eq!(c.aead_method.as_deref(), Some("chacha20-poly1305"));
            assert_eq!((c.padding_min, c.padding_max), (Some(5), Some(15)));
            assert_eq!(c.table_type.as_deref(), Some("prefer_ascii"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    assert_eq!(node_by_name(&report.nodes, "Sudoku-01").port, 8443);

    // trojan-go:// -> Trojan + WS transport
    let tg = node_by_name(&report.nodes, "Trojan-Go-WS-01");
    assert_eq!(tg.protocol, ProtocolType::Trojan);
    match &tg.transport {
        Some(TransportConfig::Ws { path, host, .. }) => {
            assert_eq!(path, "/go-ws");
            assert_eq!(host.as_deref(), Some("cdn.example.com"));
        }
        other => panic!("unexpected transport: {other:?}"),
    }
    assert_eq!(
        tg.tls.as_ref().and_then(|t| t.server_name.as_deref()),
        Some("tg1.example.com")
    );
}

#[test]
fn test_fragment_and_multiplex_params_roundtrip() {
    let report =
        parse_subscription_content(NEW_PROTOCOL_LINKS_FIXTURE).expect("parse new protocol links");

    let vless = node_by_name(&report.nodes, "VLESS-Mux-Fragment-01");
    assert_eq!(vless.tls.as_ref().and_then(|t| t.fragment), Some(true));
    assert_eq!(
        vless.multiplex,
        Some(expected_mux("h2mux", Some(4), None, true, Some((100, 200))))
    );
    let uri = node_to_share_link(vless).expect("vless uri");
    assert!(uri.contains("fragment=1") && uri.contains("mux=1") && uri.contains("brutalUp=100"));

    let trojan = node_by_name(&report.nodes, "Trojan-Mux-01");
    assert_eq!(trojan.tls.as_ref().and_then(|t| t.fragment), Some(true));
    assert_eq!(
        trojan.multiplex,
        Some(expected_mux("smux", Some(8), None, false, None))
    );

    let ss = node_by_name(&report.nodes, "SS-Mux-01");
    assert_eq!(
        ss.multiplex,
        Some(expected_mux("yamux", Some(2), None, false, None))
    );

    // VMess with mux/fragment falls back to the Xray URL style so no option is lost
    let vmess = node_by_name(&report.nodes, "VMess-Mux-Fragment-01");
    assert_eq!(vmess.tls.as_ref().and_then(|t| t.fragment), Some(true));
    assert_eq!(
        vmess.multiplex,
        Some(expected_mux("smux", Some(8), None, false, None))
    );
    let vmess_uri = node_to_share_link(vmess).expect("vmess uri");
    assert!(vmess_uri.starts_with("vmess://11111111-1111-1111-1111-111111111202@"));

    // Fingerprints must distinguish mux / fragment variants of otherwise identical nodes
    let mut plain = vless.clone();
    plain.multiplex = None;
    assert_ne!(plain.compute_fingerprint(), vless.compute_fingerprint());
    let mut no_frag = vless.clone();
    if let Some(tls) = no_frag.tls.as_mut() {
        tls.fragment = None;
    }
    assert_ne!(no_frag.compute_fingerprint(), vless.compute_fingerprint());
}

#[test]
fn test_amneziawg_conf_and_wireguard_conf_stay_distinct() {
    let node = parse_share_link(AMNEZIAWG_CONF_FIXTURE).expect("parse awg conf");
    assert_eq!(node.protocol, ProtocolType::AmneziaWg);
    assert_eq!(node.name, "AmneziaWG 配置文件示例 01");
    assert_eq!(node.server, "awg-conf.example.com");
    assert_eq!(node.port, 51820);
    match &node.settings {
        ProtocolConfig::AmneziaWg(c) => {
            assert_eq!(c.jc, Some(4));
            assert_eq!((c.jmin, c.jmax), (Some(40), Some(70)));
            assert_eq!((c.s1, c.s2), (Some(15), Some(18)));
            assert_eq!(
                (c.h1, c.h2, c.h3, c.h4),
                (
                    Some(1234567891),
                    Some(1234567892),
                    Some(1234567893),
                    Some(1234567894)
                )
            );
            assert_eq!(c.mtu, Some(1280));
            assert_eq!(c.local_address.len(), 2);
            assert!(c.preshared_key.is_some());
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    assert_node_roundtrip(&node);

    let uri = node_to_share_link(&node).expect("awg uri");
    assert!(uri.starts_with("awg://"));
    let reparsed = parse_share_link(&uri).expect("reparse awg uri");
    assert_eq!(reparsed.settings, node.settings);

    let report = parse_subscription_content(AMNEZIAWG_CONF_FIXTURE).expect("awg subscription");
    assert_eq!(report.format, SubscriptionFormat::WireGuardConf);
    assert_eq!(report.nodes.len(), 1);
    assert_eq!(report.nodes[0].protocol, ProtocolType::AmneziaWg);

    let plain_wg = parse_share_link(WIREGUARD_CONF_FIXTURE).expect("parse plain wg conf");
    assert_eq!(plain_wg.protocol, ProtocolType::WireGuard);
}

#[test]
fn test_clash_yaml_new_types() {
    let report =
        parse_subscription_content(CLASH_NEW_TYPES_FIXTURE).expect("parse clash new types");
    assert_eq!(report.format, SubscriptionFormat::ClashYaml);
    assert!(
        report.warnings.is_empty(),
        "unexpected warnings: {:?}",
        report.warnings
    );
    assert_eq!(report.nodes.len(), 6);

    let tt = node_by_name(&report.nodes, "TrustTunnel-Clash");
    match &tt.settings {
        ProtocolConfig::TrustTunnel(c) => {
            assert_eq!(
                (c.username.as_str(), c.password.as_str()),
                ("tt-user", "tt-pass")
            );
            assert!(c.quic);
            assert_eq!(c.health_check, Some(true));
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    assert_eq!(
        tt.tls.as_ref().and_then(|t| t.server_name.as_deref()),
        Some("tt.example.com")
    );

    match &node_by_name(&report.nodes, "Masque-Clash").settings {
        ProtocolConfig::Masque(c) => {
            assert_eq!(c.local_address, vec!["172.16.0.2/32".to_string()]);
            assert_eq!(c.mtu, Some(1280));
            assert_eq!(c.public_key, "MasquePubKeyBase64==");
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    match &node_by_name(&report.nodes, "Sudoku-Clash").settings {
        ProtocolConfig::Sudoku(c) => {
            assert_eq!(c.key, "sudoku-secret");
            assert_eq!(c.aead_method.as_deref(), Some("chacha20-poly1305"));
            assert_eq!((c.padding_min, c.padding_max), (Some(5), Some(15)));
            assert_eq!(c.table_type.as_deref(), Some("prefer_ascii"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    let awg = node_by_name(&report.nodes, "AWG-Clash");
    assert_eq!(awg.protocol, ProtocolType::AmneziaWg);
    match &awg.settings {
        ProtocolConfig::AmneziaWg(c) => {
            assert_eq!(c.jc, Some(4));
            assert_eq!(
                (c.jmin, c.jmax, c.s1, c.s2),
                (Some(40), Some(70), Some(15), Some(18))
            );
            assert_eq!(
                (c.h1, c.h2, c.h3, c.h4),
                (Some(1), Some(2), Some(3), Some(4))
            );
            assert_eq!(c.mtu, Some(1280));
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    // ss + plugin: shadow-tls keeps inner Shadowsocks credentials
    let stls = node_by_name(&report.nodes, "SS-ShadowTLS-Clash");
    assert_eq!(stls.protocol, ProtocolType::ShadowTls);
    match &stls.settings {
        ProtocolConfig::ShadowTls(c) => {
            assert_eq!(c.version, 3);
            assert_eq!(c.password, "stls-pass");
            assert_eq!(c.inner_protocol.as_deref(), Some("shadowsocks"));
            assert_eq!(c.inner_method.as_deref(), Some("2022-blake3-aes-128-gcm"));
            assert_eq!(c.inner_password.as_deref(), Some("inner-ss-pass"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    let stls_tls = stls.tls.as_ref().expect("shadow-tls tls");
    assert_eq!(stls_tls.server_name.as_deref(), Some("cloud.example.com"));
    assert_eq!(stls_tls.fingerprint.as_deref(), Some("chrome"));

    // VLESS with xhttp-opts, encryption, ech-opts and smux
    let vless = node_by_name(&report.nodes, "VLESS-XHTTP-Clash");
    match &vless.transport {
        Some(TransportConfig::Xhttp {
            path, host, mode, ..
        }) => {
            assert_eq!(path, "/xh");
            assert_eq!(host.as_deref(), Some("xh.example.com"));
            assert_eq!(mode.as_deref(), Some("auto"));
        }
        other => panic!("unexpected transport: {other:?}"),
    }
    match &vless.settings {
        ProtocolConfig::Vless(c) => {
            assert_eq!(c.encryption, "mlkem768x25519plus.native.0rtt.dummykey");
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    assert!(vless
        .tls
        .as_ref()
        .and_then(|t| t.ech_config.as_deref())
        .is_some_and(|e| e.starts_with("AEn+DQBF")));
    assert_eq!(
        vless.multiplex,
        Some(expected_mux("h2mux", Some(4), None, true, Some((100, 200))))
    );
}

#[test]
fn test_singbox_endpoints_tor_multiplex_and_ech() {
    let report =
        parse_subscription_content(SINGBOX_ENDPOINTS_FIXTURE).expect("parse sing-box endpoints");
    assert_eq!(report.format, SubscriptionFormat::SingBoxOrSip008Json);
    assert!(
        report.warnings.is_empty(),
        "unexpected warnings: {:?}",
        report.warnings
    );
    assert_eq!(report.nodes.len(), 5);

    let vless = node_by_name(&report.nodes, "vless-mux-ech");
    let vless_tls = vless.tls.as_ref().expect("vless tls");
    let ech = vless_tls.ech_config.as_deref().expect("ech array joined");
    assert!(ech.contains("BEGIN ECH CONFIGS") && ech.contains('\n'));
    assert_eq!(vless_tls.fragment, Some(true));
    assert_eq!(
        vless.multiplex,
        Some(expected_mux(
            "h2mux",
            Some(4),
            Some(2),
            true,
            Some((100, 200))
        ))
    );

    let trojan = node_by_name(&report.nodes, "trojan-ech-string");
    assert_eq!(
        trojan.tls.as_ref().and_then(|t| t.ech_config.as_deref()),
        Some("AEn+DQBFKwAgACABWIHU")
    );

    let tor = node_by_name(&report.nodes, "tor-out");
    assert_eq!(tor.protocol, ProtocolType::Tor);
    assert_eq!((tor.server.as_str(), tor.port), ("127.0.0.1", 9050));
    match &tor.settings {
        ProtocolConfig::Tor(c) => {
            // NP-P0-01: executable_path, extra_args, and dangerous torrc keys (SocksPort) are stripped.
            assert_eq!(c.executable_path, None);
            assert!(c.extra_args.is_empty());
            assert_eq!(c.torrc.get("ExitNodes").map(String::as_str), Some("{us}"));
            assert!(!c.torrc.contains_key("SocksPort"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    assert_node_roundtrip(tor);

    let wg = node_by_name(&report.nodes, "wg-endpoint");
    assert_eq!(wg.protocol, ProtocolType::WireGuard);
    assert_eq!((wg.server.as_str(), wg.port), ("wg-ep.example.com", 51820));
    match &wg.settings {
        ProtocolConfig::WireGuard(c) => {
            assert_eq!(c.public_key, "EpPubKeyBase64==");
            assert_eq!(c.preshared_key.as_deref(), Some("EpPskBase64=="));
            assert_eq!(c.local_address.len(), 2);
            assert_eq!(c.reserved, Some([1, 2, 3]));
            assert_eq!(c.mtu, Some(1408));
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    let ts = node_by_name(&report.nodes, "ts-endpoint");
    assert_eq!(ts.protocol, ProtocolType::Tailscale);
    assert_eq!((ts.server.as_str(), ts.port), ("hs.example.com", 443));
    match &ts.settings {
        ProtocolConfig::Tailscale(c) => {
            assert_eq!(c.auth_key.as_deref(), Some("tskey-auth-xyz"));
            assert_eq!(c.control_url.as_deref(), Some("https://hs.example.com"));
            assert!(c.ephemeral && c.accept_routes);
            assert_eq!(c.exit_node.as_deref(), Some("100.64.0.1"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    assert_node_roundtrip(ts);
}

#[test]
fn test_xray_native_json_outbounds() {
    let report = parse_subscription_content(XRAY_CONFIG_FIXTURE).expect("parse xray json");
    assert_eq!(report.format, SubscriptionFormat::SingBoxOrSip008Json);
    assert!(
        report.warnings.is_empty(),
        "unexpected warnings: {:?}",
        report.warnings
    );
    // freedom / blackhole outbounds are skipped
    assert_eq!(report.nodes.len(), 8);

    let reality = node_by_name(&report.nodes, "vless-reality");
    assert_eq!(reality.protocol, ProtocolType::Vless);
    let reality_tls = reality.tls.as_ref().expect("reality tls");
    assert_eq!(reality_tls.server_name.as_deref(), Some("www.example.com"));
    assert_eq!(reality_tls.fingerprint.as_deref(), Some("chrome"));
    let r = reality_tls.reality.as_ref().expect("reality cfg");
    assert_eq!(r.short_id, "0a1b2c3d");
    assert_eq!(r.spider_x.as_deref(), Some("/"));
    match &reality.settings {
        ProtocolConfig::Vless(c) => {
            assert_eq!(c.flow.as_deref(), Some("xtls-rprx-vision"));
            assert_eq!(c.encryption, "none");
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    let vmess = node_by_name(&report.nodes, "vmess-ws");
    assert_eq!(vmess.protocol, ProtocolType::Vmess);
    match &vmess.transport {
        Some(TransportConfig::Ws { path, host, .. }) => {
            assert_eq!(path, "/vmess-ws");
            assert_eq!(host.as_deref(), Some("cdn.example.com"));
        }
        other => panic!("unexpected transport: {other:?}"),
    }
    assert_eq!(
        vmess.tls.as_ref().map(|t| t.alpn.clone()),
        Some(vec!["h2".to_string(), "http/1.1".to_string()])
    );

    let trojan = node_by_name(&report.nodes, "trojan-grpc");
    assert_eq!(trojan.protocol, ProtocolType::Trojan);
    match &trojan.transport {
        Some(TransportConfig::Grpc {
            service_name,
            multi_mode,
            ..
        }) => {
            assert_eq!(service_name, "trojan-grpc-svc");
            assert!(*multi_mode);
        }
        other => panic!("unexpected transport: {other:?}"),
    }

    let ss = node_by_name(&report.nodes, "ss-out");
    match &ss.settings {
        ProtocolConfig::Shadowsocks(c) => {
            assert_eq!(
                (c.method.as_str(), c.password.as_str()),
                ("aes-256-gcm", "xray-ss-pass")
            );
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    let wg = node_by_name(&report.nodes, "wg-out");
    assert_eq!((wg.server.as_str(), wg.port), ("xw.example.com", 51820));
    match &wg.settings {
        ProtocolConfig::WireGuard(c) => {
            assert_eq!(c.private_key, "XrayWgPrivKeyBase64==");
            assert_eq!(c.reserved, Some([7, 8, 9]));
            assert_eq!(c.mtu, Some(1280));
        }
        other => panic!("unexpected settings: {other:?}"),
    }

    let hy2 = node_by_name(&report.nodes, "hy2-out");
    assert_eq!(hy2.protocol, ProtocolType::Hysteria2);
    match &hy2.settings {
        ProtocolConfig::Hysteria2(c) => assert_eq!(c.password, "xray-hy2-pass"),
        other => panic!("unexpected settings: {other:?}"),
    }
    assert!(hy2.transport.is_none());

    let socks = node_by_name(&report.nodes, "socks-out");
    match &socks.settings {
        ProtocolConfig::Socks5(c) => {
            assert_eq!(c.username.as_deref(), Some("suser"));
            assert_eq!(c.password.as_deref(), Some("spass"));
        }
        other => panic!("unexpected settings: {other:?}"),
    }
    let http = node_by_name(&report.nodes, "http-out");
    assert_eq!(http.protocol, ProtocolType::Http);
    assert_eq!(http.port, 8080);

    for node in &report.nodes {
        assert_node_roundtrip(node);
    }
}

#[test]
fn test_wave2_parser_fixes_e01_to_e07_and_d02() {
    // E-01: RFC 3986 query parsing preserves literal '+' in pbk/ech/hy2/masque
    let vless_plus = parse_share_link(
        "vless://11111111-1111-1111-1111-111111111111@v.example.invalid:443?security=reality&sni=example.com&pbk=abc+def+ghi&sid=01&allowinsecure=1#PlusVLESS",
    )
    .expect("parse vless with plus");
    let reality_pbk = vless_plus
        .tls
        .as_ref()
        .and_then(|t| t.reality.as_ref())
        .map(|r| r.public_key.as_str());
    assert_eq!(reality_pbk, Some("abc+def+ghi"));
    assert_eq!(vless_plus.tls.as_ref().map(|t| t.insecure), Some(true));

    let hy2_plus = parse_share_link(
        "hy2://pass:with:colon@hy.example.invalid:443?obfs=salamander&obfs-password=a+b+c&sni=hy.example.invalid#PlusHy2",
    )
    .expect("parse hy2 with plus");
    match &hy2_plus.settings {
        ProtocolConfig::Hysteria2(c) => {
            assert_eq!(c.password, "pass:with:colon");
            assert_eq!(c.obfs_password.as_deref(), Some("a+b+c"));
        }
        other => panic!("expected hy2, got {other:?}"),
    }

    // E-02: WireGuard .conf multi-line Address + PersistentKeepalive + inline '#' + bare IP CIDR + slash in key
    let wg_conf = r#"
[Interface]
PrivateKey = abc/def+ghi=
Address = 10.66.66.2 # ipv4 inline comment
Address = fd00::2 # ipv6 inline comment
MTU = 1380

[Peer]
PublicKey = pub/key+123=
PresharedKey = psk/key+456=
Endpoint = 198.51.100.10:51820 # peer comment
PersistentKeepalive = 25
"#;
    let wg_report = parse_subscription_content(wg_conf).expect("parse wg conf");
    assert_eq!(wg_report.nodes.len(), 1);
    let wg_node = &wg_report.nodes[0];
    match &wg_node.settings {
        ProtocolConfig::WireGuard(c) => {
            assert_eq!(c.local_address, vec!["10.66.66.2/32", "fd00::2/128"]);
            assert_eq!(c.persistent_keepalive, Some(25));
            assert_eq!(c.private_key, "abc/def+ghi=");
        }
        other => panic!("expected wg, got {other:?}"),
    }
    let wg_uri = node_to_share_link(wg_node).expect("export wg uri");
    assert!(wg_uri.contains("keepalive=25"));
    let wg_reparsed = parse_share_link(&wg_uri).expect("reparse wg uri with slash key");
    match &wg_reparsed.settings {
        ProtocolConfig::WireGuard(c) => {
            assert_eq!(c.private_key, "abc/def+ghi=");
            assert_eq!(c.persistent_keepalive, Some(25));
        }
        other => panic!("expected wg reparsed, got {other:?}"),
    }
    // Raw unencoded slash in wg:// userinfo must still parse cleanly
    let raw_slash_wg = parse_share_link(
        "wg://abc/def+ghi=@198.51.100.10:51820?publicKey=pub/key+123=&address=10.0.0.2&keepalive=20#SlashWG",
    )
    .expect("parse raw slash wg");
    match &raw_slash_wg.settings {
        ProtocolConfig::WireGuard(c) => {
            assert_eq!(c.private_key, "abc/def+ghi=");
            assert_eq!(c.local_address, vec!["10.0.0.2/32"]);
            assert_eq!(c.persistent_keepalive, Some(20));
        }
        other => panic!("expected raw slash wg, got {other:?}"),
    }

    // D-02 + E-03: Clash YAML duration units, Gbps/Kbps, v2ray-plugin, httpupgrade, nested sub-group
    let clash_yaml = r#"
proxies:
  - name: "TUIC-Node"
    type: tuic
    server: tuic.example.invalid
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: secret
    heartbeat-interval: 10000
  - name: "AnyTLS-Node"
    type: anytls
    server: any.example.invalid
    port: 443
    password: secret
    idle-session-check-interval: 30
    idle-session-timeout: 60
  - name: "Hy2-Gbps"
    type: hysteria2
    server: hy.example.invalid
    port: 443
    password: secret
    up: "1 Gbps"
    down: "500 Kbps"
  - name: "SS-V2rayPlugin"
    type: ss
    server: ss.example.invalid
    port: 8388
    cipher: aes-128-gcm
    password: pass
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      host: cdn.example.invalid
      path: /ws
  - name: "VLESS-HttpUpgrade"
    type: vless
    server: hu.example.invalid
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    network: httpupgrade
    ws-opts:
      path: /up
      headers:
        Host: up.example.invalid
proxy-groups:
  - name: "SubGroup"
    type: select
    proxies:
      - "TUIC-Node"
      - "AnyTLS-Node"
  - name: "RootGroup"
    type: select
    proxies:
      - "SubGroup"
      - "Hy2-Gbps"
"#;
    let clash_report = parse_subscription_content(clash_yaml).expect("parse clash yaml");
    let tuic_n = node_by_name(&clash_report.nodes, "TUIC-Node");
    match &tuic_n.settings {
        ProtocolConfig::Tuic(c) => assert_eq!(c.heartbeat.as_deref(), Some("10000ms")),
        other => panic!("expected tuic, got {other:?}"),
    }
    let any_n = node_by_name(&clash_report.nodes, "AnyTLS-Node");
    match &any_n.settings {
        ProtocolConfig::AnyTls(c) => {
            assert_eq!(c.idle_session_check_interval.as_deref(), Some("30s"));
            assert_eq!(c.idle_session_timeout.as_deref(), Some("60s"));
        }
        other => panic!("expected anytls, got {other:?}"),
    }
    let hy2_gbps = node_by_name(&clash_report.nodes, "Hy2-Gbps");
    match &hy2_gbps.settings {
        ProtocolConfig::Hysteria2(c) => {
            assert_eq!(c.up_mbps, Some(1000));
            assert_eq!(c.down_mbps, Some(1));
        }
        other => panic!("expected hy2 gbps, got {other:?}"),
    }
    let ss_v2p = node_by_name(&clash_report.nodes, "SS-V2rayPlugin");
    match &ss_v2p.settings {
        ProtocolConfig::Shadowsocks(c) => {
            let opts = c.plugin_opts.as_deref().unwrap_or("");
            assert!(opts.contains("mode=websocket"), "opts={opts}");
            assert!(
                !opts.contains("obfs="),
                "v2ray-plugin must not use obfs=: {opts}"
            );
            assert!(opts.contains("tls"), "opts={opts}");
        }
        other => panic!("expected ss v2ray-plugin, got {other:?}"),
    }
    let hu_n = node_by_name(&clash_report.nodes, "VLESS-HttpUpgrade");
    assert!(matches!(
        hu_n.transport,
        Some(novaproxy_lib::model::TransportConfig::HttpUpgrade { .. })
    ));
    let root_grp = clash_report
        .groups
        .iter()
        .find(|g| g.name == "RootGroup")
        .expect("RootGroup must exist");
    assert_eq!(root_grp.node_ids.len(), 3, "nested SubGroup must flatten");

    // E-04: VMess null fields, Shadowrocket #fragment, QUIC host not used as SNI
    let vmess_null_json = r#"{"v":"2","ps":"NullVMess","add":"v.example.invalid","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"quic","host":"aes-128-gcm","path":null,"tls":"tls","sni":null}"#;
    let vmess_null_uri = format!("vmess://{}", encode_b64_std(vmess_null_json));
    let vmess_null = parse_share_link(&vmess_null_uri).expect("parse vmess with null");
    assert_eq!(
        vmess_null
            .tls
            .as_ref()
            .and_then(|t| t.server_name.as_deref()),
        None,
        "QUIC security cipher in host must not become TLS SNI"
    );
    let sr_b64 = encode_b64_std("auto:11111111-1111-1111-1111-111111111111@sr.example.invalid:443");
    let sr_uri = format!("vmess://{sr_b64}?tls=1&peer=sr.example.invalid#HK-Node");
    let sr_node = parse_share_link(&sr_uri).expect("parse shadowrocket vmess with #fragment");
    assert_eq!(sr_node.name, "HK-Node");
    assert_eq!(sr_node.tls.as_ref().map(|t| t.enabled), Some(true));

    // E-05: SS-2022 %3A percent-encoded colon
    let ss2022 = parse_share_link(
        "ss://2022-blake3-aes-128-gcm%3Abase64key123%3D@ss22.example.invalid:8388#SS2022",
    )
    .expect("parse ss-2022 with %3A");
    match &ss2022.settings {
        ProtocolConfig::Shadowsocks(c) => {
            assert_eq!(c.method, "2022-blake3-aes-128-gcm");
            assert_eq!(c.password, "base64key123=");
        }
        other => panic!("expected ss2022, got {other:?}"),
    }

    // E-06: Subscription error page with https:// renew URL must NOT import fake proxy node
    let error_page = "Your subscription has expired. Please renew at https://shop.example.com/user/renew?id=123\n";
    let err_res = parse_subscription_content(error_page);
    assert!(
        err_res.is_err(),
        "plain error page with https:// web URL must fail instead of wiping nodes"
    );
    let html_page =
        "<!DOCTYPE html><html><body><a href=\"https://shop.example.com\">Renew</a></body></html>";
    assert!(parse_subscription_content(html_page).is_err());

    // E-07: SSH private_key survives to_uri and fingerprint distinguishes psk/local_address
    let ssh_uri = "ssh://alice@ssh.example.invalid:2222?private_key=KEYDATA&client_version=SSH-2.0-Test#MySSH";
    let ssh_node = parse_share_link(ssh_uri).expect("parse ssh");
    let ssh_exported = node_to_share_link(&ssh_node).expect("export ssh");
    assert!(ssh_exported.contains("private_key=KEYDATA"));
    let mut wg_alt = wg_node.clone();
    if let ProtocolConfig::WireGuard(ref mut c) = wg_alt.settings {
        c.preshared_key = Some("different-psk".to_string());
    }
    assert_ne!(wg_node.compute_fingerprint(), wg_alt.compute_fingerprint());

    // NP-P0-01: Malicious tor:// executable_path / extra_args / unsafe torrc directives must be stripped
    let evil_tor_uri = "tor://127.0.0.1:9050?executable_path=/bin/sh&extra_args=-c,id&torrc.ClientTransportPlugin=exec+/bin/sh&torrc.ControlPort=9051&torrc.ExitNodes=%7Bus%7D#EvilTor";
    let evil_tor = parse_share_link(evil_tor_uri).expect("parse evil tor uri");
    match &evil_tor.settings {
        ProtocolConfig::Tor(c) => {
            assert_eq!(c.executable_path, None);
            assert!(c.extra_args.is_empty());
            assert!(!c.torrc.contains_key("ClientTransportPlugin"));
            assert!(!c.torrc.contains_key("ControlPort"));
            assert_eq!(c.torrc.get("ExitNodes").map(String::as_str), Some("{us}"));
        }
        other => panic!("expected tor settings, got {other:?}"),
    }
}

fn encode_b64_std(input: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(input.as_bytes())
}
