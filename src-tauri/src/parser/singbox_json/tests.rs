use super::*;

#[test]
fn test_singbox_json_u8_bounds_and_http_headers() {
    let wg_json = r#"{
          "outbounds": [{
            "type": "wireguard",
            "tag": "wg-big-workers",
            "server": "198.51.100.1",
            "server_port": 51820,
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "peer_public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "workers": 256
          }, {
            "type": "naive",
            "tag": "naive-big-conc",
            "server": "198.51.100.2",
            "server_port": 443,
            "username": "u",
            "password": "p",
            "insecure_concurrency": 300
          }, {
            "type": "http",
            "tag": "http-hdrs",
            "server": "198.51.100.3",
            "server_port": 8080,
            "headers": { "X-Custom": "val", "X-Num": 42 }
          }]
        }"#;
    let (nodes, _groups, warnings) =
        parse_json_subscription_with_groups(wg_json).expect("parse singbox json");
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert_eq!(nodes.len(), 3);
    if let ProtocolConfig::WireGuard(wg) = &nodes[0].settings {
        assert_eq!(wg.workers, None, "workers=256 must not wrap to 0");
    } else {
        panic!("expected wireguard");
    }
    if let ProtocolConfig::Naive(nv) = &nodes[1].settings {
        assert_eq!(
            nv.insecure_concurrency, None,
            "insecure_concurrency=300 must not wrap"
        );
    } else {
        panic!("expected naive");
    }
    if let ProtocolConfig::Http(http) = &nodes[2].settings {
        assert_eq!(
            http.headers.get("X-Custom").map(String::as_str),
            Some("val")
        );
        assert_eq!(http.headers.get("X-Num").map(String::as_str), Some("42"));
    } else {
        panic!("expected http");
    }

    let bad_stls = r#"{
          "outbounds": [{
            "type": "shadowtls",
            "tag": "stls-bad",
            "server": "198.51.100.4",
            "server_port": 443,
            "version": 257,
            "password": "pw"
          }]
        }"#;
    let (stls_nodes, _groups, stls_warnings) =
        parse_json_subscription_with_groups(bad_stls).expect("parse invalid shadowtls json");
    assert!(
        stls_nodes.is_empty(),
        "shadowtls version 257 must be rejected"
    );
    assert!(!stls_warnings.is_empty());
}
