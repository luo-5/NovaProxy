use super::*;

#[test]
fn test_snell_and_shadowtls_secret_and_version_bounds() {
    let sn = parse_snell("snell://id:secret@example.com:8443?Version=6#SnellV6")
        .expect("snell v6 with uppercase Version and colon PSK should succeed");
    match sn.settings {
        ProtocolConfig::Snell(cfg) => {
            assert_eq!(cfg.psk, "id:secret");
            assert_eq!(cfg.version, 6);
        }
        other => panic!("unexpected config: {other:?}"),
    }

    assert!(parse_snell("snell://psk@example.com:8443?version=7#Bad").is_err());
    assert!(parse_snell("snell://psk@example.com:8443?version=abc#Bad").is_err());
    assert!(parse_shadowtls("shadowtls://pw@example.com:443?version=4#Bad").is_err());
    assert!(parse_shadowtls("shadowtls://pw@example.com:443?version=256#Bad").is_err());
}

#[test]
fn http_default_proxy_port_preserves_explicit_80_and_unicode_remarks() {
    for (uri, expected) in [
        ("http://example.org#测试🚀", 8080),
        ("http://example.org:80#测试🚀", 80),
        ("http://[2001:db8::80]#测试🚀", 8080),
        ("http://[2001:db8::1]:80#测试🚀", 80),
        ("https://example.org:443#测试🚀", 443),
    ] {
        let node = parse_http(uri).unwrap();
        assert_eq!(node.port, expected);
        assert_eq!(node.name, "测试🚀");
        let reparsed = parse_http(&to_uri_http(&node).unwrap()).unwrap();
        assert_eq!(reparsed.port, expected);
        assert_eq!(reparsed.server, node.server);
        assert_eq!(reparsed.name, node.name);
    }
}
