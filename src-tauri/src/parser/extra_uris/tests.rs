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
