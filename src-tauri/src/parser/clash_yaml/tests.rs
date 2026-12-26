use super::*;

#[test]
fn test_clash_yaml_snell_v6_version_bounds_and_mbps() {
    let yaml = r#"
proxies:
  - name: "Snell-v6-OK"
    type: snell
    server: 198.51.100.1
    port: 8443
    psk: secret-psk
    version: 6
  - name: "Snell-v7-Bad"
    type: snell
    server: 198.51.100.2
    port: 8443
    psk: secret-psk
    version: 7
  - name: "Snell-257-Bad"
    type: snell
    server: 198.51.100.3
    port: 8443
    psk: secret-psk
    version: 257
  - name: "ShadowTLS-v4-Bad"
    type: shadow-tls
    server: 198.51.100.4
    port: 443
    password: pw
    version: 4
  - name: "Hy2-MBps"
    type: hysteria2
    server: 198.51.100.5
    port: 443
    password: pw
    up: "10 MBps"
    down: "100 Mbps"
  - name: "HTTP-With-Headers"
    type: http
    server: 198.51.100.6
    port: 8080
    headers:
      X-Test: "abc"
"#;
    let (nodes, warnings) = parse_clash_yaml(yaml).expect("parse clash yaml");
    assert_eq!(
        nodes.len(),
        3,
        "expected Snell v6, Hy2, and HTTP; got warnings: {warnings:?}"
    );
    assert_eq!(
        warnings.len(),
        3,
        "expected 3 rejected invalid versions: {warnings:?}"
    );

    if let ProtocolConfig::Snell(sn) = &nodes[0].settings {
        assert_eq!(sn.version, 6);
    } else {
        panic!("expected snell v6");
    }
    if let ProtocolConfig::Hysteria2(h2) = &nodes[1].settings {
        assert_eq!(h2.up_mbps, Some(80), "10 MBps must convert to 80 Mbps");
        assert_eq!(h2.down_mbps, Some(100), "100 Mbps must stay 100 Mbps");
    } else {
        panic!("expected hysteria2");
    }
    if let ProtocolConfig::Http(http) = &nodes[2].settings {
        assert_eq!(http.headers.get("X-Test").map(String::as_str), Some("abc"));
    } else {
        panic!("expected http");
    }
}
