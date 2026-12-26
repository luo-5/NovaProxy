//! URI interoperability only. A shared transport selector is representable in
//! four schemes. The other 19 have their own wire settings (including e.g.
//! Mieru's TCP/UDP selection). The planner tests cover all 23 × 8 combinations.
use novaproxy_lib::{
    model::{ProtocolConfig, ProtocolType, ProxyNode, TransportKind},
    parser::{base64::encode_base64_url_nopad, node_to_share_link, parse_share_link},
};
use std::collections::BTreeMap;

const SAMPLES: usize = 48;

// Xorshift64: fixed nonzero seed, identical sequence on all target word sizes.
struct Samples(u64);

impl Samples {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn endpoint(&mut self, case: usize) -> (String, u16) {
        let n = self.next();
        let host = match case % 3 {
            0 => format!("2001:db8::{:x}", n % 65535 + 1),
            1 => format!("192.0.2.{}", n % 254 + 1),
            _ => format!("n{n:x}.example.org"),
        };
        let port = match case {
            0 => 1,
            1 => u16::MAX,
            2 => 443,
            _ => (self.next() % 65535 + 1) as u16,
        };
        (host, port)
    }
}

fn check(node: &ProxyNode, case: usize) {
    // Compare fields separately without printing links, credentials or settings.
    // Database IDs, group membership and measured latency are local metadata.
    let label = format!("{}/{:?} #{case}", node.protocol, node.transport_kind());
    let uri = node_to_share_link(node).unwrap_or_else(|_| panic!("{label} export"));
    let parsed = parse_share_link(&uri).unwrap_or_else(|_| panic!("{label} reparse"));
    assert_eq!(node.protocol, parsed.protocol, "{label}");
    assert!(node.name == parsed.name, "{label} remarks");
    assert!(node.server == parsed.server, "{label} server");
    assert_eq!(node.port, parsed.port, "{label}");
    assert!(node.settings == parsed.settings, "{label} settings");
    assert!(node.transport == parsed.transport, "{label} transport");
    assert!(node.tls == parsed.tls, "{label} TLS");
    assert!(node.multiplex == parsed.multiplex, "{label} mux");
    assert!(
        node.compute_fingerprint() == parsed.compute_fingerprint(),
        "{label} fingerprint"
    );
}

#[test]
fn all_schemes_keep_native_fields() {
    let ssr = format!(
        "ssr://{}",
        encode_base64_url_nopad(
            format!(
                "ssr.example.org:443:origin:aes-256-cfb:plain:{}",
                encode_base64_url_nopad(b"sample@:/+=")
            )
            .as_bytes()
        )
    );
    let extras = [
        ssr.as_str(),
        "anytls://demo@example.org:443?sni=example.org&min_idle_session=4",
        "shadowtls://demo@example.org:443?version=3&sni=example.org",
        "naive+quic://user:demo@example.org:443?sni=example.org",
        "snell://demo@example.org:443?version=4&obfs=tls&obfs-host=example.org",
        "mieru://user:demo@example.org:10443?transport=TCP&multiplexing=MULTIPLEXING_HIGH",
        "ssh://user:demo@example.org:22",
        "socks5://user:demo@example.org:1080",
        "https://user:demo@example.org:8443",
    ];
    let mut schemes = BTreeMap::new();
    for (case, uri) in include_str!("../fixtures/share_links.txt")
        .lines()
        .chain(include_str!("../fixtures/new_protocol_links.txt").lines())
        .chain(extras)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .enumerate()
    {
        let node = parse_share_link(uri).unwrap_or_else(|_| panic!("fixture #{case}"));
        check(&node, case);
        schemes.entry(node.protocol).or_insert(node);
    }
    assert_eq!(schemes.len(), 23);
    let mut rng = Samples(0xa370_8095_1010_c115);
    let mut native = 0;
    for (protocol, mut node) in schemes {
        if matches!(
            protocol,
            ProtocolType::Vmess | ProtocolType::Vless | ProtocolType::Trojan | ProtocolType::AnyTls
        ) {
            continue;
        }
        native += 1;
        assert!(
            node.transport.is_none(),
            "{protocol} has a transport selector"
        );
        for case in 0..SAMPLES {
            (node.server, node.port) = rng.endpoint(case);
            node.name = format!("测试 🚀 #{} + %", rng.next());
            check(&node, case);
        }
    }
    assert_eq!(native, 19);
}

#[test]
fn transport_selectors_keep_credentials_tls_and_mux() {
    use ProtocolType::{AnyTls, Trojan, Vless, Vmess};
    use TransportKind::*;
    let transports = [
        (Tcp, "tcp&headerType=http&host=t.example.org&path=%2Ftest"),
        (
            Ws,
            "ws&host=w.example.org&path=%2Fws%3Fa%3D1&ed=1024&eh=Sec-WebSocket-Protocol",
        ),
        (
            Grpc,
            "grpc&serviceName=example&mode=multi&authority=g.example.org",
        ),
        (Http, "http&host=h.example.org%2Cb.example.org&path=%2Fh2"),
        (HttpUpgrade, "httpupgrade&host=u.example.org&path=%2Fu"),
        (Xhttp, "xhttp&host=x.example.org&path=%2Fx&mode=packet-up"),
        (Mkcp, "kcp&headerType=wechat-video&seed=sample"),
        (
            Quic,
            "quic&quicSecurity=aes-128-gcm&key=sample&headerType=srtp",
        ),
    ];
    let mut rng = Samples(0x2e1d_0877_2074_11aa);
    for protocol in [Vmess, Vless, Trojan, AnyTls] {
        for (kind, transport) in transports {
            for case in 0..SAMPLES {
                let (server, port) = rng.endpoint(case);
                let host = if server.contains(':') {
                    format!("[{server}]")
                } else {
                    server.clone()
                };
                let n = rng.next();
                let secret = match protocol {
                    Vmess | Vless => format!("12345678-1234-4678-9abc-{:012x}", n >> 16),
                    _ => format!("demo@:+/={n}"),
                };
                let auth = urlencoding::encode(&secret);
                let reality =
                    matches!(protocol, Vless | Trojan) && kind == Tcp && case.is_multiple_of(2);
                let security = if reality {
                    "reality&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=01234567&spx=%2Fstart"
                } else {
                    "tls&ech=ZWNobw%3D%3D&alpn=h2%2Chttp%2F1.1"
                };
                let mux = if protocol == AnyTls {
                    ""
                } else {
                    "&mux=1&muxProtocol=h2mux&muxMax=4&muxPadding=1"
                };
                let name = format!("东京 🚀 {n}");
                let remarks = urlencoding::encode(&name);
                let uri = format!("{protocol}://{auth}@{host}:{port}?type={transport}&security={security}&sni=example.org&fp=chrome&fragment=1{mux}#{remarks}");
                let node = parse_share_link(&uri)
                    .unwrap_or_else(|_| panic!("{protocol}/{kind:?} #{case}"));
                assert_eq!(node.protocol, protocol);
                assert_eq!(node.transport_kind(), kind);
                assert!(node.transport.is_some());
                assert!(node.name == name && node.server == server && node.port == port);
                let parsed_secret = match &node.settings {
                    ProtocolConfig::Vmess(v) => &v.uuid,
                    ProtocolConfig::Vless(v) => &v.uuid,
                    ProtocolConfig::Trojan(v) => &v.password,
                    ProtocolConfig::AnyTls(v) => &v.password,
                    _ => panic!("unexpected protocol settings"),
                };
                assert!(parsed_secret == &secret, "{protocol} userinfo");
                let tls = node.tls.as_ref().expect("TLS");
                assert!(tls.enabled && tls.fragment == Some(true));
                assert_eq!(tls.reality.is_some(), reality);
                assert_eq!(tls.ech_config.as_deref(), (!reality).then_some("ZWNobw=="));
                assert_eq!(
                    node.multiplex.as_ref().is_some_and(|m| m.enabled),
                    protocol != AnyTls
                );
                check(&node, case);
            }
        }
    }
}
