//! Deterministic interoperability checks over valid inputs. URI representation,
//! planner support and acceptance by an installed binary are distinct contracts.
#[path = "support/core_binary.rs"]
mod core_binary;
#[path = "protocol_matrix/cores.rs"]
mod cores;
#[path = "protocol_matrix/roundtrip.rs"]
mod roundtrip;
#[path = "protocol_matrix/transport_validation.rs"]
mod transport_validation;

use novaproxy_lib::{
    core::capabilities::CoreCapabilities,
    generator::rule_simulator::{simulate_routing_rule, RuleSimulationInput},
    model::{
        node::{CoreType, ProtocolType, TransportKind},
        RoutingSettings, RuleAction, RuleItem, RuleType,
    },
    monitor::logs::{sanitize_config_text, sanitize_log_message},
    parser::{parse_share_link, parse_subscription_content},
    system::helper_protocol::validate_helper_config,
};
use serde_json::json;

#[test]
fn planner_contract_for_each_protocol_transport_and_core() {
    use CoreType::*;
    use ProtocolType::*;
    use TransportKind::*;
    let caps = CoreCapabilities::default_table();
    let all = [SingBox, Mihomo, Xray];
    let transports = [
        Tcp,
        Ws,
        Grpc,
        TransportKind::Http,
        HttpUpgrade,
        Xhttp,
        Mkcp,
        Quic,
    ];
    let protocols = [
        Shadowsocks,
        ShadowsocksR,
        Vmess,
        Vless,
        Trojan,
        Hysteria,
        Hysteria2,
        Tuic,
        WireGuard,
        AnyTls,
        ShadowTls,
        Naive,
        Snell,
        Mieru,
        Ssh,
        Socks5,
        ProtocolType::Http,
        AmneziaWg,
        TrustTunnel,
        Masque,
        Tailscale,
        Tor,
        Sudoku,
    ];
    assert_eq!(protocols.len(), 23);
    let mut comparisons = 0;
    for protocol in protocols {
        for transport in transports {
            // A catch-all rule describes planner fallback. It does not grant a
            // wire format an independent transport field (e.g. WireGuard).
            let expected: &[CoreType] = match protocol {
                Vmess | Vless | Trojan => match transport {
                    Xhttp => &[Xray, Mihomo],
                    Mkcp => &[Xray],
                    TransportKind::Http => &[SingBox, Mihomo],
                    Quic => &[SingBox],
                    Tcp | Ws | Grpc | HttpUpgrade => &all,
                },
                Shadowsocks | Hysteria2 | WireGuard | Socks5 | ProtocolType::Http => &all,
                Hysteria | Tuic | AnyTls | ShadowTls | Ssh => &[SingBox, Mihomo],
                ShadowsocksR | Snell | Mieru | AmneziaWg | TrustTunnel | Masque | Sudoku => {
                    &[Mihomo]
                }
                Naive | Tailscale | Tor => &[SingBox],
            };
            let rule = caps.find_rule(protocol, transport).unwrap();
            assert_eq!(rule.default_core, expected[0], "{protocol}/{transport:?}");
            assert_eq!(rule.supported_cores.len(), expected.len());
            for core in all {
                assert_eq!(
                    rule.supported_cores.contains(&core),
                    expected.contains(&core),
                    "{protocol}/{transport:?}/{core:?}"
                );
                comparisons += 1;
            }
        }
    }
    assert_eq!(comparisons, 23 * 8 * 3);
}

#[test]
fn equivalent_subscription_formats_keep_endpoints_and_routing() {
    let routing = RoutingSettings {
        custom_rules: vec![RuleItem {
            id: "fixture".into(),
            enabled: true,
            rule_type: RuleType::DomainSuffix,
            pattern: "matrix.example.org".into(),
            action: RuleAction::Block,
            description: None,
            sort_order: 0,
        }],
        ..Default::default()
    };
    for i in 1..=512u16 {
        let server = format!("s{i}.matrix.example.org");
        let port = 10000 + i;
        let credential = format!("sample-{i:04}-only");
        let uri = format!("trojan://{credential}@{server}:{port}#test");
        let reference = parse_share_link(&uri).expect("Trojan URI");
        let yaml = format!("proxies:\n  - name: test\n    type: trojan\n    server: {server}\n    port: {port}\n    password: '{credential}'\n");
        let sing = json!({"outbounds":[{"type":"trojan","tag":"test","server":server,
            "server_port":port,"password":credential,"tls":{"enabled":true}}]});
        let xray = json!({"outbounds":[{"protocol":"trojan","tag":"test",
            "settings":{"servers":[{"address":server,"port":port,"password":credential}]},
            "streamSettings":{"network":"tcp","security":"tls"}}]});
        for (core, document) in [
            (CoreType::Mihomo, yaml),
            (CoreType::SingBox, sing.to_string()),
            (CoreType::Xray, xray.to_string()),
        ] {
            let report = parse_subscription_content(&document).expect("standard subscription");
            assert_eq!(report.nodes.len(), 1, "{core:?} #{i}");
            let node = &report.nodes[0];
            assert_eq!(node.protocol, reference.protocol);
            assert_eq!(node.server, reference.server);
            assert_eq!(node.port, reference.port);
            assert!(
                node.settings == reference.settings,
                "{core:?} credentials #{i}"
            );
            assert_eq!(
                validate_helper_config(core, &document).is_ok(),
                core != CoreType::Xray,
                "helper support for {core:?}"
            );
            let safe = sanitize_config_text(&document);
            assert!(
                !safe.contains(&credential) && safe.contains(&server),
                "{core:?} #{i}"
            );
        }
        let message = format!("connected {server} password={credential}");
        let safe = sanitize_log_message(&message);
        assert!(!safe.contains(&credential) && safe.contains(&server));
        let input = RuleSimulationInput {
            query: server,
            port: Some(port),
            process_name: None,
        };
        let result = simulate_routing_rule(&input, &routing, &[], None, false).unwrap();
        assert_eq!(result.matched_rule_id.as_deref(), Some("fixture"));
        assert_eq!(result.final_action, "block");
        assert_eq!(result.resolved_port, Some(port));
    }
}

#[test]
fn quoted_authentication_fields_keep_significant_whitespace_across_formats() {
    let user = " 测试 ";
    let password = "  a:#@% 密码  ";
    let reference = parse_share_link(&format!(
        "socks5://{}:{}@[2001:db8::1]:65535",
        urlencoding::encode(user),
        urlencoding::encode(password)
    ))
    .unwrap();
    let yaml = format!("proxies:\n  - {{name: sample, type: socks5, server: '[2001:db8::1]', port: 65535, username: '{user}', password: '{password}'}}");
    let sing = json!({"outbounds":[{"type":"socks","tag":"sample","server":"2001:db8::1",
        "server_port":65535,"username":user,"password":password}]});
    let xray = json!({"outbounds":[{"protocol":"socks","tag":"sample",
        "settings":{"servers":[{"address":"2001:db8::1","port":65535,
            "users":[{"user":user,"pass":password}]}]}}]});
    for (core, document) in [
        (CoreType::Mihomo, yaml),
        (CoreType::SingBox, sing.to_string()),
        (CoreType::Xray, xray.to_string()),
    ] {
        let report = parse_subscription_content(&document).unwrap();
        assert_eq!(report.nodes.len(), 1, "{core:?}");
        let node = &report.nodes[0];
        assert_eq!(node.server, reference.server);
        assert_eq!(node.port, u16::MAX);
        let novaproxy_lib::model::ProtocolConfig::Socks5(auth) = &node.settings else {
            panic!("expected SOCKS5")
        };
        assert!(
            auth.username.as_deref() == Some(user),
            "{core:?} username changed"
        );
        assert!(
            auth.password.as_deref() == Some(password),
            "{core:?} password changed"
        );
        let link = novaproxy_lib::parser::node_to_share_link(node).unwrap();
        assert!(parse_share_link(&link).unwrap().settings == node.settings);
    }
}
