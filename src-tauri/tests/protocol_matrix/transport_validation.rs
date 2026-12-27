//! V2Ray transports that have a native outbound mapping in the generators.
use super::cores::{assert_active, WorkDir};
use novaproxy_lib::{
    core::{capabilities::CoreCapabilities, process::check_core_config},
    generator::generate_core_config,
    model::{AppSettings, CoreType, DnsSettings, RoutingMode, RoutingSettings},
    parser::parse_share_link,
};
use serde_json::Value;
use std::fs;

fn verify_network(core: CoreType, config: &str, transport: &str, tag: &str) {
    let parsed: Value = match core {
        CoreType::Mihomo => serde_yaml::from_str(config).unwrap(),
        _ => serde_json::from_str(config).unwrap(),
    };
    let actual = match core {
        CoreType::Mihomo => {
            let proxy = &parsed["proxies"][0];
            if transport == "httpupgrade" {
                assert_eq!(proxy["ws-opts"]["v2ray-http-upgrade"], true);
            }
            proxy["network"].as_str().unwrap_or("tcp")
        }
        CoreType::SingBox => parsed["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == tag)
            .unwrap()["transport"]["type"]
            .as_str()
            .unwrap_or("tcp"),
        CoreType::Xray => {
            let stream = &parsed["outbounds"][0]["streamSettings"];
            if transport == "ws" {
                let ws = &stream["wsSettings"];
                assert_eq!(ws["host"], "example.org");
                assert!(!ws["headers"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("host")));
            }
            stream["network"].as_str().unwrap()
        }
    };
    let expected = match (core, transport) {
        (CoreType::Mihomo, "http") => "h2",
        (CoreType::Mihomo, "httpupgrade") => "ws",
        (CoreType::Xray, "kcp") => "mkcp",
        _ => transport,
    };
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn selected_v2ray_transports_are_encoded_and_accepted() {
    let caps = CoreCapabilities::default_table();
    let work_dir = WorkDir::new();
    let routing = RoutingSettings {
        mode: RoutingMode::Global,
        ..Default::default()
    };
    let mut count = 0;
    for protocol in ["vmess", "vless", "trojan"] {
        for transport in [
            "tcp",
            "ws",
            "grpc",
            "http",
            "httpupgrade",
            "xhttp",
            "kcp",
            "quic",
        ] {
            let uri=format!("{protocol}://11111111-2222-4333-8444-555555555555@example.org:443?type={transport}&security=tls&sni=example.org&serviceName=test&path=%2Ftest&host=example.org#sample");
            let node = parse_share_link(&uri).expect("regular transport");
            let rule = caps
                .find_rule(node.protocol, node.transport_kind())
                .unwrap();
            for &core in &rule.supported_cores {
                let config = generate_core_config(
                    core,
                    std::slice::from_ref(&node),
                    &[],
                    &AppSettings::default(),
                    &DnsSettings::default(),
                    &routing,
                    Some(&node.id),
                )
                .unwrap_or_else(|_| panic!("generation {protocol}/{transport}/{core}"));
                assert_active(core, &node, &config);
                verify_network(core, &config, transport, &node.id);
                count += 1;
                let bin = super::core_binary::locate_core(core);
                if !bin.is_file() {
                    continue;
                }
                let file = work_dir.0.join(if core == CoreType::Mihomo {
                    "node.yaml"
                } else {
                    "node.json"
                });
                fs::write(&file, config).unwrap();
                assert!(
                    check_core_config(core, &bin, &file, &work_dir.0)
                        .await
                        .is_ok(),
                    "rejected {protocol}/{transport}/{core}"
                );
            }
        }
    }
    assert_eq!(count, 3 * (3 + 3 + 3 + 2 + 3 + 2 + 1 + 1));
}
