//! Validate each supported pair with its sole node selected. Static validation
//! checks configuration acceptance only. A Tor connection still needs a local
//! Tor executable and mobile sing-box builds may omit Tailscale and Tor.
#[path = "../support/generator_nodes.rs"]
mod generator_nodes;

use generator_nodes::{advanced_nodes, naive_node, sample_test_nodes};
use novaproxy_lib::{
    core::{capabilities::CoreCapabilities, process::check_core_config},
    generator::generate_core_config,
    model::{
        AppSettings, CoreType, DnsSettings, ProtocolType, ProxyNode, RoutingMode, RoutingSettings,
    },
};
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::PathBuf};

pub(super) struct WorkDir(pub(super) PathBuf);

impl WorkDir {
    pub(super) fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("nvp-matrix-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).expect("create scratch directory");
        Self(dir)
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn assert_active(core: CoreType, node: &ProxyNode, text: &str) {
    use ProtocolType::*;
    let protocol = node.protocol;
    match core {
        CoreType::SingBox => {
            let cfg: Value = serde_json::from_str(text).expect("sing-box JSON");
            let outbounds = cfg["outbounds"].as_array().unwrap();
            let selector = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
            assert!(selector["default"] == node.id, "{protocol} selected");
            let outbound = outbounds
                .iter()
                .chain(cfg["endpoints"].as_array().into_iter().flatten())
                .find(|o| o["tag"] == node.id)
                .expect("active sing-box outbound or endpoint");
            let kind = match protocol {
                Socks5 => "socks",
                ShadowTls => {
                    assert!(outbounds
                        .iter()
                        .any(|o| o["type"] == "shadowtls" && o["tag"] == outbound["detour"]));
                    "shadowsocks"
                }
                Naive => {
                    assert!(outbound["tls"]["enabled"] == true);
                    "http"
                }
                _ => protocol.as_str(),
            };
            assert!(outbound["type"] == kind, "sing-box {protocol}");
        }
        CoreType::Mihomo => {
            let cfg: serde_yaml::Value = serde_yaml::from_str(text).expect("mihomo YAML");
            let selector = cfg["proxy-groups"]
                .as_sequence()
                .unwrap()
                .iter()
                .find(|o| o["name"] == "PROXY")
                .unwrap();
            assert!(
                selector["proxies"][0] == node.name.as_str(),
                "{protocol} selected"
            );
            let proxy = &cfg["proxies"][0];
            assert!(proxy["name"] == node.name.as_str());
            let kind = match protocol {
                Shadowsocks => "ss",
                ShadowsocksR => "ssr",
                AmneziaWg => {
                    assert!(proxy["amnezia-wg-option"].is_mapping());
                    "wireguard"
                }
                ShadowTls => {
                    assert!(proxy["plugin"] == "shadow-tls");
                    "ss"
                }
                Naive => {
                    assert!(proxy["tls"] == true);
                    "http"
                }
                _ => protocol.as_str(),
            };
            assert!(proxy["type"] == kind, "mihomo {protocol}");
        }
        CoreType::Xray => {
            let cfg: Value = serde_json::from_str(text).expect("Xray JSON");
            let outbound = &cfg["outbounds"][0];
            assert!(outbound["tag"] == node.id, "{protocol} selected");
            let kind = match protocol {
                Hysteria2 => "hysteria",
                Socks5 => "socks",
                _ => protocol.as_str(),
            };
            assert!(outbound["protocol"] == kind, "Xray {protocol}");
        }
    }
}

#[tokio::test]
async fn selected_protocols_pass_installed_core_checks() {
    let mut nodes = sample_test_nodes();
    nodes.push(naive_node());
    nodes.extend(advanced_nodes());
    let protocols: BTreeSet<_> = nodes.iter().map(|n| n.protocol).collect();
    assert_eq!(protocols.len(), 23);
    assert_eq!(nodes.len(), protocols.len());
    let caps = CoreCapabilities::default_table();
    let routing = RoutingSettings {
        mode: RoutingMode::Global,
        ..Default::default()
    };
    let settings = AppSettings::default();
    let dns = DnsSettings::default();
    let work_dir = WorkDir::new();
    for (core, expected) in [
        (CoreType::SingBox, 16),
        (CoreType::Mihomo, 21),
        (CoreType::Xray, 8),
    ] {
        let binary = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources/cores")
            .join(core.binary_name());
        let installed = binary.is_file();
        if !installed {
            assert!(
                std::env::var_os("NOVAPROXY_REQUIRE_CORES").is_none(),
                "missing {core} binary"
            );
            eprintln!("{core} absent, checking generated configuration only");
        }
        let config_file = work_dir.0.join(if core == CoreType::Mihomo {
            "config.yaml"
        } else {
            "config.json"
        });
        let mut generated = 0;
        let mut checked = 0;
        for node in &nodes {
            let protocol = node.protocol;
            let rule = caps.find_rule(protocol, node.transport_kind()).unwrap();
            // Mihomo also has a generator-only HTTP CONNECT fallback for Naive.
            let fallback = core == CoreType::Mihomo && protocol == ProtocolType::Naive;
            let cfg = generate_core_config(
                core,
                std::slice::from_ref(node),
                &[],
                &settings,
                &dns,
                &routing,
                Some(&node.id),
            );
            if !rule.supported_cores.contains(&core) && !fallback {
                assert!(cfg.is_err(), "unexpected {core} support for {protocol}");
                continue;
            }
            let cfg = cfg.unwrap_or_else(|_| panic!("{core} failed to generate {protocol}"));
            assert_active(core, node, &cfg);
            generated += 1;
            if installed {
                fs::write(&config_file, cfg).expect("write synthetic configuration");
                assert!(
                    check_core_config(core, &binary, &config_file, &work_dir.0)
                        .await
                        .is_ok(),
                    "{core} rejected {protocol}"
                );
                checked += 1;
            }
        }
        assert_eq!(generated, expected, "{core} supported pairs");
        eprintln!("{core} generated {generated}, binary checked {checked}");
    }
}
