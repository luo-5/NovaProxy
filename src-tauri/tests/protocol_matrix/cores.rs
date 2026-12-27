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
        let binary = super::core_binary::locate_core(core);
        let installed = binary.is_file();
        if !installed {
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

#[tokio::test]
async fn ipv6_credentials_and_protocol_variants_survive_storage_share_and_core_preflight() {
    use novaproxy_lib::{
        parser::{node_to_share_link, parse_share_link},
        storage::Database,
    };
    let db = Database::open_in_memory().unwrap();
    let account = " 用户 @ : % # ? ";
    let secret = " @:%25 # ? 中文 ";
    let u = urlencoding::encode(account);
    let p = urlencoding::encode(secret);
    let id = "11111111-2222-4333-8444-555555555555";
    let endpoint = "[2001:db8::5]:443";
    let reality = "security=reality&sni=example.org&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=01234567&spx=%2Fstart";
    let mut links = vec![
        format!("http://{u}:{p}@{endpoint}"),
        format!("socks5://{u}:{p}@{endpoint}"),
        format!("ssh://{u}:{p}@{endpoint}"),
        format!("naive+https://{u}:{p}@{endpoint}?sni=example.org"),
        format!("mieru://{u}:{p}@{endpoint}?transport=TCP"),
        format!("anytls://{p}@{endpoint}?sni=example.org"),
        format!("tuic://{id}:{p}@{endpoint}?sni=example.org&alpn=h3"),
        format!("trojan://{p}@{endpoint}?sni=example.org&mux=1&muxProtocol=h2mux&muxPadding=1&brutalUp=20&brutalDown=100"),
        format!("vmess://{id}@{endpoint}?alterId=0&type=ws&path=%2Fa%3Fb"),
        format!("vmess://{id}@{endpoint}?alterId=64&type=tcp"),
        format!("ss://2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA%3D%3D@{endpoint}?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.org"),
    ];
    for version in [2, 3] {
        links.push(format!("shadowtls://{p}@{endpoint}?version={version}&sni=example.org&inner_protocol=shadowsocks&inner_method=2022-blake3-aes-128-gcm&inner_password=YWJjZGVmZ2hpamtsbW5vcA%3D%3D"));
    }
    for net in ["grpc", "httpupgrade", "xhttp"] {
        links.push(format!("vless://{id}@{endpoint}?type={net}&{reality}&path=%2Fhello&serviceName=rpc&host=example.org"));
    }
    links.push(format!(
        "vless://{id}@{endpoint}?type=httpupgrade&security=tls&sni=example.org&path=%2Fhello"
    ));
    let work = WorkDir::new();
    let caps = CoreCapabilities::default_table();
    let routing = RoutingSettings {
        mode: RoutingMode::Global,
        ..Default::default()
    };
    let mut failures = vec![];
    let mut checks = 0;
    for (index, uri) in links.iter().enumerate() {
        let original = parse_share_link(&format!("{uri}#%E4%B8%AD%E6%96%87%23%20{index}"))
            .unwrap_or_else(|_| panic!("parse fixture {index}"));
        assert_eq!(original.server, "2001:db8::5");
        let settings = serde_json::to_value(&original.settings).unwrap();
        if index < 5 {
            assert!(
                settings[if index == 2 { "user" } else { "username" }] == account,
                "account #{index}"
            );
        }
        if index < 8 || (11..=12).contains(&index) {
            assert!(settings["password"] == secret, "password #{index}");
        }
        if (8..=9).contains(&index) {
            assert_eq!(settings["alter_id"], if index == 8 { 0 } else { 64 });
        }
        db.upsert_node(&original).unwrap();
        let saved = db.get_node(&original.id).unwrap().unwrap();
        assert!(saved == original, "database #{index}");
        let link = node_to_share_link(&saved).unwrap();
        let node = parse_share_link(&link).unwrap();
        if node.settings != saved.settings
            || node.tls != saved.tls
            || node.transport != saved.transport
            || node.multiplex != saved.multiplex
            || node.name != saved.name
            || node.server != saved.server
            || node.port != saved.port
        {
            failures.push(format!(
                "roundtrip #{index} settings={} tls={} transport={} mux={}",
                node.settings == saved.settings,
                node.tls == saved.tls,
                node.transport == saved.transport,
                node.multiplex == saved.multiplex
            ));
        }
        for &core in &caps
            .find_rule(node.protocol, node.transport_kind())
            .unwrap()
            .supported_cores
        {
            let cfg = generate_core_config(
                core,
                std::slice::from_ref(&node),
                &[],
                &AppSettings::default(),
                &DnsSettings::default(),
                &routing,
                Some(&node.id),
            );
            let selection = caps.select_core_for_node(&node, Some(core), &[core]);
            // Xray lacks SIP003 and does not accept HTTPUpgrade with REALITY.
            if core == CoreType::Xray && (settings["plugin"].is_string() || index == 14) {
                assert!(cfg.is_err() && selection.is_err());
                let fallback = caps.select_core_for_node(&node, Some(core), &[]).unwrap();
                assert!(!fallback.supported_cores.contains(&core));
                continue;
            }
            assert_eq!(selection.unwrap().core, core);
            let cfg = cfg.unwrap_or_else(|_| panic!("generation {index}/{core}"));
            assert_active(core, &node, &cfg);
            let bin = super::core_binary::locate_core(core);
            if !bin.is_file() {
                continue;
            }
            let path = work.0.join(if core == CoreType::Mihomo {
                "matrix.yaml"
            } else {
                "matrix.json"
            });
            fs::write(&path, cfg).unwrap();
            if check_core_config(core, &bin, &path, &work.0).await.is_err() {
                failures.push(format!("rejected {index}/{core}"));
            }
            checks += 1;
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
    eprintln!("{} protocol variants, {checks} binary checks", links.len());
}

#[test]
fn token_only_tuic_and_unknown_schemes_do_not_turn_into_other_protocols() {
    assert!(novaproxy_lib::parser::parse_share_link("tuic://token-only@example.org:443").is_err());
    for scheme in ["juicity", "anyportal", "tuic"] {
        let uri = format!("{scheme}://opaque-token@example.org:443?version=4");
        assert!(
            novaproxy_lib::parser::parse_share_link(&uri).is_err(),
            "{scheme}"
        );
    }
}
