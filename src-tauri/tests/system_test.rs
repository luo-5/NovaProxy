use novaproxy_lib::core::process::check_core_config;
use novaproxy_lib::generator::generate_core_config;
use novaproxy_lib::model::node::{
    CoreType, ProtocolConfig, ProtocolType, ProxyNode, ShadowsocksConfig,
};
use novaproxy_lib::model::routing::{DnsSettings, RoutingSettings};
use novaproxy_lib::model::settings::AppSettings;
use novaproxy_lib::system::autostart::{is_autostart_enabled, set_autostart};
use novaproxy_lib::system::deeplink::parse_deep_link;
use novaproxy_lib::system::elevation::is_elevated;
use novaproxy_lib::system::sysproxy::SystemProxyManager;
use novaproxy_lib::system::tun::TunSettings;
use std::path::PathBuf;

fn locate_core(core: CoreType) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores")
        .join(core.binary_name())
}

#[test]
fn test_deep_link_parsing() {
    let raw =
        "novaproxy://install-config?url=https%3A%2F%2Fsub.example.com%2Fapi%2Fv1&name=PremiumVIP";
    let action = parse_deep_link(raw).expect("parse deep link");
    assert_eq!(action.subscription_url, "https://sub.example.com/api/v1");
    assert_eq!(action.name, Some("PremiumVIP".to_string()));

    let clash_raw = "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fclash";
    let clash_action = parse_deep_link(clash_raw).expect("parse clash deep link");
    assert_eq!(
        clash_action.subscription_url,
        "https://sub.example.com/clash"
    );
    assert_eq!(clash_action.name, None);
}

#[test]
fn test_sysproxy_activation_and_cleanup() {
    let initial = SystemProxyManager::query_current().expect("read initial proxy");
    let manager = SystemProxyManager::new();

    match manager.set_proxy("127.0.0.1:28999", Some("<local>;localhost;127.*")) {
        Ok(activated) => {
            assert!(activated.enabled);
            assert_eq!(activated.server, Some("127.0.0.1:28999".to_string()));

            let cleared = manager.clear_proxy().expect("clear proxy");
            assert!(!cleared.enabled);

            manager.restore_original().expect("restore original proxy");
            let restored = SystemProxyManager::query_current().expect("read restored proxy");
            assert_eq!(restored.enabled, initial.enabled);
        }
        Err(e) if cfg!(target_os = "macos") => {
            eprintln!("Skipping live macOS networksetup assertion in unprivileged CI: {e}");
            let _ = manager.restore_original();
        }
        Err(e) => panic!("activate proxy: {e}"),
    }
}

#[test]
fn test_autostart_and_elevation_checks() {
    let _ = is_elevated(); // Should not panic

    let initial = is_autostart_enabled().unwrap();
    set_autostart(true).unwrap();
    assert!(is_autostart_enabled().unwrap());

    set_autostart(false).unwrap();
    assert!(!is_autostart_enabled().unwrap());

    set_autostart(initial).unwrap();
}

#[test]
fn test_tun_settings_model() {
    let tun = TunSettings::default();
    let expected_ifname = if cfg!(target_os = "macos") {
        "utun9"
    } else if cfg!(target_os = "linux") {
        "novaproxy0"
    } else if cfg!(target_os = "android") {
        "tun0"
    } else {
        "NovaProxy-TUN"
    };
    assert_eq!(tun.interface_name, expected_ifname);
    assert_eq!(tun.address, "172.19.0.1/30");
    assert!(tun.auto_route);
    assert!(tun.strict_route);
    assert_eq!(tun.stack, "system");
}

#[tokio::test]
async fn test_tun_mode_config_generation_and_binary_check() {
    let sb_bin = locate_core(CoreType::SingBox);
    let mihomo_bin = locate_core(CoreType::Mihomo);

    let temp_dir = std::env::temp_dir().join("novaproxy_test_tun_check");
    std::fs::create_dir_all(&temp_dir).unwrap();
    let ruleset_dir = temp_dir.join("ruleset");
    let _ = std::fs::create_dir_all(&ruleset_dir);
    let _ = std::fs::write(
        ruleset_dir.join("ads-domain.yaml"),
        "payload:\n  - '+.example.com'\n",
    );
    let _ = std::fs::write(
        ruleset_dir.join("cn-domain.yaml"),
        "payload:\n  - '+.example.com'\n",
    );
    let _ = std::fs::write(
        ruleset_dir.join("cn-ip.yaml"),
        "payload:\n  - '1.1.1.0/24'\n",
    );

    let dummy_node = ProxyNode {
        id: "ss-tun".to_string(),
        name: "SS TUN".to_string(),
        server: "example.invalid".to_string(),
        port: 8388,
        protocol: ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "2022-blake3-aes-128-gcm".to_string(),
            password: "YWJjZGVmZ2hpamtsbW5vcA==".to_string(),
            plugin: None,
            plugin_opts: None,
            uot: Some(true),
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
    };

    let settings = AppSettings {
        mixed_port: 27891,
        tun_mode: true, // Enable TUN mode
        ..Default::default()
    };

    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();
    let expected_ifname = TunSettings::default().interface_name;

    // 1. Check sing-box with TUN mode enabled
    if sb_bin.exists() {
        let sb_cfg = generate_core_config(
            CoreType::SingBox,
            std::slice::from_ref(&dummy_node),
            &[],
            &settings,
            &dns,
            &routing,
            Some("ss-tun"),
        )
        .expect("generate singbox with tun");

        assert!(sb_cfg.contains("\"type\": \"tun\""));
        assert!(sb_cfg.contains(&format!("\"interface_name\": \"{expected_ifname}\"")));

        let sb_path = temp_dir.join("sb_tun.json");
        std::fs::write(&sb_path, sb_cfg.as_bytes()).unwrap();

        check_core_config(CoreType::SingBox, &sb_bin, &sb_path, &temp_dir)
            .await
            .expect("sing-box TUN config must pass validation");
    }

    // 2. Check mihomo with TUN mode enabled
    if mihomo_bin.exists() {
        let mihomo_cfg = generate_core_config(
            CoreType::Mihomo,
            std::slice::from_ref(&dummy_node),
            &[],
            &settings,
            &dns,
            &routing,
            Some("ss-tun"),
        )
        .expect("generate mihomo with tun");

        assert!(mihomo_cfg.contains("tun:"));
        assert!(mihomo_cfg.contains(&format!("device: {expected_ifname}")));

        let mihomo_path = temp_dir.join("mihomo_tun.yaml");
        std::fs::write(&mihomo_path, mihomo_cfg.as_bytes()).unwrap();

        check_core_config(CoreType::Mihomo, &mihomo_bin, &mihomo_path, &temp_dir)
            .await
            .expect("mihomo TUN config must pass validation");
    }
}
