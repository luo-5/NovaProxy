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
        ipv4_only_egress: None,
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

#[test]
fn test_verbose_logging_disk_output_diff_normal_vs_verbose() {
    use novaproxy_lib::monitor::{
        current_max_log_file_bytes, current_max_rotated_archives, is_verbose_logging,
        set_verbose_logging, LogRingBuffer, NovaTracingLayer, PersistentLogWriter,
        NORMAL_MAX_LOG_FILE_BYTES, NORMAL_MAX_ROTATED_ARCHIVES, VERBOSE_MAX_LOG_FILE_BYTES,
        VERBOSE_MAX_ROTATED_ARCHIVES,
    };
    use tracing_subscriber::layer::SubscriberExt;

    let orig = is_verbose_logging();
    let dir = std::env::temp_dir().join(format!(
        "novaproxy_verbose_disk_test_{}",
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let writer = PersistentLogWriter::open(&dir).expect("open persistent log writer");
    let ring = LogRingBuffer::new(128);
    ring.attach_file_writer(writer);
    let subscriber = tracing_subscriber::registry().with(NovaTracingLayer::new(ring.clone()));

    tracing::subscriber::with_default(subscriber, || {
        set_verbose_logging(false);
        assert_eq!(current_max_log_file_bytes(), NORMAL_MAX_LOG_FILE_BYTES);
        assert_eq!(current_max_rotated_archives(), NORMAL_MAX_ROTATED_ARCHIVES);
        tracing::info!(target: "novaproxy::disktest", "normal_mode_info_marker");
        tracing::debug!(target: "novaproxy::disktest", "normal_mode_debug_suppressed");

        set_verbose_logging(true);
        assert_eq!(current_max_log_file_bytes(), VERBOSE_MAX_LOG_FILE_BYTES);
        assert_eq!(current_max_rotated_archives(), VERBOSE_MAX_ROTATED_ARCHIVES);
        tracing::debug!(target: "novaproxy::disktest", "verbose_mode_debug_captured");
        tracing::trace!(target: "novaproxy::disktest", "verbose_mode_trace_captured");

        set_verbose_logging(false);
        tracing::debug!(target: "novaproxy::disktest", "restored_normal_debug_suppressed");
    });

    ring.flush_file_writer();
    set_verbose_logging(orig);

    let log_text = std::fs::read_to_string(dir.join("novaproxy.log")).expect("read novaproxy.log");
    assert!(log_text.contains("normal_mode_info_marker"));
    assert!(!log_text.contains("normal_mode_debug_suppressed"));
    assert!(log_text.contains("verbose_mode_debug_captured"));
    assert!(log_text.contains("verbose_mode_trace_captured"));
    assert!(!log_text.contains("restored_normal_debug_suppressed"));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Live end-to-end verification against GitHub `luo-5/NovaProxy/releases/latest` (manual run via `--ignored`).
#[tokio::test]
#[ignore]
async fn test_live_github_app_update_download_verify_and_nsis_args() {
    use novaproxy_lib::core::{
        build_windows_nsis_dir_arg, check_app_update, download_app_update_installer,
        verify_installer_file_magic, AppUpdateProgress,
    };
    use std::sync::{atomic::AtomicBool, Arc};

    let proxy = std::env::var("NOVAPROXY_TEST_PROXY").ok();
    let check = check_app_update(proxy.as_deref())
        .await
        .expect("live check_app_update should succeed");
    println!(
        "[LIVE CHECK] latest={} asset={:?} size={:?} sha256={:?} can_auto_install={}",
        check.latest_version,
        check.asset_name,
        check.asset_size,
        check.expected_sha256,
        check.can_auto_install
    );
    assert!(check.asset_name.is_some());
    if check.has_update {
        assert!(check.can_auto_install);
        assert!(check
            .expected_sha256
            .as_ref()
            .is_some_and(|h| h.len() == 64));
    } else {
        // The current version skips checksum prefetch. The explicit download
        // below must still verify the signed manifest and the installer.
        assert!(!check.can_auto_install);
        assert!(check.expected_sha256.is_none());
    }

    let updates_dir = std::env::temp_dir().join(format!(
        "novaproxy_live_update_test_{}",
        uuid::Uuid::new_v4()
    ));
    let cancel = Arc::new(AtomicBool::new(false));
    let mut progress_count = 0usize;
    let mut saw_verifying = false;

    let downloaded = download_app_update_installer(
        &updates_dir,
        proxy.as_deref(),
        cancel.clone(),
        |p: AppUpdateProgress| {
            progress_count += 1;
            if p.stage == "verifying" {
                saw_verifying = true;
            }
        },
    )
    .await
    .expect("live installer download + SHA-256 verification should succeed");
    println!(
        "[LIVE DOWNLOAD] path={} sha256={} progress_events={}",
        downloaded.installer_path.display(),
        downloaded.sha256,
        progress_count
    );
    assert!(downloaded.installer_path.is_file());
    assert_eq!(downloaded.sha256.len(), 64);
    if let Some(hash) = check.expected_sha256 {
        assert!(downloaded.sha256.eq_ignore_ascii_case(&hash));
    }
    assert!(saw_verifying);
    assert!(progress_count >= 2);
    verify_installer_file_magic(
        &downloaded.installer_path,
        downloaded
            .installer_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .expect("live installer magic bytes valid");

    // Second invocation must reuse verified cached file without re-downloading
    let mut cached_stages = Vec::new();
    let reused = download_app_update_installer(&updates_dir, proxy.as_deref(), cancel, |p| {
        cached_stages.push(p.stage);
    })
    .await
    .expect("cached reuse should succeed");
    assert_eq!(reused.installer_path, downloaded.installer_path);
    assert!(!cached_stages.iter().any(|s| s == "downloading"));

    // Verify raw_arg unquoted NSIS /D= argument with spaces & Chinese path on Windows
    let sample_dir = std::path::Path::new(r"D:\应用 软件\NovaProxy 客户端");
    let raw_arg = build_windows_nsis_dir_arg(sample_dir).expect("nsis /D= arg");
    assert_eq!(raw_arg, r"/D=D:\应用 软件\NovaProxy 客户端");
    assert!(!raw_arg.contains('"'));
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("cmd.exe")
            .args(["/C", "echo"])
            .raw_arg(&raw_arg)
            .output()
            .expect("echo raw_arg");
        let stdout = String::from_utf8_lossy(&out.stdout);
        println!("[LIVE WIN32 RAW_ARG] {stdout}");
        assert!(stdout.contains("/D=D:\\"));
        assert!(!stdout.contains("\"/D="));
    }

    let _ = std::fs::remove_dir_all(&updates_dir);
}

#[tokio::test]
async fn test_root_tun_bridge_config_schema_and_singbox_check() {
    let build_cfg = |ipv6: bool, log_path: &str| {
        let mut addresses = vec!["172.19.0.1/30"];
        if ipv6 {
            addresses.push("fdfe:dcba:9876::1/126");
        }
        serde_json::json!({
            "log": {
                "level": "info",
                "output": log_path,
                "timestamp": true
            },
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "root-tun-in",
                    "interface_name": "novatun0",
                    "address": addresses,
                    "mtu": 8500,
                    "auto_route": false,
                    "strict_route": false,
                    "stack": "gvisor"
                }
            ],
            "outbounds": [
                {
                    "type": "socks",
                    "tag": "local-core-socks",
                    "server": "127.0.0.1",
                    "server_port": 7890,
                    "version": "5"
                }
            ],
            "route": {
                "final": "local-core-socks"
            }
        })
    };

    let temp_dir = std::env::temp_dir().join(format!(
        "novaproxy_root_bridge_test_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let log_path = temp_dir
        .join("tun-bridge.log")
        .to_string_lossy()
        .to_string();

    let cfg_v4 = build_cfg(false, &log_path);
    assert_eq!(cfg_v4["inbounds"][0]["type"], "tun");
    assert_eq!(cfg_v4["inbounds"][0]["interface_name"], "novatun0");
    assert_eq!(
        cfg_v4["inbounds"][0]["address"],
        serde_json::json!(["172.19.0.1/30"])
    );
    assert_eq!(cfg_v4["inbounds"][0]["mtu"], 8500);
    assert_eq!(cfg_v4["inbounds"][0]["auto_route"], false);
    assert_eq!(cfg_v4["inbounds"][0]["strict_route"], false);
    assert_eq!(cfg_v4["inbounds"][0]["stack"], "gvisor");
    assert_eq!(cfg_v4["outbounds"][0]["type"], "socks");
    assert_eq!(cfg_v4["outbounds"][0]["server"], "127.0.0.1");
    assert_eq!(cfg_v4["outbounds"][0]["server_port"], 7890);
    assert_eq!(cfg_v4["outbounds"][0]["version"], "5");
    assert_eq!(cfg_v4["route"]["final"], "local-core-socks");

    let cfg_v6 = build_cfg(true, &log_path);
    assert_eq!(
        cfg_v6["inbounds"][0]["address"],
        serde_json::json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
    );

    let sb_bin = locate_core(CoreType::SingBox);
    if sb_bin.exists() {
        for (name, cfg) in [
            ("root-bridge-v4.json", cfg_v4),
            ("root-bridge-v6.json", cfg_v6),
        ] {
            let cfg_path = temp_dir.join(name);
            std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
            check_core_config(CoreType::SingBox, &sb_bin, &cfg_path, &temp_dir)
                .await
                .expect("root-tun-bridge.json must pass sing-box check");
        }
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_proxy_restores_independent_backends_and_retries() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    // Keep environment changes and desktop command doubles local to the child.
    if std::env::var_os("NVP_TEST_DESKTOP_CHILD").is_none() {
        let root = std::env::temp_dir().join(format!("nvp-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        for (name, script) in [
            (
                "gsettings",
                r#"#!/bin/sh
file="$HOME/$2.$3"
case "$1" in
get) if test -e "$file"; then /bin/cat "$file"; else echo "''"; fi ;;
set) printf '%s' "$4" > "$file" ;;
esac
"#,
            ),
            (
                "kreadconfig6",
                r#"#!/bin/sh
if test -e "$HOME/$6"; then /bin/cat "$HOME/$6"; else echo "$8"; fi
"#,
            ),
            (
                "kwriteconfig6",
                r#"#!/bin/sh
test "$1" = "--version" && exit 0
if test "$7" = "--delete"; then /bin/rm -f "$HOME/$6"; else printf '%s' "$7" > "$HOME/$6"; fi
"#,
            ),
        ] {
            let path = root.join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "test_linux_proxy_restores_independent_backends_and_retries",
            ])
            .env("PATH", &root)
            .env("HOME", &root)
            .env("XDG_CONFIG_HOME", &root)
            .env("DBUS_SESSION_BUS_ADDRESS", "test")
            .env("NVP_TEST_DESKTOP_CHILD", "yes")
            .status()
            .unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(status.success());
        return;
    }

    let root = PathBuf::from(std::env::var_os("HOME").unwrap());
    let path = root.join("environment.d/99-novaproxy.conf");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = b"# local preferences\nHTTP_PROXY=http://old:8989\nEXTRA=keep\n";
    fs::write(&path, original).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let settings = [
        ("org.gnome.system.proxy.mode", "'auto'"),
        ("org.gnome.system.proxy.https.host", "'private'"),
        (
            "org.gnome.system.proxy.ignore-hosts",
            "['internal', 'localhost']",
        ),
        ("ProxyType", "2"),
        ("httpProxy", "http://other:8070"),
    ];
    for (key, value) in settings {
        fs::write(root.join(key), value).unwrap();
    }
    let manager = SystemProxyManager::new();
    manager.set_proxy("127.0.0.1:17890", None).unwrap();
    manager.set_proxy("127.0.0.1:17891", None).unwrap();
    assert_eq!(fs::read_to_string(root.join("ProxyType")).unwrap(), "1");
    assert_eq!(
        fs::read_to_string(root.join("org.gnome.system.proxy.mode")).unwrap(),
        "manual"
    );
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(manager.restore_original().is_err());
    assert!(manager.is_active());
    fs::remove_dir(&path).unwrap();
    manager.restore_original().unwrap();
    assert!(!manager.is_active());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    for (key, value) in settings {
        assert_eq!(fs::read_to_string(root.join(key)).unwrap(), value);
    }
    assert!(!root.join("socksProxy").exists());
    fs::remove_file(&path).unwrap();
    manager.set_proxy("127.0.0.1:17892", None).unwrap();
    drop(manager);
    assert!(!path.exists());
}
