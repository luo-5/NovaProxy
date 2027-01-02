use super::ring::normalize_dedup_key;
use super::*;
use std::fs;
use std::sync::{Mutex, MutexGuard};

static VERBOSE_TEST_LOCK: Mutex<()> = Mutex::new(());

struct VerboseTestGuard {
    original: bool,
    _lock: MutexGuard<'static, ()>,
}

impl VerboseTestGuard {
    fn lock(enabled: bool) -> Self {
        let lock = VERBOSE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let original = is_verbose_logging();
        set_verbose_logging(enabled);
        Self {
            original,
            _lock: lock,
        }
    }
}

impl Drop for VerboseTestGuard {
    fn drop(&mut self) {
        set_verbose_logging(self.original);
    }
}

#[test]
fn test_ring_buffer_capacity_and_filtering() {
    let buf = LogRingBuffer::new(16);
    for i in 1..=25 {
        buf.push(
            Some(CoreType::SingBox),
            LogStream::Stdout,
            format!("INFO[000{}] line {}", i, i),
        );
    }

    assert_eq!(buf.len(), 16);
    let all = buf.list(None, None);
    assert_eq!(all.first().unwrap().seq, 10);
    assert_eq!(all.last().unwrap().seq, 25);

    let since_20 = buf.list(Some(20), None);
    assert_eq!(since_20.len(), 5);
    assert_eq!(since_20[0].seq, 21);

    let last_3 = buf.list(None, Some(3));
    assert_eq!(last_3.len(), 3);
    assert_eq!(last_3[0].seq, 23);
}

#[test]
fn test_log_level_inference() {
    assert_eq!(
        infer_log_level("FATAL[0000] decode config failed", LogStream::Stderr),
        LogLevel::Error
    );
    assert_eq!(
        infer_log_level("WARN[0001] deprecated option", LogStream::Stdout),
        LogLevel::Warn
    );
    assert_eq!(
        infer_log_level("INFO[0000] sing-box started", LogStream::Stdout),
        LogLevel::Info
    );
    assert_eq!(
        infer_log_level(
            "time=\"2026-11-07\" level=debug msg=\"dns\"",
            LogStream::Stdout
        ),
        LogLevel::Debug
    );
    assert_eq!(
        infer_log_level(
            "+0800 2026-11-28 19:19:46 DEBUG [459636933 13ms] dns: exchanged example.com NOERROR 600",
            LogStream::Stdout
        ),
        LogLevel::Debug
    );
}

#[test]
fn test_sanitize_log_message_redacts_secrets() {
    let raw = "Connecting vless://11111111-2222-3333-4444-555555555555@vpn.example.invalid:443?password=mySecretPw&token=abc123 Authorization: Bearer super_secret_token {\"uuid\":\"secret-uuid\"}";
    let clean = sanitize_log_message(raw);
    assert!(!clean.contains("11111111-2222-3333-4444-555555555555"));
    assert!(!clean.contains("mySecretPw"));
    assert!(!clean.contains("abc123"));
    assert!(!clean.contains("super_secret_token"));
    assert!(!clean.contains("secret-uuid"));
    assert!(clean.contains("vpn.example.invalid:443"));
    let cdn_url =
        "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/cn.srs";
    assert_eq!(sanitize_log_message(cdn_url), cdn_url);
}

#[test]
fn test_persistent_log_writer_and_tail_read() {
    let dir = &crate::test_support::WorkDir::new().0;
    let writer = PersistentLogWriter::open(dir).expect("open log writer");

    let ring = LogRingBuffer::new(32);
    ring.attach_file_writer(writer);
    ring.push_detailed(
        Some(CoreType::SingBox),
        LogStream::System,
        LogLevel::Info,
        Some("core::manager".to_string()),
        Some(142),
        "Started proxy with password=secret_pw",
    );
    ring.flush_file_writer();

    let files = list_log_files(dir);
    assert!(files.iter().any(|f| f.name == "novaproxy.log"));
    assert!(files.iter().any(|f| f.name == "events.jsonl"));

    let tail = read_log_file_tail(dir, "novaproxy.log", 10).expect("read log tail");
    assert!(tail.contains("[core::manager] (142ms)"));
    assert!(!tail.contains("secret_pw"));
    drop(ring);
}

#[test]
fn test_sanitize_all_cores_credentials_and_yaml() {
    let singbox = r#"{"pre_shared_key":"wg-psk-123","auth_key":"tuic-auth","auth_str":"hy1-auth","private_key_passphrase":"ssh\"pass","short_id":"a1b2c3d4"}"#;
    let clean_sb = sanitize_log_message(singbox);
    assert!(!clean_sb.contains("wg-psk-123"));
    assert!(!clean_sb.contains("tuic-auth"));
    assert!(!clean_sb.contains("hy1-auth"));
    assert!(!clean_sb.contains("ssh\\\"pass"));
    assert!(!clean_sb.contains("a1b2c3d4"));

    let xray = r#"{"secretKey":"xray-sec","preSharedKey":"xray-psk","id":"11111111-2222-3333-4444-555555555555","auth":"xray-auth","shortId":"deadbeef"}"#;
    let clean_xr = sanitize_log_message(xray);
    assert!(!clean_xr.contains("xray-sec"));
    assert!(!clean_xr.contains("xray-psk"));
    assert!(!clean_xr.contains("11111111-2222-3333-4444-555555555555"));
    assert!(!clean_xr.contains("xray-auth"));
    assert!(!clean_xr.contains("deadbeef"));

    let mihomo_yaml = "secret: api-secret-99\nproxies:\n  - name: WG\n    private-key: abc/def+123=\n    preshared-key: psk999\n    password: mihomo_pw\n    uuid: 99999999-aaaa-bbbb-cccc-dddddddddddd\n    obfs-password: obfs_pw\n";
    let clean_yaml = sanitize_log_message(mihomo_yaml);
    assert!(!clean_yaml.contains("api-secret-99"));
    assert!(!clean_yaml.contains("abc/def+123="));
    assert!(!clean_yaml.contains("psk999"));
    assert!(!clean_yaml.contains("mihomo_pw"));
    assert!(!clean_yaml.contains("99999999-aaaa-bbbb-cccc-dddddddddddd"));
    assert!(!clean_yaml.contains("obfs_pw"));
    assert!(clean_yaml.contains("name: WG"));

    let multi_bearer = "Authorization: Bearer tok_one and proxy Authorization: Bearer tok_two";
    let clean_bearer = sanitize_log_message(multi_bearer);
    assert!(!clean_bearer.contains("tok_one"));
    assert!(!clean_bearer.contains("tok_two"));

    let wg_uri = "wireguard://ab/cd+ef==@8.163.94.138:41820?preshared_key=wgpsk#GZ";
    let clean_wg = sanitize_log_message(wg_uri);
    assert!(!clean_wg.contains("ab/cd+ef=="));
    assert!(!clean_wg.contains("wgpsk"));
    assert!(clean_wg.contains("8.163.94.138:41820"));

    let vmess_uri = "import vmess://eyJ2IjoiMiIsInBzIjoic2VjcmV0In0= done";
    let clean_vmess = sanitize_log_message(vmess_uri);
    assert!(!clean_vmess.contains("eyJ2IjoiMiIsInBzIjoic2VjcmV0In0="));
}

#[test]
fn test_duplicate_log_storm_folding() {
    let buf = LogRingBuffer::new(100);
    for i in 0..50 {
        buf.push(
            Some(CoreType::SingBox),
            LogStream::Stdout,
            format!(
                "+0800 2026-12-06 00:12:{:02} WARN [{i} 1ms] IPv4 forwarding is enabled on WLAN",
                i % 60
            ),
        );
    }
    buf.push(
        Some(CoreType::SingBox),
        LogStream::Stdout,
        "+0800 2026-12-06 00:13:00 INFO sing-box recovered",
    );
    let entries = buf.list(None, None);
    // First 3 emitted + 1 summary + 1 final line = 5 entries instead of 51
    assert_eq!(entries.len(), 5);
    assert!(entries
        .iter()
        .any(|e| e.message.contains("suppressed 47 duplicate")));
}

#[test]
fn test_verbose_logging_toggle() {
    let _guard = VerboseTestGuard::lock(false);

    assert!(!is_verbose_logging());
    assert_eq!(current_max_log_file_bytes(), NORMAL_MAX_LOG_FILE_BYTES);
    assert_eq!(current_max_rotated_archives(), NORMAL_MAX_ROTATED_ARCHIVES);
    assert_eq!(current_log_rate_limit_per_sec(), LOG_RATE_LIMIT_PER_SEC);

    set_verbose_logging(true);
    assert!(is_verbose_logging());
    assert_eq!(current_max_log_file_bytes(), VERBOSE_MAX_LOG_FILE_BYTES);
    assert_eq!(current_max_rotated_archives(), VERBOSE_MAX_ROTATED_ARCHIVES);
    assert_eq!(
        current_log_rate_limit_per_sec(),
        VERBOSE_LOG_RATE_LIMIT_PER_SEC
    );

    set_verbose_logging(false);
    assert!(!is_verbose_logging());
    assert_eq!(current_max_log_file_bytes(), NORMAL_MAX_LOG_FILE_BYTES);
    assert_eq!(current_max_rotated_archives(), NORMAL_MAX_ROTATED_ARCHIVES);
    assert_eq!(current_log_rate_limit_per_sec(), LOG_RATE_LIMIT_PER_SEC);
}

#[test]
fn test_tracing_layer_respects_runtime_verbose_flag() {
    use tracing_subscriber::layer::SubscriberExt;

    let _guard = VerboseTestGuard::lock(false);
    let ring = LogRingBuffer::new(64);
    let subscriber = tracing_subscriber::registry().with(NovaTracingLayer::new(ring.clone()));

    tracing::subscriber::with_default(subscriber, || {
        set_verbose_logging(false);
        tracing::debug!(target: "novaproxy::test", "hidden_in_normal_mode");
        tracing::info!(target: "novaproxy::test", "visible_in_normal_mode");

        set_verbose_logging(true);
        tracing::debug!(target: "novaproxy::test", "visible_in_verbose_mode");
        tracing::trace!(target: "novaproxy::test", "trace_in_verbose_mode");
    });

    let entries = ring.list(None, None);
    assert!(entries
        .iter()
        .any(|e| e.message.contains("visible_in_normal_mode")));
    assert!(!entries
        .iter()
        .any(|e| e.message.contains("hidden_in_normal_mode")));
    let dbg_entry = entries
        .iter()
        .find(|e| e.message.contains("visible_in_verbose_mode"))
        .expect("debug event should be captured in verbose mode");
    assert!(dbg_entry.message.contains('@'));
    assert!(entries
        .iter()
        .any(|e| e.message.contains("trace_in_verbose_mode")));
}

#[test]
fn test_normalize_dedup_key_multibyte_utf8_no_panic() {
    // NP-P0-02: multibyte UTF-8 characters straddling byte indices 19 and 8 must never panic.
    let samples = [
        "+0800 2026-12-06 中文测试日志消息🚀",
        "-0500 2026-12-06 12:34:5🎉hello",
        "2026-12-06 12:中文测试消息",
        "2026-12-06T12:34:56 12:🎉hello",
        "+0800 2026-12-06 00:12:34 [12345 10ms] normal line",
        "2026-12-06 00:12:34 normal line",
    ];
    for sample in samples {
        let key = normalize_dedup_key(sample);
        assert!(
            !key.is_empty(),
            "dedup key should be non-empty for {sample}"
        );
    }
    assert_eq!(
        normalize_dedup_key("+0800 2026-12-06 00:12:34 [12345 10ms] hello"),
        normalize_dedup_key("2026-12-06 01:02:03 [99999 20ms] hello")
    );
}

#[test]
fn test_sanitize_fast_path_keeps_benign_lines_and_redacts_triggers() {
    let benign = "2026-12-06 00:12:34 INFO [sing-box] outbound/vless: connected example.com:443";
    assert_eq!(sanitize_log_message(benign), benign);
    assert!(sanitize_log_message("GET https://user:pass@example.com/path").contains("***"));
    assert!(sanitize_log_message("password=hunter2").contains("password=***"));
    assert!(sanitize_log_message("Authorization: Bearer abcdef123456").contains("***REDACTED***"));
    assert!(sanitize_log_message("  password: hunter2").contains("***REDACTED***"));
    assert!(sanitize_log_message("  key: some-secret").contains("***REDACTED***"));
    assert!(
        sanitize_log_message(r#"  "id": "11111111-2222-3333-4444-555555555555""#)
            .contains("***REDACTED***")
    );
}

#[test]
fn test_log_list_combined_since_and_limit_keeps_ascending_order() {
    let buf = LogRingBuffer::new(16);
    for i in 1..=12 {
        buf.push(None, LogStream::System, format!("line {i}"));
    }
    // Forward cursor pagination: since=5, limit=3 returns the earliest 3 unread entries (6, 7, 8)
    let since_5_limit_3 = buf.list(Some(5), Some(3));
    let seqs: Vec<u64> = since_5_limit_3.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![6, 7, 8]);
    // Tail query without since_seq returns the most recent 3 entries (10, 11, 12)
    let tail_3: Vec<u64> = buf.list(None, Some(3)).iter().map(|e| e.seq).collect();
    assert_eq!(tail_3, vec![10, 11, 12]);
    assert!(buf.list(None, Some(0)).is_empty());
    assert_eq!(buf.list(Some(100), Some(10)).len(), 0);
}

#[test]
fn test_sanitize_multibyte_prefix_before_scheme_never_panics() {
    let cases = [
        "导入「vmess://eyJ2IjoiMiIsInBzIjoic2VjcmV0In0=」失败",
        "连接：https://alice:topsecret@vpn.example.invalid:443/sub",
        "跳转→vless://11111111-2222-3333-4444-555555555555@example.com:443",
        "节点ss://YWVzLTI1Ni1nY206cGFzc3dvcmRAMC4wLjAuMTo0NDM=#HK",
        "配置“wireguard://ab/cd+ef==@1.2.3.4:51820?preshared_key=wgpsk”",
    ];
    for raw in cases {
        let clean = sanitize_log_message(raw);
        assert!(
            !clean.contains("eyJ2IjoiMiIsInBzIjoic2VjcmV0In0="),
            "{clean}"
        );
        assert!(!clean.contains("topsecret"), "{clean}");
        assert!(
            !clean.contains("11111111-2222-3333-4444-555555555555"),
            "{clean}"
        );
        assert!(
            !clean.contains("YWVzLTI1Ni1nY206cGFzc3dvcmRAMC4wLjAuMTo0NDM="),
            "{clean}"
        );
        assert!(!clean.contains("ab/cd+ef=="), "{clean}");
        assert!(!clean.contains("wgpsk"), "{clean}");
    }
}

#[test]
fn test_sanitize_comprehensive_secret_vectors_and_ast() {
    let vectors = [
        ("https://example.com/api?access_token=TOK_123&client_secret=SEC_456&api_key=KEY_789&key=K_000", &["TOK_123", "SEC_456", "KEY_789", "K_000"][..]),
        (r#"password = "my secret pw" token = tok_space"#, &["my secret pw", "tok_space"][..]),
        (r#"{"token":"J_TOK","privateKey":"J_PK","private-key":"J_PK2","password" : "J_PW","id" : "11111111-2222-3333-4444-555555555555","api_key":987654}"#, &["J_TOK", "J_PK", "J_PK2", "J_PW", "11111111-2222-3333-4444-555555555555", "987654"][..]),
        (r#"{"password":"TRUNCATED_SECRET_NO_END"#, &["TRUNCATED_SECRET_NO_END"][..]),
        ("2026-12-22 12:00:00 [INFO] password: log_yaml_pw", &["log_yaml_pw"][..]),
        ("{ name: node1, password: flow_pw, uuid: flow-uuid-1234 }", &["flow_pw", "flow-uuid-1234"][..]),
        ("private-key: |\n  LINE_ONE_SECRET\n  LINE_TWO_SECRET\nname: keep_me\n", &["LINE_ONE_SECRET", "LINE_TWO_SECRET"][..]),
        ("Authorization: Bearer\ttab_bearer_tok and Bearer   sp_bearer_tok", &["tab_bearer_tok", "sp_bearer_tok"][..]),
        ("Authorization: Basic dXNlcjpwYXNzMTIz", &["dXNlcjpwYXNzMTIz"][..]),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEASECRETBODY\n-----END RSA PRIVATE KEY-----", &["MIIEpAIBAAKCAQEASECRETBODY"][..]),
    ];
    for (raw, secrets) in vectors {
        let clean = sanitize_log_message(raw);
        for s in secrets {
            assert!(!clean.contains(s), "leaked `{s}` in `{clean}`");
        }
    }
    // Preserve benign fields & numeric JSON id
    let keep = sanitize_log_message("private-key: |\n  SECRET_LINE\nname: keep_me\n");
    assert!(keep.contains("name: keep_me"));
    let numeric_id = sanitize_log_message(r#"{"id": 42, "mode": "Basic mode"}"#);
    assert!(numeric_id.contains("42"));
    assert!(numeric_id.contains("Basic mode"));

    // Structured AST redaction catches nested keys and DoH URL tokens
    let mut val = serde_json::json!({
        "dns_settings": {
            "remote_dns": "https://dns.example.com/dns-query?token=doh_secret_99"
        },
        "nested": {
            "privateKey": "ast_pk_secret",
            "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "numeric_id": 7
        }
    });
    redact_json_value(&mut val);
    let dumped = serde_json::to_string(&val).unwrap();
    assert!(!dumped.contains("doh_secret_99"));
    assert!(!dumped.contains("ast_pk_secret"));
    assert!(!dumped.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));
    assert!(dumped.contains("\"numeric_id\":7"));
}

#[test]
fn test_read_log_file_tail_multi_chunk_preserves_exact_line_order() {
    let dir = std::env::temp_dir().join(format!(
        "novaproxy_multichunk_tail_{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&dir).unwrap();
    let file_path = dir.join("multi.log");
    // Write > 160 KiB across 3+ 64 KiB chunks so reverse chunk assembly is exercised
    let mut content = String::with_capacity(200_000);
    for i in 0..2200 {
        content.push_str(&format!(
            "line-{i:04} padding-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
        ));
    }
    fs::write(&file_path, &content).unwrap();

    let tail = read_log_file_tail(&dir, "multi.log", 1200).unwrap();
    let lines: Vec<&str> = tail.lines().collect();
    assert_eq!(lines.len(), 1200);
    assert!(lines.first().unwrap().starts_with("line-1000 "));
    assert!(lines.last().unwrap().starts_with("line-2199 "));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_sanitize_obfs_redacts_hy1_secret_and_preserves_hy2_object_type() {
    let text_json = sanitize_log_message(r#"{"obfs": "hy1_secret_99"}"#);
    assert!(
        !text_json.contains("hy1_secret_99"),
        "expected hy1 obfs secret to be redacted in JSON text: {text_json}"
    );
    let text_yaml = sanitize_log_message("obfs: hy1_secret_99\n");
    assert!(
        !text_yaml.contains("hy1_secret_99"),
        "expected hy1 obfs secret to be redacted in YAML text: {text_yaml}"
    );

    let mut val = serde_json::json!({
        "hy1": { "obfs": "hy1_secret_99" },
        "hy2": { "obfs": { "type": "salamander", "password": "hy2_secret_88" } },
        "ssr": { "obfs": "tls1.2_ticket_auth" }
    });
    redact_json_value(&mut val);
    assert_eq!(val["hy1"]["obfs"], serde_json::json!("***REDACTED***"));
    assert_eq!(val["hy2"]["obfs"]["type"], serde_json::json!("salamander"));
    assert_eq!(
        val["hy2"]["obfs"]["password"],
        serde_json::json!("***REDACTED***")
    );
    assert_eq!(val["ssr"]["obfs"], serde_json::json!("tls1.2_ticket_auth"));
}

#[test]
fn test_verbose_rate_limit_values() {
    let _guard = VerboseTestGuard::lock(false);
    assert_eq!(LOG_RATE_LIMIT_PER_SEC, 250);
    assert_eq!(VERBOSE_LOG_RATE_LIMIT_PER_SEC, 800);
    assert_eq!(current_log_rate_limit_per_sec(), 250);

    set_verbose_logging(true);
    assert_eq!(current_log_rate_limit_per_sec(), 800);
}

#[test]
fn test_verbose_error_and_warn_not_deduplicated() {
    let _guard = VerboseTestGuard::lock(true);
    let buf = LogRingBuffer::new(100);

    for _ in 0..6 {
        buf.push_with_level(
            Some(CoreType::SingBox),
            LogStream::Stderr,
            LogLevel::Error,
            "ERROR[0001] dial tcp 198.51.100.1:443 failed",
        );
    }
    for _ in 0..6 {
        buf.push_with_level(
            Some(CoreType::SingBox),
            LogStream::Stdout,
            LogLevel::Warn,
            "WARN[0002] dns timeout retrying",
        );
    }

    let entries = buf.list(None, None);
    assert_eq!(entries.len(), 12);
    assert!(!entries
        .iter()
        .any(|e| e.message.contains("suppressed") && e.message.contains("duplicate")));
}

#[test]
fn test_verbose_text_log_includes_seq_prefix() {
    let _guard = VerboseTestGuard::lock(true);
    let dir = std::env::temp_dir().join(format!(
        "novaproxy_test_verbose_seq_{}",
        uuid::Uuid::new_v4()
    ));
    let _ = fs::remove_dir_all(&dir);
    let writer = PersistentLogWriter::open(&dir).expect("open log writer");

    let ring = LogRingBuffer::new(32);
    ring.attach_file_writer(writer);
    let e1 = ring.push_detailed(
        Some(CoreType::SingBox),
        LogStream::System,
        LogLevel::Info,
        Some("diagnostics".to_string()),
        None,
        "verbose seq check",
    );
    ring.flush_file_writer();

    let tail_verbose = read_log_file_tail(&dir, "novaproxy.log", 10).expect("read verbose tail");
    assert!(
        tail_verbose.contains(&format!(
            "[INFO ] [diagnostics] #{} verbose seq check",
            e1.seq
        )),
        "unexpected verbose line: {tail_verbose}"
    );

    set_verbose_logging(false);
    let e2 = ring.push_detailed(
        Some(CoreType::SingBox),
        LogStream::System,
        LogLevel::Info,
        Some("diagnostics".to_string()),
        None,
        "normal seq check",
    );
    ring.flush_file_writer();

    let tail_normal = read_log_file_tail(&dir, "novaproxy.log", 10).expect("read normal tail");
    assert!(
        tail_normal.contains("[INFO ] [diagnostics] normal seq check"),
        "unexpected normal line: {tail_normal}"
    );
    assert!(
        !tail_normal.contains(&format!("#{} normal seq check", e2.seq)),
        "normal line must not contain #<seq>: {tail_normal}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_format_verbose_env_banner_contains_metadata_and_no_secrets() {
    let mut settings = AppSettings {
        verbose_diagnostics: true,
        mixed_port: 17890,
        clash_api_port: 19090,
        clash_api_secret: Some("SUPER_SECRET_API_KEY".to_string()),
        tun_mode: true,
        system_proxy: false,
        ipv6: false,
        routing_mode: RoutingMode::Global,
        ..Default::default()
    };

    let banner = format_verbose_env_banner(
        "0.0.24",
        &settings,
        Some(CoreType::Mihomo),
        Some("vless://11111111-2222-3333-4444-555555555555@vpn.example.invalid:443?password=pw_secret"),
    );

    assert!(banner.contains("v0.0.24"));
    assert!(banner.contains(std::env::consts::OS));
    assert!(banner.contains(std::env::consts::ARCH));
    assert!(banner.contains("core=mihomo"));
    assert!(banner.contains("mode=global"));
    assert!(banner.contains("tun=true"));
    assert!(banner.contains("sysproxy=false"));
    assert!(banner.contains("ipv6=false"));
    assert!(banner.contains("17890"));
    assert!(banner.contains("19090"));
    assert!(banner.contains("effective:debug"));
    assert!(banner.contains("10 MiB x 6"));
    assert!(!banner.contains("SUPER_SECRET_API_KEY"));
    assert!(!banner.contains("11111111-2222-3333-4444-555555555555"));
    assert!(!banner.contains("pw_secret"));

    settings.verbose_diagnostics = false;
    let normal_banner = format_verbose_env_banner("0.0.24", &settings, None, None);
    assert!(normal_banner.contains("4 MiB x 4"));
    assert!(normal_banner.contains("effective:info"));
}

#[test]
fn test_sanitize_config_text_redacts_json_secrets() {
    let raw = serde_json::json!({
        "allow_lan_password": "lan-json-secret",
        "experimental": {
            "clash_api": {
                "secret": "api-json-secret"
            }
        },
        "outbounds": [
            {
                "type": "vless",
                "server": "vpn.example.invalid",
                "password": "node-json-password",
                "uuid": "11111111-2222-3333-4444-555555555555"
            }
        ]
    })
    .to_string();

    let clean = sanitize_config_text(&raw);
    for secret in [
        "lan-json-secret",
        "api-json-secret",
        "node-json-password",
        "11111111-2222-3333-4444-555555555555",
    ] {
        assert!(!clean.contains(secret), "leaked `{secret}` in `{clean}`");
    }

    let parsed: serde_json::Value =
        serde_json::from_str(&clean).expect("sanitized JSON config should remain valid JSON");
    assert_eq!(parsed["allow_lan_password"], "***REDACTED***");
    assert_eq!(
        parsed["experimental"]["clash_api"]["secret"],
        "***REDACTED***"
    );
    assert_eq!(parsed["outbounds"][0]["password"], "***REDACTED***");
    assert_eq!(parsed["outbounds"][0]["uuid"], "***REDACTED***");
    assert_eq!(parsed["outbounds"][0]["server"], "vpn.example.invalid");
}

#[test]
fn test_sanitize_config_text_redacts_yaml_secrets() {
    let raw = "\
secret: api-yaml-secret
allow_lan_password: lan-yaml-secret
authentication:
  - \"admin:s3cr3t\"
proxies:
  - name: Edge
    password: yaml-proxy-password
    uuid: 22222222-3333-4444-5555-666666666666
    private-key: yaml-private-key+abc=
";

    let clean = sanitize_config_text(raw);
    for secret in [
        "api-yaml-secret",
        "lan-yaml-secret",
        "admin:s3cr3t",
        "s3cr3t",
        "yaml-proxy-password",
        "22222222-3333-4444-5555-666666666666",
        "yaml-private-key+abc=",
    ] {
        assert!(!clean.contains(secret), "leaked `{secret}` in `{clean}`");
    }

    let parsed: serde_yaml::Value =
        serde_yaml::from_str(&clean).expect("sanitized YAML config should remain valid YAML");
    assert_eq!(parsed["secret"].as_str(), Some("***REDACTED***"));
    assert_eq!(
        parsed["allow_lan_password"].as_str(),
        Some("***REDACTED***")
    );
    assert_eq!(parsed["authentication"][0].as_str(), Some("***REDACTED***"));
    assert_eq!(parsed["proxies"][0]["name"].as_str(), Some("Edge"));
    assert_eq!(
        parsed["proxies"][0]["password"].as_str(),
        Some("***REDACTED***")
    );
    assert_eq!(
        parsed["proxies"][0]["uuid"].as_str(),
        Some("***REDACTED***")
    );
    assert_eq!(
        parsed["proxies"][0]["private-key"].as_str(),
        Some("***REDACTED***")
    );
}

#[test]
fn test_sanitize_panic_guard_returns_omitted_placeholder() {
    assert_eq!(
        super::sanitize::panic_guard_fallback_for_test(),
        "[redaction error: content omitted]"
    );
}

#[test]
fn owned_plain_log_keeps_its_allocation_and_redacts_mixed_case_credentials() {
    let msg = String::from("节点已连接 🟢 connection accepted normally");
    let ptr = msg.as_ptr();
    let ring = LogRingBuffer::new(16);
    let entry = ring.push(None, LogStream::System, msg);
    assert_eq!(entry.message.as_ptr(), ptr);
    for raw in [
        "PaSsWoRd=hidden",
        "中文 BeArEr hidden",
        "ss://hidden",
        "TOKEN: hidden",
    ] {
        let entry = ring.push(None, LogStream::System, raw);
        assert!(!entry.message.contains("hidden"));
        assert_eq!(entry.message, sanitize_log_message(raw));
    }
}

#[test]
fn basic_with_multibyte_prefix_preserves_diagnostic_context() {
    let clean = sanitize_log_message("连接状态🟢连接状态🟢连接状态🟢连接状态🟢 Basic abcdefgh1234");
    assert!(clean.contains("连接状态"));
    assert!(!clean.contains("abcdefgh1234"));
}

#[test]
fn redact_unlabelled_identifiers_and_subscription_paths() {
    let id = "aabbCCdd-1234-4321-9999-00112233aaff";
    assert_eq!(
        sanitize_log_message(&format!("连接 {id} → {id}")),
        "连接 ***REDACTED*** → ***REDACTED***"
    );
    let url = crate::parser::redact_url_query(
        "https://name:cred@example.org/download/opaque?key=value#note",
    );
    assert!(url.contains("example.org"));
    for text in ["name", "cred", "opaque", "value", "note"] {
        assert!(!url.contains(text));
    }
}

#[test]
fn passive_health_hints_exclude_app_logs_and_coalesce_core_warnings() {
    let ring = LogRingBuffer::new(16);
    let mut hints = ring.core_warnings();
    let core = Some(CoreType::Mihomo);
    ring.push_with_level(core, LogStream::App, LogLevel::Error, "health result");
    ring.push_with_level(core, LogStream::Stdout, LogLevel::Info, "ready");
    // Benign untagged stderr line (which infer_log_level defaults to Warn) must not wake probes.
    ring.push(core, LogStream::Stderr, "using cache.db from runtime dir");
    assert!(!hints.has_changed().unwrap());
    ring.push_with_level(core, LogStream::Stderr, LogLevel::Warn, "connection failed");
    assert!(hints.has_changed().unwrap());
    hints.borrow_and_update();
    ring.push_with_level(
        core,
        LogStream::Stderr,
        LogLevel::Error,
        "connection refused",
    );
    assert!(!hints.has_changed().unwrap());
}

#[test]
fn clearing_logs_does_not_resurrect_folded_entries_or_hide_the_next_line() {
    let log = LogRingBuffer::new(16);
    for _ in 0..10 {
        log.push(None, LogStream::Stdout, "earlier sample");
    }
    let before = log.latest_seq();
    let updates = log.subscribe();
    log.clear();
    assert!(updates.has_changed().unwrap());
    log.push(None, LogStream::Stdout, "new sample");
    let rows = log.list(Some(before), None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].message, "new sample");
    for _ in 0..8 {
        log.push(None, LogStream::Stdout, "repeated");
    }
    log.clear();
    log.push(None, LogStream::Stdout, "repeated");
    assert_eq!(log.len(), 1);
}

#[test]
fn log_components_are_redacted_before_persistence_and_oversized_entries_are_bounded() {
    let root = crate::test_support::WorkDir::new();
    let writer = PersistentLogWriter::open(&root.0).unwrap();
    let log = LogRingBuffer::new(16);
    log.attach_file_writer(writer);
    let entry = log.push_detailed(
        None,
        LogStream::Frontend,
        LogLevel::Warn,
        Some("frontend::token=sample-value\nforged".into()),
        None,
        "界".repeat(20000),
    );
    let component = entry.source.unwrap();
    assert!(!component.contains("sample-value") && !component.contains('\n'));
    assert!(entry.message.len() <= 16 * 1024);
    log.flush_file_writer();
    for name in ["novaproxy.log", "events.jsonl"] {
        let persisted = fs::read_to_string(root.0.join(name)).unwrap();
        assert!(!persisted.is_empty() && !persisted.contains("sample-value"));
        assert_eq!(persisted.lines().count(), 1);
    }
}

#[test]
fn diagnostic_text_redacts_short_form_credentials_in_json_yaml_and_logfmt() {
    for raw in [
        r#"{"pass":"local-sample"}"#,
        "pwd: local-sample",
        "cookie: local-sample",
        "pass=local-sample",
        "sid = local-sample",
        "Cookie: sid=local-sample; value=local-sample",
    ] {
        assert!(!sanitize_log_message(raw).contains("local-sample"), "{raw}");
    }
}

#[test]
fn mixed_case_schemes_survive_the_redaction_fast_path() {
    let line = format!(
        "{} BeArEr\tfirst-test bAsIc\tZXhhbXBsZTo0Mg==",
        "状态".repeat(200)
    );
    let masked = sanitize_log_message(&line);
    assert_eq!(masked.matches("***REDACTED***").count(), 2);
    assert!(!masked.contains("first-test") && !masked.contains("ZXhhbXBsZTo0Mg=="));
    assert_eq!(sanitize_log_message("basic-mode"), "basic-mode");
}

#[test]
fn credential_containers_agree_across_json_and_yaml_config_previews() {
    let mut settings = serde_json::json!({
        "authentication": ["user:fixture-marker"],
        "users": [{"username":"operator","password":"fixture-marker"}],
        "accounts": {"operator":"fixture-marker"},
        "port": 1080
    });
    let preview = sanitize_config_text(&settings.to_string());
    redact_json_value(&mut settings);
    assert!(!settings.to_string().contains("fixture-marker"));
    assert!(!preview.contains("fixture-marker"));
    assert_eq!(settings["users"][0]["username"], "operator");
    assert_eq!(settings["port"], 1080);
    let parsed: serde_json::Value = serde_json::from_str(&preview).unwrap();
    assert_eq!(parsed, settings);
}

#[test]
fn encoded_subscription_query_names_are_redacted_without_decoding_values() {
    for key in ["%74oken", "access%5Ftoken", "api%2Dkey", "pass%77ord"] {
        let input = format!("https://example.org/sub?{key}=fixture-marker&limit=10");
        let clean = sanitize_log_message(&input);
        assert!(!clean.contains("fixture-marker"), "{key}");
        assert!(clean.ends_with("&limit=10"));
    }
}

#[test]
fn logfmt_authorization_masks_the_scheme_and_the_following_credential() {
    for header in [
        "Authorization=Bearer fixture-marker",
        "proxy_authorization = Basic Zm9vOmJhcg==",
    ] {
        let clean = sanitize_log_message(&format!("request {header} status=200"));
        assert!(!clean.contains("fixture-marker") && !clean.contains("Zm9vOmJhcg"));
        assert!(clean.ends_with("status=200"));
    }
}

#[test]
fn embedded_json_errors_keep_context_but_limit_recursive_decoding() {
    let truncated = r#"failed: {"error":"{\"password\":\"sensitive-value"#;
    assert!(!sanitize_log_message(truncated).contains("sensitive-value"));
    let mut details = serde_json::json!({"password":"sensitive-value", "port":1080}).to_string();
    for depth in 1..=5 {
        details = serde_json::json!({"error": details, "status":503}).to_string();
        let masked = sanitize_log_message(&details);
        assert!(!masked.contains("sensitive-value"));
        let parsed: serde_json::Value = serde_json::from_str(&masked).unwrap();
        assert_eq!(parsed["status"], 503);
        if depth <= 3 {
            assert!(masked.contains("1080"));
        }
    }
}
