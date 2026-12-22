use super::ring::normalize_dedup_key;
use super::*;
use std::fs;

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
    let dir = std::env::temp_dir().join("novaproxy_test_persistent_logs");
    let _ = fs::remove_dir_all(&dir);
    let writer = PersistentLogWriter::open(&dir).expect("open log writer");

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

    let files = list_log_files(&dir);
    assert!(files.iter().any(|f| f.name == "novaproxy.log"));
    assert!(files.iter().any(|f| f.name == "events.jsonl"));

    let tail = read_log_file_tail(&dir, "novaproxy.log", 10).expect("read log tail");
    assert!(tail.contains("[core::manager] (142ms)"));
    assert!(!tail.contains("secret_pw"));
    let _ = fs::remove_dir_all(&dir);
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
    let original = is_verbose_logging();

    set_verbose_logging(false);
    assert!(!is_verbose_logging());
    assert_eq!(current_max_log_file_bytes(), NORMAL_MAX_LOG_FILE_BYTES);
    assert_eq!(current_max_rotated_archives(), NORMAL_MAX_ROTATED_ARCHIVES);

    set_verbose_logging(true);
    assert!(is_verbose_logging());
    assert_eq!(current_max_log_file_bytes(), VERBOSE_MAX_LOG_FILE_BYTES);
    assert_eq!(current_max_rotated_archives(), VERBOSE_MAX_ROTATED_ARCHIVES);

    set_verbose_logging(false);
    assert!(!is_verbose_logging());
    assert_eq!(current_max_log_file_bytes(), NORMAL_MAX_LOG_FILE_BYTES);
    assert_eq!(current_max_rotated_archives(), NORMAL_MAX_ROTATED_ARCHIVES);

    set_verbose_logging(original);
    assert_eq!(is_verbose_logging(), original);
}

#[test]
fn test_tracing_layer_respects_runtime_verbose_flag() {
    use tracing_subscriber::layer::SubscriberExt;

    let original = is_verbose_logging();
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

    set_verbose_logging(original);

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
    let since_5_limit_3 = buf.list(Some(5), Some(3));
    let seqs: Vec<u64> = since_5_limit_3.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![10, 11, 12]);
    assert!(buf.list(None, Some(0)).is_empty());
    assert_eq!(buf.list(Some(100), Some(10)).len(), 0);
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
