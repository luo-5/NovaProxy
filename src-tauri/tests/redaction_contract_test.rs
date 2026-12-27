//! A single synthetic incident through log rotation, CLI, offline diagnosis and GUI export.
//! To exercise both front ends together use --features cli or supply NOVAPROXY_TEST_CLI.
use novaproxy_lib::{
    core::CoreManager,
    generator::rule_simulator::RuleSimulationInput,
    model::{AppSettings, LogLevel},
    monitor::{
        logs::terminal, LogStream, PersistentLogWriter, TrafficStatsRecorder,
        NORMAL_MAX_LOG_FILE_BYTES,
    },
    parser::parse_share_link,
    service::{diagnose::diagnose, AppState},
    storage::Database,
    system::SystemProxyManager,
};
use serde_json::Value;
use std::{
    fs,
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::Command,
};

struct Profile(PathBuf);
impl Drop for Profile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const INCIDENT: &str = concat!(
    "sample-503 password=FAKEpassword ",
    "99999999-aaaa-4bbb-8ccc-111111111111 ",
    "https://example.invalid/sub?token=FAKEtoken ",
    "socks5://FAKEuser:FAKEauth@127.0.0.1:1080 ",
    r#"{"nested":{"private_key":"FAKEprivate"},"error":"{\"password\":\"FAKEinner\"}"} "#,
    "details: {proxy: {password: 'FAKEyaml'}}"
);

fn check(sink: &str, text: &str) {
    assert!(!text.contains("FAKE"), "credential in {sink}");
    assert!(
        !text.contains("99999999-aaaa-4bbb-8ccc-111111111111"),
        "UUID in {sink}"
    );
}

fn check_cli(root: &Path) {
    for json in [false, true] {
        let message = terminal::render_error(2, INCIDENT, json);
        check("terminal error", &message);
        assert!(message.contains("sample-503"));
        if json {
            let parsed: Value = serde_json::from_str(&message).unwrap();
            assert_eq!(parsed["code"], 2);
            assert_eq!(parsed["ok"], false);
        }
    }
    check("terminal status name", &terminal::clean(INCIDENT));

    #[cfg(feature = "cli")]
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_novaproxy-cli"));
    #[cfg(not(feature = "cli"))]
    let Some(binary) = std::env::var_os("NOVAPROXY_TEST_CLI").map(PathBuf::from) else {
        return;
    };

    // Isolate the subprocess even on platforms with a configured desktop keyring.
    let material = root.join("fixture.bin");
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&material).unwrap().write_all(&[42; 32]).unwrap();
    let run = |args: &[&str], code| {
        let output = Command::new(&binary)
            .env_clear()
            .arg("--data-dir")
            .arg(root.join("isolated"))
            .arg("--key-file")
            .arg(&material)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        check("CLI stdout", &stdout);
        check("CLI stderr", &stderr);
        if args.contains(&"--json") {
            assert!(stderr.is_empty());
            serde_json::from_str::<Value>(&stdout).unwrap()
        } else {
            Value::String(if code == 0 { stdout } else { stderr })
        }
    };
    let link = format!("socks5://127.0.0.1:1080#{}", urlencoding::encode(INCIDENT));
    run(&["node", "add", &link, "--use"], 0);
    assert!(run(&["status"], 0).as_str().unwrap().contains("sample-503"));
    let status = run(&["--json", "status"], 0);
    assert!(status["node"].as_str().unwrap().contains("sample-503"));
    let saved = run(
        &[
            "rule",
            "expect",
            "add",
            "example.invalid",
            "proxy",
            "--note",
            "office token=FAKEnote",
            "--group",
            "work https://example.invalid/sub?token=FAKEgroup",
            "--json",
        ],
        0,
    );
    assert!(saved["note"].as_str().unwrap().contains("office"));
    for command in ["ls", "check"] {
        let text = run(&["rule", "expect", command], 0);
        assert!(text.as_str().unwrap().contains("office"));
        let json = run(&["rule", "expect", command, "--json"], 0);
        assert!(json.to_string().contains("office"));
    }
    assert!(!run(&["diagnose", INCIDENT], 2).as_str().unwrap().is_empty());
    let error = run(&["--json", "diagnose", INCIDENT], 2);
    assert_eq!(error["ok"], false);
    assert_eq!(error["code"], 2);
}

#[cfg(feature = "gui")]
async fn check_archive(state: &AppState, dir: &Path) {
    use novaproxy_lib::{commands::write_diagnostic_bundle, system::SysProxySnapshot};
    use std::io::Read;
    // Existing files may predate the current writer's sanitizer.
    fs::write(dir.join("legacy.log"), format!("legacy {INCIDENT}\n")).unwrap();
    let bundle = write_diagnostic_bundle(state, || {
        Some(SysProxySnapshot {
            enabled: true,
            auto_config_url: Some("https://example.invalid/pac?access_token=FAKEpac".into()),
            ..Default::default()
        })
    })
    .await
    .unwrap();
    let mut archive = zip::ZipArchive::new(fs::File::open(bundle.path).unwrap()).unwrap();
    let mut required = vec![
        "diagnostics.json",
        "bug_report_summary.md",
        "effective_config.txt",
        "logs/legacy.log",
        "logs/novaproxy.log",
        "logs/novaproxy.1.log",
        "logs/events.jsonl",
        "logs/events.1.jsonl",
    ];
    for i in 0..archive.len() {
        let mut member = archive.by_index(i).unwrap();
        let mut text = String::new();
        member.read_to_string(&mut text).unwrap();
        let name = member.name();
        check(name, &text);
        required.retain(|&x| x != name);
        match name {
            "diagnostics.json" => {
                let summary: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(summary["node_count"], 1);
                assert_eq!(
                    summary["app_settings"]["clash_api_secret"],
                    "***REDACTED***"
                );
                assert!(summary["recent_logs"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("sample-503"));
            }
            "effective_config.txt" => {
                assert!(text.contains("127.0.0.1") && text.contains("***REDACTED***"))
            }
            "logs/events.jsonl" | "logs/events.1.jsonl" => {
                let event: Value = serde_json::from_str(text.lines().next_back().unwrap()).unwrap();
                assert!(event["message"].as_str().unwrap().contains("sample-503"));
            }
            _ => assert!(text.contains("sample-503"), "no incident in {name}"),
        }
    }
    assert!(required.is_empty(), "missing {required:?}");
}

#[tokio::test]
async fn synthetic_incident_is_safe_across_all_outputs() {
    let root = Profile(std::env::temp_dir().join(format!("np-contract-{}", uuid::Uuid::new_v4())));
    let dir = root.0.join("logs");
    fs::create_dir_all(&dir).unwrap();
    // Local simulator notes must stay out of every ZIP member, including when
    // the text has no credential syntax for the general sanitizer to recognize.
    let path = root.0.join("diagnostics.db");
    let db = Database::open_with_secrets(
        &path,
        std::sync::Arc::new(novaproxy_lib::storage::secrets::SecretBox::generate().unwrap()),
    )
    .unwrap();
    rusqlite::Connection::open(&path).unwrap().execute(
        "INSERT INTO settings(key, value_json, updated_at) VALUES ('routing_expectations', ?1, 1)",
        [serde_json::json!([{
            "id":"local", "target":"office.invalid", "expected_action":"proxy",
            "note":"FAKE-private-note", "expected_target_group":"FAKE-private-group"
        }]).to_string()],
    ).unwrap();
    let mut node = parse_share_link("trojan://FAKEnode@127.0.0.1:443#sample").unwrap();
    node.name = INCIDENT.to_owned();
    db.upsert_node(&node).unwrap();
    db.save_app_settings(&AppSettings {
        active_node_id: Some(node.id),
        clash_api_secret: Some("FAKEapi".into()),
        ..Default::default()
    })
    .unwrap();
    let state = AppState {
        core_manager: CoreManager::new(&root.0, root.0.join("runtime")),
        sysproxy_manager: SystemProxyManager::new(),
        traffic_stats: TrafficStatsRecorder::new(db.clone()),
        db,
        app_data_dir: root.0.clone(),
        app_update_cancel: Default::default(),
        app_update_in_progress: Default::default(),
        exit_check_cancel: Default::default(),
        #[cfg(feature = "gui")]
        deep_link_tickets: Default::default(),
    };
    // Seed both sinks just below the production limit. Rotate on the second record.
    for file in ["novaproxy.log", "events.jsonl"] {
        let mut seed = fs::File::create(dir.join(file)).unwrap();
        seed.seek(SeekFrom::Start(NORMAL_MAX_LOG_FILE_BYTES - 33))
            .unwrap();
        seed.write_all(b"\n").unwrap();
    }
    let ring = state.core_manager.logs_buffer();
    ring.attach_file_writer(PersistentLogWriter::open(&dir).unwrap());
    for n in 1..=2 {
        ring.push_detailed(
            None,
            LogStream::App,
            LogLevel::Error,
            Some("source token=FAKEsource".to_string()),
            None,
            format!("event-{n} {INCIDENT}"),
        );
    }
    ring.flush_file_writer();
    let records = ring.list(None, None);
    assert_eq!(records.len(), 2);
    check("ring", &serde_json::to_string(&records).unwrap());
    for (file, marker) in [
        ("novaproxy.1.log", "event-1"),
        ("events.1.jsonl", "event-1"),
        ("novaproxy.log", "event-2"),
        ("events.jsonl", "event-2"),
    ] {
        let text = fs::read_to_string(dir.join(file)).unwrap();
        assert!(text.contains(marker) && text.contains("sample-503"));
        check(file, &text);
    }
    let report = diagnose(
        &state,
        RuleSimulationInput {
            query: "example.invalid".into(),
            port: Some(443),
            process_name: Some(INCIDENT.into()),
        },
        "tcp",
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(report["target"], "example.invalid");
    assert_eq!(report["engines"]["protocol"], "trojan");
    check("diagnose", &report.to_string());
    #[cfg(feature = "gui")]
    check_archive(&state, &dir).await;
    check_cli(&root.0);
}
