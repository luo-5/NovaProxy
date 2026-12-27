//! On-disk SQLite tests. Each case has a private profile and ephemeral key.
//! No system keyring, live subscriptions or system proxy changes are involved.
use novaproxy_lib::{
    core::CoreManager,
    model::{RoutingMode, RuleAction, RuleType},
    monitor::TrafficStatsRecorder,
    parser::{import_local_config_into_db, parse_share_link},
    service::{runtime::hot_switch_or_restart_node, settings::apply_app_settings_patch, AppState},
    storage::{
        secrets::{is_encrypted, SecretBox},
        Database, TrafficDelta,
    },
    system::SystemProxyManager,
};
use rusqlite::{params, Connection};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{mpsc, Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

struct Profile {
    dir: PathBuf,
    key: Arc<SecretBox>,
}

impl Profile {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("nvp-storage-{}", uuid::Uuid::new_v4()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&dir).unwrap();
        Self {
            dir,
            key: Arc::new(SecretBox::generate().unwrap()),
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join("novaproxy.db")
    }

    fn open(&self) -> Database {
        Database::open_with_secrets(self.path(), self.key.clone()).unwrap()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const RELEASES: [(&str, &str); 3] = [
    (
        "001_initial",
        include_str!("../../src/storage/migrations/001_initial.sql"),
    ),
    (
        "002_routing",
        include_str!("../../src/storage/migrations/002_routing.sql"),
    ),
    (
        "003_traffic_stats",
        include_str!("../../src/storage/migrations/003_traffic_stats.sql"),
    ),
];

/// Build real historical schemas without running today's initializer. Save the
/// already-encrypted fixture bytes to detect accidental second encryption.
fn populate_legacy(profile: &Profile, version: usize) -> (String, String, String) {
    let conn = Connection::open(profile.path()).unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE schema_migrations (
           version INTEGER PRIMARY KEY NOT NULL, name TEXT NOT NULL, applied_at INTEGER NOT NULL
         );",
    )
    .unwrap();
    for (i, (name, sql)) in RELEASES.iter().take(version).enumerate() {
        conn.execute_batch(sql).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations VALUES (?1, ?2, ?1)",
            params![i + 1, name],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO groups (id, name, node_ids_json) VALUES ('legacy', 'Imported', ?1)",
        [r#"["plain","sealed"]"#],
    )
    .unwrap();
    let mut sealed = None;
    for id in ["plain", "sealed"] {
        let mut node =
            parse_share_link(&format!("trojan://fixture@{id}.example.invalid:443#{id}")).unwrap();
        node.id = id.into();
        node.group_id = Some("legacy".into());
        node.subscription_id = Some(id.into());
        let mut row = serde_json::to_string(&node).unwrap();
        let mut url = format!("https://example.invalid/{id}");
        if id == "sealed" {
            row = profile.key.encrypt_secret(&row).unwrap();
            url = profile.key.encrypt_secret(&url).unwrap();
            sealed = Some((row.clone(), url.clone()));
        }
        conn.execute(
            "INSERT INTO subscriptions (id, name, url) VALUES (?1, ?1, ?2)",
            params![id, url],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nodes
             (id, name, server, port, protocol, subscription_id, group_id, fingerprint, node_json, latency_ms)
             VALUES (?1, ?1, ?2, 443, 'trojan', ?1, 'legacy', ?3, ?4, 42)",
            params![id, node.server, node.compute_fingerprint(), row],
        ).unwrap();
        conn.execute(
            "INSERT INTO latency_history (node_id, tested_at, latency_ms) VALUES (?1, 123, 42)",
            [id],
        )
        .unwrap();
    }
    let api = profile.key.encrypt_secret("fixture-api").unwrap();
    let app = json!({"active_node_id":"sealed", "allow_lan_password":"fixture-lan", "clash_api_secret":api});
    conn.execute(
        "INSERT INTO settings (key,value_json) VALUES ('app_settings', ?1)",
        [app.to_string()],
    )
    .unwrap();
    if version >= 2 {
        conn.execute(
            "INSERT INTO routing_rules (id,rule_type,pattern,action)
             VALUES ('legacy-rule','domain_suffix','example.invalid','direct')",
            [],
        )
        .unwrap();
    }
    if version >= 3 {
        conn.execute(
            "INSERT INTO traffic_daily_stats (date,proxy_down) VALUES ('2024-02-29', 12345)",
            [],
        )
        .unwrap();
    }
    let (row, url) = sealed.unwrap();
    (row, url, api)
}

#[test]
fn each_historical_release_preserves_mixed_records_through_004_and_reopen() {
    for version in 1..=3 {
        let profile = Profile::new();
        let (row, url, api) = populate_legacy(&profile, version);
        for _ in 0..2 {
            let db = profile.open();
            assert_eq!(db.applied_migrations().unwrap(), [1, 2, 3, 4]);
            assert!(db.check_integrity().unwrap());
            assert_eq!(db.inventory_counts().unwrap(), (2, 2));
            assert!(!profile.dir.join("novaproxy.pre-encrypt.backup.db").exists());

            let settings = db.get_app_settings_strict().unwrap();
            assert_eq!(settings.active_node_id.as_deref(), Some("sealed"));
            assert!(settings.allow_lan_password == "fixture-lan");
            assert!(settings.clash_api_secret.as_deref() == Some("fixture-api"));
            assert!(!settings.rule_simulator_enabled && !settings.exit_check_enabled);
            let group = db.get_group("legacy").unwrap().unwrap();
            assert_eq!(group.node_ids, ["plain", "sealed"]);
            assert!(
                !group.is_user_defined
                    && group.filter_regex.is_none()
                    && group.exclude_regex.is_none()
            );
            let rules = db.list_routing_rules().unwrap();
            assert_eq!(rules.len(), usize::from(version >= 2));
            if version >= 2 {
                assert_eq!(rules[0].rule_type, RuleType::DomainSuffix);
                assert_eq!(rules[0].action, RuleAction::Direct);
                assert_eq!(rules[0].pattern, "example.invalid");
            }
            let total = db
                .get_traffic_stats_summary(7, None)
                .unwrap()
                .all_time_totals;
            assert_eq!(total.proxy_down, if version >= 3 { 12345 } else { 0 });

            let conn = Connection::open(profile.path()).unwrap();
            assert!(!conn
                .prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap());
            for id in ["plain", "sealed"] {
                let sub = db.get_subscription(id).unwrap().unwrap();
                assert!(sub.url == format!("https://example.invalid/{id}"));
                assert!(!sub.allow_insecure_http);
                let node = db.get_node(id).unwrap().unwrap();
                assert_eq!(node.subscription_id.as_deref(), Some(id));
                assert_eq!(node.group_id.as_deref(), Some("legacy"));
                assert_eq!(node.latency, Some(42));
                assert_eq!(
                    db.get_latency_history(id, 2).unwrap()[0].latency_ms,
                    Some(42)
                );
                let (stored, link, fp): (String, String, String) = conn
                    .query_row(
                        "SELECT n.node_json,s.url,n.fingerprint FROM nodes n
                     JOIN subscriptions s ON n.subscription_id=s.id WHERE n.id=?1",
                        [id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .unwrap();
                assert!(is_encrypted(&stored) && is_encrypted(&link));
                assert!(node.compute_fingerprint() == fp);
                if id == "sealed" {
                    assert!(stored == row && link == url);
                }
            }
            let raw: String = conn
                .query_row(
                    "SELECT value_json FROM settings WHERE key='app_settings'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let raw: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert!(is_encrypted(raw["allow_lan_password"].as_str().unwrap()));
            assert!(raw["clash_api_secret"] == api);
        }
    }
}

#[test]
fn truncated_and_unreadable_databases_preserve_last_good_backup() {
    let profile = Profile::new();
    let backup = profile.dir.join("novaproxy.backup.db");
    let db = profile.open();
    let node = parse_share_link("socks5://127.0.0.1:1080#saved").unwrap();
    db.upsert_node(&node).unwrap();
    db.backup_database(&backup).unwrap();
    drop(db);
    let good = fs::read(&backup).unwrap();
    // Only damage closed files. Never truncate a live WAL database.
    for bytes in [&good[..good.len() / 2], &good[..96], b"unreadable database"] {
        fs::write(profile.path(), bytes).unwrap();
        assert!(Database::open_with_secrets(profile.path(), profile.key.clone()).is_err());
        assert!(fs::read(&backup).unwrap() == good);
    }
    fs::copy(&backup, profile.path()).unwrap();
    let recovered = profile.open();
    assert!(recovered.check_integrity().unwrap());
    assert!(recovered.get_node(&node.id).unwrap().as_ref() == Some(&node));
}

#[test]
fn failed_integrity_check_cannot_replace_a_valid_snapshot() {
    let profile = Profile::new();
    let backup = profile.dir.join("novaproxy.backup.db");
    let db = profile.open();
    db.backup_database(&backup).unwrap();
    let good = fs::read(&backup).unwrap();
    // A readable SQLite file can still fail integrity_check. Create a
    // controlled CHECK violation in a fixture table using a separate handle.
    Connection::open(profile.path())
        .unwrap()
        .execute_batch(
            "CREATE TABLE fixture_state (count INTEGER CHECK (count >= 0));
         PRAGMA ignore_check_constraints=ON;
         INSERT INTO fixture_state VALUES (-1);
         PRAGMA ignore_check_constraints=OFF;",
        )
        .unwrap();
    assert!(!db.check_integrity().unwrap());
    assert!(db.backup_database(&backup).is_err());
    assert!(fs::read(&backup).unwrap() == good);
    assert!(!fs::read_dir(&profile.dir)
        .unwrap()
        .flatten()
        .any(|entry| entry
            .file_name()
            .to_string_lossy()
            .starts_with("novaproxy.backup.db.tmp.")));
}

const WORKERS: usize = 20;
const ROUNDS: u16 = 32;

fn run_worker(state: &AppState, worker: usize, handles: &[String]) {
    let lane = worker / 4;
    match worker % 4 {
        0 => {
            // Disjoint patches must all survive writes to the active node id.
            for i in 1..=ROUNDS {
                let patch = match lane {
                    0 => json!({"mixed_port": 12000 + i}),
                    1 => json!({"clash_api_port": 15000 + i}),
                    2 => json!({"failover_failure_threshold": i}),
                    3 => json!({"ipv6": i % 2 != 0}),
                    _ => json!({"routing_mode": if i % 2 == 0 { "global" } else { "rule" }}),
                };
                apply_app_settings_patch(state, patch).unwrap();
            }
        }
        1 => {
            // Use the same service as the GUI and CLI. With a stopped manager
            // this exercises the persistent switch without touching host VPNs.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            for i in 1..=ROUNDS {
                let index = if i == ROUNDS {
                    0
                } else {
                    (usize::from(i) + lane) % handles.len()
                };
                runtime
                    .block_on(hot_switch_or_restart_node(
                        &(),
                        state,
                        handles[index].clone(),
                    ))
                    .unwrap();
            }
        }
        2 => {
            let name = format!("source-{lane}.txt");
            for i in 1..=ROUNDS {
                let content = format!(
                    "socks5://node{lane}.example.invalid:{}#name{lane}",
                    1080 + i
                );
                let result = import_local_config_into_db(&state.db, &name, &content).unwrap();
                assert!(result.replaced_existing);
                assert_eq!(result.report.nodes.len(), 1);
                assert!(result.report.nodes[0].id == handles[lane]);
            }
        }
        _ => {
            let delta = TrafficDelta {
                proxy_up: 1,
                proxy_down: 2,
                direct_up: 3,
                direct_down: 4,
            };
            let deltas = BTreeMap::from([("2024-02-29".to_owned(), delta)]);
            for _ in 0..ROUNDS {
                state.db.add_traffic_deltas_batch(&deltas).unwrap();
            }
        }
    }
}

#[test]
fn twenty_concurrent_patch_switch_import_and_traffic_workers_survive_reopen() {
    let profile = Profile::new();
    let db = profile.open();
    let state = AppState {
        core_manager: CoreManager::new(&profile.dir, profile.dir.join("runtime")),
        sysproxy_manager: SystemProxyManager::new(),
        traffic_stats: TrafficStatsRecorder::new(db.clone()),
        db,
        app_data_dir: profile.dir.clone(),
        app_update_cancel: Default::default(),
        app_update_in_progress: Default::default(),
        exit_check_cancel: Default::default(),
        #[cfg(feature = "gui")]
        deep_link_tickets: Default::default(),
    };
    let mut node_ids = Vec::new();
    for lane in 0..WORKERS / 4 {
        let result = import_local_config_into_db(
            &state.db,
            &format!("source-{lane}.txt"),
            &format!("socks5://node{lane}.example.invalid:1080#name{lane}"),
        )
        .unwrap();
        node_ids.push(result.report.nodes[0].id.clone());
    }
    let barrier = Arc::new(Barrier::new(WORKERS));
    let (finished, completions) = mpsc::channel();
    let mut threads = vec![];
    for worker in 0..WORKERS {
        let (barrier, finished, state, ids) = (
            barrier.clone(),
            finished.clone(),
            state.clone(),
            node_ids.clone(),
        );
        threads.push(thread::spawn(move || {
            barrier.wait();
            run_worker(&state, worker, &ids);
            finished.send(()).unwrap();
        }));
    }
    drop(finished);
    // Bound the wait even if a non-reentrant settings lock regresses.
    let deadline = Instant::now() + Duration::from_secs(60);
    for _ in 0..WORKERS {
        completions
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("storage worker stalled or panicked");
    }
    for handle in threads {
        handle.join().unwrap();
    }
    drop(state);
    let db = profile.open();
    assert!(db.check_integrity().unwrap());
    let app = db.get_app_settings_strict().unwrap();
    assert_eq!(app.mixed_port, 12000 + ROUNDS);
    assert_eq!(app.clash_api_port, 15000 + ROUNDS);
    assert_eq!(app.failover_failure_threshold, u32::from(ROUNDS));
    assert!(!app.ipv6 && db.get_dns_settings().unwrap().disable_ipv6);
    assert_eq!(app.routing_mode, RoutingMode::Global);
    assert_eq!(db.get_routing_settings().unwrap().mode, app.routing_mode);
    assert!(app.active_node_id.as_ref() == Some(&node_ids[0]));
    assert_eq!(
        db.inventory_counts().unwrap(),
        (node_ids.len(), node_ids.len())
    );
    for (lane, id) in node_ids.iter().enumerate() {
        let node = db.get_node(id).unwrap().unwrap();
        assert_eq!(node.port, 1080 + ROUNDS);
        let sub = db
            .get_subscription(node.subscription_id.as_deref().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(sub.name, format!("source-{lane}"));
    }
    let n = u64::from(ROUNDS) * (WORKERS / 4) as u64;
    assert_eq!(
        db.get_traffic_stats_summary(1, None)
            .unwrap()
            .all_time_totals,
        TrafficDelta {
            proxy_up: n,
            proxy_down: 2 * n,
            direct_up: 3 * n,
            direct_down: 4 * n
        }
    );
}

#[test]
fn partial_upgrade_keeps_valid_records_without_activating_unknown_rules() {
    let profile = Profile::new();
    populate_legacy(&profile, 3);
    let raw = Connection::open(profile.path()).unwrap();
    raw.execute_batch(
        "PRAGMA foreign_keys=OFF;
        ALTER TABLE groups ADD COLUMN filter_regex TEXT;
        UPDATE nodes SET group_id='deleted', latency_ms='old timeout' WHERE id='plain';
        INSERT INTO routing_rules(id,rule_type,pattern,action,action_target) VALUES
        ('future-action','domain','example.org','future',NULL),
        ('future-match','future','example.net','direct',NULL),
        ('empty-tag','domain','example.com','tag','   '),
        ('alias','suffix','alias.example','reject',NULL);",
    )
    .unwrap();
    let mut future = parse_share_link("trojan://demo@future.invalid:443").unwrap();
    future.id = "future".into();
    let mut json = serde_json::to_value(&future).unwrap();
    json["protocol"] = json!("future");
    raw.execute(
        "INSERT INTO nodes (id,name,server,port,protocol,fingerprint,node_json)
        VALUES ('future','future','future.invalid',443,'future','future',?1)",
        [json.to_string()],
    )
    .unwrap();
    drop(raw);
    for _ in 0..2 {
        let db = profile.open();
        assert!(db.check_integrity().unwrap());
        assert_eq!(db.applied_migrations().unwrap(), [1, 2, 3, 4]);
        let visible = db.list_nodes().unwrap();
        assert_eq!(visible.len(), 2);
        let plain = visible.iter().find(|n| n.id == "plain").unwrap();
        assert!(plain.group_id.is_none() && plain.latency.is_none());
        assert!(db.get_node("future").is_err());
        assert_eq!(db.inventory_counts().unwrap().0, 3);
        let rules = db.list_routing_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .any(|r| r.id == "alias" && r.action == RuleAction::Block));
        let raw = Connection::open(profile.path()).unwrap();
        let count: i64 = raw
            .query_row("SELECT count(*) FROM routing_rules", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 5);
    }
}
