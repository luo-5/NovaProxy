use super::*;
use crate::model::{
    AppSettings, CoreType, GroupType, NodeGroup, ProtocolConfig, ProtocolType, ProxyNode,
    RoutingMode, RuleAction, RuleItem, RuleType, ShadowsocksConfig, Subscription, TlsConfig,
    TransportConfig, VlessConfig,
};
use rusqlite::OptionalExtension;
use std::collections::BTreeMap;

fn sample_node(id: &str, sub_id: Option<&str>) -> ProxyNode {
    ProxyNode {
        id: id.to_string(),
        name: format!("Test Node {}", id),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Vless,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("example.invalid".to_string()),
            insecure: false,
            alpn: vec!["h2".to_string()],
            fingerprint: Some("chrome".to_string()),
            reality: None,
            ech_config: None,
            fragment: None,
        }),
        transport: Some(TransportConfig::Ws {
            path: "/ws".to_string(),
            host: Some("example.invalid".to_string()),
            headers: BTreeMap::new(),
            max_early_data: None,
            early_data_header_name: None,
        }),
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: Some("xudp".to_string()),
        }),
        subscription_id: sub_id.map(ToString::to_string),
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 1,
        multiplex: None,
        ipv4_only_egress: None,
    }
}

#[test]
fn test_migrations_and_settings_crud() {
    let db = Database::open_in_memory().expect("open in-memory db");
    assert_eq!(db.applied_migrations().unwrap(), vec![1, 2, 3, 4]);

    let default_settings = db.get_app_settings().unwrap();
    assert_eq!(default_settings.mixed_port, 7890);
    assert_eq!(default_settings.routing_mode, RoutingMode::Rule);

    let mut updated = default_settings.clone();
    updated.mixed_port = 10808;
    updated.preferred_core = Some(CoreType::SingBox);
    updated.routing_mode = RoutingMode::Global;
    db.save_app_settings(&updated).unwrap();

    let loaded = db.get_app_settings().unwrap();
    assert_eq!(loaded.mixed_port, 10808);
    assert_eq!(loaded.preferred_core, Some(CoreType::SingBox));
    assert_eq!(loaded.routing_mode, RoutingMode::Global);

    // Test Routing Rules CRUD
    let rule1 = RuleItem {
        id: "r1".to_string(),
        enabled: true,
        rule_type: RuleType::DomainSuffix,
        pattern: "google.com".to_string(),
        action: RuleAction::Proxy,
        description: Some("Google Proxy".to_string()),
        sort_order: 0,
    };
    let rule2 = RuleItem {
        id: "r2".to_string(),
        enabled: true,
        rule_type: RuleType::IpCidr,
        pattern: "192.168.1.0/24".to_string(),
        action: RuleAction::Direct,
        description: None,
        sort_order: 1,
    };
    db.upsert_routing_rule(&rule1).unwrap();
    db.upsert_routing_rule(&rule2).unwrap();

    let rules = db.list_routing_rules().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].pattern, "google.com");
    assert_eq!(rules[1].action, RuleAction::Direct);

    db.reorder_routing_rules(&["r2".to_string(), "r1".to_string()])
        .unwrap();
    let reordered = db.list_routing_rules().unwrap();
    assert_eq!(reordered[0].id, "r2");
    assert_eq!(reordered[1].id, "r1");

    assert!(db.delete_routing_rule("r1").unwrap());
    assert_eq!(db.list_routing_rules().unwrap().len(), 1);

    // Test Routing Settings & DNS Settings
    let mut r_settings = db.get_routing_settings().unwrap();
    assert!(r_settings.cn_direct);
    r_settings.cn_direct = false;
    db.save_routing_settings(&r_settings).unwrap();
    let loaded_r = db.get_routing_settings().unwrap();
    assert!(!loaded_r.cn_direct);
    assert_eq!(loaded_r.custom_rules.len(), 1);

    let mut dns_settings = db.get_dns_settings().unwrap();
    assert!(dns_settings.fake_ip);
    dns_settings.fake_ip = false;
    db.save_dns_settings(&dns_settings).unwrap();
    let loaded_dns = db.get_dns_settings().unwrap();
    assert!(!loaded_dns.fake_ip);
}

#[test]
fn test_subscriptions_nodes_groups_and_latency_cascade() {
    let db = Database::open_in_memory().expect("open in-memory db");

    let sub = Subscription {
        id: "sub-1".to_string(),
        name: "Test Sub".to_string(),
        url: "https://example.invalid/sub".to_string(),
        enabled: true,
        user_agent: Some("clash.meta".to_string()),
        update_interval_mins: Some(60),
        use_proxy: false,
        updated_at: Some(1700000000),
        upload: Some(1024),
        download: Some(2048),
        total: Some(1048576),
        expire: Some(1800000000),
        home_url: None,
        sort_order: 0,
        allow_insecure_http: false,
    };
    db.upsert_subscription(&sub).unwrap();
    assert_eq!(db.list_subscriptions().unwrap().len(), 1);

    let node1 = sample_node("node-1", Some("sub-1"));
    let mut node2 = sample_node("node-2", None);
    node2.protocol = ProtocolType::Shadowsocks;
    node2.settings = ProtocolConfig::Shadowsocks(ShadowsocksConfig {
        method: "2022-blake3-aes-128-gcm".to_string(),
        password: "dummy-password-not-real".to_string(),
        plugin: None,
        plugin_opts: None,
        uot: Some(true),
    });

    db.upsert_node(&node1).unwrap();
    db.upsert_node(&node2).unwrap();

    assert_eq!(db.list_nodes().unwrap().len(), 2);
    assert_eq!(db.list_nodes_by_subscription("sub-1").unwrap().len(), 1);

    let group = NodeGroup {
        id: "group-1".to_string(),
        name: "Auto Best".to_string(),
        group_type: GroupType::UrlTest,
        node_ids: vec!["node-1".to_string(), "node-2".to_string()],
        test_url: Some("https://www.gstatic.com/generate_204".to_string()),
        interval_secs: Some(300),
        sort_order: 0,
        ..Default::default()
    };
    db.upsert_group(&group).unwrap();
    let loaded_group = db.get_group("group-1").unwrap().unwrap();
    assert_eq!(loaded_group.group_type, GroupType::UrlTest);
    assert_eq!(loaded_group.node_ids.len(), 2);

    // Record latency measurements
    db.record_latency("node-1", Some(45), "tcp", None).unwrap();
    db.record_latency("node-1", Some(38), "url", None).unwrap();

    let updated_node1 = db.get_node("node-1").unwrap().unwrap();
    assert_eq!(updated_node1.latency, Some(38));

    let history = db.get_latency_history("node-1", 10).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].latency_ms, Some(38));
    assert_eq!(history[1].latency_ms, Some(45));

    // Deleting subscription should cascade-delete node-1 and its latency history
    assert!(db.delete_subscription("sub-1").unwrap());
    assert!(db.get_node("node-1").unwrap().is_none());
    assert!(db.get_latency_history("node-1", 10).unwrap().is_empty());
    assert!(db.get_node("node-2").unwrap().is_some());
}

#[test]
fn test_sync_groups_remaps_dedup_ids_and_cleans_stale_subscription_groups() {
    let db = Database::open_in_memory().unwrap();
    let sub = Subscription {
        id: "sub-grp".to_string(),
        name: "Group Sub".to_string(),
        url: "https://example.invalid/sub-grp".to_string(),
        enabled: true,
        user_agent: None,
        update_interval_mins: None,
        use_proxy: false,
        updated_at: None,
        upload: None,
        download: None,
        total: None,
        expire: None,
        home_url: None,
        sort_order: 0,
        allow_insecure_http: false,
    };
    db.upsert_subscription(&sub).unwrap();

    let existing = sample_node("db-id-1", Some("sub-grp"));
    db.sync_subscription_nodes("sub-grp", vec![existing.clone()])
        .unwrap();

    let mut reparsed = sample_node("fresh-parser-id", Some("sub-grp"));
    reparsed.name = "Fresh Name".to_string();
    let saved = db
        .sync_subscription_nodes("sub-grp", vec![reparsed.clone()])
        .unwrap();
    assert_eq!(saved[0].id, "db-id-1");

    let stale = NodeGroup {
        id: "sub:sub-grp:old-grp".to_string(),
        name: "Old Stale Group".to_string(),
        group_type: GroupType::Selector,
        node_ids: vec!["db-id-1".to_string()],
        test_url: None,
        interval_secs: None,
        sort_order: 0,
        ..Default::default()
    };
    db.upsert_group(&stale).unwrap();

    let incoming_groups = vec![
        NodeGroup {
            id: "auto-grp".to_string(),
            name: "Auto Best".to_string(),
            group_type: GroupType::UrlTest,
            node_ids: vec!["fresh-parser-id".to_string()],
            test_url: Some("https://www.gstatic.com/generate_204".to_string()),
            interval_secs: Some(300),
            sort_order: 0,
            ..Default::default()
        },
        NodeGroup {
            id: "empty-grp".to_string(),
            name: "Empty".to_string(),
            group_type: GroupType::Fallback,
            node_ids: vec!["non-existent".to_string()],
            test_url: None,
            interval_secs: None,
            sort_order: 1,
            ..Default::default()
        },
    ];

    let synced = db
        .sync_groups(Some("sub-grp"), &[reparsed], &saved, incoming_groups)
        .unwrap();
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].id, "sub:sub-grp:auto-grp");
    assert_eq!(synced[0].node_ids, vec!["db-id-1".to_string()]);
    assert!(db.get_group("sub:sub-grp:old-grp").unwrap().is_none());

    assert!(db.delete_subscription("sub-grp").unwrap());
    assert!(db.get_group("sub:sub-grp:auto-grp").unwrap().is_none());
}

#[test]
fn test_app_settings_partial_json_and_list_nodes_skips_corrupt_rows() {
    let db = Database::open_in_memory().unwrap();
    // Partial legacy AppSettings JSON missing newer/base fields should deserialize cleanly
    let partial: AppSettings = serde_json::from_str(r#"{"mixed_port":17890}"#).unwrap();
    assert_eq!(partial.mixed_port, 17890);
    assert_eq!(partial.clash_api_port, 9090);
    assert_eq!(partial.system_proxy, !cfg!(target_os = "android"));

    // Insert 1 good node + 1 encrypted corrupted JSON node row; list_nodes must still succeed
    let good = sample_node("good-1", None);
    db.upsert_node(&good).unwrap();
    let bad_encrypted = db.encrypt_secret("{not-valid-json").unwrap();
    {
        let conn = db.conn.lock();
        conn.execute(
            "INSERT INTO nodes (id, subscription_id, name, protocol, server, port, fingerprint, node_json, sort_order)
             VALUES ('bad-1', NULL, 'Bad', 'vless', '2.2.2.2', 443, 'fp-bad', ?1, 1)",
            params![bad_encrypted],
        )
        .unwrap();
    }
    let listed = db.list_nodes().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, "good-1");
}

#[test]
fn test_atomic_settings_modify_corrupt_quarantine_and_case_sensitive_groups() {
    let db = Database::open_in_memory().unwrap();

    // 1. Atomic concurrent modifications must never drop sibling fields
    let db1 = db.clone();
    let db2 = db.clone();
    let t1 = std::thread::spawn(move || {
        for _ in 0..20 {
            db1.modify_app_settings_atomic(false, false, |s| {
                s.active_node_id = Some("node-a".to_string());
                Ok((true, ()))
            })
            .unwrap();
        }
    });
    let t2 = std::thread::spawn(move || {
        for _ in 0..20 {
            db2.modify_app_settings_atomic(false, true, |s| {
                s.ipv6 = true;
                s.language = "en-US".to_string();
                Ok((true, ()))
            })
            .unwrap();
        }
    });
    t1.join().unwrap();
    t2.join().unwrap();
    let final_s = db.get_app_settings().unwrap();
    assert_eq!(final_s.active_node_id.as_deref(), Some("node-a"));
    assert!(final_s.ipv6);
    assert_eq!(final_s.language, "en-US");

    // 2. Corrupt JSON is quarantined rather than silently lost or bricking reads
    {
        let conn = db.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES ('app_settings', '{corrupt', 1)",
            [],
        )
        .unwrap();
    }
    assert!(db.get_app_settings_strict().is_err());
    let recovered = db.get_app_settings().unwrap();
    assert_eq!(recovered.mixed_port, 7890);
    let quarantined: Option<String> = {
        let conn = db.conn.lock();
        conn.query_row(
            "SELECT value_json FROM settings WHERE key = 'app_settings__corrupt_backup'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
    };
    assert_eq!(quarantined.as_deref(), Some("{corrupt"));

    // 3. Case-sensitive subscription group prefix deletion must not delete different-case sibling
    let sub_upper = NodeGroup {
        id: "sub:ABC:g1".to_string(),
        name: "Upper".to_string(),
        group_type: GroupType::Selector,
        node_ids: vec![],
        test_url: None,
        interval_secs: None,
        sort_order: 0,
        ..Default::default()
    };
    let sub_lower = NodeGroup {
        id: "sub:abc:g1".to_string(),
        name: "Lower".to_string(),
        group_type: GroupType::Selector,
        node_ids: vec![],
        test_url: None,
        interval_secs: None,
        sort_order: 1,
        ..Default::default()
    };
    db.upsert_group(&sub_upper).unwrap();
    db.upsert_group(&sub_lower).unwrap();
    db.sync_groups(Some("abc"), &[], &[], vec![]).unwrap();
    assert!(db.get_group("sub:abc:g1").unwrap().is_none());
    assert!(db.get_group("sub:ABC:g1").unwrap().is_some());
}

#[test]
fn test_subscription_allow_insecure_http_roundtrip_and_idempotent_upgrade() {
    let mut conn = Connection::open_in_memory().unwrap();
    // Simulate a legacy DB created before WP-08 (no allow_insecure_http column)
    conn.execute_batch(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY NOT NULL, name TEXT NOT NULL, applied_at INTEGER NOT NULL);
         INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, '001_initial', 1), (2, '002_routing', 2);
         CREATE TABLE subscriptions (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             url TEXT NOT NULL,
             enabled INTEGER NOT NULL DEFAULT 1,
             user_agent TEXT,
             update_interval_mins INTEGER,
             use_proxy INTEGER NOT NULL DEFAULT 0,
             updated_at INTEGER,
             upload_bytes INTEGER,
             download_bytes INTEGER,
             total_bytes INTEGER,
             expire_at INTEGER,
             home_url TEXT,
             sort_order INTEGER NOT NULL DEFAULT 0,
             created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
         );
         CREATE TABLE groups (id TEXT PRIMARY KEY NOT NULL);
         CREATE TABLE nodes (
             id TEXT PRIMARY KEY NOT NULL,
             subscription_id TEXT,
             node_json TEXT NOT NULL DEFAULT '{}',
             sort_order INTEGER NOT NULL DEFAULT 0,
             created_at INTEGER NOT NULL DEFAULT 0
         );
         INSERT INTO subscriptions (id, name, url) VALUES ('legacy-1', 'Legacy', 'https://example.com/sub');",
    )
    .unwrap();

    // Running migrations twice must succeed idempotently and default legacy row to false (0)
    migrations::run_migrations(&mut conn).unwrap();
    migrations::run_migrations(&mut conn).unwrap();
    let secrets = Arc::new(SecretBox::generate().unwrap());
    let db = Database {
        settings_tx: tokio::sync::watch::channel(()).0,
        subscriptions_tx: tokio::sync::watch::channel(()).0,
        conn: Arc::new(Mutex::new(conn)),
        db_path: None,
        secrets,
    };
    {
        let mut guard = db.conn.lock();
        db.migrate_encrypt_plaintext_secrets_locked(&mut guard)
            .unwrap();
    }
    let legacy = db
        .get_subscription("legacy-1")
        .unwrap()
        .expect("legacy row");
    assert!(!legacy.allow_insecure_http);

    let mut opted_in = legacy.clone();
    opted_in.id = "http-1".to_string();
    opted_in.url = "http://example.com/sub".to_string();
    opted_in.allow_insecure_http = true;
    db.upsert_subscription(&opted_in).unwrap();
    assert!(
        db.get_subscription("http-1")
            .unwrap()
            .expect("http row")
            .allow_insecure_http
    );
}

#[test]
fn test_secrets_encryption_at_rest_migration_wrong_key_and_backup() {
    let dir = std::env::temp_dir().join(format!("novaproxy_secrets_db_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("novaproxy.db");
    let backup_path = dir.join("backup.db");
    let key = Arc::new(SecretBox::from_bytes([0x42u8; 32]));
    let wrong_key = Arc::new(SecretBox::from_bytes([0x99u8; 32]));

    // 1. Create a legacy DB containing plaintext node_json and subscription url
    let node = {
        let mut n = sample_node("legacy-node", Some("legacy-sub"));
        n.protocol = ProtocolType::Shadowsocks;
        n.settings = ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "aes-256-gcm".to_string(),
            password: "plain-node-password-marker".to_string(),
            plugin: None,
            plugin_opts: None,
            uot: None,
        });
        n
    };
    let sub_url = "https://example.invalid/sub?token=plain-sub-token-marker";
    {
        let mut conn = Connection::open(&db_path).unwrap();
        migrations::run_migrations(&mut conn).unwrap();
        conn.execute(
            "INSERT INTO subscriptions (id, name, url) VALUES ('legacy-sub', 'Legacy Sub', ?1)",
            params![sub_url],
        )
        .unwrap();
        let raw_node_json = serde_json::to_string(&node).unwrap();
        conn.execute(
            "INSERT INTO nodes (id, subscription_id, name, protocol, server, port, fingerprint, node_json, sort_order)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
            params![
                node.id,
                node.subscription_id,
                node.name,
                node.protocol.as_str(),
                node.server,
                node.port,
                node.compute_fingerprint(),
                raw_node_json
            ],
        )
        .unwrap();
    }

    // 2. Open with SecretBox: migrates plaintext rows atomically and deletes pre-encrypt backup
    //    once commit and readability verification succeed.
    let db = Database::open_with_secrets(&db_path, key.clone()).expect("open & migrate");
    assert!(
        !dir.join("novaproxy.pre-encrypt.backup.db").exists(),
        "plaintext pre-encrypt backup must be removed after verified migration"
    );
    let loaded_node = db.get_node("legacy-node").unwrap().expect("migrated node");
    assert_eq!(loaded_node.settings, node.settings);
    let loaded_sub = db
        .get_subscription("legacy-sub")
        .unwrap()
        .expect("migrated sub");
    assert_eq!(loaded_sub.url, sub_url);

    // 3. Raw SQL must only see enc:v1: ciphertext with no plaintext markers
    {
        let conn = db.conn.lock();
        let raw_node: String = conn
            .query_row(
                "SELECT node_json FROM nodes WHERE id = 'legacy-node'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let raw_url: String = conn
            .query_row(
                "SELECT url FROM subscriptions WHERE id = 'legacy-sub'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(is_encrypted(&raw_node));
        assert!(is_encrypted(&raw_url));
        assert!(!raw_node.contains("plain-node-password-marker"));
        assert!(!raw_url.contains("plain-sub-token-marker"));
    }

    // 4. Backup via VACUUM INTO contains encrypted rows only
    db.backup_database(&backup_path).unwrap();
    {
        let bconn = Connection::open(&backup_path).unwrap();
        let b_node: String = bconn
            .query_row(
                "SELECT node_json FROM nodes WHERE id = 'legacy-node'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let b_url: String = bconn
            .query_row(
                "SELECT url FROM subscriptions WHERE id = 'legacy-sub'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(is_encrypted(&b_node));
        assert!(is_encrypted(&b_url));
        assert!(!b_node.contains("plain-node-password-marker"));
        assert!(!b_url.contains("plain-sub-token-marker"));
    }
    drop(db);

    // 5. Wrong key must fail closed on reads
    let wrong_db = Database::open_with_secrets(&db_path, wrong_key)
        .expect("open skips already-encrypted rows");
    assert!(wrong_db.get_node("legacy-node").is_err());
    assert!(wrong_db.list_nodes().is_err());
    assert!(wrong_db.get_subscription("legacy-sub").is_err());
    assert!(wrong_db.list_subscriptions().is_err());
    drop(wrong_db);

    // 6. Corrupted ciphertext must fail closed and never be parsed as JSON
    let mem = Database::open_in_memory_with_secrets(key).unwrap();
    {
        let conn = mem.conn.lock();
        conn.execute(
            "INSERT INTO nodes (id, subscription_id, name, protocol, server, port, fingerprint, node_json, sort_order)
             VALUES ('raw-json', NULL, 'Raw', 'vless', '1.1.1.1', 443, 'fp', '{\"fake\":true}', 0)",
            [],
        )
        .unwrap();
    }
    assert!(mem.get_node("raw-json").is_err());
    assert!(mem.list_nodes().is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pre_encrypt_backup_removed_on_migration_and_reopen() {
    let dir = std::env::temp_dir().join(format!("novaproxy_wp01_cleanup_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("novaproxy.db");
    let pre_encrypt_backup = dir.join("novaproxy.pre-encrypt.backup.db");
    let key = Arc::new(SecretBox::from_bytes([0x55u8; 32]));

    let node = sample_node("wp01-node", Some("wp01-sub"));
    let sub_url = "https://example.invalid/sub?token=wp01-marker";
    {
        let mut conn = Connection::open(&db_path).unwrap();
        migrations::run_migrations(&mut conn).unwrap();
        conn.execute(
            "INSERT INTO subscriptions (id, name, url) VALUES ('wp01-sub', 'WP01 Sub', ?1)",
            params![sub_url],
        )
        .unwrap();
        let raw_node_json = serde_json::to_string(&node).unwrap();
        conn.execute(
            "INSERT INTO nodes (id, subscription_id, name, protocol, server, port, fingerprint, node_json, sort_order)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
            params![
                node.id,
                node.subscription_id,
                node.name,
                node.protocol.as_str(),
                node.server,
                node.port,
                node.compute_fingerprint(),
                raw_node_json
            ],
        )
        .unwrap();
    }

    // (a) Plaintext DB migrates, removes snapshot, and keeps nodes/subscriptions readable
    let db = Database::open_with_secrets(&db_path, key.clone()).expect("open & migrate");
    assert!(!pre_encrypt_backup.exists());
    assert_eq!(db.get_node("wp01-node").unwrap().unwrap().id, "wp01-node");
    assert_eq!(
        db.get_subscription("wp01-sub").unwrap().unwrap().url,
        sub_url
    );
    drop(db);

    // (b) Already-encrypted DB with a leftover snapshot deletes it on reopen
    std::fs::write(&pre_encrypt_backup, b"stale plaintext snapshot").unwrap();
    assert!(pre_encrypt_backup.exists());

    let reopened = Database::open_with_secrets(&db_path, key).expect("reopen encrypted db");
    assert!(!pre_encrypt_backup.exists());
    assert_eq!(
        reopened.get_node("wp01-node").unwrap().unwrap().id,
        "wp01-node"
    );
    assert_eq!(
        reopened.get_subscription("wp01-sub").unwrap().unwrap().url,
        sub_url
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_app_settings_secrets_encrypted_migrated_and_backup_safe() {
    let dir =
        std::env::temp_dir().join(format!("novaproxy_wp02_settings_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("novaproxy.db");
    let backup_path = dir.join("backup.db");
    let pre_encrypt_backup = dir.join("novaproxy.pre-encrypt.backup.db");
    let key = Arc::new(SecretBox::from_bytes([0x66u8; 32]));
    let lan_pw = "plain-lan-password-marker";
    let api_secret = "plain-clash-api-secret-marker";

    // 1. Saving AppSettings encrypts secret fields in raw SQL while keeping reads decrypted
    let mem = Database::open_in_memory_with_secrets(key.clone()).unwrap();
    let settings = AppSettings {
        allow_lan_password: lan_pw.to_string(),
        clash_api_secret: Some(api_secret.to_string()),
        ..Default::default()
    };
    mem.save_app_settings(&settings).unwrap();

    let loaded = mem.get_app_settings().unwrap();
    assert_eq!(loaded.allow_lan_password, lan_pw);
    assert_eq!(loaded.clash_api_secret.as_deref(), Some(api_secret));

    let raw_saved: String = {
        let conn = mem.conn.lock();
        conn.query_row(
            "SELECT value_json FROM settings WHERE key = 'app_settings'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(!raw_saved.contains(lan_pw));
    assert!(!raw_saved.contains(api_secret));
    let raw_json: serde_json::Value = serde_json::from_str(&raw_saved).unwrap();
    let stored_lan = raw_json["allow_lan_password"].as_str().unwrap().to_string();
    let stored_api = raw_json["clash_api_secret"].as_str().unwrap().to_string();
    assert!(is_encrypted(&stored_lan));
    assert!(is_encrypted(&stored_api));

    // Re-saving already-encrypted values must not double-encrypt
    let mut pre_encrypted = settings.clone();
    pre_encrypted.allow_lan_password = stored_lan.clone();
    pre_encrypted.clash_api_secret = Some(stored_api.clone());
    mem.save_app_settings(&pre_encrypted).unwrap();
    let raw_resaved: String = {
        let conn = mem.conn.lock();
        conn.query_row(
            "SELECT value_json FROM settings WHERE key = 'app_settings'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    let resaved_json: serde_json::Value = serde_json::from_str(&raw_resaved).unwrap();
    assert_eq!(
        resaved_json["allow_lan_password"].as_str(),
        Some(stored_lan.as_str())
    );
    assert_eq!(
        resaved_json["clash_api_secret"].as_str(),
        Some(stored_api.as_str())
    );

    // Empty password and None secret must remain empty/None
    let empty_settings = AppSettings {
        allow_lan_password: String::new(),
        clash_api_secret: None,
        ..Default::default()
    };
    mem.save_app_settings_with_sync(&empty_settings).unwrap();
    let raw_empty: String = {
        let conn = mem.conn.lock();
        conn.query_row(
            "SELECT value_json FROM settings WHERE key = 'app_settings'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    let empty_json: serde_json::Value = serde_json::from_str(&raw_empty).unwrap();
    assert_eq!(empty_json["allow_lan_password"].as_str(), Some(""));
    assert!(empty_json["clash_api_secret"].is_null());

    // Atomic modify decrypts for closure and re-encrypts on persist
    mem.modify_app_settings_atomic(false, false, |s| {
        s.allow_lan_password = lan_pw.to_string();
        s.clash_api_secret = Some(api_secret.to_string());
        Ok((true, ()))
    })
    .unwrap();
    mem.modify_app_settings_atomic(false, false, |s| {
        assert_eq!(s.allow_lan_password, lan_pw);
        assert_eq!(s.clash_api_secret.as_deref(), Some(api_secret));
        Ok((false, ()))
    })
    .unwrap();
    let raw_atomic: String = {
        let conn = mem.conn.lock();
        conn.query_row(
            "SELECT value_json FROM settings WHERE key = 'app_settings'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(!raw_atomic.contains(lan_pw));
    assert!(!raw_atomic.contains(api_secret));

    // Compatible read of legacy plaintext row already in DB
    let legacy_json = serde_json::to_string(&settings).unwrap();
    {
        let conn = mem.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES ('app_settings', ?1, 1)",
            params![legacy_json],
        )
        .unwrap();
    }
    let compat_loaded = mem.get_app_settings().unwrap();
    assert_eq!(compat_loaded.allow_lan_password, lan_pw);
    assert_eq!(compat_loaded.clash_api_secret.as_deref(), Some(api_secret));

    // 2. Legacy plaintext DB opens, migrates settings encrypted, cleans backup,
    //    and backup_database stays encrypted.
    {
        let mut conn = Connection::open(&db_path).unwrap();
        migrations::run_migrations(&mut conn).unwrap();
        conn.execute(
            "INSERT INTO settings (key, value_json, updated_at) VALUES ('app_settings', ?1, 1)",
            params![legacy_json],
        )
        .unwrap();
    }
    let db = Database::open_with_secrets(&db_path, key.clone()).expect("open & migrate settings");
    assert!(!pre_encrypt_backup.exists());
    let migrated = db.get_app_settings().unwrap();
    assert_eq!(migrated.allow_lan_password, lan_pw);
    assert_eq!(migrated.clash_api_secret.as_deref(), Some(api_secret));
    let raw_migrated: String = {
        let conn = db.conn.lock();
        conn.query_row(
            "SELECT value_json FROM settings WHERE key = 'app_settings'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(!raw_migrated.contains(lan_pw));
    assert!(!raw_migrated.contains(api_secret));
    let migrated_json: serde_json::Value = serde_json::from_str(&raw_migrated).unwrap();
    assert!(is_encrypted(
        migrated_json["allow_lan_password"].as_str().unwrap()
    ));
    assert!(is_encrypted(
        migrated_json["clash_api_secret"].as_str().unwrap()
    ));

    db.backup_database(&backup_path).unwrap();
    {
        let bconn = Connection::open(&backup_path).unwrap();
        let b_raw: String = bconn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'app_settings'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!b_raw.contains(lan_pw));
        assert!(!b_raw.contains(api_secret));
        let b_json: serde_json::Value = serde_json::from_str(&b_raw).unwrap();
        assert!(is_encrypted(b_json["allow_lan_password"].as_str().unwrap()));
        assert!(is_encrypted(b_json["clash_api_secret"].as_str().unwrap()));
    }
    drop(db);

    // 3. Corrupt backups (valid JSON schema error & truncated JSON) must not retain secrets
    let schema_corrupt_db = Database::open_in_memory_with_secrets(key.clone()).unwrap();
    let schema_corrupt_json = format!(
        r#"{{"allow_lan_password":"{lan_pw}","clash_api_secret":"{api_secret}","mixed_port":"bad"}}"#
    );
    {
        let conn = schema_corrupt_db.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES ('app_settings', ?1, 1)",
            params![schema_corrupt_json],
        )
        .unwrap();
    }
    assert!(schema_corrupt_db.get_app_settings_strict().is_err());
    let schema_backup: String = {
        let conn = schema_corrupt_db.conn.lock();
        conn.query_row(
            "SELECT value_json FROM settings WHERE key = 'app_settings__corrupt_backup'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(!schema_backup.contains(lan_pw));
    assert!(!schema_backup.contains(api_secret));
    assert!(schema_backup.contains("***REDACTED***"));

    let truncated_corrupt_db = Database::open_in_memory_with_secrets(key).unwrap();
    let truncated_corrupt_json =
        format!(r#"{{"allow_lan_password":"{lan_pw}","clash_api_secret":"{api_secret}",broken"#);
    {
        let conn = truncated_corrupt_db.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES ('app_settings', ?1, 1)",
            params![truncated_corrupt_json],
        )
        .unwrap();
    }
    assert_eq!(
        truncated_corrupt_db.get_app_settings().unwrap().mixed_port,
        7890
    );
    let truncated_backup: String = {
        let conn = truncated_corrupt_db.conn.lock();
        conn.query_row(
            "SELECT value_json FROM settings WHERE key = 'app_settings__corrupt_backup'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(!truncated_backup.contains(lan_pw));
    assert!(!truncated_backup.contains(api_secret));
    assert!(truncated_backup.contains("***REDACTED***"));

    let _ = std::fs::remove_dir_all(&dir);
}

fn refresh_fixture() -> (
    Database,
    Subscription,
    crate::parser::SubscriptionParseReport,
) {
    let db = Database::open_in_memory().unwrap();
    let sub: Subscription = serde_json::from_value(serde_json::json!({
        "id":"source","name":"initial","url":"https://example.invalid/list"
    }))
    .unwrap();
    db.upsert_subscription(&sub).unwrap();
    let report = crate::parser::SubscriptionParseReport {
        format: crate::parser::SubscriptionFormat::PlainLinks,
        nodes: vec![sample_node("incoming", None)],
        groups: vec![],
        warnings: vec![],
    };
    (db, sub, report)
}

#[test]
fn refresh_preserves_user_edits_and_ignores_obsolete_responses() {
    let (db, sub, report) = refresh_fixture();
    let mut edited = sub.clone();
    edited.name = "renamed".into();
    edited.update_interval_mins = Some(120);
    db.upsert_subscription(&edited).unwrap();
    let info = crate::parser::SubscriptionUserInfo {
        download: Some(256),
        update_interval_mins: Some(60),
        ..Default::default()
    };
    db.commit_subscription_report(&sub, Some(&info), report.clone())
        .unwrap();
    let saved = db.get_subscription(&sub.id).unwrap().unwrap();
    assert_eq!(saved.name, edited.name);
    assert_eq!(saved.update_interval_mins, Some(120));
    assert_eq!(saved.download, Some(256));
    edited.url = "https://example.invalid/new".into();
    db.upsert_subscription(&edited).unwrap();
    assert!(db
        .commit_subscription_report(&sub, Some(&info), report.clone())
        .is_err());
    assert_eq!(db.get_subscription(&sub.id).unwrap(), Some(edited));
    db.delete_subscription(&sub.id).unwrap();
    assert!(db
        .commit_subscription_report(&sub, Some(&info), report)
        .is_err());
    assert!(db.list_subscriptions().unwrap().is_empty());
    assert!(db.list_nodes().unwrap().is_empty());
}

#[test]
fn group_write_failure_rolls_back_entire_refresh() {
    let (db, sub, mut report) = refresh_fixture();
    report.groups.push(NodeGroup {
        id: "group".into(),
        name: "example".into(),
        group_type: GroupType::Selector,
        node_ids: vec![report.nodes[0].id.clone()],
        test_url: None,
        interval_secs: None,
        sort_order: 0,
        ..Default::default()
    });
    db.conn.lock().execute_batch("CREATE TRIGGER fail_group BEFORE INSERT ON groups BEGIN SELECT RAISE(ABORT, 'test rollback'); END;").unwrap();
    assert!(db
        .commit_subscription_report(&sub, Some(&Default::default()), report)
        .is_err());
    assert!(db.list_nodes().unwrap().is_empty());
    assert!(db.list_groups().unwrap().is_empty());
    assert_eq!(db.get_subscription(&sub.id).unwrap(), Some(sub));
}

#[test]
fn routing_and_dns_mirrors_preserve_selection_and_roll_back_on_failure() {
    let db = Database::open_in_memory().unwrap();
    let app = AppSettings {
        ipv6: true,
        active_node_id: Some("chosen".into()),
        ..Default::default()
    };
    db.save_app_settings(&app).unwrap();
    let mut routing = db.get_routing_settings().unwrap();
    routing.mode = RoutingMode::Global;
    db.save_routing_settings_with_mode(&routing).unwrap();
    let mut dns = db.get_dns_settings().unwrap();
    dns.disable_ipv6 = true;
    db.save_dns_settings(&dns).unwrap();
    let saved = db.get_app_settings().unwrap();
    assert_eq!(saved.active_node_id, app.active_node_id);
    assert!(!saved.ipv6);
    assert_eq!(saved.routing_mode, RoutingMode::Global);
    db.conn.lock().execute_batch("CREATE TRIGGER fail_mirror BEFORE UPDATE ON settings WHEN NEW.key = 'app_settings' BEGIN SELECT RAISE(ABORT, 'test rollback'); END;").unwrap();
    routing.mode = RoutingMode::Direct;
    assert!(db.save_routing_settings_with_mode(&routing).is_err());
    assert_eq!(db.get_routing_settings().unwrap().mode, RoutingMode::Global);
}

#[test]
fn daily_totals_saturate_before_sqlite_promotes_to_real() {
    let db = Database::open_in_memory().unwrap();
    let mut batch = BTreeMap::new();
    batch.insert(
        "2026-01-01".into(),
        TrafficDelta {
            proxy_up: u64::MAX,
            ..Default::default()
        },
    );
    for _ in 0..2 {
        db.add_traffic_deltas_batch(&batch).unwrap();
    }
    assert_eq!(
        db.get_traffic_stats_summary(7, None)
            .unwrap()
            .all_time_totals
            .proxy_up,
        i64::MAX as u64
    );
}

impl Database {
    pub(crate) fn reject_traffic_deletions_for_test(&self) {
        self.conn.lock().execute_batch("CREATE TRIGGER fail_clear BEFORE DELETE ON traffic_daily_stats BEGIN SELECT RAISE(ABORT, 'test rollback'); END;").unwrap();
    }
}

#[test]
fn partial_settings_updates_never_replace_unreadable_rows_with_defaults() {
    for key in ["app_settings", "dns_settings", "routing_settings"] {
        let db = Database::open_in_memory().unwrap();
        let original = AppSettings::default();
        db.save_app_settings(&original).unwrap();
        db.conn.lock().execute(
            "INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?1, '{broken', 1)",
            [key],
        ).unwrap();
        let result = db.modify_app_settings_atomic(true, true, |app| {
            app.mixed_port = 17890;
            Ok((true, ()))
        });
        assert!(result.is_err(), "{key}");
        let raw: String = db
            .conn
            .lock()
            .query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                [key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(raw, "{broken");
        if key != "app_settings" {
            assert_eq!(db.get_app_settings_strict().unwrap(), original);
        }
    }
}

#[test]
fn policy_group_survives_refresh_and_matches_new_nodes() {
    use crate::service::groups::resolve_group_member_node_ids as members;
    let (db, sub, mut report) = refresh_fixture();
    let group = NodeGroup {
        id: "sub:source:manual".into(),
        name: "香港".into(),
        group_type: GroupType::UrlTest,
        filter_regex: Some("香港|HK".into()),
        exclude_regex: Some("过期".into()),
        subscription_id: Some(sub.id.clone()),
        tolerance_ms: Some(27),
        is_user_defined: true,
        ..Default::default()
    };
    db.save_user_group(&group, true).unwrap();
    assert!(db.save_user_group(&group, true).is_err());
    report.nodes[0].name = "HK".into();
    db.commit_subscription_report(&sub, Some(&Default::default()), report.clone())
        .unwrap();
    let first = db.list_nodes().unwrap();
    assert_eq!(members(&group, &first), vec![first[0].id.clone()]);
    let mut second = sample_node("new", None);
    second.name = "香港".into();
    second.port = 448;
    let mut excluded = sample_node("excluded", None);
    excluded.name = "香港 过期".into();
    excluded.port = 447;
    report.nodes = vec![second, excluded];
    db.commit_subscription_report(&sub, Some(&Default::default()), report)
        .unwrap();
    let persisted = db.get_group(&group.id).unwrap().unwrap();
    assert_eq!(group, persisted);
    assert_eq!(members(&persisted, &db.list_nodes().unwrap()), vec!["new"]);
    let mut routing = crate::model::RoutingSettings {
        scene_groups: crate::model::default_scene_groups(),
        ..Default::default()
    };
    routing.scene_groups[0].target_group_id = Some(group.id.clone());
    db.save_routing_settings(&routing).unwrap();
    assert!(db.delete_user_group(&group.id).is_err());
    routing.scene_groups[0].target_group_id = None;
    db.save_routing_settings(&routing).unwrap();
    db.delete_user_group(&group.id).unwrap();
    assert!(db.get_group(&group.id).unwrap().is_none());
    assert!(db.save_user_group(&group, false).is_err());
}

#[test]
fn concurrent_scene_changes_preserve_other_settings_and_reject_deleted_groups() {
    let db = Database::open_in_memory().unwrap();
    let original = db.get_routing_settings().unwrap();
    let mut new = original.clone();
    new.scene_routing_enabled = true;
    db.save_scene_changes(original.clone(), new.clone())
        .unwrap();
    assert!(db.save_scene_changes(original.clone(), original).is_err());
    let mut target = new.clone();
    target.scene_groups = crate::model::default_scene_groups();
    target.scene_groups[0].target_group_id = Some("deleted".into());
    let app = db.get_app_settings().unwrap();
    target.mode = crate::model::RoutingMode::Global;
    assert!(db.save_routing_settings(&target).is_err());
    assert!(db.save_routing_settings_with_mode(&target).is_err());
    assert_eq!(db.get_app_settings().unwrap(), app);
    assert!(db.save_scene_changes(new.clone(), target).is_err());
    assert_eq!(db.get_routing_settings().unwrap(), new);
}

#[test]
fn deleting_last_explicit_member_does_not_expand_a_filtered_policy() {
    let db = Database::open_in_memory().unwrap();
    let first = sample_node("first", None);
    let mut second = sample_node("second", None);
    second.port = 555;
    db.upsert_node(&first).unwrap();
    db.upsert_node(&second).unwrap();
    let group = NodeGroup {
        id: "policy".into(),
        name: "restricted".into(),
        node_ids: vec![first.id.clone()],
        filter_regex: Some("Test".into()),
        is_user_defined: true,
        ..Default::default()
    };
    db.save_user_group(&group, true).unwrap();
    db.delete_node(&first.id).unwrap();
    let stored = db.get_group("policy").unwrap().unwrap();
    assert!(crate::service::groups::resolve_group_member_node_ids(
        &stored,
        &db.list_nodes().unwrap()
    )
    .is_empty());
}

#[test]
fn corrupt_policy_group_members_do_not_become_unrestricted_filters() {
    let db = Database::open_in_memory().unwrap();
    let group = NodeGroup {
        id: "policy".into(),
        name: "restricted".into(),
        node_ids: vec!["explicit".into()],
        filter_regex: Some(".*".into()),
        is_user_defined: true,
        ..Default::default()
    };
    db.save_user_group(&group, true).unwrap();
    db.conn
        .lock()
        .execute("UPDATE groups SET node_ids_json='['", [])
        .unwrap();
    assert!(db.get_group(&group.id).is_err());
    assert!(db.list_groups().is_err());
}
