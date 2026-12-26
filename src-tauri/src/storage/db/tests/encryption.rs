use super::*;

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
