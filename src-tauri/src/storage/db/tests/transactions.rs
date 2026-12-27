use super::*;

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

fn refresh_revision(db: &Database, sub: &Subscription) -> String {
    db.subscription_refresh_snapshot(&sub.id)
        .unwrap()
        .unwrap()
        .1
}

#[test]
fn refresh_preserves_user_edits_and_ignores_obsolete_responses() {
    let (db, sub, report) = refresh_fixture();
    let rev = refresh_revision(&db, &sub);
    let mut edited = sub.clone();
    edited.name = "renamed".into();
    edited.update_interval_mins = Some(120);
    db.upsert_subscription(&edited).unwrap();
    let info = crate::parser::SubscriptionUserInfo {
        download: Some(256),
        update_interval_mins: Some(60),
        ..Default::default()
    };
    db.commit_subscription_report(&sub, Some((&info, &rev)), report.clone())
        .unwrap();
    let saved = db.get_subscription(&sub.id).unwrap().unwrap();
    assert_eq!(saved.name, edited.name);
    assert_eq!(saved.update_interval_mins, Some(120));
    assert_eq!(saved.download, Some(256));
    edited.url = "https://example.invalid/new".into();
    db.upsert_subscription(&edited).unwrap();
    assert!(db
        .commit_subscription_report(&sub, Some((&info, &rev)), report.clone())
        .is_err());
    assert_eq!(db.get_subscription(&sub.id).unwrap(), Some(edited));
    db.delete_subscription(&sub.id).unwrap();
    assert!(db
        .commit_subscription_report(&sub, Some((&info, &rev)), report)
        .is_err());
    assert!(db.list_subscriptions().unwrap().is_empty());
    assert!(db.list_nodes().unwrap().is_empty());
}

#[test]
fn group_write_failure_rolls_back_entire_refresh() {
    let (db, sub, mut report) = refresh_fixture();
    let rev = refresh_revision(&db, &sub);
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
        .commit_subscription_report(&sub, Some((&Default::default(), &rev)), report)
        .is_err());
    assert!(db.list_nodes().unwrap().is_empty());
    assert!(db.list_groups().unwrap().is_empty());
    assert_eq!(refresh_revision(&db, &sub), rev);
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
    let rev = refresh_revision(&db, &sub);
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
    db.commit_subscription_report(&sub, Some((&Default::default(), &rev)), report.clone())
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
    let (sub, rev) = db.subscription_refresh_snapshot(&sub.id).unwrap().unwrap();
    db.commit_subscription_report(&sub, Some((&Default::default(), &rev)), report)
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

#[test]
fn selection_cleanup_rechecks_reimported_ids_and_legacy_names() {
    let db = Database::open_in_memory().unwrap();
    let mut node = crate::parser::parse_share_link("socks5://example.org:1080#sample").unwrap();
    node.name = "　测试线路　".into();
    db.upsert_node(&node).unwrap();
    let select = |value: &str| {
        db.modify_app_settings_atomic(false, false, |s| {
            s.active_node_id = Some(value.to_owned());
            Ok((true, ()))
        })
        .unwrap()
    };
    select("测试线路");
    db.clear_deleted_selection(None).unwrap();
    assert_eq!(
        db.get_app_settings().unwrap().active_node_id.as_deref(),
        Some("测试线路")
    );
    assert!(db.reconcile_start_selection(None, true).unwrap());
    assert!(db.reconcile_start_selection(Some(&node.id), false).unwrap());
    assert!(db.get_app_settings().unwrap().active_node_id.as_deref() == Some("测试线路"));
    select("obsolete");
    assert!(!db.reconcile_start_selection(None, true).unwrap());
    assert!(db.get_app_settings().unwrap().active_node_id.is_none());
    assert!(db.reconcile_start_selection(Some(&node.id), false).unwrap());
    db.clear_deleted_selection(Some(&node.id)).unwrap();
    assert!(db.get_app_settings().unwrap().active_node_id.as_deref() == Some(node.id.as_str()));
}

#[test]
fn refresh_fallback_rechecks_names_and_both_ids_in_the_settings_transaction() {
    let db = Database::open_in_memory().unwrap();
    let mut old = sample_node("old", None);
    old.name = "　旧线路　".into();
    let next = sample_node("next", None);
    db.upsert_node(&old).unwrap();
    db.upsert_node(&next).unwrap();
    let select = |value: &str| {
        db.modify_app_settings_atomic(false, false, |s| {
            s.active_node_id = Some(value.to_owned());
            Ok((true, ()))
        })
        .unwrap()
    };
    let check = |before: &str, after: Option<&str>| {
        db.reconcile_refresh_selection(before, Some(&next.id))
            .unwrap();
        assert_eq!(
            db.get_app_settings().unwrap().active_node_id.as_deref(),
            after
        );
    };

    // Refreshing an unrelated source must preserve a valid legacy name.
    select("旧线路");
    check("旧线路", Some("旧线路"));
    // A new command won the race after the fallback candidate was chosen.
    select("manual");
    check("old", Some("manual"));
    // A second refresh reintroduced the original ID.
    select("old");
    check("old", Some("old"));
    db.delete_node("old").unwrap();
    check("old", Some("next"));
    // The candidate disappeared too. Do not persist another dangling ID.
    select("old");
    db.delete_node("next").unwrap();
    check("old", None);
}

#[test]
fn subscription_refresh_preserves_surviving_groups_and_clears_deleted_references() {
    let (db, sub, mut report) = refresh_fixture();
    let group = NodeGroup {
        id: format!("sub:{}:primary", sub.id),
        name: "primary".into(),
        node_ids: vec![report.nodes[0].id.clone()],
        ..Default::default()
    };
    db.upsert_group(&group).unwrap();
    let mut node = report.nodes[0].clone();
    node.subscription_id = Some(sub.id.clone());
    node.group_id = Some(group.id.clone());
    db.upsert_node(&node).unwrap();
    report.groups.push(group);
    let refreshed = db
        .commit_subscription_report(&sub, None, report.clone())
        .unwrap();
    assert_eq!(refreshed.nodes[0].group_id, node.group_id);
    assert_eq!(
        db.get_node(&node.id).unwrap().unwrap().group_id,
        node.group_id
    );

    report.groups.clear();
    let refreshed = db
        .commit_subscription_report(&sub, None, report.clone())
        .unwrap();
    assert!(db.list_groups().unwrap().is_empty());
    assert!(refreshed.nodes[0].group_id.is_none());
    assert!(db.get_node(&node.id).unwrap().unwrap().group_id.is_none());
    assert!(db.list_nodes().unwrap()[0].group_id.is_none());
    assert!(db.list_nodes_by_subscription(&sub.id).unwrap()[0]
        .group_id
        .is_none());
    assert!(db.backup_snapshot().unwrap().nodes[0].group_id.is_none());

    // Force an actual write so a stale group ID would violate the foreign key.
    report.nodes[0].port += 1;
    let again = db.commit_subscription_report(&sub, None, report).unwrap();
    assert!(again.nodes[0].group_id.is_none());
}

#[test]
fn manual_reimport_does_not_resurrect_deleted_policy_membership() {
    let db = Database::open_in_memory().unwrap();
    let mut node = sample_node("manual", None);
    let group = NodeGroup {
        id: "policy".into(),
        name: "policy".into(),
        node_ids: vec![node.id.clone()],
        is_user_defined: true,
        ..Default::default()
    };
    db.save_user_group(&group, true).unwrap();
    node.group_id = Some(group.id.clone());
    db.upsert_node(&node).unwrap();
    db.delete_user_group(&group.id).unwrap();
    let saved = db
        .import_manual_nodes(vec![sample_node("fresh", None)])
        .unwrap();
    assert_eq!(saved[0].id, node.id);
    assert!(saved[0].group_id.is_none());
}

#[test]
fn unreadable_inventory_rolls_back_refresh_without_notifying_observers() {
    let (db, sub, report) = refresh_fixture();
    let node = sample_node("stale", Some(&sub.id));
    db.upsert_node(&node).unwrap();
    let corrupt = db.encrypt_secret("{invalid").unwrap();
    db.conn
        .lock()
        .execute("UPDATE nodes SET node_json=?1", [corrupt])
        .unwrap();
    let changes = db.subscription_changes();
    let mut edited = sub.clone();
    edited.name = "not committed".into();
    assert!(db
        .commit_subscription_report(&edited, None, report)
        .is_err());
    assert_eq!(db.get_subscription(&sub.id).unwrap(), Some(sub));
    assert!(db.get_node("incoming").unwrap().is_none());
    assert!(db.get_node(&node.id).is_err());
    assert!(!changes.has_changed().unwrap());
}

#[test]
fn node_order_overflow_rolls_back_manual_and_subscription_imports() {
    let (db, sub, mut report) = refresh_fixture();
    let mut full = sample_node("last", None);
    full.sort_order = i32::MAX - 1;
    db.upsert_node(&full).unwrap();
    report.nodes[0].port = 444;
    let mut another = sample_node("another", None);
    another.port = 445;
    report.nodes.push(another);
    let changes = db.node_edits();
    assert!(db.import_manual_nodes(report.nodes.clone()).is_err());
    assert!(db.sync_subscription_nodes(&sub.id, report.nodes).is_err());
    assert_eq!(db.list_nodes().unwrap(), [full]);
    assert!(!changes.has_changed().unwrap());
}

fn domain_rule(id: &str, sort_order: i32) -> RuleItem {
    RuleItem {
        id: id.into(),
        enabled: true,
        rule_type: RuleType::Domain,
        pattern: format!("{id}.example.org"),
        action: RuleAction::Proxy,
        description: None,
        sort_order,
    }
}

#[test]
fn stale_or_duplicate_rule_orders_never_commit_partial_priorities() {
    let db = Database::open_in_memory().unwrap();
    let original = vec![
        domain_rule("a", 0),
        domain_rule("b", 1),
        domain_rule("c", 2),
    ];
    for rule in &original {
        db.upsert_routing_rule(rule).unwrap();
    }
    for ids in [
        vec!["b", "a"],
        vec!["b", "a", "b"],
        vec!["b", "a", "deleted"],
    ] {
        let ids = ids.into_iter().map(String::from).collect::<Vec<_>>();
        assert!(db.reorder_routing_rules(&ids).is_err());
        assert_eq!(db.list_routing_rules().unwrap(), original);
    }
}

#[test]
fn deleting_a_policy_and_saving_a_rule_are_mutually_exclusive_in_either_order() {
    let db = Database::open_in_memory().unwrap();
    let group = NodeGroup {
        id: "g".into(),
        name: "policy".into(),
        node_ids: vec!["node".into()],
        is_user_defined: true,
        ..Default::default()
    };
    db.save_user_group(&group, true).unwrap();
    let mut rule = domain_rule("custom", 0);
    rule.action = RuleAction::Tag(crate::service::groups::tag(&group.id));
    for enabled in [true, false] {
        rule.enabled = enabled;
        db.upsert_routing_rule(&rule).unwrap();
        assert!(db.delete_user_group(&group.id).is_err());
        assert!(db.delete_group(&group.id).is_err());
        assert_eq!(db.get_group(&group.id).unwrap().as_ref(), Some(&group));
    }
    let mut detached = rule.clone();
    detached.action = RuleAction::Direct;
    db.upsert_routing_rule(&detached).unwrap();
    db.delete_user_group(&group.id).unwrap();
    assert!(db.upsert_routing_rule(&rule).is_err());
    assert_eq!(db.list_routing_rules().unwrap(), [detached]);
}

#[test]
fn empty_refresh_preserves_nodes_groups_metadata_and_observers() {
    let (db, sub, mut report) = refresh_fixture();
    let rev = refresh_revision(&db, &sub);
    report.groups.push(NodeGroup {
        id: "providers".into(),
        name: "代理".into(),
        node_ids: vec![report.nodes[0].id.clone()],
        ..Default::default()
    });
    db.commit_subscription_report(&sub, Some((&Default::default(), &rev)), report)
        .unwrap();
    let (saved, rev) = db.subscription_refresh_snapshot(&sub.id).unwrap().unwrap();
    let groups = db.list_groups().unwrap();
    let nodes = db.list_nodes().unwrap();
    assert_eq!(groups.len(), 1);
    let changed = db.subscription_changes();
    for text in ["proxies: []", r#"{"outbounds":[{"type":"direct"}]}"#] {
        let empty = crate::parser::parse_subscription_content(text).unwrap();
        assert!(db
            .commit_subscription_report(&saved, Some((&Default::default(), &rev)), empty)
            .is_err());
        assert_eq!(db.list_nodes().unwrap(), nodes);
        assert_eq!(db.list_groups().unwrap(), groups);
        assert_eq!(db.get_subscription(&sub.id).unwrap().as_ref(), Some(&saved));
        assert!(!changed.has_changed().unwrap());
    }
}

#[test]
fn late_refresh_cannot_overwrite_a_peer_commit() {
    let (db, sub, mut report) = refresh_fixture();
    let rev = refresh_revision(&db, &sub);
    db.commit_subscription_report(&sub, Some((&Default::default(), &rev)), report.clone())
        .unwrap();
    let changed = db.subscription_changes();
    let nodes = db.list_nodes().unwrap();
    report.nodes[0].port = 9999;
    assert!(db
        .commit_subscription_report(&sub, Some((&Default::default(), &rev)), report)
        .is_err());
    assert_eq!(db.list_nodes().unwrap(), nodes);
    assert!(!changed.has_changed().unwrap());
}

#[test]
fn same_second_refresh_checks_revision_even_when_timestamp_and_source_match() {
    let (db, sub, mut report) = refresh_fixture();
    let first = refresh_revision(&db, &sub);
    assert_eq!(first, refresh_revision(&db, &sub));
    db.commit_subscription_report(&sub, Some((&Default::default(), &first)), report.clone())
        .unwrap();
    // Reproduce an identical seconds timestamp deterministically, independent
    // of where a wall-clock second rolls over during this test.
    let (same_second, second) = db.subscription_refresh_snapshot(&sub.id).unwrap().unwrap();
    assert_ne!(first, second);
    let nodes = db.list_nodes().unwrap();
    let changed = db.subscription_changes();
    report.nodes[0].port = 9999;
    assert!(db
        .commit_subscription_report(
            &same_second,
            Some((&Default::default(), &first)),
            report.clone()
        )
        .is_err());
    assert!(!changed.has_changed().unwrap());
    assert_eq!(nodes, db.list_nodes().unwrap());
    db.commit_subscription_report(&same_second, Some((&Default::default(), &second)), report)
        .unwrap();
    assert_eq!(db.list_nodes().unwrap()[0].port, 9999);
}

#[test]
fn restore_or_recreate_invalidates_inflight_refresh_even_on_first_fetch() {
    use crate::service::backup::BackupRestoreMode;
    let (db, sub, report) = refresh_fixture();
    let before = db.backup_snapshot().unwrap();
    let first = refresh_revision(&db, &sub);
    let pending = db
        .plan_subscription_refresh(
            sub.clone(),
            first.clone(),
            report.clone(),
            Default::default(),
            None,
        )
        .unwrap();
    db.apply_backup(before, BackupRestoreMode::Replace).unwrap();
    assert!(pending.commit(&db, None).is_err());
    assert!(db
        .commit_subscription_report(&sub, Some((&Default::default(), &first)), report.clone())
        .is_err());
    let second = refresh_revision(&db, &sub);
    assert_ne!(first, second);
    db.delete_subscription(&sub.id).unwrap();
    db.upsert_subscription(&sub).unwrap();
    assert!(db
        .commit_subscription_report(&sub, Some((&Default::default(), &second)), report)
        .is_err());
    assert_ne!(second, refresh_revision(&db, &sub));
    assert!(db.list_nodes().unwrap().is_empty());
}

#[test]
fn subscription_preview_scrubs_active_replacement_and_policy_names() {
    let (db, sub, mut report) = refresh_fixture();
    let mut old = sample_node("old", Some(&sub.id));
    old.name = "office password=FAKEpassword".into();
    old.port = 4003;
    db.upsert_node(&old).unwrap();
    db.save_app_settings(&AppSettings {
        active_node_id: Some(old.id.clone()),
        ..Default::default()
    })
    .unwrap();
    db.save_user_group(
        &NodeGroup {
            id: "policy".into(),
            name: "office https://example.invalid/s/FAKEpath".into(),
            node_ids: vec![old.id],
            is_user_defined: true,
            ..Default::default()
        },
        true,
    )
    .unwrap();
    report.nodes[0].name = "backup token=FAKEtoken".into();
    let revision = refresh_revision(&db, &sub);
    let preview = db
        .plan_subscription_refresh(sub, revision, report, Default::default(), None)
        .unwrap()
        .preview;
    assert!(preview.active_node_removed && preview.high_impact);
    assert!(preview
        .active_node_name
        .as_deref()
        .unwrap()
        .contains("office"));
    assert!(preview
        .replacement_node_name
        .as_deref()
        .unwrap()
        .contains("backup"));
    assert!(preview.affected_policy_groups[0].contains("office"));
    assert!(!serde_json::to_string(&preview).unwrap().contains("FAKE"));
}

#[test]
fn subscription_preview_matches_merged_inventory_and_selection() {
    let (db, sub, mut report) = refresh_fixture();
    let rev = refresh_revision(&db, &sub);
    let mut keep = sample_node("keep", Some(&sub.id));
    keep.port = 4001;
    keep.latency = Some(7);
    let mut changed = sample_node("changed", Some(&sub.id));
    changed.port = 4002;
    let mut removed = sample_node("old", Some(&sub.id));
    removed.port = 4003;
    let mut relay = sample_node("relay", None);
    relay.dialer_proxy = Some(removed.id.clone());
    let mut downstream = sample_node("downstream", None);
    downstream.dialer_proxy = Some(relay.name.clone());
    for n in [&keep, &changed, &removed, &relay, &downstream] {
        db.upsert_node(n).unwrap();
    }
    let group = NodeGroup {
        id: "policy".into(),
        name: "原有分组".into(),
        node_ids: vec![removed.id.clone()],
        is_user_defined: true,
        ..Default::default()
    };
    db.save_user_group(&group, true).unwrap();
    db.save_app_settings(&AppSettings {
        active_node_id: Some(removed.id.clone()),
        ..Default::default()
    })
    .unwrap();
    changed.port = 4004;
    for mut n in [keep.clone(), changed.clone()] {
        n.id = format!("new-{}", n.id);
        n.latency = None;
        report.nodes.push(n);
    }
    report.nodes.push(report.nodes[0].clone()); // Duplicate provider row.
    let plan = db
        .plan_subscription_refresh(sub.clone(), rev.clone(), report, Default::default(), None)
        .unwrap();
    let p = &plan.preview;
    assert_eq!(
        (
            p.added_count,
            p.removed_count,
            p.updated_count,
            p.unchanged_count
        ),
        (1, 1, 1, 1)
    );
    assert!(p.high_impact && p.active_node_removed);
    assert_eq!(p.active_node_name.as_ref(), Some(&removed.name));
    assert_eq!(p.replacement_node_name.as_ref(), Some(&keep.name));
    assert_eq!(p.affected_policy_groups, [group.name]);
    assert_eq!(p.affected_relay_chains, 2);
    assert_eq!(p.source_revision, rev);
    assert_eq!(
        db.get_app_settings().unwrap().active_node_id.as_ref(),
        Some(&removed.id)
    );
    let saved = plan.commit(&db, None).unwrap();
    assert_eq!(saved.nodes.len(), 3);
    assert!(saved.nodes.contains(&keep));
    assert!(saved.nodes.contains(&changed));
    assert_eq!(db.get_app_settings().unwrap().active_node_id, Some(keep.id));
    assert_ne!(refresh_revision(&db, &sub), rev);
}

#[test]
fn subscription_preview_is_read_only_and_rejects_empty_remote() {
    let (db, sub, mut report) = refresh_fixture();
    let mut old = sample_node("old", Some(&sub.id));
    old.port = 4822;
    db.upsert_node(&old).unwrap();
    let changes = || {
        db.conn
            .lock()
            .query_row("SELECT total_changes()", [], |row| row.get::<_, u64>(0))
            .unwrap()
    };
    let before = changes();
    let (source, rev) = db.read_refresh_source(&sub.id, false).unwrap().unwrap();
    let preview = db
        .plan_subscription_refresh(source, rev, report.clone(), Default::default(), None)
        .unwrap()
        .preview;
    assert_eq!((preview.added_count, preview.removed_count), (1, 1));
    assert!(!preview.high_impact);
    assert_eq!(changes(), before);
    report.nodes.clear();
    let plan = db
        .plan_subscription_refresh(
            sub.clone(),
            refresh_revision(&db, &sub),
            report,
            Default::default(),
            None,
        )
        .unwrap();
    assert!(plan.preview.high_impact);
    assert!(
        matches!(plan.commit(&db,None),Err(StorageError::NotFound(s)) if s.contains("已保留原有节点"))
    );
    assert_eq!(db.list_nodes().unwrap(), [old]);
}

#[test]
fn subscription_preview_rejects_races_across_source_selection_and_dependents() {
    let (db, mut sub, report) = refresh_fixture();
    let rev = refresh_revision(&db, &sub);
    let mut old = sample_node("old", Some(&sub.id));
    old.port = 4812;
    db.upsert_node(&old).unwrap();
    let preview = |source: &Subscription, running: Option<&str>| {
        db.plan_subscription_refresh(
            source.clone(),
            rev.clone(),
            report.clone(),
            Default::default(),
            running,
        )
        .unwrap()
    };
    let stale = |plan: SubscriptionRefreshPlan| {
        assert!(
            matches!(plan.commit(&db,None),Err(StorageError::NotFound(s)) if s=="订阅或关联设置已更改，请重新预览")
        );
    };
    let plan = preview(&sub, Some(&old.id));
    assert!(plan.preview.active_node_removed && plan.preview.high_impact);
    stale(plan);
    let plan = preview(&sub, None);
    sub.name = "改名".into();
    db.upsert_subscription(&sub).unwrap();
    stale(plan);
    let plan = preview(&sub, None);
    let group = NodeGroup {
        id: "policy".into(),
        name: "动态分组".into(),
        filter_regex: Some("incoming".into()),
        is_user_defined: true,
        ..Default::default()
    };
    db.save_user_group(&group, true).unwrap();
    stale(plan);
    let plan = preview(&sub, None);
    assert!(plan.preview.high_impact);
    assert_eq!(plan.preview.affected_policy_groups, [group.name]);
    let mut relay = sample_node("relay", None);
    relay.dialer_proxy = Some(old.id.clone());
    db.upsert_node(&relay).unwrap();
    stale(plan);
    let plan = preview(&sub, None);
    assert_eq!(plan.preview.affected_relay_chains, 1);
    // Scheduled refresh can still commit directly; the pending manual ticket cannot replay it.
    db.commit_subscription_report(&sub, Some((&Default::default(), &rev)), report)
        .unwrap();
    stale(plan);
    assert!(db.list_nodes().unwrap().iter().all(|n| n.id != old.id));
}

#[test]
fn subscription_preview_remaps_imported_groups_and_rolls_back_selection_on_write_failure() {
    let (db, sub, mut report) = refresh_fixture();
    report.groups.push(NodeGroup {
        id: "remote".into(),
        name: "出口".into(),
        node_ids: vec![report.nodes[0].id.clone()],
        ..Default::default()
    });
    let first = db
        .commit_subscription_report(&sub, None, report.clone())
        .unwrap();
    let old = first.nodes[0].id.clone();
    db.save_app_settings(&AppSettings {
        active_node_id: Some(old.clone()),
        ..Default::default()
    })
    .unwrap();
    let rev = refresh_revision(&db, &sub);
    // Parsers assign fresh IDs on each download. The effective group is unchanged.
    report.nodes[0].id = "other".into();
    report.groups[0].node_ids = vec!["other".into()];
    let plan = db
        .plan_subscription_refresh(
            sub.clone(),
            rev.clone(),
            report.clone(),
            Default::default(),
            None,
        )
        .unwrap();
    assert!(!plan.preview.high_impact);
    assert_eq!(plan.preview.unchanged_count, 1);
    report.nodes[0].port = 444;
    report.nodes[0].name = "另一条线路".into();
    let plan = db
        .plan_subscription_refresh(sub.clone(), rev.clone(), report, Default::default(), None)
        .unwrap();
    assert!(plan.preview.high_impact && plan.preview.active_node_removed);
    assert_eq!(plan.preview.affected_policy_groups, ["出口"]);
    db.conn.lock().execute_batch("CREATE TRIGGER fail_group BEFORE INSERT ON groups BEGIN SELECT RAISE(ABORT, 'test rollback'); END;").unwrap();
    assert!(matches!(
        plan.commit(&db, None),
        Err(StorageError::Sqlite(_))
    ));
    assert_eq!(db.get_app_settings().unwrap().active_node_id, Some(old));
    assert_eq!(db.list_nodes().unwrap(), first.nodes);
    assert_eq!(refresh_revision(&db, &sub), rev);
}

#[test]
fn corrupt_examples_do_not_echo_an_unknown_protocol_in_storage_logs() {
    use crate::service::expectations::{Edit, ExpectationError};
    let db = Database::open_in_memory().unwrap();
    let mut item = serde_json::json!({"target":"office.invalid", "expected_action":"direct"});
    item["proto"] = "FAKE-private-value".into();
    db.conn.lock().execute(
        "INSERT INTO settings(key, value_json, updated_at) VALUES ('routing_expectations', ?1, 1)",
        [serde_json::json!([item]).to_string()],
    ).unwrap();
    let dir = crate::test_support::WorkDir::new();
    let path = dir.0.join("settings.log");
    let subscriber = tracing_subscriber::fmt()
        .with_writer(std::sync::Mutex::new(std::fs::File::create(&path).unwrap()))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        assert_eq!(
            db.routing_examples(true, Edit::List),
            Err(ExpectationError::Storage)
        );
    });
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains("routing_expectations"));
    assert!(!text.contains("FAKE-private-value"));
}
