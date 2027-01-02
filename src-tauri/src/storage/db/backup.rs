//! A consistent export snapshot and a single writer transaction per import.
//! Only connection-scoped helpers may run under the database mutex.
use super::{settings::*, Database, StorageError, StorageResult};
use crate::model::*;
use crate::service::backup::{BackupPayload, BackupRestoreMode, BackupRestoreSummary};
use rusqlite::{Transaction, TransactionBehavior};
use std::collections::{HashMap, HashSet};

impl Database {
    pub(crate) fn backup_snapshot(&self) -> StorageResult<BackupPayload> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let mut app_settings = read_json_setting_conn(&tx, APP_SETTINGS_KEY, true)?;
        decrypt_app_settings_from_storage(&self.secrets, &mut app_settings)?;
        let mut routing_settings: RoutingSettings =
            read_json_setting_conn(&tx, ROUTING_SETTINGS_KEY, true)?;
        routing_settings.custom_rules = Self::list_routing_rules_conn(&tx)?;
        let data = BackupPayload {
            _local_examples: serde::de::IgnoredAny,
            subscriptions: self.list_subscriptions_conn(&tx)?,
            nodes: self.list_nodes_conn(&tx, true)?,
            groups: Self::list_groups_conn(&tx)?,
            routing_settings,
            dns_settings: read_json_setting_conn(&tx, DNS_SETTINGS_KEY, true)?,
            app_settings,
        };
        tx.commit()?;
        Ok(data)
    }

    pub(crate) fn apply_backup(
        &self,
        mut data: BackupPayload,
        mode: BackupRestoreMode,
    ) -> StorageResult<BackupRestoreSummary> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match mode {
            BackupRestoreMode::Replace => {
                tx.execute_batch(
                    "DELETE FROM latency_history; DELETE FROM nodes;
                    DELETE FROM groups; DELETE FROM subscriptions; DELETE FROM routing_rules;
                    DELETE FROM settings WHERE key GLOB 'subscription_refresh:*';",
                )?;
                data.app_settings.ui_theme =
                    crate::model::settings::normalize_ui_theme_for_platform(
                        &data.app_settings.ui_theme,
                    );
                let settings = encrypt_app_settings_for_storage(&self.secrets, &data.app_settings)?;
                write_json_setting_tx(&tx, APP_SETTINGS_KEY, &settings)?;
                write_json_setting_tx(&tx, DNS_SETTINGS_KEY, &data.dns_settings)?;
                let mut routing = data.routing_settings.clone();
                routing.custom_rules.clear();
                write_json_setting_tx(&tx, ROUTING_SETTINGS_KEY, &routing)?;
            }
            BackupRestoreMode::Merge => self.prepare_merge(&tx, &mut data)?,
        }
        for sub in &data.subscriptions {
            self.upsert_subscription_conn(&tx, sub)?;
        }
        for group in &data.groups {
            Self::upsert_group_conn(&tx, group)?;
        }
        for node in &data.nodes {
            self.upsert_node_conn(&tx, node)?;
        }
        for rule in &data.routing_settings.custom_rules {
            Self::upsert_routing_rule_conn(&tx, rule)?;
        }
        tx.commit()?;
        drop(conn);
        self.settings_tx.send_replace(());
        self.notify_subscription_change();
        Ok(BackupRestoreSummary {
            subscriptions: data.subscriptions.len(),
            nodes: data.nodes.len(),
            groups: data.groups.len(),
            rules: data.routing_settings.custom_rules.len(),
        })
    }

    fn prepare_merge(&self, tx: &Transaction<'_>, data: &mut BackupPayload) -> StorageResult<()> {
        // Reconcile identifiers before inserting anything. Two unrelated databases
        // may reuse the same ID, or contain the same entity under different IDs.
        let subs = self.list_subscriptions_conn(tx)?;
        let mut sub_map = reconcile(
            &subs,
            &mut data.subscriptions,
            |s| &s.id,
            |s| &mut s.id,
            |s| s.url.clone(),
        );
        let mut nodes = self.list_nodes_conn(tx, true)?;
        // Pin legacy name-based chains before merging additional names. Record
        // changes in the same transaction, so a failed merge leaves no edits.
        let previous: Vec<_> = nodes.iter().map(|n| n.dialer_proxy.clone()).collect();
        crate::service::nodes::sanitize_chains_best_effort(&mut nodes);
        for (node, old) in nodes.iter().zip(previous) {
            if node.dialer_proxy != old {
                self.upsert_node_conn(tx, node)?;
            }
        }
        let source_edges: HashMap<_, _> = data
            .nodes
            .iter()
            .filter_map(|n| Some((n.id.clone(), n.dialer_proxy.clone()?)))
            .collect();
        let mut node_map = reconcile(
            &nodes,
            &mut data.nodes,
            |n| &n.id,
            |n| &mut n.id,
            ProxyNode::compute_fingerprint,
        );
        check_merged_upstreams(&source_edges, &node_map, &nodes, &data.nodes)?;
        let local_nodes: HashSet<_> = nodes.iter().map(|n| n.id.as_str()).collect();
        let local_subs: HashSet<_> = subs.iter().map(|s| s.id.as_str()).collect();
        // Rewrite only a stale reference that aliases a real ID on this device.
        // Retain the explicit constraint even when no referenced member remains.
        let scoped_id =
            |mapping: &mut HashMap<String, String>, existing: &HashSet<&str>, id: &str| {
                mapping
                    .entry(id.to_owned())
                    .or_insert_with(|| {
                        if existing.contains(id) {
                            uuid::Uuid::new_v4().to_string()
                        } else {
                            id.to_owned()
                        }
                    })
                    .clone()
            };
        let groups = Self::list_groups_conn(tx)?;
        let mut occupied: HashSet<_> = groups.iter().map(|g| g.id.clone()).collect();
        let mut renamed_groups = HashMap::new();
        for group in &mut data.groups {
            if let Some(s) = &mut group.subscription_id {
                *s = scoped_id(&mut sub_map, &local_subs, s);
            }
            // Imported groups use a scoped key. Keep refresh/deletion associated
            // with the destination subscription after a cross-device merge.
            let original = group.id.clone();
            if !group.is_user_defined {
                if let Some((id, suffix)) = group
                    .id
                    .strip_prefix("sub:")
                    .and_then(|s| s.split_once(':'))
                {
                    let new = scoped_id(&mut sub_map, &local_subs, id);
                    let mut mapped = format!("sub:{new}:{suffix}");
                    // Distinct source subscriptions may merge by URL. Preserve
                    // the prefix as well as each group's individual identity.
                    while occupied.contains(&mapped) {
                        mapped = format!("sub:{new}:{}", uuid::Uuid::new_v4());
                    }
                    group.id = mapped;
                }
            }
            while !occupied.insert(group.id.clone()) {
                group.id = uuid::Uuid::new_v4().to_string();
            }
            renamed_groups.insert(original, group.id.clone());
            let mut seen = HashSet::new();
            group.node_ids = group
                .node_ids
                .iter()
                .map(|id| scoped_id(&mut node_map, &local_nodes, id))
                .filter(|id| seen.insert(id.clone()))
                .collect();
        }
        let deduped = reconcile(
            &groups,
            &mut data.groups,
            |g| &g.id,
            |g| &mut g.id,
            |g| {
                // Provider default groups commonly share a label. Deduplication
                // by name alone redirects rules into a different subscription.
                let scope = if g.is_user_defined {
                    "policy"
                } else {
                    g.id.strip_prefix("sub:")
                        .and_then(|s| s.split_once(':'))
                        .map_or("import", |(id, _)| id)
                };
                format!("{}:{scope}:{}", g.is_user_defined, g.name.trim())
            },
        );
        // Compose the two maps from original identifiers, including the
        // source-specific prefixes used to derive routing rule target tags.
        let mut group_map = renamed_groups;
        for id in group_map.values_mut() {
            *id = remap(&deduped, id)?;
        }
        for node in &mut data.nodes {
            if let Some(id) = &mut node.subscription_id {
                *id = remap(&sub_map, id)?;
            }
            if let Some(id) = &mut node.dialer_proxy {
                *id = remap(&node_map, id)?;
            }
            if let Some(id) = &mut node.group_id {
                *id = remap(&group_map, id)?;
            }
        }
        // Deduplication can collapse a chain onto itself, even for a valid input.
        let local_count = nodes.len();
        nodes.append(&mut data.nodes);
        crate::service::nodes::validate_chains(&nodes)
            .map_err(|_| StorageError::NotFound("Invalid merged chain".into()))?;
        data.nodes = nodes.split_off(local_count);
        let tags: HashMap<_, _> = group_map
            .iter()
            .map(|(from, to)| {
                (
                    crate::service::groups::tag(from),
                    crate::service::groups::tag(to),
                )
            })
            .collect();
        // A dangling source tag must not silently acquire a destination
        // group just because the two databases reused an identifier.
        let local_tags: HashSet<_> = groups
            .iter()
            .map(|g| crate::service::groups::tag(&g.id))
            .collect();
        for rule in &mut data.routing_settings.custom_rules {
            if let RuleAction::Tag(tag) = &mut rule.action {
                if local_tags.contains(tag) && !tags.contains_key(tag) {
                    return Err(StorageError::NotFound(
                        "备份中的规则引用了缺失的策略组".into(),
                    ));
                }
                if let Some(mapped) = tags
                    .get(tag)
                    .or_else(|| node_map.get(tag))
                    .or_else(|| group_map.get(tag))
                {
                    *tag = mapped.clone();
                }
            }
        }
        let rules = Self::list_routing_rules_conn(tx)?;
        reconcile(
            &rules,
            &mut data.routing_settings.custom_rules,
            |r| &r.id,
            |r| &mut r.id,
            rule_merge_key,
        );
        if let Some(mut order) = rules.iter().map(|r| r.sort_order).max() {
            for rule in &mut data.routing_settings.custom_rules {
                order = order
                    .checked_add(1)
                    .ok_or_else(|| StorageError::NotFound("备份合并后规则排序号超出上限".into()))?;
                rule.sort_order = order;
            }
        }
        Ok(())
    }
}

fn rule_merge_key(r: &RuleItem) -> String {
    let pat = match r.rule_type {
        RuleType::Domain | RuleType::DomainSuffix => {
            r.pattern.trim().trim_matches('.').to_ascii_lowercase()
        }
        RuleType::DomainRegex | RuleType::ProcessName => r.pattern.trim().to_owned(),
        _ => r.pattern.trim().to_ascii_lowercase(),
    };
    format!("{}:{pat}", r.rule_type.as_str())
}

// Fingerprints describe endpoints, not their dialer chains. If a new node's
// upstream deduplicates to a local proxy with a different route, fail the
// transaction instead of silently losing or adding a hop. Standalone local
// duplicates still win, and shared tails are only checked once.
fn check_merged_upstreams(
    edges: &HashMap<String, String>,
    ids: &HashMap<String, String>,
    local: &[ProxyNode],
    incoming: &[ProxyNode],
) -> StorageResult<()> {
    if edges.is_empty() {
        return Ok(());
    }
    let mut merged: HashMap<_, _> = local
        .iter()
        .map(|n| (&n.id, n.dialer_proxy.as_ref()))
        .collect();
    for node in incoming {
        merged.insert(
            &node.id,
            node.dialer_proxy.as_ref().and_then(|id| ids.get(id)),
        );
    }
    let mut checked = HashSet::new();
    for mut id in incoming.iter().filter_map(|n| n.dialer_proxy.as_ref()) {
        while checked.insert(id) {
            let expected = edges.get(id);
            let actual = ids.get(id).and_then(|dest| merged.get(dest));
            if actual.copied() != Some(expected.and_then(|next| ids.get(next))) {
                return Err(StorageError::NotFound("Conflicting merged chain".into()));
            }
            let Some(next) = expected else { break };
            id = next;
        }
    }
    Ok(())
}

fn remap(map: &HashMap<String, String>, id: &str) -> StorageResult<String> {
    map.get(id)
        .cloned()
        .ok_or_else(|| StorageError::NotFound("Invalid backup reference".into()))
}

fn reconcile<T>(
    existing: &[T],
    incoming: &mut Vec<T>,
    id: impl Fn(&T) -> &String,
    id_mut: impl Fn(&mut T) -> &mut String,
    key: impl Fn(&T) -> String,
) -> HashMap<String, String> {
    let mut occupied: HashSet<_> = existing.iter().map(&id).cloned().collect();
    let mut seen: HashMap<_, _> = existing
        .iter()
        .map(|item| (key(item), id(item).clone()))
        .collect();
    let mut mapping = HashMap::new();
    incoming.retain_mut(|item| {
        let original = id(item).clone();
        let fingerprint = key(item);
        if let Some(dest) = seen.get(&fingerprint) {
            mapping.insert(original, dest.clone());
            return false;
        }
        while !occupied.insert(id(item).clone()) {
            *id_mut(item) = uuid::Uuid::new_v4().to_string();
        }
        mapping.insert(original, id(item).clone());
        seen.insert(fingerprint, id(item).clone());
        true
    });
    mapping
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub(id: &str) -> Subscription {
        serde_json::from_value(serde_json::json!({
            "id":id,"name":id,"url":"https://example.org/source"
        }))
        .unwrap()
    }

    #[test]
    fn replace_rolls_back_even_after_deletions() {
        let source = Database::open_in_memory().unwrap();
        source.upsert_subscription(&sub("old")).unwrap();
        let node = crate::parser::parse_share_link("socks5://127.0.0.1:1080#backup").unwrap();
        source.upsert_node(&node).unwrap();
        let dest = Database::open_in_memory().unwrap();
        dest.upsert_subscription(&sub("local")).unwrap();
        let app = AppSettings {
            mixed_port: 17777,
            ..Default::default()
        };
        dest.save_app_settings(&app).unwrap();
        dest.conn.lock().execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON nodes BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
        assert!(dest
            .apply_backup(
                source.backup_snapshot().unwrap(),
                BackupRestoreMode::Replace
            )
            .is_err());
        assert_eq!(dest.list_subscriptions().unwrap(), vec![sub("local")]);
        assert_eq!(dest.get_app_settings_strict().unwrap(), app);
    }

    #[test]
    fn orphan_policy_tags_cannot_capture_an_unrelated_destination_group() {
        let src = Database::open_in_memory().unwrap();
        let dest = Database::open_in_memory().unwrap();
        dest.upsert_group(&NodeGroup {
            id: "same-id".into(),
            name: "local".into(),
            is_user_defined: true,
            ..Default::default()
        })
        .unwrap();
        src.upsert_subscription(&sub("incoming")).unwrap();
        let mut data = src.backup_snapshot().unwrap();
        data.routing_settings.custom_rules.push(RuleItem {
            id: "orphan".into(),
            enabled: true,
            rule_type: RuleType::Domain,
            pattern: "example.org".into(),
            action: RuleAction::Tag(crate::service::groups::tag("same-id")),
            description: None,
            sort_order: 0,
        });
        assert!(dest.apply_backup(data, BackupRestoreMode::Merge).is_err());
        assert!(dest.list_subscriptions().unwrap().is_empty());
        assert!(dest.list_routing_rules().unwrap().is_empty());
        assert_eq!(dest.list_groups().unwrap()[0].name, "local");
    }

    #[test]
    fn merge_never_broadens_a_group_with_only_stale_members() {
        let src = Database::open_in_memory().unwrap();
        let dst = Database::open_in_memory().unwrap();
        let mut local = crate::parser::parse_share_link("socks5://127.0.0.1:1080#local").unwrap();
        local.id = "deleted".into();
        dst.upsert_node(&local).unwrap();
        let group = NodeGroup {
            id: "scope".into(),
            name: "stale".into(),
            node_ids: vec!["deleted".into()],
            filter_regex: Some(".*".into()),
            is_user_defined: true,
            ..Default::default()
        };
        src.upsert_group(&group).unwrap();
        dst.apply_backup(src.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
            .unwrap();
        let merged = dst.get_group("scope").unwrap().unwrap();
        assert_eq!(merged.node_ids.len(), 1);
        assert!(
            crate::service::groups::resolve_group_member_node_ids(&merged, &[local]).is_empty()
        );
    }

    #[test]
    fn merge_pins_destination_names_and_rolls_back_if_a_hop_would_be_dropped() {
        let source = Database::open_in_memory().unwrap();
        let dest = Database::open_in_memory().unwrap();
        let mut upstream = crate::parser::parse_share_link("socks5://127.0.0.1:1080#up").unwrap();
        upstream.id = "local".into();
        upstream.dialer_proxy = Some("direct".into());
        dest.upsert_node(&upstream).unwrap();
        let mut legacy = upstream.clone();
        legacy.id = "legacy".into();
        legacy.name = "legacy".into();
        legacy.port = 1081;
        legacy.dialer_proxy = Some("up".into());
        dest.upsert_node(&legacy).unwrap();
        let mut extra = upstream.clone();
        extra.id = "extra".into();
        extra.port = 1082;
        extra.dialer_proxy = None;
        source.upsert_node(&extra).unwrap();
        upstream.id = "remote".into();
        upstream.dialer_proxy = Some(extra.id.clone());
        source.upsert_node(&upstream).unwrap();
        let mut child = extra.clone();
        child.id = "child".into();
        child.port = 1083;
        child.dialer_proxy = Some(upstream.id.clone());
        source.upsert_node(&child).unwrap();
        assert!(dest
            .apply_backup(source.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
            .is_err());
        assert!(dest.get_node("extra").unwrap().is_none());
        assert_eq!(dest.get_node("legacy").unwrap().unwrap(), legacy);
        upstream.dialer_proxy = None;
        source.upsert_node(&upstream).unwrap();
        dest.apply_backup(source.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
            .unwrap();
        for id in ["legacy", "child"] {
            assert_eq!(
                dest.get_node(id).unwrap().unwrap().dialer_proxy.as_deref(),
                Some("local")
            );
        }
        assert!(dest
            .get_node("local")
            .unwrap()
            .unwrap()
            .dialer_proxy
            .is_none());
    }

    #[test]
    fn scoped_group_merge_preserves_each_rule_target_when_urls_collide() {
        let source = Database::open_in_memory().unwrap();
        let dest = Database::open_in_memory().unwrap();
        dest.upsert_subscription(&sub("local")).unwrap();
        for name in ["a", "b"] {
            source.upsert_subscription(&sub(name)).unwrap();
            let id = format!("sub:{name}:group");
            source
                .upsert_group(&NodeGroup {
                    id: id.clone(),
                    name: name.into(),
                    ..Default::default()
                })
                .unwrap();
            source
                .upsert_routing_rule(&RuleItem {
                    id: name.into(),
                    enabled: true,
                    rule_type: RuleType::Domain,
                    pattern: format!("{name}.example.org"),
                    action: RuleAction::Tag(crate::service::groups::tag(&id)),
                    description: None,
                    sort_order: 0,
                })
                .unwrap();
        }
        for expected in [2, 0] {
            let added = dest
                .apply_backup(source.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
                .unwrap();
            assert_eq!((added.groups, added.rules), (expected, expected));
        }
        let groups = dest.list_groups().unwrap();
        for rule in dest.list_routing_rules().unwrap() {
            let group = groups.iter().find(|g| g.name == rule.id).unwrap();
            assert!(group.id.starts_with("sub:local:"));
            assert_eq!(
                rule.action,
                RuleAction::Tag(crate::service::groups::tag(&group.id))
            );
        }
    }

    #[test]
    fn merge_preserves_local_ids_preferences_and_remaps_chains() {
        let source = Database::open_in_memory().unwrap();
        source.upsert_subscription(&sub("remote")).unwrap();
        let dest = Database::open_in_memory().unwrap();
        dest.upsert_subscription(&sub("local")).unwrap();
        let mut upstream =
            crate::parser::parse_share_link("socks5://127.0.0.1:1080#backup").unwrap();
        upstream.id = "up".into();
        upstream.subscription_id = Some("remote".into());
        source.upsert_node(&upstream).unwrap();
        let mut child = upstream.clone();
        child.id = "child".into();
        child.dialer_proxy = Some(upstream.id.clone());
        child.port += 1;
        source.upsert_node(&child).unwrap();
        let group = NodeGroup {
            id: "group".into(),
            name: "testing".into(),
            subscription_id: Some("remote".into()),
            node_ids: vec!["up".into(), "child".into()],
            is_user_defined: true,
            ..Default::default()
        };
        source.upsert_group(&group).unwrap();
        // Reuse the incoming child ID for the local upstream.
        upstream.id = "child".into();
        upstream.subscription_id = Some("local".into());
        dest.upsert_node(&upstream).unwrap();
        let app = AppSettings {
            mixed_port: 17777,
            ..Default::default()
        };
        dest.save_app_settings(&app).unwrap();
        for expected in [1, 0] {
            let res = dest
                .apply_backup(source.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
                .unwrap();
            assert_eq!(
                (res.subscriptions, res.nodes, res.groups),
                (0, expected, expected)
            );
        }
        let group = dest.list_groups().unwrap().pop().unwrap();
        assert_eq!(group.subscription_id.as_deref(), Some("local"));
        assert_eq!(group.node_ids[0], "child");
        let added = dest.get_node(&group.node_ids[1]).unwrap().unwrap();
        assert_eq!(added.subscription_id.as_deref(), Some("local"));
        assert_eq!(added.dialer_proxy.as_deref(), Some("child"));
        assert_eq!(dest.get_app_settings().unwrap(), app);
        assert_eq!(dest.list_nodes().unwrap().len(), 2);
    }

    #[test]
    fn merge_keeps_same_named_groups_in_distinct_subscriptions_and_maps_raw_tags() {
        let source = Database::open_in_memory().unwrap();
        let dest = Database::open_in_memory().unwrap();
        let mut local = sub("local");
        local.url = "https://example.net/other".into();
        dest.upsert_subscription(&local).unwrap();
        dest.upsert_group(&NodeGroup {
            id: "sub:local:auto".into(),
            name: "自动选择".into(),
            ..Default::default()
        })
        .unwrap();
        let mut incoming = sub("local");
        incoming.url = "https://example.org/new".into();
        source.upsert_subscription(&incoming).unwrap();
        source
            .upsert_group(&NodeGroup {
                id: "sub:local:auto".into(),
                name: "自动选择".into(),
                ..Default::default()
            })
            .unwrap();
        source
            .upsert_routing_rule(&RuleItem {
                id: "raw".into(),
                enabled: true,
                rule_type: RuleType::Domain,
                pattern: "example.org".into(),
                action: RuleAction::Tag("sub:local:auto".into()),
                description: None,
                sort_order: 7,
            })
            .unwrap();
        for expected in [1, 0] {
            let added = dest
                .apply_backup(source.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
                .unwrap();
            assert_eq!((added.groups, added.rules), (expected, expected));
        }
        let groups = dest.list_groups().unwrap();
        assert_eq!(groups.len(), 2);
        let mapped = groups.iter().find(|g| g.id != "sub:local:auto").unwrap();
        assert_eq!(
            dest.list_routing_rules().unwrap()[0].action,
            RuleAction::Tag(mapped.id.clone())
        );
    }

    #[test]
    fn merge_order_overflow_rolls_back_related_entities() {
        let source = Database::open_in_memory().unwrap();
        let dest = Database::open_in_memory().unwrap();
        source.upsert_subscription(&sub("new")).unwrap();
        for (db, id) in [(&source, "new"), (&dest, "old")] {
            db.upsert_routing_rule(&RuleItem {
                id: id.into(),
                enabled: true,
                rule_type: RuleType::Domain,
                pattern: format!("{id}.org"),
                action: RuleAction::Direct,
                description: None,
                sort_order: i32::MAX,
            })
            .unwrap();
        }
        assert!(dest
            .apply_backup(source.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
            .is_err());
        assert!(dest.list_subscriptions().unwrap().is_empty());
        assert_eq!(dest.list_routing_rules().unwrap().len(), 1);
    }

    #[test]
    fn merge_preserves_preset_and_shared_description_rules() {
        let source = Database::open_in_memory().unwrap();
        let dest = Database::open_in_memory().unwrap();
        let preset = crate::service::routing_presets::RoutingPreset::find("dev").unwrap();
        let added = preset.merge(&source, false).unwrap();
        assert_eq!(added.len(), 8);
        for (idx, pattern) in ["a.example.org", "b.example.org"].iter().enumerate() {
            source
                .upsert_routing_rule(&RuleItem {
                    id: format!("work-{idx}"),
                    enabled: true,
                    rule_type: RuleType::DomainSuffix,
                    pattern: (*pattern).into(),
                    action: RuleAction::Proxy,
                    description: Some("工作".into()),
                    sort_order: 10 + idx as i32,
                })
                .unwrap();
        }
        let local = RuleItem {
            id: "local-0".into(),
            enabled: true,
            rule_type: RuleType::DomainSuffix,
            pattern: "local.invalid".into(),
            action: RuleAction::Direct,
            description: Some("工作".into()),
            sort_order: 5,
        };
        dest.upsert_routing_rule(&local).unwrap();

        let first = dest
            .apply_backup(source.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
            .unwrap();
        assert_eq!(first.rules, 10);
        let merged = dest.list_routing_rules().unwrap();
        assert_eq!(merged.len(), 11);
        assert_eq!(merged[0], local);
        assert!(merged[1..]
            .iter()
            .enumerate()
            .all(|(i, r)| { r.sort_order == 6 + i as i32 }));

        let second = dest
            .apply_backup(source.backup_snapshot().unwrap(), BackupRestoreMode::Merge)
            .unwrap();
        assert_eq!(second.rules, 0);
        assert_eq!(dest.list_routing_rules().unwrap().len(), 11);
    }
}
