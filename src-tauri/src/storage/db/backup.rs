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
                    DELETE FROM groups; DELETE FROM subscriptions; DELETE FROM routing_rules;",
                )?;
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
        let mut node_map = reconcile(
            &nodes,
            &mut data.nodes,
            |n| &n.id,
            |n| &mut n.id,
            ProxyNode::compute_fingerprint,
        );
        let local_nodes: HashSet<_> = nodes.iter().map(|n| n.id.as_str()).collect();
        let local_subs: HashSet<_> = subs.iter().map(|s| s.id.as_str()).collect();
        // Rewrite only a stale reference that aliases a real ID on this device.
        // Retain the explicit constraint even when no referenced member remains.
        let scoped_id =
            |mapping: &mut HashMap<String, String>, existing: &HashSet<&str>, id: &String| {
                mapping
                    .entry(id.clone())
                    .or_insert_with(|| {
                        if existing.contains(id.as_str()) {
                            uuid::Uuid::new_v4().to_string()
                        } else {
                            id.clone()
                        }
                    })
                    .clone()
            };
        let mut renamed_groups = HashMap::new();
        for group in &mut data.groups {
            if let Some(s) = &mut group.subscription_id {
                *s = scoped_id(&mut sub_map, &local_subs, s);
            }
            // Imported groups use a scoped key. Keep refresh/deletion associated
            // with the destination subscription after a cross-device merge.
            if !group.is_user_defined {
                if let Some((id, suffix)) = group
                    .id
                    .strip_prefix("sub:")
                    .and_then(|s| s.split_once(':'))
                {
                    if let Some(new) = sub_map.get(id) {
                        let mapped = format!("sub:{new}:{suffix}");
                        renamed_groups.insert(group.id.clone(), mapped.clone());
                        group.id = mapped;
                    }
                }
            }
            let mut seen = HashSet::new();
            group.node_ids = group
                .node_ids
                .iter()
                .map(|id| scoped_id(&mut node_map, &local_nodes, id))
                .filter(|id| seen.insert(id.clone()))
                .collect();
        }
        let groups = Self::list_groups_conn(tx)?;
        let group_map = reconcile(
            &groups,
            &mut data.groups,
            |g| &g.id,
            |g| &mut g.id,
            |g| g.name.trim().to_owned(),
        );
        for node in &mut data.nodes {
            if let Some(id) = &mut node.subscription_id {
                *id = remap(&sub_map, id)?;
            }
            if let Some(id) = &mut node.dialer_proxy {
                *id = remap(&node_map, id)?;
            }
            if let Some(id) = &mut node.group_id {
                *id = remap(&group_map, renamed_groups.get(id).unwrap_or(id))?;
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
        for rule in &mut data.routing_settings.custom_rules {
            if let RuleAction::Tag(tag) = &mut rule.action {
                if let Some(mapped) = tags.get(tag).or_else(|| node_map.get(tag)) {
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
            |r| {
                r.description
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| format!("name:{s}"))
                    .unwrap_or_else(|| format!("{}:{}", r.rule_type.as_str(), r.pattern.trim()))
            },
        );
        Ok(())
    }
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
}
