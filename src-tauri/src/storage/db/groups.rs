use super::settings::{read_json_setting_conn, write_json_setting_tx, ROUTING_SETTINGS_KEY};
use crate::model::{GroupType, NodeGroup, ProxyNode, RoutingSettings};
use rusqlite::{params, OptionalExtension};
use std::collections::HashSet;

use super::{Database, StorageError, StorageResult};

impl Database {
    // ==================== Groups CRUD ====================

    pub fn upsert_group(&self, group: &NodeGroup) -> StorageResult<()> {
        Self::upsert_group_conn(&self.conn.lock(), group)
    }

    pub(super) fn upsert_group_conn(
        conn: &rusqlite::Connection,
        group: &NodeGroup,
    ) -> StorageResult<()> {
        let node_ids_json = serde_json::to_string(&group.node_ids)?;
        let affected = conn.execute(
            "INSERT INTO groups (id, name, group_type, node_ids_json, test_url, interval_secs, sort_order, filter_regex, exclude_regex, subscription_id, tolerance_ms, is_user_defined)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                group_type = excluded.group_type,
                node_ids_json = excluded.node_ids_json,
                test_url = excluded.test_url,
                interval_secs = excluded.interval_secs,
                sort_order = excluded.sort_order,
                filter_regex = excluded.filter_regex,
                exclude_regex = excluded.exclude_regex,
                subscription_id = excluded.subscription_id,
                tolerance_ms = excluded.tolerance_ms,
                is_user_defined = excluded.is_user_defined
             WHERE groups.is_user_defined = excluded.is_user_defined",
            params![
                group.id,
                group.name,
                group.group_type.as_str(),
                node_ids_json,
                group.test_url,
                group.interval_secs,
                group.sort_order,
                group.filter_regex, group.exclude_regex, group.subscription_id,
                group.tolerance_ms, group.is_user_defined,
            ],
        )?;
        if affected == 0 {
            return Err(StorageError::NotFound("Group ownership changed".into()));
        }
        Ok(())
    }

    pub fn get_group(&self, id: &str) -> StorageResult<Option<NodeGroup>> {
        let conn = self.read_conn.lock();
        conn.query_row(
            "SELECT id, name, group_type, node_ids_json, test_url, interval_secs, sort_order, filter_regex, exclude_regex, subscription_id, tolerance_ms, is_user_defined
             FROM groups WHERE id = ?1",
            params![id],
            Self::map_group_row,
        )
        .optional()
        .map_err(StorageError::from)
    }

    pub fn list_groups(&self) -> StorageResult<Vec<NodeGroup>> {
        Self::list_groups_conn(&self.read_conn.lock())
    }

    pub(super) fn list_groups_conn(conn: &rusqlite::Connection) -> StorageResult<Vec<NodeGroup>> {
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, group_type, node_ids_json, test_url, interval_secs, sort_order, filter_regex, exclude_regex, subscription_id, tolerance_ms, is_user_defined
             FROM groups ORDER BY sort_order ASC, created_at ASC",
        )?;
        let rows = stmt.query_map([], Self::map_group_row)?;
        let mut list = Vec::new();
        for row in rows {
            list.push(row?);
        }
        Ok(list)
    }

    pub fn delete_group(&self, id: &str) -> StorageResult<bool> {
        self.delete_group_checked(id, false)
    }

    /// Remaps parsed group `node_ids` against persisted node IDs (via node fingerprint),
    /// removes stale subscription-scoped groups on refresh, and persists surviving groups.
    pub fn sync_groups(
        &self,
        subscription_id: Option<&str>,
        parsed_nodes: &[ProxyNode],
        saved_nodes: &[ProxyNode],
        raw_groups: Vec<NodeGroup>,
    ) -> StorageResult<Vec<NodeGroup>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let (synced, _) = Self::sync_groups_tx(
            &tx,
            subscription_id,
            Self::group_keys(parsed_nodes, &raw_groups),
            saved_nodes,
            raw_groups,
        )?;
        tx.commit()?;
        Ok(synced)
    }

    pub(super) fn group_keys(nodes: &[ProxyNode], groups: &[NodeGroup]) -> Vec<(String, String)> {
        let ids: std::collections::HashSet<_> = groups.iter().flat_map(|g| &g.node_ids).collect();
        if ids.is_empty() {
            return Vec::new();
        }
        nodes
            .iter()
            .filter(|n| ids.contains(&n.id))
            .map(|n| (n.id.clone(), n.compute_fingerprint()))
            .collect()
    }

    pub(super) fn sync_groups_tx(
        tx: &rusqlite::Transaction<'_>,
        subscription_id: Option<&str>,
        keys: Vec<(String, String)>,
        saved_nodes: &[ProxyNode],
        raw_groups: Vec<NodeGroup>,
    ) -> StorageResult<(Vec<NodeGroup>, HashSet<String>)> {
        let synced = Self::map_subscription_groups(subscription_id, keys, saved_nodes, raw_groups);
        let mut removed = HashSet::new();
        if let Some(sub_id) = subscription_id {
            // Recreating a surviving group would fire ON DELETE SET NULL
            // for nodes that still belong to it.
            let exact_prefix = format!("sub:{sub_id}:");
            let keep: HashSet<_> = synced.iter().map(|g| g.id.as_str()).collect();
            let mut stmt = tx.prepare_cached(
                "SELECT id FROM groups WHERE is_user_defined = 0 AND substr(id, 1, length(?1)) = ?1",
            )?;
            for row in stmt.query_map([exact_prefix], |r| r.get::<_, String>(0))? {
                let id = row?;
                if !keep.contains(id.as_str()) {
                    removed.insert(id);
                }
            }
            let mut delete = tx.prepare_cached("DELETE FROM groups WHERE id=?1")?;
            for id in &removed {
                delete.execute([id])?;
            }
        }
        for grp in &synced {
            Self::upsert_group_conn(tx, grp)?;
        }

        Ok((synced, removed))
    }

    pub(super) fn map_subscription_groups(
        subscription_id: Option<&str>,
        keys: Vec<(String, String)>,
        saved_nodes: &[ProxyNode],
        raw_groups: Vec<NodeGroup>,
    ) -> Vec<NodeGroup> {
        let mut id_map = std::collections::HashMap::with_capacity(keys.len());
        if !keys.is_empty() {
            let saved_by_fp: std::collections::HashMap<_, _> = saved_nodes
                .iter()
                .map(|node| (node.compute_fingerprint(), &node.id))
                .collect();
            for (id, fp) in keys {
                if let Some(saved_id) = saved_by_fp.get(&fp) {
                    id_map.insert(id, (*saved_id).clone());
                }
            }
        }
        let saved_id_set: std::collections::HashSet<&str> =
            saved_nodes.iter().map(|s| s.id.as_str()).collect();
        let mut synced = Vec::with_capacity(raw_groups.len());
        for mut grp in raw_groups {
            grp.is_user_defined = false;
            if let Some(sub_id) = subscription_id {
                let prefix = format!("sub:{sub_id}:");
                if !grp.id.starts_with(&prefix) {
                    grp.id = format!("{prefix}{}", grp.id);
                }
            }

            let mut seen_ids = std::collections::HashSet::new();
            let mut mapped_ids = Vec::with_capacity(grp.node_ids.len());
            for nid in grp.node_ids {
                let mapped = id_map.get(&nid).cloned().unwrap_or(nid);
                if saved_id_set.contains(mapped.as_str()) && seen_ids.insert(mapped.clone()) {
                    mapped_ids.push(mapped);
                }
            }

            if !mapped_ids.is_empty() {
                grp.node_ids = mapped_ids;
                synced.push(grp);
            }
        }

        synced
    }

    fn map_group_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeGroup> {
        let group_type_str: String = row.get(2)?;
        let node_ids_json: String = row.get(3)?;
        // An empty vector opts a filtered policy into dynamic membership.
        // Corrupt explicit IDs must never broaden the candidate pool.
        let node_ids = serde_json::from_str(&node_ids_json).map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Text,
                "Invalid policy group membership".into(),
            )
        })?;

        Ok(NodeGroup {
            id: row.get(0)?,
            name: row.get(1)?,
            group_type: GroupType::from_str_lossy(&group_type_str),
            node_ids,
            test_url: row.get(4)?,
            interval_secs: row.get(5)?,
            sort_order: row.get(6)?,
            filter_regex: row.get(7)?,
            exclude_regex: row.get(8)?,
            subscription_id: row.get(9)?,
            tolerance_ms: row.get(10)?,
            is_user_defined: row.get(11)?,
        })
    }
}

impl Database {
    pub(crate) fn save_user_group(&self, group: &NodeGroup, creating: bool) -> StorageResult<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing = Self::list_groups_conn(&tx)?;
        if creating == existing.iter().any(|g| g.id == group.id)
            || existing.iter().any(|g| {
                g.id != group.id && g.is_user_defined && g.name.eq_ignore_ascii_case(&group.name)
            })
        {
            return Err(StorageError::NotFound("Missing or duplicate group".into()));
        }
        if let Some(id) = &group.subscription_id {
            tx.query_row("SELECT 1 FROM subscriptions WHERE id=?1", [id], |_| Ok(()))?;
        }
        Self::upsert_group_conn(&tx, group)?;
        tx.commit()?;
        Ok(())
    }

    /// Never overwrite an intervening GUI edit or bind a group deleted while
    /// computing the matching candidates. The caller has already read the nodes.
    pub(crate) fn save_scene_changes(
        &self,
        mut before: RoutingSettings,
        mut updated: RoutingSettings,
    ) -> StorageResult<()> {
        before.custom_rules.clear();
        updated.custom_rules.clear();
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut current: RoutingSettings = read_json_setting_conn(&tx, ROUTING_SETTINGS_KEY, true)?;
        current.custom_rules.clear();
        if current != before {
            return Err(StorageError::NotFound(
                "Routing settings changed during edit".into(),
            ));
        }
        Self::write_routing_settings_tx(&tx, &updated)?;
        tx.commit()?;
        Ok(())
    }

    /// Validate references and write in the same transaction across all routing editors.
    pub(super) fn write_routing_settings_tx(
        tx: &rusqlite::Transaction<'_>,
        updated: &RoutingSettings,
    ) -> StorageResult<()> {
        for group in updated
            .scene_groups
            .iter()
            .filter_map(|s| s.target_group_id.as_ref())
        {
            tx.query_row(
                "SELECT 1 FROM groups WHERE id=?1 AND is_user_defined=1",
                [group],
                |_| Ok(()),
            )?;
        }
        write_json_setting_tx(tx, ROUTING_SETTINGS_KEY, updated)
    }

    pub(crate) fn delete_user_group(&self, id: &str) -> StorageResult<()> {
        if !self.delete_group_checked(id, true)? {
            return Err(StorageError::NotFound("Missing user group".into()));
        }
        Ok(())
    }

    fn delete_group_checked(&self, id: &str, user_only: bool) -> StorageResult<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM groups WHERE id=?1 AND (?2=0 OR is_user_defined=1)",
            params![id, user_only],
        )?;
        if affected == 0 {
            return Ok(false);
        }
        let routing: RoutingSettings = read_json_setting_conn(&tx, ROUTING_SETTINGS_KEY, true)?;
        if routing
            .scene_groups
            .iter()
            .any(|s| s.target_group_id.as_deref().map(str::trim) == Some(id))
        {
            return Err(StorageError::NotFound("Group used by a scene".into()));
        }
        // A disabled rule is still an editable reference. Never silently
        // change its destination to the default proxy when it is re-enabled.
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM routing_rules WHERE action='tag' AND action_target=?1)",
            [crate::service::groups::tag(id)],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(StorageError::NotFound(
                "Group used by a routing rule".into(),
            ));
        }
        tx.commit()?;
        Ok(true)
    }
}
