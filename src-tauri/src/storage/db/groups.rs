use crate::model::{GroupType, NodeGroup, ProxyNode};
use rusqlite::{params, OptionalExtension};

use super::{Database, StorageError, StorageResult};

impl Database {
    // ==================== Groups CRUD ====================

    pub fn upsert_group(&self, group: &NodeGroup) -> StorageResult<()> {
        let node_ids_json = serde_json::to_string(&group.node_ids)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO groups (id, name, group_type, node_ids_json, test_url, interval_secs, sort_order)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                group_type = excluded.group_type,
                node_ids_json = excluded.node_ids_json,
                test_url = excluded.test_url,
                interval_secs = excluded.interval_secs,
                sort_order = excluded.sort_order",
            params![
                group.id,
                group.name,
                group.group_type.as_str(),
                node_ids_json,
                group.test_url,
                group.interval_secs,
                group.sort_order,
            ],
        )?;
        Ok(())
    }

    pub fn get_group(&self, id: &str) -> StorageResult<Option<NodeGroup>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT id, name, group_type, node_ids_json, test_url, interval_secs, sort_order
             FROM groups WHERE id = ?1",
            params![id],
            Self::map_group_row,
        )
        .optional()
        .map_err(StorageError::from)
    }

    pub fn list_groups(&self) -> StorageResult<Vec<NodeGroup>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, name, group_type, node_ids_json, test_url, interval_secs, sort_order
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
        let conn = self.conn.lock();
        let affected = conn.execute("DELETE FROM groups WHERE id = ?1", params![id])?;
        Ok(affected > 0)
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
        let synced =
            Self::sync_groups_tx(&tx, subscription_id, parsed_nodes, saved_nodes, raw_groups)?;
        tx.commit()?;
        Ok(synced)
    }

    pub(super) fn sync_groups_tx(
        tx: &rusqlite::Transaction<'_>,
        subscription_id: Option<&str>,
        parsed_nodes: &[ProxyNode],
        saved_nodes: &[ProxyNode],
        raw_groups: Vec<NodeGroup>,
    ) -> StorageResult<Vec<NodeGroup>> {
        let mut saved_by_fp: std::collections::HashMap<String, String> =
            std::collections::HashMap::with_capacity(saved_nodes.len());
        for node in saved_nodes {
            saved_by_fp.insert(node.compute_fingerprint(), node.id.clone());
        }

        let mut id_map: std::collections::HashMap<String, String> =
            std::collections::HashMap::with_capacity(parsed_nodes.len());
        for node in parsed_nodes {
            let fp = node.compute_fingerprint();
            if let Some(saved_id) = saved_by_fp.get(&fp) {
                id_map.insert(node.id.clone(), saved_id.clone());
            }
        }

        let saved_id_set: std::collections::HashSet<&str> =
            saved_nodes.iter().map(|s| s.id.as_str()).collect();
        let mut synced = Vec::with_capacity(raw_groups.len());
        for mut grp in raw_groups {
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

        if let Some(sub_id) = subscription_id {
            let exact_prefix = format!("sub:{sub_id}:");
            tx.execute(
                "DELETE FROM groups WHERE substr(id, 1, length(?1)) = ?1",
                params![exact_prefix],
            )?;
        }
        for grp in &synced {
            let node_ids_json = serde_json::to_string(&grp.node_ids)?;
            tx.execute(
                    "INSERT INTO groups (id, name, group_type, node_ids_json, test_url, interval_secs, sort_order)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        group_type = excluded.group_type,
                        node_ids_json = excluded.node_ids_json,
                        test_url = excluded.test_url,
                        interval_secs = excluded.interval_secs,
                        sort_order = excluded.sort_order",
                    params![
                        grp.id,
                        grp.name,
                        grp.group_type.as_str(),
                        node_ids_json,
                        grp.test_url,
                        grp.interval_secs,
                        grp.sort_order,
                    ],
                )?;
        }

        Ok(synced)
    }

    fn map_group_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeGroup> {
        let group_type_str: String = row.get(2)?;
        let node_ids_json: String = row.get(3)?;
        let node_ids: Vec<String> = match serde_json::from_str(&node_ids_json) {
            Ok(ids) => ids,
            Err(err) => {
                let gid: String = row.get(0).unwrap_or_default();
                tracing::warn!(
                    target: "novaproxy::storage",
                    group_id = %gid,
                    error = %err,
                    "Failed to deserialize group node_ids_json; treating group as empty"
                );
                Vec::new()
            }
        };

        Ok(NodeGroup {
            id: row.get(0)?,
            name: row.get(1)?,
            group_type: GroupType::from_str_lossy(&group_type_str),
            node_ids,
            test_url: row.get(4)?,
            interval_secs: row.get(5)?,
            sort_order: row.get(6)?,
        })
    }
}
