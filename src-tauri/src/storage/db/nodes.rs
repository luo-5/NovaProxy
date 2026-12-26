use crate::model::ProxyNode;
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use zeroize::Zeroizing;

use super::{Database, StorageResult};

impl Database {
    // ==================== Nodes CRUD ====================

    pub fn upsert_node(&self, node: &ProxyNode) -> StorageResult<()> {
        self.upsert_node_conn(&self.conn.lock(), node)?;
        self.node_edits_tx.send_replace(());
        Ok(())
    }

    pub(super) fn upsert_node_conn(
        &self,
        conn: &rusqlite::Connection,
        node: &ProxyNode,
    ) -> StorageResult<()> {
        let fingerprint = node.compute_fingerprint();
        let plain_json = Zeroizing::new(serde_json::to_string(node)?);
        let node_json = self.encrypt_secret(&plain_json)?;
        let now = Utc::now().timestamp();
        conn.prepare_cached(
            "INSERT INTO nodes (
                id, name, server, port, protocol, subscription_id, group_id,
                fingerprint, latency_ms, sort_order, node_json, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                server = excluded.server,
                port = excluded.port,
                protocol = excluded.protocol,
                subscription_id = excluded.subscription_id,
                group_id = excluded.group_id,
                fingerprint = excluded.fingerprint,
                latency_ms = excluded.latency_ms,
                sort_order = excluded.sort_order,
                node_json = excluded.node_json,
                updated_at = excluded.updated_at",
        )?
        .execute(params![
            node.id,
            node.name,
            node.server,
            node.port,
            node.protocol.as_str(),
            node.subscription_id,
            node.group_id,
            fingerprint,
            node.latency,
            node.sort_order,
            node_json,
            now,
        ])?;
        Ok(())
    }

    pub fn node_display_name(&self, id: Option<&str>) -> StorageResult<Option<String>> {
        let id = id.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.conn.lock();
        if let Some(key) = id {
            if let Some(name) = conn
                .prepare_cached("SELECT name FROM nodes WHERE id=?1")?
                .query_row([key], |r| r.get(0))
                .optional()?
            {
                return Ok(Some(name));
            }
        }
        let mut stmt =
            conn.prepare_cached("SELECT name FROM nodes ORDER BY sort_order, created_at")?;
        let names = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for name in names {
            let name = name?;
            if id.is_none_or(|key| key == name.trim()) {
                return Ok(Some(name));
            }
        }
        Ok(None)
    }

    pub fn get_node(&self, id: &str) -> StorageResult<Option<ProxyNode>> {
        let conn = self.conn.lock();
        let row: Option<(String, Option<i64>, i32)> = conn
            .prepare_cached("SELECT node_json, latency_ms, sort_order FROM nodes WHERE id = ?1")?
            .query_row(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;

        match row {
            Some((stored_json, latency_ms, sort_order)) => {
                let json_str = Zeroizing::new(self.decrypt_secret(&stored_json)?);
                let mut node: ProxyNode = serde_json::from_str(&json_str)?;
                node.latency = latency_ms;
                node.sort_order = sort_order;
                Ok(Some(node))
            }
            None => Ok(None),
        }
    }

    pub(crate) fn edit_nodes_checked(
        &self,
        f: impl FnOnce(&mut Vec<ProxyNode>) -> Result<Vec<usize>, String>,
    ) -> Result<(), String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| "Database busy")?;
        let mut nodes = self
            .list_nodes_conn(&tx, true)
            .map_err(|_| "Cannot read nodes")?;
        for index in f(&mut nodes)? {
            self.upsert_node_conn(&tx, nodes.get(index).ok_or("Unknown node")?)
                .map_err(|_| "Cannot save node")?;
        }
        tx.commit().map_err(|_| "Cannot commit node")?;
        self.node_edits_tx.send_replace(());
        Ok(())
    }

    pub fn list_nodes(&self) -> StorageResult<Vec<ProxyNode>> {
        self.list_nodes_conn(&self.conn.lock(), false)
    }

    pub(super) fn list_nodes_conn(
        &self,
        conn: &rusqlite::Connection,
        strict: bool,
    ) -> StorageResult<Vec<ProxyNode>> {
        let mut stmt = conn.prepare_cached(
            "SELECT id, node_json, latency_ms, sort_order
             FROM nodes ORDER BY sort_order ASC, created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, i32>(3)?,
            ))
        })?;
        let mut nodes = Vec::new();
        for row in rows {
            let (row_id, stored_json, latency_ms, sort_order) = row?;
            let json_str = Zeroizing::new(self.decrypt_secret(&stored_json)?);
            match serde_json::from_str::<ProxyNode>(&json_str) {
                Ok(mut node) => {
                    node.latency = latency_ms;
                    node.sort_order = sort_order;
                    nodes.push(node);
                }
                Err(err) if strict => return Err(err.into()),
                Err(err) => {
                    tracing::warn!(
                        node_id = %row_id,
                        error = %err,
                        "Skipping corrupted node row during list_nodes"
                    );
                }
            }
        }
        Ok(nodes)
    }

    pub fn list_nodes_by_subscription(
        &self,
        subscription_id: &str,
    ) -> StorageResult<Vec<ProxyNode>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id, node_json, latency_ms, sort_order
             FROM nodes WHERE subscription_id = ?1 ORDER BY sort_order ASC, created_at ASC",
        )?;
        let rows = stmt.query_map(params![subscription_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, i32>(3)?,
            ))
        })?;
        let mut nodes = Vec::new();
        for row in rows {
            let (row_id, stored_json, latency_ms, sort_order) = row?;
            let json_str = Zeroizing::new(self.decrypt_secret(&stored_json)?);
            match serde_json::from_str::<ProxyNode>(&json_str) {
                Ok(mut node) => {
                    node.latency = latency_ms;
                    node.sort_order = sort_order;
                    nodes.push(node);
                }
                Err(err) => {
                    tracing::warn!(
                        node_id = %row_id,
                        subscription_id = %subscription_id,
                        error = %err,
                        "Skipping corrupted node row during list_nodes_by_subscription"
                    );
                }
            }
        }
        Ok(nodes)
    }

    pub fn delete_node(&self, id: &str) -> StorageResult<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let deleted_name: Option<String> = tx
            .query_row("SELECT name FROM nodes WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()?;
        let affected = tx.execute("DELETE FROM nodes WHERE id = ?1", params![id])?;
        if affected > 0 {
            // Warn if any remaining node references this deleted node as its `dialer_proxy`
            let mut dep_stmt = tx.prepare_cached("SELECT id, name, node_json FROM nodes")?;
            let dep_rows = dep_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in dep_rows.flatten() {
                let (dep_id, dep_name, stored_json) = row;
                let Ok(node_json) = self.decrypt_secret(&stored_json) else {
                    continue;
                };
                let node_json = Zeroizing::new(node_json);
                if let Ok(parsed) = serde_json::from_str::<ProxyNode>(&node_json) {
                    if let Some(dp) = parsed
                        .dialer_proxy
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if dp == id || deleted_name.as_deref().is_some_and(|n| n.trim() == dp) {
                            tracing::warn!(
                                target: "novaproxy::storage",
                                dependent_node_id = %dep_id,
                                dependent_node_name = %dep_name,
                                deleted_dialer_id = %id,
                                "Deleted node was referenced as dialer_proxy; affected chain will fail closed until updated"
                            );
                        }
                    }
                }
            }
            drop(dep_stmt);

            let group_rows: Vec<(String, String)> = {
                // User policies keep explicit IDs as a constraint. Removing the
                // last one could broaden a filtered policy to every matching node.
                let mut stmt = tx.prepare_cached(
                    "SELECT id, node_ids_json FROM groups WHERE is_user_defined = 0",
                )?;
                let iter = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                let mut rows = Vec::new();
                for r in iter {
                    rows.push(r?);
                }
                rows
            };
            for (gid, json_str) in group_rows {
                if let Ok(mut ids) = serde_json::from_str::<Vec<String>>(&json_str) {
                    let before = ids.len();
                    ids.retain(|nid| nid != id);
                    if ids.len() != before {
                        let updated_json = serde_json::to_string(&ids)?;
                        tx.execute(
                            "UPDATE groups SET node_ids_json = ?1 WHERE id = ?2",
                            params![updated_json, gid],
                        )?;
                    }
                }
            }
        }
        tx.commit()?;
        if affected > 0 {
            self.node_edits_tx.send_replace(());
        }
        Ok(affected > 0)
    }

    /// Incrementally synchronizes nodes for a subscription inside a single transaction:
    /// - Matches existing nodes by deterministic SHA-256 fingerprint
    /// - Preserves existing node `id`, custom `name`, `sort_order`, `latency`, and `group_id`
    /// - Removes obsolete nodes no longer present in the subscription
    pub fn sync_subscription_nodes(
        &self,
        subscription_id: &str,
        incoming_nodes: Vec<ProxyNode>,
    ) -> StorageResult<Vec<ProxyNode>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let merged = self.sync_subscription_nodes_tx(&tx, subscription_id, incoming_nodes)?;
        tx.commit()?;
        self.node_edits_tx.send_replace(());
        Ok(merged)
    }

    pub(super) fn sync_subscription_nodes_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        subscription_id: &str,
        incoming_nodes: Vec<ProxyNode>,
    ) -> StorageResult<Vec<ProxyNode>> {
        let existing = {
            let mut stmt = tx.prepare_cached(
                "SELECT node_json, latency_ms, sort_order FROM nodes
                 WHERE subscription_id = ?1
                 ORDER BY sort_order ASC, created_at ASC",
            )?;
            let rows = stmt.query_map(params![subscription_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, i32>(2)?,
                ))
            })?;
            let mut list = Vec::new();
            for row in rows {
                let (stored_json, latency_ms, sort_order) = row?;
                let json_str = Zeroizing::new(self.decrypt_secret(&stored_json)?);
                if let Ok(mut node) = serde_json::from_str::<ProxyNode>(&json_str) {
                    node.latency = latency_ms;
                    node.sort_order = sort_order;
                    list.push(node);
                }
            }
            list
        };
        let by_id: std::collections::HashMap<_, _> =
            existing.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut merged =
            crate::parser::merge_subscription_nodes(subscription_id, &existing, incoming_nodes);

        // Avoid sort_order interleaving across different subscriptions:
        // assign newly added nodes (or a brand-new subscription) a contiguous range after the current max.
        let global_max_sort: i32 = tx
            .query_row(
                "SELECT COALESCE(MAX(sort_order), -1) FROM nodes WHERE subscription_id IS NULL OR subscription_id != ?1",
                params![subscription_id],
                |r| r.get(0),
            )
            .unwrap_or(-1);
        let existing_max_sort: i32 = existing.iter().map(|n| n.sort_order).max().unwrap_or(-1);
        let mut next_sort = global_max_sort.max(existing_max_sort).saturating_add(1);
        for node in &mut merged {
            if !by_id.contains_key(node.id.as_str()) {
                node.sort_order = next_sort;
                next_sort = next_sort.saturating_add(1);
            }
        }

        let keep_ids: std::collections::HashSet<&str> =
            merged.iter().map(|n| n.id.as_str()).collect();

        for old in &existing {
            if !keep_ids.contains(old.id.as_str()) {
                tx.prepare_cached("DELETE FROM nodes WHERE id = ?1")?
                    .execute(params![old.id])?;
            }
        }

        // The fingerprint omits user metadata. Compare the complete hydrated row
        // before skipping serialization, AES-GCM encryption and the SQLite write.
        for node in &merged {
            if by_id.get(node.id.as_str()).copied() != Some(node) {
                self.upsert_node_conn(tx, node)?;
            }
        }

        Ok(merged)
    }

    /// Imports manually added or clipboard-pasted nodes with fingerprint deduplication
    pub fn import_manual_nodes(
        &self,
        incoming_nodes: Vec<ProxyNode>,
    ) -> StorageResult<Vec<ProxyNode>> {
        let deduped = crate::parser::deduplicate_nodes(incoming_nodes);
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        let all_existing = {
            let mut stmt = tx.prepare_cached(
                "SELECT node_json, latency_ms, sort_order FROM nodes
                 ORDER BY sort_order ASC, created_at ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, i32>(2)?,
                ))
            })?;
            let mut list = Vec::new();
            for row in rows {
                let (stored_json, latency_ms, sort_order) = row?;
                let json_str = Zeroizing::new(self.decrypt_secret(&stored_json)?);
                if let Ok(mut node) = serde_json::from_str::<ProxyNode>(&json_str) {
                    node.latency = latency_ms;
                    node.sort_order = sort_order;
                    list.push(node);
                }
            }
            list
        };
        let mut existing_manual_by_fp = std::collections::HashMap::new();
        let mut max_sort_order = all_existing
            .iter()
            .map(|n| n.sort_order)
            .max()
            .unwrap_or(-1);

        for node in &all_existing {
            if node.subscription_id.is_none() {
                existing_manual_by_fp.insert(node.compute_fingerprint(), node);
            }
        }

        let mut saved = Vec::with_capacity(deduped.len());
        for mut node in deduped {
            let fp = node.compute_fingerprint();
            if let Some(prev) = existing_manual_by_fp.get(&fp) {
                node.id = prev.id.clone();
                if !prev.name.trim().is_empty() {
                    node.name = prev.name.clone();
                }
                node.sort_order = prev.sort_order;
                node.latency = prev.latency;
                node.group_id = prev.group_id.clone();
            } else {
                max_sort_order += 1;
                node.sort_order = max_sort_order;
            }
            let plain_json = Zeroizing::new(serde_json::to_string(&node)?);
            let node_json = self.encrypt_secret(&plain_json)?;
            tx.execute(
                "INSERT INTO nodes (
                    id, name, server, port, protocol, subscription_id, group_id,
                    fingerprint, latency_ms, sort_order, node_json, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    server = excluded.server,
                    port = excluded.port,
                    protocol = excluded.protocol,
                    subscription_id = excluded.subscription_id,
                    group_id = excluded.group_id,
                    fingerprint = excluded.fingerprint,
                    latency_ms = excluded.latency_ms,
                    sort_order = excluded.sort_order,
                    node_json = excluded.node_json,
                    updated_at = excluded.updated_at",
                params![
                    node.id,
                    node.name,
                    node.server,
                    node.port,
                    node.protocol.as_str(),
                    node.subscription_id,
                    node.group_id,
                    fp,
                    node.latency,
                    node.sort_order,
                    node_json,
                    now,
                ],
            )?;
            saved.push(node);
        }
        tx.commit()?;
        if !saved.is_empty() {
            self.node_edits_tx.send_replace(());
        }
        Ok(saved)
    }
}

#[cfg(feature = "cli")]
impl Database {
    pub(crate) fn subscription_node_counts(
        &self,
    ) -> StorageResult<std::collections::HashMap<String, usize>> {
        let conn = self.conn.lock();
        let mut stmt=conn.prepare_cached("SELECT subscription_id, COUNT(*) FROM nodes WHERE subscription_id IS NOT NULL GROUP BY subscription_id")?;
        let counts = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(counts.collect::<Result<_, _>>()?)
    }
}
