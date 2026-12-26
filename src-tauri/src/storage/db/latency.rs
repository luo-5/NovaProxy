use crate::model::LatencyRecord;
use chrono::Utc;
use rusqlite::params;

use super::{Database, StorageResult};

impl Database {
    // ==================== Latency History & Updates ====================

    /// Records a new latency measurement and updates the node's latest latency column
    pub fn record_latency(
        &self,
        node_id: &str,
        latency_ms: Option<i64>,
        test_type: &str,
        error_msg: Option<&str>,
    ) -> StorageResult<LatencyRecord> {
        let now = Utc::now().timestamp_millis();
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        tx.execute(
            "UPDATE nodes SET latency_ms = ?1, updated_at = ?2 WHERE id = ?3",
            params![latency_ms, now / 1000, node_id],
        )?;

        tx.execute(
            "INSERT INTO latency_history (node_id, tested_at, latency_ms, test_type, error_msg)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![node_id, now, latency_ms, test_type, error_msg],
        )?;
        let id = tx.last_insert_rowid();
        // Periodically prune old latency_history rows (every 100 inserts) to bound DB growth
        if id % 100 == 0 {
            let cutoff_ms = now - 30 * 24 * 3600 * 1000;
            if let Err(err) = tx.execute(
                "DELETE FROM latency_history WHERE tested_at < ?1 OR id NOT IN (SELECT id FROM latency_history ORDER BY id DESC LIMIT 5000)",
                params![cutoff_ms],
            ) {
                tracing::warn!(
                    target: "novaproxy::storage",
                    error = %err,
                    "Failed to prune aged latency_history rows"
                );
            }
        }
        tx.commit()?;

        Ok(LatencyRecord {
            id,
            node_id: node_id.to_string(),
            tested_at: now,
            latency_ms,
            test_type: test_type.to_string(),
            error_msg: error_msg.map(ToString::to_string),
        })
    }

    /// Records a batch of latency measurements in a single SQLite transaction and prunes stale history.
    pub fn record_latencies_batch(
        &self,
        entries: &[(String, Option<i64>, String, Option<String>)],
    ) -> StorageResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let now = Utc::now().timestamp_millis();
        let now_secs = now / 1000;
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        {
            let mut update = tx.prepare_cached(
                "UPDATE nodes SET latency_ms = ?1, updated_at = ?2 WHERE id = ?3",
            )?;
            let mut insert = tx.prepare_cached(
                "INSERT INTO latency_history (node_id, tested_at, latency_ms, test_type, error_msg)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (node_id, latency_ms, test_type, error_msg) in entries {
                update.execute(params![latency_ms, now_secs, node_id])?;
                insert.execute(params![
                    node_id,
                    now,
                    latency_ms,
                    test_type,
                    error_msg.as_deref()
                ])?;
            }
        }
        let cutoff_ms = now - 30 * 24 * 3600 * 1000;
        if let Err(err) = tx.execute(
            "DELETE FROM latency_history WHERE tested_at < ?1 OR id NOT IN (SELECT id FROM latency_history ORDER BY id DESC LIMIT 5000)",
            params![cutoff_ms],
        ) {
            tracing::warn!(
                target: "novaproxy::storage",
                error = %err,
                "Failed to prune aged latency_history rows after batch write"
            );
        }
        tx.commit()?;
        Ok(())
    }

    /// Explicitly prunes `latency_history` to retain at most `max_rows` recent records.
    pub fn prune_latency_history(&self, max_rows: usize) -> StorageResult<usize> {
        let conn = self.conn.lock();
        let deleted = conn.execute(
            "DELETE FROM latency_history WHERE id NOT IN (SELECT id FROM latency_history ORDER BY id DESC LIMIT ?1)",
            params![max_rows as i64],
        )?;
        Ok(deleted)
    }

    pub fn get_latency_history(
        &self,
        node_id: &str,
        limit: usize,
    ) -> StorageResult<Vec<LatencyRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id, node_id, tested_at, latency_ms, test_type, error_msg
             FROM latency_history
             WHERE node_id = ?1
             ORDER BY tested_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![node_id, limit as i64], |r| {
            Ok(LatencyRecord {
                id: r.get(0)?,
                node_id: r.get(1)?,
                tested_at: r.get(2)?,
                latency_ms: r.get(3)?,
                test_type: r.get(4)?,
                error_msg: r.get(5)?,
            })
        })?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }
}
