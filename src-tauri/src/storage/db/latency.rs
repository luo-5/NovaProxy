use crate::model::{LatencyRecord, ProxyNode};
use chrono::Utc;
use rusqlite::params;

use super::{Database, StorageResult};

type ProbeEntry = (String, Option<i64>, String, Option<String>);

// Legacy SQLite files may have a sentinel, a fractional value or even
// non-numeric text in the optional cache. Never discard the node for it.
pub(super) fn cached_latency(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<Option<i64>> {
    Ok(match row.get_ref(column)? {
        rusqlite::types::ValueRef::Integer(ms) if ms >= 0 => Some(ms),
        _ => None,
    })
}

fn successful_latency(ms: Option<i64>, error: Option<&str>) -> Option<i64> {
    ms.filter(|value| *value >= 0 && error.is_none_or(str::is_empty))
}

fn prune_latency_history_conn(
    conn: &rusqlite::Connection,
    cutoff_ms: i64,
    max_rows: usize,
) -> rusqlite::Result<()> {
    // Two separate index-backed deletes avoid an unindexed full scan from `OR id NOT IN (...)`.
    conn.prepare_cached("DELETE FROM latency_history WHERE tested_at < ?1")?
        .execute(params![cutoff_ms])?;
    if max_rows == 0 {
        conn.prepare_cached("DELETE FROM latency_history")?
            .execute([])?;
    } else {
        conn.prepare_cached(
            "DELETE FROM latency_history WHERE id < (SELECT id FROM latency_history ORDER BY id DESC LIMIT 1 OFFSET ?1)",
        )?
        .execute(params![(max_rows - 1) as i64])?;
    }
    Ok(())
}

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
        let latency_ms = successful_latency(latency_ms, error_msg);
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
            if let Err(err) = prune_latency_history_conn(&tx, cutoff_ms, 5000) {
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
        self.write_measurements(entries, None).map(|_| ())
    }

    /// Validate and persist a probe snapshot in one transaction. Return only the indices
    /// still belonging to the measured nodes, including their prior latency values.
    pub(crate) fn record_probe_results(
        &self,
        expected: &[ProxyNode],
        entries: &[ProbeEntry],
    ) -> StorageResult<Vec<usize>> {
        self.write_measurements(entries, Some(expected))
    }

    fn write_measurements(
        &self,
        entries: &[ProbeEntry],
        expected: Option<&[ProxyNode]>,
    ) -> StorageResult<Vec<usize>> {
        let mut accepted = Vec::with_capacity(entries.len());
        if entries.is_empty() {
            return Ok(accepted);
        }
        let now = Utc::now().timestamp_millis();
        let now_secs = now / 1000;
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        {
            let mut read = tx.prepare_cached(
                "SELECT node_json, latency_ms, sort_order, group_id FROM nodes WHERE id = ?1",
            )?;
            let mut update = tx.prepare_cached(
                "UPDATE nodes SET latency_ms = ?1, updated_at = ?2 WHERE id = ?3",
            )?;
            let mut insert = tx.prepare_cached(
                "INSERT INTO latency_history (node_id, tested_at, latency_ms, test_type, error_msg)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (index, (node_id, latency_ms, test_type, error_msg)) in entries.iter().enumerate() {
                if let Some(snapshot) = expected {
                    let mut rows = read.query([node_id])?;
                    let Some(row) = rows.next()? else { continue };
                    if snapshot.get(index) != Some(&self.node_from_row(row)?) {
                        continue;
                    }
                }
                let latency_ms = successful_latency(*latency_ms, error_msg.as_deref());
                accepted.push(index);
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
        if expected.is_some()
            && (accepted.is_empty() || (accepted.len() == 1 && tx.last_insert_rowid() % 100 != 0))
        {
            tx.commit()?;
            return Ok(accepted);
        }
        let cutoff_ms = now - 30 * 24 * 3600 * 1000;
        if let Err(err) = prune_latency_history_conn(&tx, cutoff_ms, 5000) {
            tracing::warn!(
                target: "novaproxy::storage",
                error = %err,
                "Failed to prune aged latency_history rows after batch write"
            );
        }
        tx.commit()?;
        Ok(accepted)
    }

    /// Explicitly prunes `latency_history` to retain at most `max_rows` recent records.
    pub fn prune_latency_history(&self, max_rows: usize) -> StorageResult<usize> {
        let conn = self.conn.lock();
        let deleted = if max_rows == 0 {
            conn.execute("DELETE FROM latency_history", [])?
        } else {
            conn.execute(
                "DELETE FROM latency_history WHERE id < (SELECT id FROM latency_history ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                params![(max_rows - 1) as i64],
            )?
        };
        Ok(deleted)
    }

    pub fn get_latency_history(
        &self,
        node_id: &str,
        limit: usize,
    ) -> StorageResult<Vec<LatencyRecord>> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id, node_id, tested_at, latency_ms, test_type, error_msg
             FROM latency_history
             WHERE node_id = ?1
             ORDER BY tested_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![node_id, limit as i64], |r| {
            let error_msg: Option<String> = r.get(5)?;
            Ok(LatencyRecord {
                id: r.get(0)?,
                node_id: r.get(1)?,
                tested_at: r.get(2)?,
                latency_ms: successful_latency(cached_latency(r, 3)?, error_msg.as_deref()),
                test_type: r.get(4)?,
                error_msg,
            })
        })?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }
}
