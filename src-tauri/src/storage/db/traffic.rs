use chrono::{Duration, Local, NaiveDate, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(test)]
use ts_rs::TS;

use super::{Database, StorageResult};

/// Aggregated traffic delta (bytes) for a single local calendar date.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TrafficDelta {
    #[cfg_attr(test, ts(type = "number"))]
    pub proxy_up: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub proxy_down: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub direct_up: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub direct_down: u64,
}

impl TrafficDelta {
    pub fn is_zero(&self) -> bool {
        self.proxy_up == 0 && self.proxy_down == 0 && self.direct_up == 0 && self.direct_down == 0
    }

    pub fn add_assign(&mut self, other: &TrafficDelta) {
        self.proxy_up = self.proxy_up.saturating_add(other.proxy_up);
        self.proxy_down = self.proxy_down.saturating_add(other.proxy_down);
        self.direct_up = self.direct_up.saturating_add(other.direct_up);
        self.direct_down = self.direct_down.saturating_add(other.direct_down);
    }
}

/// Daily traffic usage record returned to the frontend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TrafficDailyRecord {
    pub date: String,
    #[cfg_attr(test, ts(type = "number"))]
    pub proxy_up: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub proxy_down: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub direct_up: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub direct_down: u64,
}

/// Summary payload containing recent daily buckets, current-month totals, and lifetime totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TrafficStatsSummary {
    pub days: Vec<TrafficDailyRecord>,
    pub month_key: String,
    pub month_totals: TrafficDelta,
    pub all_time_totals: TrafficDelta,
}

impl Database {
    /// Atomically adds a batch of daily traffic deltas to `traffic_daily_stats`.
    pub fn add_traffic_deltas_batch(
        &self,
        deltas: &BTreeMap<String, TrafficDelta>,
    ) -> StorageResult<()> {
        if deltas.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let now = Utc::now().timestamp();
        for (date, delta) in deltas {
            if delta.is_zero() {
                continue;
            }
            tx.execute(
                "INSERT INTO traffic_daily_stats (date, proxy_up, proxy_down, direct_up, direct_down, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(date) DO UPDATE SET
                   proxy_up = MIN(9223372036854775807, proxy_up + excluded.proxy_up),
                   proxy_down = MIN(9223372036854775807, proxy_down + excluded.proxy_down),
                   direct_up = MIN(9223372036854775807, direct_up + excluded.direct_up),
                   direct_down = MIN(9223372036854775807, direct_down + excluded.direct_down),
                   updated_at = excluded.updated_at",
                params![
                    date,
                    delta.proxy_up.min(i64::MAX as u64) as i64,
                    delta.proxy_down.min(i64::MAX as u64) as i64,
                    delta.direct_up.min(i64::MAX as u64) as i64,
                    delta.direct_down.min(i64::MAX as u64) as i64,
                    now
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Queries daily traffic stats over the last `recent_days` (clamped `1..=365`), merges any
    /// unflushed in-memory deltas, and returns gap-filled daily records plus monthly/all-time totals.
    pub fn get_traffic_stats_summary(
        &self,
        recent_days: u32,
        extra_pending: Option<&BTreeMap<String, TrafficDelta>>,
    ) -> StorageResult<TrafficStatsSummary> {
        let clamped_days = recent_days.clamp(1, 365) as i64;
        let today = Local::now().date_naive();
        let start_date = today - Duration::days(clamped_days - 1);
        let month_key = today.format("%Y-%m").to_string();

        let mut all_rows: BTreeMap<String, TrafficDelta> = BTreeMap::new();
        {
            let conn = self.read_conn.lock();
            let mut stmt = conn.prepare_cached(
                "SELECT date, proxy_up, proxy_down, direct_up, direct_down
                 FROM traffic_daily_stats
                 ORDER BY date ASC",
            )?;
            let mapped = stmt.query_map([], |row| {
                let date: String = row.get(0)?;
                let delta = TrafficDelta {
                    proxy_up: row.get::<_, i64>(1)?.max(0) as u64,
                    proxy_down: row.get::<_, i64>(2)?.max(0) as u64,
                    direct_up: row.get::<_, i64>(3)?.max(0) as u64,
                    direct_down: row.get::<_, i64>(4)?.max(0) as u64,
                };
                Ok((date, delta))
            })?;
            for item in mapped {
                let (date, delta) = item?;
                all_rows.entry(date).or_default().add_assign(&delta);
            }
        }

        if let Some(pending) = extra_pending {
            for (date, delta) in pending {
                if !delta.is_zero() {
                    all_rows.entry(date.clone()).or_default().add_assign(delta);
                }
            }
        }

        let mut month_totals = TrafficDelta::default();
        let mut all_time_totals = TrafficDelta::default();
        for (date, delta) in &all_rows {
            all_time_totals.add_assign(delta);
            if date.starts_with(&month_key) {
                month_totals.add_assign(delta);
            }
        }

        let mut days = Vec::with_capacity(clamped_days as usize);
        let mut cursor: NaiveDate = start_date;
        while cursor <= today {
            let key = cursor.format("%Y-%m-%d").to_string();
            let d = all_rows.get(&key).copied().unwrap_or_default();
            days.push(TrafficDailyRecord {
                date: key,
                proxy_up: d.proxy_up,
                proxy_down: d.proxy_down,
                direct_up: d.direct_up,
                direct_down: d.direct_down,
            });
            cursor += Duration::days(1);
        }

        Ok(TrafficStatsSummary {
            days,
            month_key,
            month_totals,
            all_time_totals,
        })
    }

    /// Clears all persisted daily traffic statistics.
    pub fn clear_traffic_stats(&self) -> StorageResult<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM traffic_daily_stats", [])?;
        Ok(())
    }
}
