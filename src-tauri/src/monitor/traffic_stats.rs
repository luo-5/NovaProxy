//! Daily / monthly local traffic statistics recorder.
//! Samples Clash API `/connections` totals in memory and flushes to SQLite in batches
//! (every 30s and on core stop / app exit) to protect mobile flash and SD/NVMe storage.

use crate::core::{CoreLifecycleState, CoreManager};
use crate::model::RoutingMode;
use crate::storage::{Database, TrafficDelta, TrafficStatsSummary};
use chrono::Local;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainKind {
    Direct,
    Reject,
    Proxy,
}

fn classify_connection_chain(chains: Option<&[serde_json::Value]>) -> ChainKind {
    let Some(list) = chains else {
        return ChainKind::Proxy;
    };
    if list.is_empty() {
        return ChainKind::Proxy;
    }
    for entry in list {
        if let Some(s) = entry.as_str() {
            let upper = s.trim().to_ascii_uppercase();
            if upper == "REJECT" || upper == "BLOCK" || upper == "REJECT-DROP" {
                return ChainKind::Reject;
            }
            if upper == "DIRECT" {
                return ChainKind::Direct;
            }
        }
    }
    ChainKind::Proxy
}

/// Pure incremental traffic delta tracker handling counter resets, core restarts,
/// and short-lived connections without underflow or double-counting.
#[derive(Debug, Default)]
pub struct ConnectionTrafficDeltaTracker {
    session_key: Option<(Option<u32>, u16)>,
    prev_total_up: u64,
    prev_total_down: u64,
    seen_conns: HashMap<String, (u64, u64)>,
}

impl ConnectionTrafficDeltaTracker {
    pub fn reset(&mut self) {
        self.session_key = None;
        self.prev_total_up = 0;
        self.prev_total_down = 0;
        self.seen_conns.clear();
    }

    /// Processes a single Clash API `/connections` JSON snapshot and returns the incremental
    /// `(proxy_up, proxy_down, direct_up, direct_down)` bytes since the previous sample.
    pub fn ingest(
        &mut self,
        session_key: (Option<u32>, u16),
        routing_mode: RoutingMode,
        snapshot: &serde_json::Value,
    ) -> TrafficDelta {
        // An incomplete API response is not a counter reset. Keep the previous baseline.
        let (Some(cur_total_up), Some(cur_total_down)) = (
            snapshot["uploadTotal"].as_u64(),
            snapshot["downloadTotal"].as_u64(),
        ) else {
            return TrafficDelta::default();
        };
        let conns = snapshot.get("connections").and_then(|v| v.as_array());

        // Each direction can restart independently. Within a session the saturating
        // differences below rebaseline only the counter that moved backwards.
        if self.session_key != Some(session_key) {
            self.session_key = Some(session_key);
            self.prev_total_up = cur_total_up;
            self.prev_total_down = cur_total_down;
            self.seen_conns.clear();
            if let Some(list) = conns {
                for c in list {
                    if let Some(id) = c.get("id").and_then(|v| v.as_str()) {
                        // Keep the first row, just like subsequent samples.
                        if id.is_empty() || self.seen_conns.contains_key(id) {
                            continue;
                        }
                        let up = c.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
                        let down = c.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
                        self.seen_conns.insert(id.to_string(), (up, down));
                    }
                }
            }
            return TrafficDelta::default();
        }

        let total_du = cur_total_up.saturating_sub(self.prev_total_up);
        let total_dd = cur_total_down.saturating_sub(self.prev_total_down);
        self.prev_total_up = cur_total_up;
        self.prev_total_down = cur_total_down;

        let mut direct_du = 0u64;
        let mut direct_dd = 0u64;
        let mut reject_du = 0u64;
        let mut reject_dd = 0u64;
        let mut next_seen: HashMap<String, (u64, u64)> = HashMap::new();

        if let Some(list) = conns {
            next_seen.reserve(list.len());
            for c in list {
                let Some(id) = c.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                if id.is_empty() || next_seen.contains_key(id) {
                    continue;
                }
                let up = c.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
                let down = c.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
                let (prev_up, prev_down) = self.seen_conns.get(id).copied().unwrap_or((0, 0));
                let du = up.saturating_sub(prev_up);
                let dd = down.saturating_sub(prev_down);
                next_seen.insert(id.to_string(), (up, down));

                let chains = c.get("chains").and_then(|v| v.as_array());
                match classify_connection_chain(chains.map(Vec::as_slice)) {
                    ChainKind::Direct => {
                        direct_du = direct_du.saturating_add(du);
                        direct_dd = direct_dd.saturating_add(dd);
                    }
                    ChainKind::Reject => {
                        reject_du = reject_du.saturating_add(du);
                        reject_dd = reject_dd.saturating_add(dd);
                    }
                    ChainKind::Proxy => {}
                }
            }
        }
        self.seen_conns = next_seen;

        if total_du == 0 && total_dd == 0 {
            return TrafficDelta::default();
        }

        // Clamp per-connection deltas against total_du/total_dd so short-lived or raced samples
        // can never double-count or underflow.
        let eff_reject_du = reject_du.min(total_du);
        let eff_reject_dd = reject_dd.min(total_dd);
        let avail_du = total_du.saturating_sub(eff_reject_du);
        let avail_dd = total_dd.saturating_sub(eff_reject_dd);

        let (eff_direct_du, eff_direct_dd) = if routing_mode == RoutingMode::Direct {
            (avail_du, avail_dd)
        } else {
            (direct_du.min(avail_du), direct_dd.min(avail_dd))
        };

        let proxy_du = avail_du.saturating_sub(eff_direct_du);
        let proxy_dd = avail_dd.saturating_sub(eff_direct_dd);

        TrafficDelta {
            proxy_up: proxy_du,
            proxy_down: proxy_dd,
            direct_up: eff_direct_du,
            direct_down: eff_direct_dd,
        }
    }
}

struct RecorderInner {
    tracker: ConnectionTrafficDeltaTracker,
    pending: BTreeMap<String, TrafficDelta>,
    last_flush: Instant,
}

/// Thread-safe background recorder aggregating proxy/direct traffic in memory and flushing
/// to SQLite every 30 seconds and on core stop / app shutdown.
#[derive(Clone)]
pub struct TrafficStatsRecorder {
    db: Database,
    inner: Arc<Mutex<RecorderInner>>,
    /// Serializes SQLite flush/query/clear operations so a concurrent `clear_all()` can never
    /// race with an in-flight `flush()` and allow cleared historical bytes to reappear, and
    /// `query_summary()` never observes a dip between taking `pending` and committing SQLite.
    db_io_lock: Arc<Mutex<()>>,
    stop_sender: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
}

impl TrafficStatsRecorder {
    const FLUSH_INTERVAL: Duration = Duration::from_secs(30);
    const SAMPLE_INTERVAL: Duration = Duration::from_secs(3);

    pub fn new(db: Database) -> Self {
        Self {
            db,
            inner: Arc::new(Mutex::new(RecorderInner {
                tracker: ConnectionTrafficDeltaTracker::default(),
                pending: BTreeMap::new(),
                last_flush: Instant::now(),
            })),
            db_io_lock: Arc::new(Mutex::new(())),
            stop_sender: Arc::new(Mutex::new(None)),
        }
    }

    /// Starts the background sampling loop (idempotent per instance).
    pub fn start_loop(&self, core_manager: CoreManager) {
        let (shutdown, mut stopped) = tokio::sync::oneshot::channel();
        {
            let mut slot = self.stop_sender.lock();
            if slot.as_ref().is_some_and(|sender| !sender.is_closed()) {
                return;
            }
            *slot = Some(shutdown);
        }
        let mut changes = core_manager.status_changes();
        let recorder = self.clone();
        #[cfg(feature = "gui")]
        use tauri::async_runtime::spawn;
        #[cfg(not(feature = "gui"))]
        use tokio::spawn;
        spawn(async move {
            let mut previous_instance = None;
            loop {
                let status = core_manager.status();
                let port = status.actual_clash_api_port.filter(|_| {
                    status.lifecycle == CoreLifecycleState::Running && status.supports_clash_api
                });
                let Some(port) = port else {
                    let should_break = {
                        let _slot = recorder.stop_sender.lock();
                        stopped.try_recv().is_ok()
                    };
                    if should_break {
                        break;
                    }
                    let flush_rec = recorder.clone();
                    if let Ok(Err(err)) =
                        tokio::task::spawn_blocking(move || flush_rec.flush_and_reset()).await
                    {
                        tracing::warn!("Traffic flush failed: {err}");
                    }
                    // No timer, API request or periodic database read in idle sessions.
                    tokio::select! {
                        _ = &mut stopped => break,
                        _ = changes.changed() => continue,
                    }
                };

                let mode = core_manager
                    .active_routing_mode()
                    .unwrap_or(RoutingMode::Rule);
                let snap = tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    _ = changes.changed() => continue,
                    snap = core_manager.connection_snapshot(status.instance_id) => snap,
                };
                if let Ok(snap) = snap {
                    // Serialize the last sample with stop() so a late response cannot
                    // repopulate a tracker that has already been drained.
                    let _slot = recorder.stop_sender.lock();
                    if stopped.try_recv().is_ok() {
                        break;
                    }
                    // A fast restart can coalesce watch notifications and reuse
                    // the same PID/port without an observed stopped state.
                    if previous_instance != status.instance_id {
                        recorder.inner.lock().tracker.reset();
                        previous_instance = status.instance_id;
                    }
                    recorder.record_sample((status.pid, port), mode, &snap);
                }
                let should_flush = {
                    let guard = recorder.inner.lock();
                    !guard.pending.is_empty() && guard.last_flush.elapsed() >= Self::FLUSH_INTERVAL
                };
                if should_flush {
                    let flush_rec = recorder.clone();
                    if let Ok(Err(err)) =
                        tokio::task::spawn_blocking(move || flush_rec.flush()).await
                    {
                        tracing::warn!("Traffic flush failed: {err}");
                    }
                }
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = changes.changed() => continue,
                    _ = tokio::time::sleep(Self::SAMPLE_INTERVAL) => {}
                }
            }
        });
    }

    pub fn stop(&self) {
        let mut slot = self.stop_sender.lock();
        if let Some(shutdown) = slot.take() {
            let _ = shutdown.send(());
        }
        if let Err(err) = self.flush_and_reset() {
            tracing::warn!("Traffic flush failed: {err}");
        }
    }

    fn record_sample(
        &self,
        session_key: (Option<u32>, u16),
        routing_mode: RoutingMode,
        snapshot: &serde_json::Value,
    ) {
        let mut guard = self.inner.lock();
        let delta = guard.tracker.ingest(session_key, routing_mode, snapshot);
        if !delta.is_zero() {
            let today = Local::now().format("%Y-%m-%d").to_string();
            guard.pending.entry(today).or_default().add_assign(&delta);
        }
    }

    /// Flushes pending in-memory deltas to SQLite without losing counts if the DB write fails.
    pub fn flush(&self) -> Result<(), String> {
        let _io_guard = self.db_io_lock.lock();
        let batch = {
            let mut guard = self.inner.lock();
            if guard.pending.is_empty() {
                guard.last_flush = Instant::now();
                return Ok(());
            }
            std::mem::take(&mut guard.pending)
        };
        match self.db.add_traffic_deltas_batch(&batch) {
            Ok(()) => {
                self.inner.lock().last_flush = Instant::now();
                Ok(())
            }
            Err(err) => {
                let mut guard = self.inner.lock();
                for (date, delta) in batch {
                    guard.pending.entry(date).or_default().add_assign(&delta);
                }
                Err(err.to_string())
            }
        }
    }

    pub fn flush_and_reset(&self) -> Result<(), String> {
        self.inner.lock().tracker.reset();
        self.flush()
    }

    pub fn query_summary(&self, recent_days: u32) -> Result<TrafficStatsSummary, String> {
        let _io_guard = self.db_io_lock.lock();
        let pending_snapshot = self.inner.lock().pending.clone();
        self.db
            .get_traffic_stats_summary(recent_days, Some(&pending_snapshot))
            .map_err(|e| e.to_string())
    }

    pub fn clear_all(&self) -> Result<(), String> {
        let _io_guard = self.db_io_lock.lock();
        // Keep unflushed deltas intact if SQLite rejects the deletion.
        self.db.clear_traffic_stats().map_err(|e| e.to_string())?;
        let mut guard = self.inner.lock();
        guard.pending.clear();
        guard.tracker.reset();
        guard.last_flush = Instant::now();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn incomplete_sample_does_not_recount_previous_traffic() {
        let mut tracker = ConnectionTrafficDeltaTracker::default();
        let mut ingest =
            |v: serde_json::Value| tracker.ingest((Some(1), 9090), RoutingMode::Rule, &v);
        ingest(json!({"uploadTotal":500,"downloadTotal":600}));
        assert!(ingest(json!({"uploadTotal":505})).is_zero());
        let delta = ingest(json!({"uploadTotal":520,"downloadTotal":660}));
        assert_eq!((delta.proxy_up, delta.proxy_down), (20, 60));
    }

    #[test]
    fn duplicate_first_snapshot_does_not_move_proxy_bytes_into_direct_traffic() {
        let mut tracker = ConnectionTrafficDeltaTracker::default();
        let mut sample = |total, rows: serde_json::Value| {
            tracker.ingest(
                (Some(1), 9090),
                RoutingMode::Rule,
                &json!({
                    "uploadTotal":total, "downloadTotal":0, "connections":rows
                }),
            )
        };
        let row = |bytes| json!({"id":"d","upload":bytes,"download":0,"chains":["DIRECT"]});
        sample(100, json!([row(100), row(0)]));
        for total in [125, 150] {
            let delta = sample(total, json!([row(100 + (total - 100) / 25), row(0)]));
            assert_eq!((delta.direct_up, delta.proxy_up), (1, 24));
        }
    }

    #[test]
    fn one_counter_can_reset_without_losing_the_other_or_double_counting_duplicate_rows() {
        let mut tracker = ConnectionTrafficDeltaTracker::default();
        let mut ingest =
            |v: serde_json::Value| tracker.ingest((Some(1), 9090), RoutingMode::Rule, &v);
        ingest(json!({"uploadTotal":500,"downloadTotal":600}));
        let direct = json!({"id":"d","upload":5,"download":10,"chains":["DIRECT"]});
        let delta =
            ingest(json!({"uploadTotal":5,"downloadTotal":660,"connections":[direct,direct]}));
        assert_eq!(
            (
                delta.proxy_up,
                delta.direct_up,
                delta.proxy_down,
                delta.direct_down
            ),
            (0, 0, 50, 10)
        );
        let next = ingest(json!({"uploadTotal":25,"downloadTotal":0}));
        assert_eq!((next.proxy_up, next.proxy_down), (20, 0));
        let resumed = ingest(json!({"uploadTotal":30,"downloadTotal":100}));
        assert_eq!((resumed.proxy_up, resumed.proxy_down), (5, 100));
    }

    #[test]
    fn pending_and_persisted_bytes_match_on_either_side_of_month_boundary() {
        use chrono::Datelike;
        let db = Database::open_in_memory().unwrap();
        let recorder = TrafficStatsRecorder::new(db);
        let first = Local::now().date_naive().with_day(1).unwrap();
        let prev = first.pred_opt().unwrap();
        for (date, bytes) in [(prev, 120), (first, 70)] {
            recorder.inner.lock().pending.insert(
                date.to_string(),
                TrafficDelta {
                    proxy_down: bytes,
                    ..Default::default()
                },
            );
        }
        let pending = recorder.query_summary(32).unwrap();
        assert_eq!(pending.month_totals.proxy_down, 70);
        assert_eq!(pending.all_time_totals.proxy_down, 190);
        recorder.flush().unwrap();
        assert_eq!(recorder.query_summary(32).unwrap(), pending);
    }

    #[test]
    fn failed_clear_keeps_unflushed_deltas() {
        let db = Database::open_in_memory().unwrap();
        let recorder = TrafficStatsRecorder::new(db.clone());
        let sample = |n: u64| {
            recorder.record_sample(
                (Some(1), 9090),
                RoutingMode::Rule,
                &json!({"uploadTotal":n,"downloadTotal":0}),
            )
        };
        sample(0);
        sample(5);
        recorder.flush().unwrap();
        sample(9);
        db.reject_traffic_deletions_for_test();
        assert!(recorder.clear_all().is_err());
        sample(12);
        assert_eq!(
            recorder.query_summary(7).unwrap().all_time_totals.proxy_up,
            12
        );
    }

    #[test]
    fn test_tracker_splits_proxy_direct_and_handles_resets_without_negative_or_double_count() {
        let mut tracker = ConnectionTrafficDeltaTracker::default();
        let sess = (Some(100), 9090);

        // Initial baseline produces zero delta
        let d0 = tracker.ingest(
            sess,
            RoutingMode::Rule,
            &json!({
                "uploadTotal": 1000,
                "downloadTotal": 2000,
                "connections": [
                    { "id": "c1", "upload": 400, "download": 1000, "chains": ["node-jp", "proxy"] },
                    { "id": "c2", "upload": 600, "download": 1000, "chains": ["DIRECT"] }
                ]
            }),
        );
        assert!(d0.is_zero());

        // Normal increment: +500 proxy up, +1000 proxy down, +300 direct up, +400 direct down
        let d1 = tracker.ingest(
            sess,
            RoutingMode::Rule,
            &json!({
                "uploadTotal": 1800,
                "downloadTotal": 3400,
                "connections": [
                    { "id": "c1", "upload": 900, "download": 2000, "chains": ["node-jp", "proxy"] },
                    { "id": "c2", "upload": 900, "download": 1400, "chains": ["DIRECT"] }
                ]
            }),
        );
        assert_eq!(d1.proxy_up, 500);
        assert_eq!(d1.proxy_down, 1000);
        assert_eq!(d1.direct_up, 300);
        assert_eq!(d1.direct_down, 400);

        // Oversized per-conn delta (e.g. race) is clamped strictly to total delta
        let d2 = tracker.ingest(
            sess,
            RoutingMode::Rule,
            &json!({
                "uploadTotal": 1900,
                "downloadTotal": 3500,
                "connections": [
                    { "id": "c2", "upload": 2000, "download": 2500, "chains": ["DIRECT"] }
                ]
            }),
        );
        assert_eq!(d2.direct_up, 100);
        assert_eq!(d2.direct_down, 100);
        assert_eq!(d2.proxy_up, 0);
        assert_eq!(d2.proxy_down, 0);

        // Core counter reset (smaller totals) safely re-baselines with zero delta
        let d3 = tracker.ingest(
            sess,
            RoutingMode::Rule,
            &json!({
                "uploadTotal": 50,
                "downloadTotal": 120,
                "connections": []
            }),
        );
        assert!(d3.is_zero());

        // Subsequent sample after reset accumulates accurately
        let d4 = tracker.ingest(
            sess,
            RoutingMode::Rule,
            &json!({
                "uploadTotal": 250,
                "downloadTotal": 620,
                "connections": [
                    { "id": "c-new", "upload": 200, "download": 500, "chains": ["node-us"] }
                ]
            }),
        );
        assert_eq!(d4.proxy_up, 200);
        assert_eq!(d4.proxy_down, 500);
        assert_eq!(d4.direct_up, 0);
        assert_eq!(d4.direct_down, 0);
    }

    #[test]
    fn test_recorder_persists_merges_pending_and_clears() {
        let db = Database::open_in_memory().unwrap();
        let recorder = TrafficStatsRecorder::new(db.clone());
        let sess = (Some(42), 9090);

        recorder.record_sample(
            sess,
            RoutingMode::Rule,
            &json!({ "uploadTotal": 0, "downloadTotal": 0, "connections": [] }),
        );
        recorder.record_sample(
            sess,
            RoutingMode::Rule,
            &json!({
                "uploadTotal": 1000,
                "downloadTotal": 5000,
                "connections": [
                    { "id": "d1", "upload": 200, "download": 1000, "chains": ["DIRECT"] }
                ]
            }),
        );

        // Visible before flush
        let pending_summary = recorder.query_summary(7).unwrap();
        assert_eq!(pending_summary.days.len(), 7);
        assert_eq!(pending_summary.month_totals.proxy_up, 800);
        assert_eq!(pending_summary.month_totals.proxy_down, 4000);
        assert_eq!(pending_summary.month_totals.direct_up, 200);
        assert_eq!(pending_summary.month_totals.direct_down, 1000);

        // Flushed to SQLite
        recorder.flush().unwrap();
        let persisted = db.get_traffic_stats_summary(30, None).unwrap();
        assert_eq!(persisted.days.len(), 30);
        assert_eq!(persisted.all_time_totals.proxy_down, 4000);
        assert_eq!(persisted.all_time_totals.direct_down, 1000);

        // Cleared cleanly
        recorder.clear_all().unwrap();
        let cleared = recorder.query_summary(7).unwrap();
        assert!(cleared.all_time_totals.is_zero());

        // Stress concurrent flush() + clear_all() + query_summary(): once clear_all completes
        // with no new samples ingested afterwards, a subsequent query_summary must remain zero.
        let r1 = recorder.clone();
        let r2 = recorder.clone();
        for i in 0..20u64 {
            recorder.record_sample(
                sess,
                RoutingMode::Rule,
                &json!({ "uploadTotal": i * 100, "downloadTotal": i * 200, "connections": [] }),
            );
            let h1 = std::thread::spawn({
                let r = r1.clone();
                move || {
                    let _ = r.flush();
                }
            });
            let h2 = std::thread::spawn({
                let r = r2.clone();
                move || {
                    let _ = r.clear_all();
                }
            });
            let _ = h1.join();
            let _ = h2.join();
        }
        recorder.clear_all().unwrap();
        recorder.flush().unwrap();
        let after = recorder.query_summary(7).unwrap();
        assert!(after.all_time_totals.is_zero());
    }
}
