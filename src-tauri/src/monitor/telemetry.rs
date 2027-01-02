use super::logs::{sanitize_component, sanitize_record};
use crate::model::{CoreType, LogLevel, ProtocolType};
use chrono::Utc;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(test)]
use ts_rs::TS;

const MAX_START_SAMPLES: usize = 64;
const MAX_CRASH_SAMPLES: usize = 32;
const MAX_FRONTEND_ERRORS: usize = 64;

/// Non-overlapping manager phases. Config generation precedes this interval and
/// remains separately reported by config_gen_ms, including on recovery.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct StartupTiming {
    #[cfg_attr(test, ts(type = "number"))]
    pub config_prep_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub ruleset_wait_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub preflight_check_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub spawn_ready_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub total_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreStartSample {
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub startup_timing: Option<StartupTiming>,
    #[cfg_attr(test, ts(type = "number"))]
    pub timestamp: i64,
    pub core: CoreType,
    pub upstream_core: Option<CoreType>,
    #[cfg_attr(test, ts(type = "number"))]
    pub config_gen_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub port_resolve_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub spawn_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub total_ms: u64,
    pub port_reassigned: bool,
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct ProtocolLatencyStats {
    pub protocol: String,
    #[cfg_attr(test, ts(type = "number"))]
    pub total: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub successes: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub timeouts: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub avg_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub max_ms: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct FrontendErrorSample {
    #[cfg_attr(test, ts(type = "number"))]
    pub timestamp: i64,
    pub level: LogLevel,
    pub component: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CrashSample {
    #[cfg_attr(test, ts(type = "number"))]
    pub timestamp: i64,
    pub core: CoreType,
    pub exit_code: Option<i32>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum InsightSeverity {
    Info,
    Warn,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct OptimizationInsight {
    pub code: String,
    pub severity: InsightSeverity,
    pub title_zh: String,
    pub title_en: String,
    pub metric: String,
    pub suggestion_zh: String,
    pub suggestion_en: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TelemetrySummary {
    pub os: String,
    pub arch: String,
    pub log_dir: String,
    #[cfg_attr(test, ts(type = "number"))]
    pub total_log_bytes: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub total_core_starts: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub avg_core_start_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub max_core_start_ms: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub port_reassigned_count: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub failover_count: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub crash_count: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub network_change_count: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub subscription_refresh_count: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub subscription_fail_count: u64,
    pub recent_starts: Vec<CoreStartSample>,
    pub latency_by_protocol: Vec<ProtocolLatencyStats>,
    pub recent_crashes: Vec<CrashSample>,
    pub recent_frontend_errors: Vec<FrontendErrorSample>,
    pub insights: Vec<OptimizationInsight>,
}

#[derive(Default, Serialize, Deserialize)]
struct ProtoAccum {
    total: u64,
    successes: u64,
    timeouts: u64,
    sum_ms: u64,
    max_ms: u64,
    last_error: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct TelemetryInner {
    total_core_starts: u64,
    port_reassigned_count: u64,
    failover_count: u64,
    crash_count: u64,
    network_change_count: u64,
    subscription_refresh_count: u64,
    subscription_fail_count: u64,
    starts: VecDeque<CoreStartSample>,
    crashes: VecDeque<CrashSample>,
    frontend_errors: VecDeque<FrontendErrorSample>,
    latency_stats: BTreeMap<String, ProtoAccum>,
}

/// Thread-safe performance & error telemetry collector for troubleshooting and optimization analysis.
#[derive(Clone, Default)]
pub struct TelemetryTracker {
    inner: Arc<RwLock<TelemetryInner>>,
    // Serialize snapshot capture and publication across cloned trackers.
    // Never hold the counters lock while performing filesystem I/O.
    storage_path: Arc<Mutex<Option<std::path::PathBuf>>>,
    dirty: Arc<AtomicBool>,
    persist_scheduled: Arc<AtomicBool>,
}

impl TelemetryTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a persistent JSON file to restore previous session metrics across restarts/elevations.
    pub fn attach_storage_file(&self, path: std::path::PathBuf) {
        let mut storage = self.storage_path.lock();
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(mut loaded) = serde_json::from_str::<TelemetryInner>(&raw) {
                // Historical snapshots can predate the current redaction and
                // retention policies. Apply both before making them visible.
                loaded
                    .starts
                    .drain(..loaded.starts.len().saturating_sub(MAX_START_SAMPLES));
                loaded
                    .crashes
                    .drain(..loaded.crashes.len().saturating_sub(MAX_CRASH_SAMPLES));
                loaded.frontend_errors.drain(
                    ..loaded
                        .frontend_errors
                        .len()
                        .saturating_sub(MAX_FRONTEND_ERRORS),
                );
                for start in &mut loaded.starts {
                    start.error = start.error.take().map(sanitize_record);
                }
                for crash in &mut loaded.crashes {
                    crash.reason = sanitize_record(std::mem::take(&mut crash.reason));
                }
                for error in &mut loaded.frontend_errors {
                    error.component = sanitize_component(std::mem::take(&mut error.component));
                    error.message = sanitize_record(std::mem::take(&mut error.message));
                }
                for stats in loaded.latency_stats.values_mut() {
                    stats.last_error = stats.last_error.take().map(sanitize_record);
                }
                let mut g = self.inner.write();
                g.total_core_starts = g.total_core_starts.saturating_add(loaded.total_core_starts);
                g.port_reassigned_count = g
                    .port_reassigned_count
                    .saturating_add(loaded.port_reassigned_count);
                g.failover_count = g.failover_count.saturating_add(loaded.failover_count);
                g.crash_count = g.crash_count.saturating_add(loaded.crash_count);
                g.network_change_count = g
                    .network_change_count
                    .saturating_add(loaded.network_change_count);
                g.subscription_refresh_count = g
                    .subscription_refresh_count
                    .saturating_add(loaded.subscription_refresh_count);
                g.subscription_fail_count = g
                    .subscription_fail_count
                    .saturating_add(loaded.subscription_fail_count);
                if g.starts.is_empty() {
                    g.starts = loaded.starts;
                }
                if g.crashes.is_empty() {
                    g.crashes = loaded.crashes;
                }
                if g.frontend_errors.is_empty() {
                    g.frontend_errors = loaded.frontend_errors;
                }
                if g.latency_stats.is_empty() {
                    g.latency_stats = loaded.latency_stats;
                }
            }
        }
        *storage = Some(path);
    }

    /// Persists current telemetry counters atomically to the attached storage file (if configured).
    pub fn persist_snapshot(&self) {
        self.dirty.store(false, Ordering::SeqCst);
        let storage = self.storage_path.lock();
        let Some(path) = storage.as_ref() else {
            return;
        };
        let Ok(bytes) = serde_json::to_vec(&*self.inner.read()) else {
            tracing::warn!("Could not serialize the telemetry snapshot");
            return;
        };
        if let Err(error) = crate::storage::atomic::atomic_write_file(path, &bytes) {
            tracing::warn!(kind = ?error.kind(), "Could not persist the telemetry snapshot");
        }
    }

    /// Schedules a debounced background flush on Tokio's blocking pool so recording telemetry
    /// (e.g. `log_frontend_event` or `record_core_start`) never stalls IPC or async workers on fsync.
    /// Falls back to synchronous persistence when called outside a Tokio runtime (e.g. sync tests).
    fn persist_snapshot_async(&self) {
        self.dirty.store(true, Ordering::SeqCst);
        if self.storage_path.lock().is_none() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.persist_snapshot();
            return;
        };
        if self
            .persist_scheduled
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let tracker = self.clone();
        handle.spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            tracker.persist_scheduled.store(false, Ordering::SeqCst);
            if tracker.dirty.swap(false, Ordering::SeqCst) {
                let flush_tracker = tracker.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    flush_tracker.persist_snapshot();
                })
                .await;
            }
            // If another update landed while flushing, schedule one more pass.
            if tracker.dirty.load(Ordering::SeqCst) {
                tracker.persist_snapshot_async();
            }
        });
    }

    /// Flushes any pending telemetry snapshot immediately (called during graceful app shutdown).
    pub fn flush_now(&self) {
        if self.dirty.load(Ordering::SeqCst) {
            self.persist_snapshot();
        }
    }

    pub fn record_core_start(&self, mut sample: CoreStartSample) {
        sample.error = sample.error.map(sanitize_record);
        {
            let mut g = self.inner.write();
            g.total_core_starts = g.total_core_starts.saturating_add(1);
            if sample.port_reassigned {
                g.port_reassigned_count = g.port_reassigned_count.saturating_add(1);
            }
            if g.starts.len() >= MAX_START_SAMPLES {
                g.starts.pop_front();
            }
            g.starts.push_back(sample);
        }
        self.persist_snapshot_async();
    }

    pub fn record_latency_probe(
        &self,
        protocol: ProtocolType,
        latency_ms: Option<i64>,
        error: Option<&str>,
    ) {
        let key = format!("{:?}", protocol).to_ascii_lowercase();
        let mut g = self.inner.write();
        let entry = g.latency_stats.entry(key).or_default();
        entry.total = entry.total.saturating_add(1);
        match latency_ms {
            Some(ms) if ms >= 0 => {
                let u_ms = ms as u64;
                entry.successes = entry.successes.saturating_add(1);
                entry.sum_ms = entry.sum_ms.saturating_add(u_ms);
                entry.max_ms = entry.max_ms.max(u_ms);
            }
            _ => {
                entry.timeouts = entry.timeouts.saturating_add(1);
                if let Some(err) = error {
                    entry.last_error = Some(sanitize_record(err.into()));
                }
            }
        }
    }

    pub fn record_failover(&self) {
        {
            let mut g = self.inner.write();
            g.failover_count = g.failover_count.saturating_add(1);
        }
        self.persist_snapshot_async();
    }

    pub fn record_crash(&self, core: CoreType, exit_code: Option<i32>, reason: &str) {
        {
            let mut g = self.inner.write();
            g.crash_count = g.crash_count.saturating_add(1);
            if g.crashes.len() >= MAX_CRASH_SAMPLES {
                g.crashes.pop_front();
            }
            g.crashes.push_back(CrashSample {
                timestamp: Utc::now().timestamp_millis(),
                core,
                exit_code,
                reason: sanitize_record(reason.into()),
            });
        }
        self.persist_snapshot_async();
    }

    pub fn record_network_change(&self) {
        {
            let mut g = self.inner.write();
            g.network_change_count = g.network_change_count.saturating_add(1);
        }
        self.persist_snapshot_async();
    }

    pub fn record_subscription_refresh(&self, success: bool) {
        {
            let mut g = self.inner.write();
            g.subscription_refresh_count = g.subscription_refresh_count.saturating_add(1);
            if !success {
                g.subscription_fail_count = g.subscription_fail_count.saturating_add(1);
            }
        }
        self.persist_snapshot_async();
    }

    pub fn record_frontend_error(
        &self,
        level: LogLevel,
        component: impl Into<String>,
        message: impl Into<String>,
    ) {
        {
            let mut g = self.inner.write();
            if g.frontend_errors.len() >= MAX_FRONTEND_ERRORS {
                g.frontend_errors.pop_front();
            }
            g.frontend_errors.push_back(FrontendErrorSample {
                timestamp: Utc::now().timestamp_millis(),
                level,
                component: sanitize_component(component.into()),
                message: sanitize_record(message.into()),
            });
        }
        self.persist_snapshot_async();
    }

    pub fn summarize(&self, log_dir: Option<&Path>) -> TelemetrySummary {
        let total_log_bytes = log_dir
            .map(crate::monitor::logs::compute_log_dir_bytes)
            .unwrap_or(0);
        let log_dir_str = log_dir
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let g = self.inner.read();
        let mut avg_start = 0u64;
        let mut max_start = 0u64;
        if !g.starts.is_empty() {
            let mut sum = 0u64;
            for s in &g.starts {
                sum = sum.saturating_add(s.total_ms);
                max_start = max_start.max(s.total_ms);
            }
            avg_start = sum / (g.starts.len() as u64);
        }

        let latency_by_protocol: Vec<ProtocolLatencyStats> = g
            .latency_stats
            .iter()
            .map(|(proto, acc)| ProtocolLatencyStats {
                protocol: proto.clone(),
                total: acc.total,
                successes: acc.successes,
                timeouts: acc.timeouts,
                avg_ms: acc.sum_ms.checked_div(acc.successes).unwrap_or(0),
                max_ms: acc.max_ms,
                last_error: acc.last_error.clone(),
            })
            .collect();

        let insights = build_optimization_insights(&g, avg_start, &latency_by_protocol);

        TelemetrySummary {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            log_dir: log_dir_str,
            total_log_bytes,
            total_core_starts: g.total_core_starts,
            avg_core_start_ms: avg_start,
            max_core_start_ms: max_start,
            port_reassigned_count: g.port_reassigned_count,
            failover_count: g.failover_count,
            crash_count: g.crash_count,
            network_change_count: g.network_change_count,
            subscription_refresh_count: g.subscription_refresh_count,
            subscription_fail_count: g.subscription_fail_count,
            recent_starts: g.starts.iter().cloned().collect(),
            latency_by_protocol,
            recent_crashes: g.crashes.iter().cloned().collect(),
            recent_frontend_errors: g.frontend_errors.iter().cloned().collect(),
            insights,
        }
    }
}

// Do not attribute a slow legacy attempt to an unrelated, fast measured phase.
// Keep the all-attempt average in the summary for existing consumers.
fn startup_insight(
    starts: &VecDeque<CoreStartSample>,
    legacy_avg: u64,
) -> Option<OptimizationInsight> {
    let mut boundaries = StartupTiming::default();
    let mut measured = 0;
    for timing in starts.iter().filter_map(|s| s.startup_timing) {
        measured += 1;
        boundaries.total_ms = boundaries.total_ms.saturating_add(timing.total_ms);
        boundaries.ruleset_wait_ms = boundaries
            .ruleset_wait_ms
            .saturating_add(timing.ruleset_wait_ms);
        boundaries.config_prep_ms = boundaries
            .config_prep_ms
            .saturating_add(timing.config_prep_ms);
        boundaries.preflight_check_ms = boundaries
            .preflight_check_ms
            .saturating_add(timing.preflight_check_ms);
        boundaries.spawn_ready_ms = boundaries
            .spawn_ready_ms
            .saturating_add(timing.spawn_ready_ms);
    }
    let wait = boundaries.ruleset_wait_ms;
    let check = boundaries.preflight_check_ms;
    let spawn = boundaries.spawn_ready_ms;
    let prep = boundaries.config_prep_ms;
    let average = boundaries
        .total_ms
        .checked_div(measured)
        .unwrap_or(legacy_avg);
    if average <= 2000 {
        return None;
    }
    let avg_wait = wait.checked_div(measured).unwrap_or(0);
    if wait > 0 && (wait >= check.max(spawn).max(prep) || average.saturating_sub(avg_wait) <= 2000)
    {
        return Some(OptimizationInsight {
            code: "SLOW_RULESET_FETCH".into(),
            severity: InsightSeverity::Info,
            title_zh: "启动时等待规则集".into(),
            title_en: "Waiting for rule sets during startup".into(),
            metric: format!("avg {avg_wait} ms"),
            suggestion_zh: "检查网络或在连接后更新规则集，下次启动可复用校验通过的缓存。".into(),
            suggestion_en: "Check connectivity or update rule sets after connecting. The next start can reuse verified files.".into(),
        });
    }
    let (zh, en) = if check > 0 && check >= spawn.max(prep) {
        ("内核配置预检耗时较长，可对照日志检查规则和节点规模。", "Core configuration validation took longer. Check the rule and node counts in the logs.")
    } else if spawn > 0 && spawn >= prep {
        (
            "内核进程启动到就绪耗时较长，请查看启动日志和监听端口状态。",
            "Core launch and readiness took longer. Check startup logs and listening ports.",
        )
    } else if prep > 0 {
        (
            "启动配置准备耗时较长，可检查规则规模与端口分配记录。",
            "Configuration preparation took longer. Review rule counts and port assignments.",
        )
    } else {
        (
            "旧记录缺少分段耗时，请对照下次启动的分段记录判断原因。",
            "Older records lack phase timings. Review the next startup breakdown.",
        )
    };
    Some(OptimizationInsight {
        code: "SLOW_CORE_STARTUP".into(),
        severity: InsightSeverity::Warn,
        title_zh: "内核启动耗时偏高".into(),
        title_en: "Elevated core startup duration".into(),
        metric: format!("avg {} ms", average.saturating_sub(avg_wait)),
        suggestion_zh: zh.into(),
        suggestion_en: en.into(),
    })
}

fn build_optimization_insights(
    g: &TelemetryInner,
    avg_start_ms: u64,
    latency_by_protocol: &[ProtocolLatencyStats],
) -> Vec<OptimizationInsight> {
    let mut insights = Vec::new();

    if g.crash_count > 0 {
        insights.push(OptimizationInsight {
            code: "CORE_CRASH_DETECTED".to_string(),
            severity: InsightSeverity::Critical,
            title_zh: "检测到代理内核异常退出".to_string(),
            title_en: "Proxy core crash detected".to_string(),
            metric: format!("{} crashes", g.crash_count),
            suggestion_zh: "请导出诊断日志包，重点检查 events.jsonl 中崩溃前的配置检验报错、端口权限或 TUN 提权状态。".to_string(),
            suggestion_en: "Export the diagnostic bundle and inspect events.jsonl before the crash timestamp for config validation errors, port permissions, or TUN privileges.".to_string(),
        });
    }

    if g.port_reassigned_count >= 2 {
        insights.push(OptimizationInsight {
            code: "FREQUENT_PORT_CONFLICT".to_string(),
            severity: InsightSeverity::Warn,
            title_zh: "本地混合端口频繁冲突自动顺延".to_string(),
            title_en: "Frequent local port conflicts detected".to_string(),
            metric: format!("{} reassignments", g.port_reassigned_count),
            suggestion_zh: "建议在「系统设置」中更换为高位冷门端口（例如 17890 / 27890），避免与其它本机代理工具冲突。".to_string(),
            suggestion_en: "Consider changing Mixed Port in Settings (e.g. 17890 or 27890) to avoid collisions with other local tools.".to_string(),
        });
    }

    insights.extend(startup_insight(&g.starts, avg_start_ms));

    for stat in latency_by_protocol {
        if stat.total >= 3 && stat.timeouts > stat.total / 2 {
            insights.push(OptimizationInsight {
                code: format!("HIGH_TIMEOUT_{}", stat.protocol.to_ascii_uppercase()),
                severity: InsightSeverity::Warn,
                title_zh: format!("{} 协议节点测速超时率过高", stat.protocol.to_uppercase()),
                title_en: format!("High probe timeout rate for {}", stat.protocol.to_uppercase()),
                metric: format!("{}/{} timeouts", stat.timeouts, stat.total),
                suggestion_zh: "对于 Hysteria2 / TUIC / WireGuard 等 UDP 协议，请确认使用「URL 204」真实测速而非 TCP Ping，并排查运营商 UDP QoS 或调整端口跳跃配置。".to_string(),
                suggestion_en: "For UDP-based protocols (Hysteria2/TUIC/WireGuard), verify URL 204 mode is selected instead of TCP Ping, and check ISP UDP QoS or port-hopping settings.".to_string(),
            });
        }
    }

    if g.failover_count >= 2 {
        insights.push(OptimizationInsight {
            code: "FREQUENT_FAILOVER".to_string(),
            severity: InsightSeverity::Warn,
            title_zh: "健康巡检频繁触发故障转移".to_string(),
            title_en: "Frequent automatic health failovers".to_string(),
            metric: format!("{} failovers", g.failover_count),
            suggestion_zh: "当前主用节点稳定性较差，建议查看测速排序后长期切换至平均延迟最低且波动小的节点。".to_string(),
            suggestion_en: "Current primary node shows instability; sort nodes by URL delay and switch to a lower-jitter endpoint.".to_string(),
        });
    }

    if g.subscription_fail_count > 0 {
        insights.push(OptimizationInsight {
            code: "SUBSCRIPTION_FETCH_FAILURE".to_string(),
            severity: InsightSeverity::Info,
            title_zh: "部分订阅刷新请求失败".to_string(),
            title_en: "Some subscription updates failed".to_string(),
            metric: format!(
                "{}/{} failed",
                g.subscription_fail_count, g.subscription_refresh_count
            ),
            suggestion_zh: "建议对被墙订阅域名开启「通过代理更新」，并检查订阅链接有效性。"
                .to_string(),
            suggestion_en:
                "Enable 'Use Proxy' on blocked subscription endpoints and verify subscription URLs."
                    .to_string(),
        });
    }

    if insights.is_empty() {
        insights.push(OptimizationInsight {
            code: "SYSTEM_HEALTHY".to_string(),
            severity: InsightSeverity::Info,
            title_zh: "当前运行指标良好，暂未发现性能瓶颈".to_string(),
            title_en: "Runtime telemetry looks healthy".to_string(),
            metric: format!("{} starts", g.total_core_starts),
            suggestion_zh: "保持开启 URL 204 测速与持久化滚动日志，遇到网络波动可一键导出诊断包分析。".to_string(),
            suggestion_en: "Keep persistent rolling logs enabled; export a diagnostic bundle anytime if network anomalies occur.".to_string(),
        });
    }

    insights
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_snapshot_writers_publish_the_latest_counts() {
        let path = std::env::temp_dir().join(format!("telemetry-{}.json", uuid::Uuid::new_v4()));
        let tracker = TelemetryTracker::new();
        tracker.attach_storage_file(path.clone());
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..4 {
                        tracker.record_network_change();
                    }
                });
            }
        });
        let restored = TelemetryTracker::new();
        restored.attach_storage_file(path.clone());
        std::fs::remove_file(path).unwrap();
        assert_eq!(restored.summarize(None).network_change_count, 16);
    }

    #[test]
    fn test_telemetry_insights_generation() {
        let tracker = TelemetryTracker::new();
        tracker.record_core_start(CoreStartSample {
            startup_timing: None,
            timestamp: 1000,
            core: CoreType::SingBox,
            upstream_core: None,
            config_gen_ms: 12,
            port_resolve_ms: 8,
            spawn_ms: 95,
            total_ms: 2500,
            port_reassigned: true,
            success: true,
            error: None,
        });
        tracker.record_core_start(CoreStartSample {
            startup_timing: None,
            timestamp: 2000,
            core: CoreType::SingBox,
            upstream_core: None,
            config_gen_ms: 10,
            port_resolve_ms: 5,
            spawn_ms: 90,
            total_ms: 2300,
            port_reassigned: true,
            success: true,
            error: None,
        });
        tracker.record_latency_probe(ProtocolType::Hysteria2, None, Some("udp timeout"));
        tracker.record_latency_probe(ProtocolType::Hysteria2, None, Some("udp timeout"));
        tracker.record_latency_probe(ProtocolType::Hysteria2, Some(120), None);
        tracker.record_crash(CoreType::Mihomo, Some(1), "panic test");

        let summary = tracker.summarize(None);
        assert_eq!(summary.total_core_starts, 2);
        assert_eq!(summary.port_reassigned_count, 2);
        assert_eq!(summary.crash_count, 1);
        assert!(summary
            .insights
            .iter()
            .any(|i| i.code == "CORE_CRASH_DETECTED"));
        assert!(summary
            .insights
            .iter()
            .any(|i| i.code == "FREQUENT_PORT_CONFLICT"));
        assert!(summary
            .insights
            .iter()
            .any(|i| i.code == "SLOW_CORE_STARTUP"));
        assert!(summary
            .insights
            .iter()
            .any(|i| i.code == "HIGH_TIMEOUT_HYSTERIA2"));

        let mut measured = summary.recent_starts[0].clone();
        measured.total_ms = 1900;
        measured.startup_timing = Some(StartupTiming {
            spawn_ready_ms: 1900,
            total_ms: 1900,
            ..Default::default()
        });
        tracker.record_core_start(measured);
        let upgraded = tracker.summarize(None);
        assert!(upgraded.avg_core_start_ms > 2000);
        assert!(!upgraded
            .insights
            .iter()
            .any(|i| i.code.starts_with("SLOW_")));
    }

    #[test]
    fn slow_startup_advice_distinguishes_wait_from_local_work() {
        for (wait, check, spawn, code, hint) in [
            (2800, 80, 20, "SLOW_RULESET_FETCH", "网络"),
            (100, 2500, 100, "SLOW_CORE_STARTUP", "预检"),
            (100, 100, 2500, "SLOW_CORE_STARTUP", "就绪"),
            (100, 100, 100, "SLOW_CORE_STARTUP", "配置准备"),
        ] {
            let tracker = TelemetryTracker::new();
            tracker.record_core_start(CoreStartSample {
                timestamp: 1,
                core: CoreType::SingBox,
                upstream_core: None,
                config_gen_ms: 0,
                port_resolve_ms: 0,
                spawn_ms: spawn,
                total_ms: 3000,
                port_reassigned: false,
                success: true,
                error: None,
                startup_timing: Some(StartupTiming {
                    ruleset_wait_ms: wait,
                    preflight_check_ms: check,
                    spawn_ready_ms: spawn,
                    config_prep_ms: 3000 - wait - check - spawn,
                    total_ms: 3000,
                }),
            });
            let summary = tracker.summarize(None);
            let insights: Vec<_> = summary
                .insights
                .iter()
                .filter(|i| i.code.starts_with("SLOW_"))
                .collect();
            assert_eq!(insights.len(), 1);
            assert_eq!(insights[0].code, code);
            assert!(insights[0].suggestion_zh.contains(hint));
            assert!(!insights[0].suggestion_en.contains("Defender"));
            assert!(!insights[0].suggestion_en.contains("unrestricted"));
        }
    }

    #[test]
    fn restoring_legacy_telemetry_enforces_bounds_and_reapplies_current_redaction() {
        let root = crate::test_support::WorkDir::new();
        let path = root.0.join("telemetry.json");
        let mut previous = TelemetryInner::default();
        for ts in 0..MAX_FRONTEND_ERRORS + 3 {
            previous.frontend_errors.push_back(FrontendErrorSample {
                timestamp: ts as i64,
                level: LogLevel::Error,
                component: "token=old-fixture".into(),
                message: "password=old-fixture".into(),
            });
        }
        previous.crashes.push_back(CrashSample {
            timestamp: 0,
            core: CoreType::Xray,
            exit_code: None,
            reason: "password=old-fixture".into(),
        });
        std::fs::write(&path, serde_json::to_vec(&previous).unwrap()).unwrap();
        let metrics = TelemetryTracker::new();
        metrics.attach_storage_file(path.clone());
        metrics.record_frontend_error(LogLevel::Warn, "app", "界".repeat(10000));
        let raw = std::fs::read_to_string(path).unwrap();
        assert!(!raw.contains("old-fixture"));
        let current: TelemetryInner = serde_json::from_str(&raw).unwrap();
        assert_eq!(current.frontend_errors.len(), MAX_FRONTEND_ERRORS);
        assert_eq!(current.frontend_errors.front().unwrap().timestamp, 4);
        assert!(current.frontend_errors.back().unwrap().message.len() <= 16 * 1024);
    }
}
