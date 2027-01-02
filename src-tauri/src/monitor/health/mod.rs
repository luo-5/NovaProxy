//! Active node health probing and automatic failover monitor
//! Continuously checks active node connectivity and automatically switches
//! to an alternative healthy node if consecutive failures exceed threshold.

use crate::core::manager::{CoreLifecycleState, CoreStatusInfo};
use crate::core::CoreManager;
use crate::generator::dns::{
    detect_node_region, is_domestic_or_lan_node, resolve_latency_probe_url, NodeRegion,
};
use crate::model::{CoreType, ProxyNode, RoutingMode};
use crate::monitor::latency::{
    active_probe_tag, is_udp_only_node, probe_clash_api_delay, resolve_node_ips_for_probe,
    tcp_ping, ProbeWatch, DEFAULT_LATENCY_TEST_URL,
};
use crate::storage::Database;
use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
#[cfg(test)]
use ts_rs::TS;

mod failover;

mod probe;
#[cfg(test)]
mod tests;

pub const DEFAULT_SECONDARY_OVERSEAS_PROBE_URL: &str = "https://cp.cloudflare.com/generate_204";
pub const DEFAULT_SECONDARY_CN_PROBE_URL: &str =
    "http://connectivitycheck.platform.hicloud.com/generate_204";
pub const NETWORK_OR_RESUME_SUPPRESS_MS: i64 = 30_000;

#[derive(Debug, Error)]
pub enum HealthError {
    #[error("Database error: {0}")]
    Database(#[from] crate::storage::StorageError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("暂无健康且兼容的备用节点")]
    NoHealthyNode,
    #[error("Monitor error: {0}")]
    General(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct HealthCheckResult {
    pub node_id: String,
    pub node_name: String,
    pub latency_ms: Option<i64>,
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct FailoverEvent {
    pub previous_node_id: String,
    pub previous_node_name: String,
    pub new_node_id: String,
    pub new_node_name: String,
    #[serde(default)]
    pub preferred_node_id: String,
    #[serde(default)]
    pub preferred_node_name: String,
    #[serde(default)]
    pub is_failback: bool,
    pub failure_count: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct HealthAlertEvent {
    pub node_id: String,
    pub node_name: String,
    pub failure_count: u32,
    pub reason: String,
}

type FailoverCallback = Arc<dyn Fn(&FailoverEvent, Option<&CoreStatusInfo>) + Send + Sync>;
type HealthAlertCallback = Arc<dyn Fn(&HealthAlertEvent) + Send + Sync>;

pub struct HealthMonitor {
    db: Database,
    core_manager: CoreManager,
    worker: RwLock<Option<tokio::sync::oneshot::Sender<()>>>,
    wake: tokio::sync::watch::Sender<()>,
    preferred_mihomo_tag: RwLock<Option<(String, String)>>,
    consecutive_failures: Arc<AtomicU32>,
    preferred_recovery_streak: Arc<AtomicU32>,
    failure_context: Arc<RwLock<(String, Option<u64>)>>,
    last_failover_at: Arc<AtomicI64>,
    last_alert_at: Arc<AtomicI64>,
    suppress_failover_until_ms: Arc<AtomicI64>,
    max_failures: u32,
    explicit_max_failures: bool,
    check_interval: Duration,
    probe_timeout: Duration,
    failover_cooldown: Duration,
    alert_cooldown: Duration,
    last_result: Arc<RwLock<Option<HealthCheckResult>>>,
    on_failover: Option<FailoverCallback>,
    on_health_alert: Option<HealthAlertCallback>,
}

/// Returns `(primary_probe_url, secondary_probe_url)` for a node based on its detected region.
pub fn resolve_health_probe_urls(
    node: &ProxyNode,
    resolved_ips: &[std::net::IpAddr],
) -> (&'static str, &'static str) {
    let region = detect_node_region(&node.server, resolved_ips);
    let primary =
        resolve_latency_probe_url(region, DEFAULT_LATENCY_TEST_URL, DEFAULT_LATENCY_TEST_URL);
    let secondary = if region == NodeRegion::ChinaMainland {
        DEFAULT_SECONDARY_CN_PROBE_URL
    } else {
        DEFAULT_SECONDARY_OVERSEAS_PROBE_URL
    };
    (primary, secondary)
}

/// Selects an appropriate HTTP 204 health probe URL for a node based on its resolved region.
pub fn resolve_health_probe_url(
    node: &ProxyNode,
    resolved_ips: &[std::net::IpAddr],
) -> &'static str {
    resolve_health_probe_urls(node, resolved_ips).0
}

/// Strictly isolates China Mainland nodes from Overseas/Unknown nodes during automatic failover:
/// - `ChinaMainland` nodes may only failover to `ChinaMainland` nodes
/// - `Overseas` / `Unknown` nodes must NEVER failover to `ChinaMainland` nodes
pub fn is_failover_region_compatible(
    current_region: NodeRegion,
    candidate_region: NodeRegion,
) -> bool {
    match (current_region, candidate_region) {
        (NodeRegion::ChinaMainland, NodeRegion::ChinaMainland) => true,
        (NodeRegion::ChinaMainland, _) => false,
        (_, NodeRegion::ChinaMainland) => false,
        _ => true,
    }
}

impl HealthMonitor {
    pub fn new(db: Database, core_manager: CoreManager) -> Self {
        Self {
            db,
            core_manager,
            worker: RwLock::new(None),
            wake: tokio::sync::watch::channel(()).0,
            preferred_mihomo_tag: RwLock::new(None),
            consecutive_failures: Arc::new(AtomicU32::new(0)),
            preferred_recovery_streak: Arc::new(AtomicU32::new(0)),
            failure_context: Arc::new(RwLock::new((String::new(), None))),
            last_failover_at: Arc::new(AtomicI64::new(0)),
            last_alert_at: Arc::new(AtomicI64::new(0)),
            suppress_failover_until_ms: Arc::new(AtomicI64::new(0)),
            max_failures: 4,
            explicit_max_failures: false,
            check_interval: Duration::from_secs(30),
            probe_timeout: Duration::from_millis(6000),
            failover_cooldown: Duration::from_secs(180),
            alert_cooldown: Duration::from_secs(300),
            last_result: Arc::new(RwLock::new(None)),
            on_failover: None,
            on_health_alert: None,
        }
    }

    pub fn with_failover_callback<F>(mut self, cb: F) -> Self
    where
        F: Fn(&FailoverEvent, Option<&CoreStatusInfo>) + Send + Sync + 'static,
    {
        self.on_failover = Some(Arc::new(cb));
        self
    }

    pub fn with_health_alert_callback<F>(mut self, cb: F) -> Self
    where
        F: Fn(&HealthAlertEvent) + Send + Sync + 'static,
    {
        self.on_health_alert = Some(Arc::new(cb));
        self
    }

    /// Suppresses failover counting and switching for 30s after a network interface change or system wake.
    pub fn notify_network_or_resume_event(&self, reason: &str) {
        let until = Utc::now().timestamp_millis() + NETWORK_OR_RESUME_SUPPRESS_MS;
        self.suppress_failover_until_ms
            .store(until, Ordering::SeqCst);
        self.consecutive_failures.store(0, Ordering::SeqCst);
        self.preferred_recovery_streak.store(0, Ordering::SeqCst);
        self.wake.send_replace(());
        tracing::info!(
            target: "monitor::health",
            "Health failover suppressed for {}s due to {}",
            NETWORK_OR_RESUME_SUPPRESS_MS / 1000,
            reason
        );
    }

    pub fn is_suppressed(&self) -> bool {
        let until = self.suppress_failover_until_ms.load(Ordering::SeqCst);
        until > Utc::now().timestamp_millis()
    }

    fn sync_failure_context(&self, node_id: &str, instance: Option<u64>) {
        let mut ctx = self.failure_context.write();
        if ctx.0 != node_id || ctx.1 != instance {
            ctx.0 = node_id.to_string();
            ctx.1 = instance;
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            self.consecutive_failures.store(0, Ordering::SeqCst);
        }
    }

    pub fn with_config(
        mut self,
        interval: Duration,
        probe_timeout: Duration,
        max_failures: u32,
    ) -> Self {
        self.check_interval = interval;
        self.probe_timeout = probe_timeout;
        self.max_failures = max_failures;
        self.explicit_max_failures = true;
        self
    }

    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.failover_cooldown = cooldown;
        self
    }

    pub fn is_running(&self) -> bool {
        self.worker
            .read()
            .as_ref()
            .is_some_and(|worker| !worker.is_closed())
    }

    pub fn get_last_result(&self) -> Option<HealthCheckResult> {
        self.last_result.read().clone()
    }

    pub fn get_consecutive_failures(&self) -> u32 {
        self.consecutive_failures.load(Ordering::SeqCst)
    }

    fn effective_failure_threshold(&self, settings: &crate::model::AppSettings) -> u32 {
        if self.explicit_max_failures {
            self.max_failures.max(1)
        } else {
            settings.failover_failure_threshold.clamp(2, 10)
        }
    }
    /// Asynchronous background health monitor loop (safe to spawn via `tauri::async_runtime::spawn`)
    pub fn run_loop(self: Arc<Self>) -> impl std::future::Future<Output = ()> {
        // Give each invocation its own lifetime. A stop followed immediately by
        // start must not revive the previous loop, even before its first poll.
        let (worker, stopped) = tokio::sync::oneshot::channel();
        if self.worker.write().replace(worker).is_some() {
            self.wake.send_replace(());
        }
        self.monitor_until_stopped(stopped)
    }

    async fn monitor_until_stopped(
        self: Arc<Self>,
        mut stopped: tokio::sync::oneshot::Receiver<()>,
    ) {
        let mut active = || {
            matches!(
                stopped.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            )
        };
        let mut core_changed = self.core_manager.status_changes();
        let mut settings_changed = self.db.settings_changes();
        let mut wake = self.wake.subscribe();
        tracing::info!(
            "Health monitor loop started (interval: {:?})",
            self.check_interval
        );

        while active() {
            let monitoring = if self.core_manager.status().lifecycle == CoreLifecycleState::Running
            {
                let db = self.db.clone();
                tokio::task::spawn_blocking(move || db.get_app_settings().ok())
                    .await
                    .ok()
                    .flatten()
                    .filter(|s| {
                        self.core_manager
                            .active_routing_mode()
                            .unwrap_or(s.routing_mode)
                            != RoutingMode::Direct
                    })
            } else {
                None
            };
            let periodic = monitoring.as_ref().is_some_and(|s| s.auto_failover_enabled);
            // Without automatic switching, preserve the GUI alert path only in
            // response to an engine warning. Never arm a timer or count a log
            // line as a failed probe. Drop the listener while probing so the
            // probe cannot trigger itself or leave stale signals for a restart.
            let passive = !periodic && monitoring.is_some() && self.on_health_alert.is_some();
            if !periodic && !passive {
                self.consecutive_failures.store(0, Ordering::SeqCst);
                self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            }
            // Once a warning-triggered probe confirms a real failure, space out
            // follow-up confirmation checks at `check_interval` until the node
            // recovers or the alert threshold is reached, then return to zero timers.
            let confirming_alert =
                passive && self.get_consecutive_failures() > 0 && !self.is_suppressed();
            let arm_timer = periodic || confirming_alert;
            let before_sleep_ms = Utc::now().timestamp_millis();
            tokio::select! {
                biased;
                _ = wake.changed() => continue,
                _ = core_changed.changed() => continue,
                _ = settings_changed.changed() => continue,
                _ = tokio::time::sleep(self.check_interval), if arm_timer => {},
                _ = async { let _ = self.core_manager.logs_buffer().core_warnings().changed().await; }, if passive && !confirming_alert => {}
            }
            if !active() {
                break;
            }
            let elapsed_wall_ms = Utc::now()
                .timestamp_millis()
                .saturating_sub(before_sleep_ms);
            let resume_threshold_ms = (self.check_interval.as_millis() as i64) + 15_000;
            if arm_timer && elapsed_wall_ms > resume_threshold_ms {
                self.notify_network_or_resume_event("system_sleep_resume");
            }

            // Only check when the core is actually running
            let status = self.core_manager.status();
            if matches!(status.lifecycle, CoreLifecycleState::Running) {
                let check = tokio::select! {
                    biased;
                    _ = wake.changed() => continue,
                    _ = core_changed.changed() => continue,
                    _ = settings_changed.changed() => continue,
                    check = self.check_once() => check,
                };
                if let Err(err) = check {
                    tracing::warn!(target: "monitor::health", "Health check failed: {}", crate::monitor::logs::sanitize_log_message(&err.to_string()));
                    continue;
                }
                if !active() || wake.has_changed().unwrap_or(true) {
                    continue;
                }
                match self.evaluate_failover().await {
                    Ok(_) => {}
                    Err(HealthError::NoHealthyNode) => {
                        tracing::debug!(
                            target: "monitor::health",
                            "Failover skipped: no healthy compatible fallback node available"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            target: "monitor::health",
                            "Failover evaluation failed: {}",
                            err
                        );
                    }
                }
                if !active() || wake.has_changed().unwrap_or(true) {
                    continue;
                }
                if let Err(err) = self.evaluate_failback().await {
                    tracing::warn!(
                        target: "monitor::health",
                        "Failback evaluation failed: {}",
                        err
                    );
                }
            }
        }

        tracing::info!("Health monitor loop exited");
    }

    /// Starts the background health monitor loop on an active Tokio runtime
    pub fn start(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run_loop())
    }

    pub fn stop(&self) {
        self.worker.write().take();
        self.wake.send_replace(());
    }
}
