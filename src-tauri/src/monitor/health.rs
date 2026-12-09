//! Active node health probing and automatic failover monitor
//! Continuously checks active node connectivity and automatically switches
//! to an alternative healthy node if consecutive failures exceed threshold.

use crate::core::manager::{CoreLifecycleState, CoreStatusInfo};
use crate::core::CoreManager;
use crate::generator::dns::{detect_node_region, resolve_latency_probe_url, NodeRegion};
use crate::model::{CoreType, ProxyNode, RoutingMode};
use crate::monitor::latency::{
    is_udp_only_node, probe_clash_api_delay, probe_url_via_socks_proxy, resolve_node_ips_for_probe,
    tcp_ping, DEFAULT_LATENCY_TEST_URL,
};
use crate::storage::Database;
use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
#[cfg(test)]
use ts_rs::TS;

#[derive(Debug, Error)]
pub enum HealthError {
    #[error("Database error: {0}")]
    Database(#[from] crate::storage::StorageError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("No healthy fallback node available")]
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
    pub failure_count: u32,
    pub reason: String,
}

type FailoverCallback = Arc<dyn Fn(&FailoverEvent, Option<&CoreStatusInfo>) + Send + Sync>;

pub struct HealthMonitor {
    db: Database,
    core_manager: CoreManager,
    running: Arc<AtomicBool>,
    consecutive_failures: Arc<AtomicU32>,
    failure_context: Arc<RwLock<(String, Option<i64>)>>,
    last_failover_at: Arc<AtomicI64>,
    max_failures: u32,
    check_interval: Duration,
    probe_timeout: Duration,
    failover_cooldown: Duration,
    last_result: Arc<RwLock<Option<HealthCheckResult>>>,
    on_failover: Option<FailoverCallback>,
}

/// Selects an appropriate HTTP 204 health probe URL for a node based on its resolved region.
pub fn resolve_health_probe_url(
    node: &ProxyNode,
    resolved_ips: &[std::net::IpAddr],
) -> &'static str {
    let region = detect_node_region(&node.server, resolved_ips);
    resolve_latency_probe_url(region, DEFAULT_LATENCY_TEST_URL, DEFAULT_LATENCY_TEST_URL)
}

impl HealthMonitor {
    pub fn new(db: Database, core_manager: CoreManager) -> Self {
        Self {
            db,
            core_manager,
            running: Arc::new(AtomicBool::new(false)),
            consecutive_failures: Arc::new(AtomicU32::new(0)),
            failure_context: Arc::new(RwLock::new((String::new(), None))),
            last_failover_at: Arc::new(AtomicI64::new(0)),
            max_failures: 2,
            check_interval: Duration::from_secs(30),
            probe_timeout: Duration::from_millis(3000),
            failover_cooldown: Duration::from_secs(30),
            last_result: Arc::new(RwLock::new(None)),
            on_failover: None,
        }
    }

    pub fn with_failover_callback<F>(mut self, cb: F) -> Self
    where
        F: Fn(&FailoverEvent, Option<&CoreStatusInfo>) + Send + Sync + 'static,
    {
        self.on_failover = Some(Arc::new(cb));
        self
    }

    fn sync_failure_context(&self, node_id: &str, started_at: Option<i64>) {
        let mut ctx = self.failure_context.write();
        if ctx.0 != node_id || ctx.1 != started_at {
            ctx.0 = node_id.to_string();
            ctx.1 = started_at;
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
        self
    }

    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.failover_cooldown = cooldown;
        self
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn get_last_result(&self) -> Option<HealthCheckResult> {
        self.last_result.read().clone()
    }

    pub fn get_consecutive_failures(&self) -> u32 {
        self.consecutive_failures.load(Ordering::SeqCst)
    }

    /// Performs a single probe check of the currently active node.
    pub async fn check_once(&self) -> Result<HealthCheckResult, HealthError> {
        let settings = self.db.get_app_settings()?;
        let core_status = self.core_manager.status();
        let effective_mode = self
            .core_manager
            .active_routing_mode()
            .unwrap_or(settings.routing_mode);

        // F-03: In Direct mode, traffic does not go through any proxy node; never probe or failover.
        if effective_mode == RoutingMode::Direct {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            return Ok(HealthCheckResult {
                node_id: settings.active_node_id.unwrap_or_default(),
                node_name: "DIRECT".to_string(),
                latency_ms: Some(0),
                success: true,
                error: None,
            });
        }

        let active_id = match settings.active_node_id {
            Some(ref id) => id.clone(),
            None => {
                return Err(HealthError::General("No active node configured".into()));
            }
        };

        self.sync_failure_context(&active_id, core_status.started_at);

        let node = self
            .db
            .get_node(&active_id)?
            .ok_or_else(|| HealthError::General(format!("Active node not found: {active_id}")))?;

        let probe_res = if matches!(core_status.lifecycle, CoreLifecycleState::Running) {
            let resolved_ips = resolve_node_ips_for_probe(&node).await;
            let region = detect_node_region(&node.server, &resolved_ips);
            let probe_url = resolve_health_probe_url(&node, &resolved_ips);
            let runtime_secret = self.core_manager.active_clash_api_secret();

            if core_status.active_core != Some(CoreType::Xray)
                && core_status.upstream_core.is_none()
            {
                if let Some(clash_port) = core_status.actual_clash_api_port {
                    let relay_tag = format!("relay-{}", node.id);
                    let mihomo_name = if core_status.active_core == Some(CoreType::Mihomo) {
                        self.db.list_nodes().ok().and_then(|all_nodes| {
                            crate::generator::mihomo::resolve_mihomo_proxy_names(&all_nodes)
                                .remove(&node.id)
                        })
                    } else {
                        None
                    };
                    let mut candidates: Vec<&str> = Vec::with_capacity(4);
                    if let Some(ref mname) = mihomo_name {
                        candidates.push(mname.as_str());
                    }
                    candidates.push(node.id.as_str());
                    candidates.push(node.name.as_str());
                    candidates.push(relay_tag.as_str());

                    let clash_res = probe_clash_api_delay(
                        clash_port,
                        runtime_secret.as_deref(),
                        &candidates,
                        probe_url,
                        self.probe_timeout,
                    )
                    .await;
                    if clash_res.is_ok() {
                        clash_res
                    } else if region == NodeRegion::ChinaMainland
                        && effective_mode == RoutingMode::Rule
                    {
                        // F-03: Never fall back to SOCKS probing a CN URL in Rule mode, because
                        // `cn_direct` routes `miui.com` directly and produces a false positive.
                        clash_res
                    } else {
                        let mixed_port =
                            core_status.actual_mixed_port.unwrap_or(settings.mixed_port);
                        probe_url_via_socks_proxy(mixed_port, probe_url, self.probe_timeout).await
                    }
                } else {
                    let mixed_port = core_status.actual_mixed_port.unwrap_or(settings.mixed_port);
                    probe_url_via_socks_proxy(mixed_port, probe_url, self.probe_timeout).await
                }
            } else {
                let mixed_port = core_status.actual_mixed_port.unwrap_or(settings.mixed_port);
                probe_url_via_socks_proxy(mixed_port, probe_url, self.probe_timeout).await
            }
        } else {
            tcp_ping(&node.server, node.port, self.probe_timeout).await
        };

        // Re-verify node/run instance did not change while awaiting the probe
        let post_status = self.core_manager.status();
        let post_active_id = self
            .db
            .get_app_settings()
            .ok()
            .and_then(|s| s.active_node_id);
        if post_active_id.as_deref() != Some(active_id.as_str())
            || post_status.started_at != core_status.started_at
        {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            return Ok(HealthCheckResult {
                node_id: node.id,
                node_name: node.name,
                latency_ms: None,
                success: true,
                error: Some("Active node or core instance changed during probe".to_string()),
            });
        }

        let (success, latency_ms, err_msg) = match probe_res {
            Ok(ms) => (true, Some(ms), None),
            Err(e) => (false, None, Some(e)),
        };

        let res = HealthCheckResult {
            node_id: node.id.clone(),
            node_name: node.name.clone(),
            latency_ms,
            success,
            error: err_msg.clone(),
        };

        // Record in DB
        let _ = self
            .db
            .record_latency(&node.id, latency_ms, "health_probe", err_msg.as_deref());

        *self.last_result.write() = Some(res.clone());

        if success {
            self.consecutive_failures.store(0, Ordering::SeqCst);
        } else {
            let count = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
            tracing::warn!(
                "Active node '{}' ({}) probe failed (failure {}/{})",
                node.name,
                node.id,
                count,
                self.max_failures
            );
        }

        Ok(res)
    }

    /// Evaluates if failover is required and switches to the next best node.
    pub async fn evaluate_failover(&self) -> Result<Option<FailoverEvent>, HealthError> {
        let failures = self.consecutive_failures.load(Ordering::SeqCst);
        if failures < self.max_failures {
            return Ok(None);
        }

        let cooldown_ms = self.failover_cooldown.as_millis() as i64;
        if cooldown_ms > 0 {
            let last_ts = self.last_failover_at.load(Ordering::SeqCst);
            let now_ts = Utc::now().timestamp_millis();
            if last_ts > 0 && now_ts.saturating_sub(last_ts) < cooldown_ms {
                tracing::debug!("Skipping failover evaluation: cooldown still active");
                return Ok(None);
            }
        }

        let mut settings = self.db.get_app_settings()?;
        let effective_mode = self
            .core_manager
            .active_routing_mode()
            .unwrap_or(settings.routing_mode);
        if effective_mode == RoutingMode::Direct {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let active_id = settings.active_node_id.clone().unwrap_or_default();
        let all_nodes = self.db.list_nodes()?;

        if all_nodes.is_empty() {
            return Err(HealthError::NoHealthyNode);
        }

        let current_node = all_nodes.iter().find(|n| n.id == active_id);
        let current_name = current_node
            .map(|n| n.name.clone())
            .unwrap_or_else(|| active_id.clone());

        // Filter candidates to those runnable on currently available cores (F-03)
        let available_cores = self.core_manager.available_cores();
        let mut candidates: Vec<_> = all_nodes
            .iter()
            .filter(|n| n.id != active_id)
            .filter(|n| {
                self.core_manager
                    .capabilities()
                    .select_core_for_node(
                        n,
                        n.preferred_core.or(settings.preferred_core),
                        &available_cores,
                    )
                    .is_ok()
            })
            .cloned()
            .collect();

        if candidates.is_empty() {
            return Err(HealthError::NoHealthyNode);
        }

        // Rank candidates: nodes with lower latency first; None latency last
        candidates.sort_by(|a, b| match (a.latency, b.latency) {
            (Some(la), Some(lb)) => la.cmp(&lb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });

        let status = self.core_manager.status();
        let core_was_running = matches!(status.lifecycle, CoreLifecycleState::Running);

        // When core is running, probe up to top 3 candidates for liveness before committing switch
        let mut chosen = candidates[0].clone();
        if core_was_running {
            let runtime_secret = self.core_manager.active_clash_api_secret();
            let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names(&all_nodes);
            for cand in candidates.iter().take(3) {
                let cand_ips = resolve_node_ips_for_probe(cand).await;
                let probe_url = resolve_health_probe_url(cand, &cand_ips);
                let alive = if let Some(clash_port) = status.actual_clash_api_port {
                    let mut cands_ref: Vec<&str> = Vec::with_capacity(3);
                    if status.active_core == Some(CoreType::Mihomo) {
                        if let Some(mn) = mihomo_names.get(&cand.id) {
                            cands_ref.push(mn.as_str());
                        }
                    }
                    cands_ref.push(cand.id.as_str());
                    cands_ref.push(cand.name.as_str());
                    probe_clash_api_delay(
                        clash_port,
                        runtime_secret.as_deref(),
                        &cands_ref,
                        probe_url,
                        self.probe_timeout.min(Duration::from_millis(2000)),
                    )
                    .await
                    .is_ok()
                } else if !is_udp_only_node(cand) {
                    tcp_ping(
                        &cand.server,
                        cand.port,
                        self.probe_timeout.min(Duration::from_millis(1500)),
                    )
                    .await
                    .is_ok()
                } else {
                    true
                };
                if alive {
                    chosen = cand.clone();
                    break;
                }
            }
        }

        tracing::info!(
            "Auto-failover triggered: replacing '{}' with '{}' ({})",
            current_name,
            chosen.name,
            chosen.id
        );

        let mut restarted_status: Option<CoreStatusInfo> = None;

        // If core was running, perform hot-switch or restart BEFORE persisting DB active_node_id
        if core_was_running {
            // TOCTOU guard: do not resurrect if user intentionally stopped the core during probe
            let live_status = self.core_manager.status();
            if !matches!(live_status.lifecycle, CoreLifecycleState::Running) {
                self.consecutive_failures.store(0, Ordering::SeqCst);
                return Ok(None);
            }

            let nodes = self.db.list_nodes()?;
            let groups = self.db.list_groups()?;
            let dns = self.db.get_dns_settings()?;
            let mut routing = self.db.get_routing_settings()?;
            routing.mode = settings.routing_mode;
            let resolved_ips = resolve_node_ips_for_probe(&chosen).await;

            let req = self
                .core_manager
                .plan_start_request_with_resolved_ips(
                    None,
                    live_status.requested_port,
                    Some(settings.allow_lan),
                    Some(settings.auto_port_fallback),
                    &nodes,
                    &groups,
                    &settings,
                    &dns,
                    &routing,
                    Some(&chosen.id),
                    &resolved_ips,
                )
                .map_err(|e| HealthError::General(e.to_string()))?;

            let dns_changed =
                self.core_manager.active_effective_remote_dns() != req.effective_remote_dns;
            let ipv6_changed =
                self.core_manager.active_effective_ipv6() != req.effective_ipv6.unwrap_or(true);
            let tun_ips_changed =
                self.core_manager.active_tun_excluded_ips() != req.tun_excluded_ips;

            let topology_matches = !self.core_manager.is_config_dirty()
                && !dns_changed
                && !ipv6_changed
                && !tun_ips_changed
                && live_status.active_core == req.core_type
                && live_status.upstream_core == req.upstream_core_type
                && req.upstream_core_type.is_none()
                && live_status.actual_clash_api_port.is_some();

            let mut switched_hot = false;
            if topology_matches {
                if let (Some(active_core), Some(clash_port)) =
                    (live_status.active_core, live_status.actual_clash_api_port)
                {
                    let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names(&nodes);
                    let mut candidate_storage: Vec<String> = Vec::with_capacity(3);
                    if matches!(active_core, CoreType::Mihomo) {
                        if let Some(mname) = mihomo_names.get(&chosen.id) {
                            candidate_storage.push(mname.clone());
                        }
                    }
                    candidate_storage.push(chosen.id.clone());
                    candidate_storage.push(chosen.name.clone());
                    let candidate_refs: Vec<&str> =
                        candidate_storage.iter().map(String::as_str).collect();
                    let runtime_secret = self.core_manager.active_clash_api_secret();

                    if crate::core::try_hot_switch_for_core(
                        active_core,
                        effective_mode,
                        clash_port,
                        runtime_secret.as_deref(),
                        &candidate_refs,
                    )
                    .await
                    .is_ok()
                    {
                        self.core_manager
                            .record_hot_switch(active_core, &chosen.id, req.clone());
                        switched_hot = true;
                    }
                }
            }

            if !switched_hot {
                let new_status = self
                    .core_manager
                    .restart(req)
                    .await
                    .map_err(|e| HealthError::General(e.to_string()))?;
                restarted_status = Some(new_status);
            }
        }

        // Persist active_node_id only after core switch/restart succeeds (or while offline)
        settings.active_node_id = Some(chosen.id.clone());
        self.db.save_app_settings(&settings)?;

        // Reset failure counter and record failover timestamp for flapping protection
        self.core_manager.telemetry().record_failover();
        self.consecutive_failures.store(0, Ordering::SeqCst);
        let new_started_at = self.core_manager.status().started_at;
        self.sync_failure_context(&chosen.id, new_started_at);
        self.last_failover_at
            .store(Utc::now().timestamp_millis(), Ordering::SeqCst);

        let event = FailoverEvent {
            previous_node_id: active_id,
            previous_node_name: current_name,
            new_node_id: chosen.id,
            new_node_name: chosen.name,
            failure_count: failures,
            reason: format!("Active node failed {} consecutive health checks", failures),
        };

        if let Some(ref cb) = self.on_failover {
            cb(&event, restarted_status.as_ref());
        }

        Ok(Some(event))
    }

    /// Asynchronous background health monitor loop (safe to spawn via `tauri::async_runtime::spawn`)
    pub async fn run_loop(self: Arc<Self>) {
        self.running.store(true, Ordering::SeqCst);
        tracing::info!(
            "Health monitor loop started (interval: {:?})",
            self.check_interval
        );

        while self.running.load(Ordering::SeqCst) {
            tokio::time::sleep(self.check_interval).await;
            if !self.running.load(Ordering::SeqCst) {
                break;
            }

            // Only check when the core is actually running
            let status = self.core_manager.status();
            if matches!(status.lifecycle, CoreLifecycleState::Running) {
                let _ = self.check_once().await;
                let _ = self.evaluate_failover().await;
            }
        }

        tracing::info!("Health monitor loop exited");
    }

    /// Starts the background health monitor loop on an active Tokio runtime
    pub fn start(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        self.running.store(true, Ordering::SeqCst);
        let monitor = self.clone();
        tokio::spawn(monitor.run_loop())
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::node::{ProtocolConfig, ProtocolType, ProxyNode, VlessConfig};

    #[tokio::test]
    async fn test_health_monitor_failover_ranking() {
        let db = Database::open_in_memory().unwrap();
        let core_manager = CoreManager::new(std::env::temp_dir(), std::env::temp_dir());

        let node1 = ProxyNode {
            id: "node-1".into(),
            name: "Failing Node".into(),
            server: "127.0.0.1".into(),
            port: 19991, // offline
            protocol: ProtocolType::Vless,
            tls: None,
            transport: None,
            subscription_id: None,
            group_id: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "00000000-0000-0000-0000-000000000001".into(),
                flow: None,
                encryption: "none".into(),
                packet_encoding: None,
            }),
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
        };

        let node2 = ProxyNode {
            id: "node-2".into(),
            name: "Fast Healthy Node".into(),
            server: "127.0.0.1".into(),
            port: 19992,
            protocol: ProtocolType::Vless,
            tls: None,
            transport: None,
            subscription_id: None,
            group_id: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "00000000-0000-0000-0000-000000000002".into(),
                flow: None,
                encryption: "none".into(),
                packet_encoding: None,
            }),
            latency: Some(42),
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 1,
            multiplex: None,
        };

        db.upsert_node(&node1).unwrap();
        db.upsert_node(&node2).unwrap();

        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some("node-1".into());
        db.save_app_settings(&settings).unwrap();

        let monitor = HealthMonitor::new(db.clone(), core_manager).with_config(
            Duration::from_millis(50),
            Duration::from_millis(100),
            2,
        );

        // Before failures, no failover
        let failover = monitor.evaluate_failover().await.unwrap();
        assert!(failover.is_none());

        // Simulate 2 failures
        monitor.consecutive_failures.store(2, Ordering::SeqCst);

        let failover = monitor.evaluate_failover().await.unwrap();
        assert!(failover.is_some());
        let event = failover.unwrap();
        assert_eq!(event.previous_node_id, "node-1");
        assert_eq!(event.new_node_id, "node-2");

        // DB active node should now be updated to node-2
        let current_settings = db.get_app_settings().unwrap();
        assert_eq!(current_settings.active_node_id, Some("node-2".into()));

        // Consecutive failures should be reset
        assert_eq!(monitor.get_consecutive_failures(), 0);
    }

    #[tokio::test]
    async fn test_health_monitor_cooldown_prevents_flapping() {
        let db = Database::open_in_memory().unwrap();
        let core_manager = CoreManager::new(std::env::temp_dir(), std::env::temp_dir());

        let node1 = ProxyNode {
            id: "flap-1".into(),
            name: "Flap Node 1".into(),
            server: "127.0.0.1".into(),
            port: 19991,
            protocol: ProtocolType::Vless,
            tls: None,
            transport: None,
            subscription_id: None,
            group_id: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "00000000-0000-0000-0000-000000000001".into(),
                flow: None,
                encryption: "none".into(),
                packet_encoding: None,
            }),
            latency: Some(100),
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
        };
        let mut node2 = node1.clone();
        node2.id = "flap-2".into();
        node2.name = "Flap Node 2".into();
        node2.latency = Some(20);

        db.upsert_node(&node1).unwrap();
        db.upsert_node(&node2).unwrap();
        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some("flap-1".into());
        db.save_app_settings(&settings).unwrap();

        let monitor = HealthMonitor::new(db, core_manager)
            .with_config(Duration::from_millis(50), Duration::from_millis(100), 2)
            .with_cooldown(Duration::from_secs(60));

        monitor.consecutive_failures.store(2, Ordering::SeqCst);
        let first = monitor.evaluate_failover().await.unwrap();
        assert!(first.is_some());

        // Immediate subsequent failure spike within cooldown must not flap again
        monitor.consecutive_failures.store(5, Ordering::SeqCst);
        let second = monitor.evaluate_failover().await.unwrap();
        assert!(second.is_none());
    }

    #[test]
    fn test_resolve_health_probe_url_adapts_by_region() {
        let mut cn_node = ProxyNode {
            id: "cn-1".into(),
            name: "GZ WG".into(),
            server: "8.163.94.138".into(),
            port: 41820,
            protocol: crate::model::ProtocolType::WireGuard,
            tls: None,
            transport: None,
            subscription_id: None,
            group_id: None,
            settings: crate::model::ProtocolConfig::Vless(VlessConfig {
                uuid: "00000000-0000-0000-0000-000000000001".into(),
                flow: None,
                encryption: "none".into(),
                packet_encoding: None,
            }),
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
        };
        assert_eq!(
            resolve_health_probe_url(&cn_node, &[]),
            crate::generator::dns::DEFAULT_CN_LATENCY_TEST_URL
        );

        cn_node.server = "103.226.153.1".into();
        assert_eq!(
            resolve_health_probe_url(&cn_node, &[]),
            DEFAULT_LATENCY_TEST_URL
        );
    }
}
