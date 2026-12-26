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
    running: Arc<AtomicBool>,
    wake: tokio::sync::watch::Sender<()>,
    preferred_mihomo_tag: RwLock<Option<(String, String)>>,
    consecutive_failures: Arc<AtomicU32>,
    preferred_recovery_streak: Arc<AtomicU32>,
    failure_context: Arc<RwLock<(String, Option<i64>)>>,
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
            running: Arc::new(AtomicBool::new(false)),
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
        self.explicit_max_failures = true;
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

    fn effective_failure_threshold(&self, settings: &crate::model::AppSettings) -> u32 {
        if self.explicit_max_failures {
            self.max_failures.max(1)
        } else {
            settings.failover_failure_threshold.clamp(2, 10)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn probe_single_url_for_node(
        &self,
        node: &ProxyNode,
        probe_url: &str,
        core_status: &CoreStatusInfo,
        settings: &crate::model::AppSettings,
        effective_mode: RoutingMode,
        region: NodeRegion,
        mihomo_name: Option<&str>,
    ) -> Result<i64, String> {
        let runtime_secret = self.core_manager.active_clash_api_secret();
        if core_status.active_core != Some(CoreType::Xray) && core_status.upstream_core.is_none() {
            if let Some(clash_port) = core_status.actual_clash_api_port {
                let relay_tag = format!("relay-{}", node.id);
                let mut candidates: Vec<&str> = Vec::with_capacity(4);
                if let Some(mname) = mihomo_name {
                    candidates.push(mname);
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
                    return clash_res;
                }
                if region == NodeRegion::ChinaMainland && effective_mode == RoutingMode::Rule {
                    return clash_res;
                }
            }
        }
        let mixed_port = core_status
            .local_sysproxy_port
            .or(core_status.actual_mixed_port)
            .unwrap_or(settings.mixed_port);
        probe_url_via_socks_proxy(mixed_port, probe_url, self.probe_timeout).await
    }

    /// Performs a single probe check of the currently running node (with dual-target confirmation).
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

        let runtime_id = core_status
            .runtime_active_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .ok_or_else(|| HealthError::General("No active node configured".into()))?;

        self.sync_failure_context(&runtime_id, core_status.started_at);

        let Some(node) = self.db.get_node(&runtime_id)? else {
            // NP-B-02: Never silently drop health monitoring when the live runtime node was
            // deleted or pruned by a subscription refresh; count it as a probe failure so
            // auto-failover or health alerts can recover/notify instead of stalling forever.
            let count = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
            let threshold = self.effective_failure_threshold(&settings);
            let err_msg = format!(
                "Active runtime node '{}' was removed from database (failure {}/{})",
                runtime_id, count, threshold
            );
            tracing::warn!(target: "monitor::health", "{}", err_msg);
            let res = HealthCheckResult {
                node_id: runtime_id.clone(),
                node_name: runtime_id,
                latency_ms: None,
                success: false,
                error: Some(err_msg),
            };
            *self.last_result.write() = Some(res.clone());
            return Ok(res);
        };

        if self.is_suppressed() {
            return Ok(HealthCheckResult {
                node_id: node.id,
                node_name: node.name,
                latency_ms: None,
                success: true,
                error: Some("Health probe suppressed during network/resume cooldown".to_string()),
            });
        }

        let probe_res = if matches!(core_status.lifecycle, CoreLifecycleState::Running) {
            let resolved_ips = resolve_node_ips_for_probe(&node).await;
            let region = detect_node_region(&node.server, &resolved_ips);
            let (primary_url, secondary_url) = resolve_health_probe_urls(&node, &resolved_ips);
            // This tag belongs to the live configuration, including duplicate-name
            // disambiguation. A subscription refresh may have changed DB ordering.
            let mihomo_name = self.core_manager.active_mihomo_tag(&node.id);

            let first = self
                .probe_single_url_for_node(
                    &node,
                    primary_url,
                    &core_status,
                    &settings,
                    effective_mode,
                    region,
                    mihomo_name.as_deref(),
                )
                .await;

            if first.is_ok() {
                first
            } else {
                let second = self
                    .probe_single_url_for_node(
                        &node,
                        secondary_url,
                        &core_status,
                        &settings,
                        effective_mode,
                        region,
                        mihomo_name.as_deref(),
                    )
                    .await;
                match (first, second) {
                    (_, Ok(ms)) => Ok(ms),
                    (Err(e1), Err(e2)) => Err(format!("primary: {e1}; secondary: {e2}")),
                    (Ok(ms), _) => Ok(ms),
                }
            }
        } else {
            tcp_ping(&node.server, node.port, self.probe_timeout).await
        };

        // Re-verify node/run instance did not change while awaiting the probe
        let post_status = self.core_manager.status();
        let post_settings = self.db.get_app_settings().ok();
        let post_runtime_id = post_status
            .runtime_active_node_id
            .clone()
            .or_else(|| post_settings.and_then(|s| s.active_node_id));
        if post_runtime_id.as_deref() != Some(runtime_id.as_str())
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

        let _ = self
            .db
            .record_latency(&node.id, latency_ms, "health_probe", err_msg.as_deref());

        *self.last_result.write() = Some(res.clone());

        let threshold = self.effective_failure_threshold(&settings);
        if success {
            self.consecutive_failures.store(0, Ordering::SeqCst);
        } else {
            let count = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
            tracing::warn!(
                "Active node '{}' ({}) probe failed (failure {}/{})",
                node.name,
                node.id,
                count,
                threshold
            );
        }

        Ok(res)
    }

    async fn apply_runtime_node_switch(
        &self,
        target: &ProxyNode,
        all_nodes: &[ProxyNode],
        settings: &crate::model::AppSettings,
        preferred_id: &str,
        is_failover: bool,
        failover_reason: Option<&str>,
    ) -> Result<Option<CoreStatusInfo>, HealthError> {
        let _hot_switch_guard = self.core_manager.lock_hot_switch().await;
        let live_status = self.core_manager.status();
        if !matches!(live_status.lifecycle, CoreLifecycleState::Running) {
            return Ok(None);
        }
        // Abort if the user manually selected a different node while we were probing.
        if let Ok(latest_settings) = self.db.get_app_settings() {
            if let Some(ref latest_pref) = latest_settings.active_node_id {
                if !preferred_id.is_empty() && latest_pref != preferred_id {
                    tracing::debug!(
                        target: "monitor::health",
                        "Skipping failover/failback switch: user preference changed ('{}' -> '{}')",
                        preferred_id,
                        latest_pref
                    );
                    return Ok(None);
                }
            }
        }

        let effective_mode = self
            .core_manager
            .active_routing_mode()
            .unwrap_or(settings.routing_mode);
        let groups = self.db.list_groups()?;
        let dns = self.db.get_dns_settings()?;
        let mut routing = self.db.get_routing_settings()?;
        routing.mode = settings.routing_mode;
        let resolved_ips = resolve_node_ips_for_probe(target).await;

        let mut req = self
            .core_manager
            .plan_start_request_with_resolved_ips(
                None,
                live_status.requested_port,
                Some(settings.allow_lan),
                Some(settings.auto_port_fallback),
                all_nodes,
                &groups,
                settings,
                &dns,
                &routing,
                Some(&target.id),
                &resolved_ips,
            )
            .map_err(|e| HealthError::General(e.to_string()))?;

        if is_failover && req.core_type == Some(CoreType::Mihomo) {
            let tag = crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                all_nodes, &routing,
            )
            .remove(preferred_id);
            *self.preferred_mihomo_tag.write() = tag.map(|name| (preferred_id.to_owned(), name));
        }
        req.preferred_node_id = Some(preferred_id.to_string());
        req.runtime_active_node_id = Some(target.id.clone());
        req.is_failover_active = is_failover;
        req.failover_reason = failover_reason.map(ToString::to_string);

        let dns_changed =
            self.core_manager.active_effective_remote_dns() != req.effective_remote_dns;
        let ipv6_changed =
            self.core_manager.active_effective_ipv6() != req.effective_ipv6.unwrap_or(true);
        let tun_ips_changed = self.core_manager.active_tun_excluded_ips() != req.tun_excluded_ips;

        let topology_matches = !self.core_manager.is_config_dirty()
            && !dns_changed
            && !ipv6_changed
            && !tun_ips_changed
            && live_status.active_core == req.core_type
            && live_status.upstream_core == req.upstream_core_type
            && req.upstream_core_type.is_none()
            && live_status.actual_clash_api_port.is_some();

        if topology_matches {
            if let (Some(active_core), Some(clash_port)) =
                (live_status.active_core, live_status.actual_clash_api_port)
            {
                let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                    all_nodes, &routing,
                );
                let mut candidate_storage: Vec<String> = Vec::with_capacity(3);
                if matches!(active_core, CoreType::Mihomo) {
                    if let Some(mname) = mihomo_names.get(&target.id) {
                        candidate_storage.push(mname.clone());
                    }
                }
                candidate_storage.push(target.id.clone());
                candidate_storage.push(target.name.clone());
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
                    if is_failover {
                        self.core_manager.record_failover_hot_switch(
                            active_core,
                            preferred_id,
                            &target.id,
                            failover_reason.unwrap_or("Failover active"),
                            req,
                        );
                    } else {
                        self.core_manager
                            .record_hot_switch(active_core, &target.id, req);
                    }
                    return Ok(None);
                }
            }
        }

        let new_status = self
            .core_manager
            .restart(req)
            .await
            .map_err(|e| HealthError::General(e.to_string()))?;
        Ok(Some(new_status))
    }

    /// Evaluates if failover is required and temporarily switches to a safe, healthy node
    /// WITHOUT mutating the user's persisted `app_settings.active_node_id`.
    pub async fn evaluate_failover(&self) -> Result<Option<FailoverEvent>, HealthError> {
        if self.is_suppressed() {
            return Ok(None);
        }

        let settings = self.db.get_app_settings()?;
        let threshold = self.effective_failure_threshold(&settings);
        let failures = self.consecutive_failures.load(Ordering::SeqCst);
        if failures < threshold {
            return Ok(None);
        }

        let effective_mode = self
            .core_manager
            .active_routing_mode()
            .unwrap_or(settings.routing_mode);
        if effective_mode == RoutingMode::Direct {
            self.consecutive_failures.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let status = self.core_manager.status();
        let preferred_id = status
            .preferred_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .unwrap_or_default();
        let runtime_id = status
            .runtime_active_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .unwrap_or_default();

        // Default-off auto-failover: emit an alert notification only, never silently switch nodes.
        if !settings.auto_failover_enabled {
            let runtime_name = self
                .db
                .node_display_name(Some(&runtime_id))?
                .unwrap_or_else(|| runtime_id.clone());
            let now_ts = Utc::now().timestamp_millis();
            let last_alert = self.last_alert_at.load(Ordering::SeqCst);
            let alert_cd_ms = self.alert_cooldown.as_millis() as i64;
            if last_alert == 0 || now_ts.saturating_sub(last_alert) >= alert_cd_ms {
                self.last_alert_at.store(now_ts, Ordering::SeqCst);
                let reason = format!(
                    "Node '{}' failed {} consecutive dual-target health checks (auto-failover is off)",
                    runtime_name, failures
                );
                tracing::warn!(target: "monitor::health", "{}", reason);
                if let Some(ref cb) = self.on_health_alert {
                    cb(&HealthAlertEvent {
                        node_id: runtime_id,
                        node_name: runtime_name,
                        failure_count: failures,
                        reason,
                    });
                }
            }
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

        let all_nodes = self.db.list_nodes()?;
        let runtime_node = all_nodes.iter().find(|n| n.id == runtime_id);
        let preferred_node = all_nodes.iter().find(|n| n.id == preferred_id);
        let runtime_name = runtime_node
            .map(|n| n.name.clone())
            .unwrap_or_else(|| runtime_id.clone());
        let preferred_name = preferred_node
            .map(|n| n.name.clone())
            .unwrap_or_else(|| preferred_id.clone());

        if all_nodes.is_empty() {
            return Err(HealthError::NoHealthyNode);
        }

        let current_ips = match runtime_node {
            Some(n) => resolve_node_ips_for_probe(n).await,
            None => Vec::new(),
        };
        let current_region = runtime_node
            .map(|n| detect_node_region(&n.server, &current_ips))
            .unwrap_or(NodeRegion::Unknown);
        let current_sub_id = runtime_node.and_then(|n| n.subscription_id.as_deref());

        let available_cores = self.core_manager.available_cores();
        let mut candidates: Vec<(ProxyNode, NodeRegion, bool)> = Vec::new();
        for n in &all_nodes {
            if n.id == runtime_id {
                continue;
            }
            if self
                .core_manager
                .capabilities()
                .select_core_for_node(
                    n,
                    n.preferred_core.or(settings.preferred_core),
                    &available_cores,
                )
                .is_err()
            {
                continue;
            }
            let cand_region = detect_node_region(&n.server, &[]);
            if !is_failover_region_compatible(current_region, cand_region) {
                continue;
            }
            if current_region != NodeRegion::ChinaMainland && is_domestic_or_lan_node(n, &[]) {
                continue;
            }
            let same_sub = current_sub_id
                .zip(n.subscription_id.as_deref())
                .is_some_and(|(a, b)| a == b);
            candidates.push((n.clone(), cand_region, same_sub));
        }

        if candidates.is_empty() {
            return Err(HealthError::NoHealthyNode);
        }

        // Rank: same subscription -> exact same region -> lowest positive latency
        candidates.sort_by(|(a, a_reg, a_sub), (b, b_reg, b_sub)| {
            b_sub
                .cmp(a_sub)
                .then_with(|| (*b_reg == current_region).cmp(&(*a_reg == current_region)))
                .then_with(
                    || match (a.latency.filter(|&v| v > 0), b.latency.filter(|&v| v > 0)) {
                        (Some(la), Some(lb)) => la.cmp(&lb),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    },
                )
                .then_with(|| a.sort_order.cmp(&b.sort_order))
        });

        let core_was_running = matches!(status.lifecycle, CoreLifecycleState::Running);
        let mut chosen: Option<ProxyNode> = None;
        if core_was_running {
            let runtime_secret = self.core_manager.active_clash_api_secret();
            let routing_for_names = self.db.get_routing_settings().unwrap_or_default();
            let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                &all_nodes,
                &routing_for_names,
            );
            for (cand, _, _) in candidates.iter().take(5) {
                let cand_ips = resolve_node_ips_for_probe(cand).await;
                let cand_region = detect_node_region(&cand.server, &cand_ips);
                if !is_failover_region_compatible(current_region, cand_region) {
                    continue;
                }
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
                        self.probe_timeout.min(Duration::from_millis(5000)),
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
                    chosen = Some(cand.clone());
                    break;
                }
            }
        } else {
            chosen = candidates.into_iter().next().map(|(n, _, _)| n);
        }

        let Some(chosen) = chosen else {
            return Err(HealthError::NoHealthyNode);
        };

        let reason = format!(
            "Active node failed {} consecutive dual-target health checks",
            failures
        );
        tracing::info!(
            "Auto-failover triggered: temporarily switching '{}' -> '{}' ({}) while preserving preferred '{}'",
            runtime_name,
            chosen.name,
            chosen.id,
            preferred_name
        );

        let mut restarted_status: Option<CoreStatusInfo> = None;
        if core_was_running {
            let live_status = self.core_manager.status();
            if !matches!(live_status.lifecycle, CoreLifecycleState::Running) {
                self.consecutive_failures.store(0, Ordering::SeqCst);
                return Ok(None);
            }
            restarted_status = self
                .apply_runtime_node_switch(
                    &chosen,
                    &all_nodes,
                    &settings,
                    &preferred_id,
                    true,
                    Some(&reason),
                )
                .await?;
        }

        // CRITICAL: Never overwrite `app_settings.active_node_id` during failover!
        self.core_manager.telemetry().record_failover();
        self.consecutive_failures.store(0, Ordering::SeqCst);
        self.preferred_recovery_streak.store(0, Ordering::SeqCst);
        let new_started_at = self.core_manager.status().started_at;
        self.sync_failure_context(&chosen.id, new_started_at);
        self.last_failover_at
            .store(Utc::now().timestamp_millis(), Ordering::SeqCst);

        let event = FailoverEvent {
            previous_node_id: runtime_id,
            previous_node_name: runtime_name,
            new_node_id: chosen.id,
            new_node_name: chosen.name,
            preferred_node_id: preferred_id,
            preferred_node_name: preferred_name,
            is_failback: false,
            failure_count: failures,
            reason,
        };

        if let Some(ref cb) = self.on_failover {
            cb(&event, restarted_status.as_ref());
        }

        Ok(Some(event))
    }

    /// Periodically probes the user's original preferred node during temporary failover and
    /// switches back automatically after 3 consecutive healthy checks.
    pub async fn evaluate_failback(&self) -> Result<Option<FailoverEvent>, HealthError> {
        if self.is_suppressed() {
            return Ok(None);
        }
        let status = self.core_manager.status();
        if !status.is_failover_active || !matches!(status.lifecycle, CoreLifecycleState::Running) {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let settings = self.db.get_app_settings()?;
        let preferred_id = status
            .preferred_node_id
            .clone()
            .or_else(|| settings.active_node_id.clone())
            .unwrap_or_default();
        let runtime_id = status.runtime_active_node_id.clone().unwrap_or_default();
        if preferred_id.is_empty() || preferred_id == runtime_id {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let Some(pref_node) = self.db.get_node(&preferred_id)? else {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            if !runtime_id.is_empty() && self.db.get_node(&runtime_id)?.is_some() {
                tracing::info!(
                    target: "monitor::health",
                    "Preferred node '{}' no longer exists; promoting healthy runtime node '{}'",
                    preferred_id,
                    runtime_id
                );
                self.core_manager
                    .clear_deleted_preferred_failover(&runtime_id);
            }
            return Ok(None);
        };
        let pref_ips = resolve_node_ips_for_probe(&pref_node).await;
        let probe_url = resolve_health_probe_url(&pref_node, &pref_ips);
        let runtime_secret = self.core_manager.active_clash_api_secret();
        let recovered_now = if let Some(clash_port) = status.actual_clash_api_port {
            let mut cands_ref: Vec<&str> = Vec::with_capacity(3);
            let preferred_tag = self.preferred_mihomo_tag.read().clone();
            if status.active_core == Some(CoreType::Mihomo) {
                if let Some((_, tag)) = preferred_tag.as_ref().filter(|(id, _)| id == &preferred_id)
                {
                    cands_ref.push(tag.as_str());
                }
            }
            cands_ref.push(pref_node.id.as_str());
            cands_ref.push(pref_node.name.as_str());
            match probe_clash_api_delay(
                clash_port,
                runtime_secret.as_deref(),
                &cands_ref,
                probe_url,
                self.probe_timeout.min(Duration::from_millis(5000)),
            )
            .await
            {
                Ok(_) => true,
                // NP-P1-06: Inactive Tor/Tailscale nodes are omitted from sing-box outbounds and return 404
                // on Clash API; fall back to TCP reachability probe instead of deadlocking failback forever.
                Err(err) if err.contains("404") && !is_udp_only_node(&pref_node) => tcp_ping(
                    &pref_node.server,
                    pref_node.port,
                    self.probe_timeout.min(Duration::from_millis(1500)),
                )
                .await
                .is_ok(),
                Err(_) => false,
            }
        } else if !is_udp_only_node(&pref_node) {
            tcp_ping(
                &pref_node.server,
                pref_node.port,
                self.probe_timeout.min(Duration::from_millis(1500)),
            )
            .await
            .is_ok()
        } else {
            false
        };

        if !recovered_now {
            self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            return Ok(None);
        }

        let streak = self
            .preferred_recovery_streak
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        if streak < 3 {
            return Ok(None);
        }

        // Only the actual switch needs a complete configuration snapshot.
        let all_nodes = self.db.list_nodes()?;
        let runtime_name = all_nodes
            .iter()
            .find(|n| n.id == runtime_id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| runtime_id.clone());
        let reason = format!(
            "Preferred node '{}' recovered ({} consecutive checks)",
            pref_node.name, streak
        );
        let restarted_status = self
            .apply_runtime_node_switch(
                &pref_node,
                &all_nodes,
                &settings,
                &preferred_id,
                false,
                None,
            )
            .await?;

        self.preferred_recovery_streak.store(0, Ordering::SeqCst);
        self.consecutive_failures.store(0, Ordering::SeqCst);
        let new_started_at = self.core_manager.status().started_at;
        self.sync_failure_context(&pref_node.id, new_started_at);

        tracing::info!(
            target: "monitor::health",
            "Auto-failback triggered: restored preferred node '{}' ({}) from '{}'",
            pref_node.name,
            pref_node.id,
            runtime_name
        );

        let event = FailoverEvent {
            previous_node_id: runtime_id,
            previous_node_name: runtime_name,
            new_node_id: pref_node.id.clone(),
            new_node_name: pref_node.name.clone(),
            preferred_node_id: pref_node.id,
            preferred_node_name: pref_node.name,
            is_failback: true,
            failure_count: 0,
            reason,
        };
        if let Some(ref cb) = self.on_failover {
            cb(&event, restarted_status.as_ref());
        }
        Ok(Some(event))
    }

    /// Asynchronous background health monitor loop (safe to spawn via `tauri::async_runtime::spawn`)
    pub fn run_loop(self: Arc<Self>) -> impl std::future::Future<Output = ()> {
        // Arm synchronously so stop() before the first poll cannot be overwritten.
        self.running.store(true, Ordering::SeqCst);
        self.monitor_until_stopped()
    }

    async fn monitor_until_stopped(self: Arc<Self>) {
        let mut core_changed = self.core_manager.status_changes();
        let mut settings_changed = self.db.settings_changes();
        let mut wake = self.wake.subscribe();
        tracing::info!(
            "Health monitor loop started (interval: {:?})",
            self.check_interval
        );

        while self.is_running() {
            let active = self.core_manager.status().lifecycle == CoreLifecycleState::Running
                && self.db.get_app_settings().is_ok_and(|s| {
                    s.auto_failover_enabled
                        && self
                            .core_manager
                            .active_routing_mode()
                            .unwrap_or(s.routing_mode)
                            != RoutingMode::Direct
                });
            if !active {
                self.consecutive_failures.store(0, Ordering::SeqCst);
                self.preferred_recovery_streak.store(0, Ordering::SeqCst);
            }
            let before_sleep_ms = Utc::now().timestamp_millis();
            tokio::select! {
                biased;
                _ = wake.changed() => continue,
                _ = core_changed.changed() => continue,
                _ = settings_changed.changed() => continue,
                _ = tokio::time::sleep(self.check_interval), if active => {}
            }
            if !self.is_running() {
                break;
            }
            let elapsed_wall_ms = Utc::now()
                .timestamp_millis()
                .saturating_sub(before_sleep_ms);
            let resume_threshold_ms = (self.check_interval.as_millis() as i64) + 15_000;
            if elapsed_wall_ms > resume_threshold_ms {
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
                    tracing::warn!(target: "monitor::health", "Health check failed: {}", err);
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
        self.running.store(false, Ordering::SeqCst);
        self.wake.send_replace(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::node::{ProtocolConfig, ProtocolType, ProxyNode, VlessConfig};
    use crate::model::subscription::Subscription;
    use std::sync::atomic::AtomicUsize;

    fn insert_test_sub(db: &Database, id: &str) {
        db.upsert_subscription(&Subscription {
            id: id.to_string(),
            name: id.to_string(),
            url: format!("https://example.invalid/{id}"),
            enabled: true,
            user_agent: None,
            update_interval_mins: None,
            use_proxy: false,
            updated_at: None,
            upload: None,
            download: None,
            total: None,
            expire: None,
            home_url: None,
            sort_order: 0,
            allow_insecure_http: false,
        })
        .unwrap();
    }

    fn make_test_node(
        id: &str,
        name: &str,
        server: &str,
        latency: Option<i64>,
        sub_id: Option<&str>,
    ) -> ProxyNode {
        ProxyNode {
            id: id.into(),
            name: name.into(),
            server: server.into(),
            port: 443,
            protocol: ProtocolType::Vless,
            tls: None,
            transport: None,
            subscription_id: sub_id.map(str::to_string),
            group_id: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "00000000-0000-0000-0000-000000000001".into(),
                flow: None,
                encryption: "none".into(),
                packet_encoding: None,
            }),
            latency,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        }
    }

    #[tokio::test]
    async fn stopped_health_monitor_exits_even_before_its_first_poll() {
        let db = Database::open_in_memory().unwrap();
        let work = crate::test_support::WorkDir::new();
        let mgr = CoreManager::new(&work.0, &work.0);
        let monitor = Arc::new(HealthMonitor::new(db.clone(), mgr));
        for before_first_poll in [true, false] {
            let task = monitor.clone().start();
            if !before_first_poll {
                tokio::task::yield_now().await;
                let mut settings = db.get_app_settings().unwrap();
                settings.auto_failover_enabled = true;
                db.save_app_settings(&settings).unwrap();
                tokio::task::yield_now().await;
            }
            monitor.stop();
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap();
            assert!(monitor.get_last_result().is_none());
            assert!(!monitor.is_running());
        }
    }

    #[tokio::test]
    async fn test_health_monitor_default_disabled_emits_alert_without_switching() {
        let db = Database::open_in_memory().unwrap();
        let work = crate::test_support::WorkDir::new();
        let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

        insert_test_sub(&db, "sub-1");
        let node1 = make_test_node(
            "node-1",
            "US Node",
            "103.226.153.1",
            Some(120),
            Some("sub-1"),
        );
        let node2 = make_test_node(
            "node-2",
            "JP Node",
            "103.226.153.2",
            Some(42),
            Some("sub-1"),
        );
        db.upsert_node(&node1).unwrap();
        db.upsert_node(&node2).unwrap();

        let mut settings = db.get_app_settings().unwrap();
        assert!(!settings.auto_failover_enabled);
        assert_eq!(settings.failover_failure_threshold, 4);
        settings.active_node_id = Some("node-1".into());
        db.save_app_settings(&settings).unwrap();

        let alert_count = Arc::new(AtomicUsize::new(0));
        let alert_count_cb = alert_count.clone();
        let monitor = HealthMonitor::new(db.clone(), core_manager)
            .with_config(Duration::from_millis(50), Duration::from_millis(100), 4)
            .with_health_alert_callback(move |_ev| {
                alert_count_cb.fetch_add(1, Ordering::SeqCst);
            });

        monitor.consecutive_failures.store(4, Ordering::SeqCst);
        let failover = monitor.evaluate_failover().await.unwrap();
        assert!(failover.is_none());
        assert_eq!(alert_count.load(Ordering::SeqCst), 1);

        let current_settings = db.get_app_settings().unwrap();
        assert_eq!(current_settings.active_node_id, Some("node-1".into()));
    }

    #[tokio::test]
    async fn test_health_monitor_failover_strict_region_isolation_and_preserves_preferred() {
        let db = Database::open_in_memory().unwrap();
        let work = crate::test_support::WorkDir::new();
        let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

        insert_test_sub(&db, "sub-a");
        insert_test_sub(&db, "sub-b");
        // Overseas active node (US)
        let us_node = make_test_node("us-1", "US Node", "103.226.153.1", Some(160), Some("sub-a"));
        // Domestic low-latency ChinaMainland node must NEVER be picked for Overseas failover
        let cn_node = make_test_node("cn-1", "GZ WG", "8.163.94.138", Some(15), None);
        // Same-subscription overseas node should win over other-subscription overseas node
        let jp_same_sub = make_test_node(
            "jp-1",
            "JP SameSub",
            "103.226.153.2",
            Some(90),
            Some("sub-a"),
        );
        let sg_other_sub = make_test_node(
            "sg-1",
            "SG OtherSub",
            "103.226.153.3",
            Some(50),
            Some("sub-b"),
        );

        db.upsert_node(&us_node).unwrap();
        db.upsert_node(&cn_node).unwrap();
        db.upsert_node(&jp_same_sub).unwrap();
        db.upsert_node(&sg_other_sub).unwrap();

        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some("us-1".into());
        settings.auto_failover_enabled = true;
        settings.failover_failure_threshold = 4;
        db.save_app_settings(&settings).unwrap();

        let monitor = HealthMonitor::new(db.clone(), core_manager).with_config(
            Duration::from_millis(50),
            Duration::from_millis(100),
            4,
        );

        // Below threshold (3 < 4): must not failover
        monitor.consecutive_failures.store(3, Ordering::SeqCst);
        assert!(monitor.evaluate_failover().await.unwrap().is_none());

        // Reach threshold 4 -> failover to jp-1 (same sub, overseas), NEVER cn-1
        monitor.consecutive_failures.store(4, Ordering::SeqCst);
        let failover = monitor.evaluate_failover().await.unwrap();
        let event = failover.expect("expected failover event");
        assert_eq!(event.previous_node_id, "us-1");
        assert_eq!(event.new_node_id, "jp-1");
        assert_eq!(event.preferred_node_id, "us-1");
        assert!(!event.is_failback);

        // DB active_node_id MUST remain us-1 (preferred node never overwritten)
        let current_settings = db.get_app_settings().unwrap();
        assert_eq!(current_settings.active_node_id, Some("us-1".into()));
        assert_eq!(monitor.get_consecutive_failures(), 0);
    }

    #[tokio::test]
    async fn test_health_monitor_overseas_refuses_only_domestic_candidate() {
        let db = Database::open_in_memory().unwrap();
        let work = crate::test_support::WorkDir::new();
        let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

        insert_test_sub(&db, "sub-a");
        let us_node = make_test_node("us-1", "US Node", "103.226.153.1", Some(160), Some("sub-a"));
        let cn_node = make_test_node("cn-1", "GZ WG", "8.163.94.138", Some(12), None);
        db.upsert_node(&us_node).unwrap();
        db.upsert_node(&cn_node).unwrap();

        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some("us-1".into());
        settings.auto_failover_enabled = true;
        db.save_app_settings(&settings).unwrap();

        let monitor = HealthMonitor::new(db.clone(), core_manager).with_config(
            Duration::from_millis(50),
            Duration::from_millis(100),
            4,
        );
        monitor.consecutive_failures.store(4, Ordering::SeqCst);
        let err = monitor.evaluate_failover().await.unwrap_err();
        assert!(matches!(err, HealthError::NoHealthyNode));
    }

    #[tokio::test]
    async fn test_health_monitor_cooldown_and_suppression_prevent_flapping() {
        let db = Database::open_in_memory().unwrap();
        let work = crate::test_support::WorkDir::new();
        let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);

        let node1 = make_test_node("flap-1", "Flap Node 1", "103.226.153.1", Some(100), None);
        let node2 = make_test_node("flap-2", "Flap Node 2", "103.226.153.2", Some(20), None);
        db.upsert_node(&node1).unwrap();
        db.upsert_node(&node2).unwrap();

        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some("flap-1".into());
        settings.auto_failover_enabled = true;
        db.save_app_settings(&settings).unwrap();

        let monitor = HealthMonitor::new(db, core_manager)
            .with_config(Duration::from_millis(50), Duration::from_millis(100), 4)
            .with_cooldown(Duration::from_secs(60));

        // Suppression window blocks failover and resets failure streak
        monitor.consecutive_failures.store(4, Ordering::SeqCst);
        monitor.notify_network_or_resume_event("test_network_change");
        assert!(monitor.is_suppressed());
        assert!(monitor.evaluate_failover().await.unwrap().is_none());

        // Clear suppression manually to test cooldown
        monitor
            .suppress_failover_until_ms
            .store(0, Ordering::SeqCst);
        monitor.consecutive_failures.store(4, Ordering::SeqCst);
        let first = monitor.evaluate_failover().await.unwrap();
        assert!(first.is_some());

        // Immediate subsequent failure spike within cooldown must not flap again
        monitor.consecutive_failures.store(5, Ordering::SeqCst);
        let second = monitor.evaluate_failover().await.unwrap();
        assert!(second.is_none());
    }

    #[test]
    fn test_is_failover_region_compatible_matrix() {
        assert!(is_failover_region_compatible(
            NodeRegion::Overseas,
            NodeRegion::Overseas
        ));
        assert!(is_failover_region_compatible(
            NodeRegion::Overseas,
            NodeRegion::Unknown
        ));
        assert!(!is_failover_region_compatible(
            NodeRegion::Overseas,
            NodeRegion::ChinaMainland
        ));

        assert!(is_failover_region_compatible(
            NodeRegion::ChinaMainland,
            NodeRegion::ChinaMainland
        ));
        assert!(!is_failover_region_compatible(
            NodeRegion::ChinaMainland,
            NodeRegion::Overseas
        ));
        assert!(!is_failover_region_compatible(
            NodeRegion::ChinaMainland,
            NodeRegion::Unknown
        ));

        assert!(is_failover_region_compatible(
            NodeRegion::Unknown,
            NodeRegion::Unknown
        ));
        assert!(is_failover_region_compatible(
            NodeRegion::Unknown,
            NodeRegion::Overseas
        ));
        assert!(!is_failover_region_compatible(
            NodeRegion::Unknown,
            NodeRegion::ChinaMainland
        ));
    }

    #[test]
    fn test_resolve_health_probe_urls_adapts_by_region() {
        let mut cn_node = make_test_node("cn-1", "GZ WG", "8.163.94.138", None, None);
        let cn_urls = resolve_health_probe_urls(&cn_node, &[]);
        assert_eq!(
            cn_urls.0,
            crate::generator::dns::DEFAULT_CN_LATENCY_TEST_URL
        );
        assert_eq!(cn_urls.1, DEFAULT_SECONDARY_CN_PROBE_URL);

        cn_node.server = "103.226.153.1".into();
        let overseas_urls = resolve_health_probe_urls(&cn_node, &[]);
        assert_eq!(overseas_urls.0, DEFAULT_LATENCY_TEST_URL);
        assert_eq!(overseas_urls.1, DEFAULT_SECONDARY_OVERSEAS_PROBE_URL);
    }

    #[tokio::test]
    async fn test_deleted_runtime_node_increments_failure_instead_of_stalling_health_monitor() {
        let db = Database::open_in_memory().unwrap();
        let work = crate::test_support::WorkDir::new();
        let core_manager = CoreManager::new(std::env::temp_dir(), &work.0);
        let remaining = make_test_node("node-keep", "Keep Node", "103.226.153.2", Some(45), None);
        db.upsert_node(&remaining).unwrap();

        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some("node-deleted".into());
        settings.auto_failover_enabled = true;
        settings.failover_failure_threshold = 2;
        db.save_app_settings(&settings).unwrap();

        let monitor = HealthMonitor::new(db, core_manager).with_config(
            Duration::from_millis(50),
            Duration::from_millis(100),
            2,
        );

        let r1 = monitor
            .check_once()
            .await
            .expect("deleted runtime node should yield failure result, not stall with Err");
        assert!(!r1.success);
        assert_eq!(monitor.get_consecutive_failures(), 1);

        let r2 = monitor.check_once().await.unwrap();
        assert!(!r2.success);
        assert_eq!(monitor.get_consecutive_failures(), 2);

        // Threshold met -> failover selects the remaining healthy candidate
        let ev = monitor
            .evaluate_failover()
            .await
            .unwrap()
            .expect("should failover away from deleted node");
        assert_eq!(ev.previous_node_id, "node-deleted");
        assert_eq!(ev.new_node_id, "node-keep");
    }
}
