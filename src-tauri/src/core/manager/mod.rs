//! Shared session state and public controller API.
//! All start, stop and restart operations serialize on the lifecycle mutex.
//! Status watchers receive invalidations and read a fresh snapshot under the state lock.

use crate::core::capabilities::{CapabilityError, CoreCapabilitiesRegistry};
use crate::core::hot_reload::{
    fetch_clash_group_selected_timeout, reconcile_scene_group_selectors,
    reconcile_startup_selector, SceneReconcileTarget,
};
#[cfg(test)]
use crate::core::process::find_available_port;
use crate::core::process::{
    build_core_run_command_with_role, check_core_config, default_minimal_singbox_config,
    extract_clash_api_port, find_available_port_excluding, patch_relay_outbound_port,
    resolve_and_patch_core_ports, JobObject, ProcessError,
};
use crate::generator::dns::{resolve_effective_dns_for_node, resolve_effective_ipv4_only_dns};
use crate::generator::{
    generate_core_config_with_resolved_ips, generate_multi_core_relay_with_resolved_ips,
    GeneratorError,
};
use crate::model::{
    AppSettings, CoreType, DnsSettings, LogLevel, NodeGroup, ProxyNode, RoutingMode,
    RoutingSettings,
};
use crate::monitor::telemetry::StartupTiming;
use crate::monitor::{
    CoreLogEntry, CoreStartSample, LogRingBuffer, LogStream, PersistentLogWriter, TelemetryTracker,
};
use chrono::Utc;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{Mutex as AsyncMutex, Notify};
#[cfg(test)]
use ts_rs::TS;

mod check_cache;
mod connections;
mod lifecycle;
mod planning;
mod preflight;
mod runtime_io;
mod selector_cache;
mod supervisor;
mod switching;
pub(crate) use switching::SwitchSnapshot;
#[cfg(test)]
mod tests;

use selector_cache::record_singbox_selector_state;
pub use selector_cache::{
    extract_singbox_default_selector_tag, patch_singbox_cache_id,
    prepare_singbox_cache_before_start,
};

#[derive(Debug, Error)]
pub enum ManagerError {
    #[error("Invalid state transition from {from:?} to {to:?}")]
    InvalidStateTransition {
        from: CoreLifecycleState,
        to: CoreLifecycleState,
    },
    #[error("Process error: {0}")]
    Process(#[from] ProcessError),
    #[error("Capability error: {0}")]
    Capability(#[from] CapabilityError),
    #[error("Config generation error: {0}")]
    Generator(#[from] GeneratorError),
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("Selected active node '{0}' was not found; please select a valid node")]
    MissingActiveNode(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Core process lifecycle state machine (`Stopped → Starting → Running → Stopping / Crashed`)
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum CoreLifecycleState {
    #[default]
    Stopped,
    Starting,
    Running,
    Stopping,
    Crashed {
        exit_code: Option<i32>,
        reason: String,
    },
}

impl CoreLifecycleState {
    /// Validates whether transitioning from `self` to `next` is permitted by the state machine
    pub fn can_transition_to(&self, next: &CoreLifecycleState) -> bool {
        matches!(
            (self, next),
            (
                CoreLifecycleState::Stopped,
                CoreLifecycleState::Starting | CoreLifecycleState::Stopped
            ) | (
                CoreLifecycleState::Crashed { .. },
                CoreLifecycleState::Starting | CoreLifecycleState::Stopped,
            ) | (
                CoreLifecycleState::Starting,
                CoreLifecycleState::Running
                    | CoreLifecycleState::Stopping
                    | CoreLifecycleState::Stopped
                    | CoreLifecycleState::Crashed { .. },
            ) | (
                CoreLifecycleState::Running,
                CoreLifecycleState::Stopping | CoreLifecycleState::Crashed { .. },
            ) | (
                CoreLifecycleState::Stopping,
                CoreLifecycleState::Stopped | CoreLifecycleState::Crashed { .. },
            )
        )
    }

    pub fn transition_to(&mut self, next: CoreLifecycleState) -> Result<(), ManagerError> {
        if !self.can_transition_to(&next) {
            return Err(ManagerError::InvalidStateTransition {
                from: self.clone(),
                to: next,
            });
        }
        *self = next;
        Ok(())
    }
}

/// Small internal snapshot for diagnostics. Never clone or expose the full startup request.
pub(crate) struct RunningDns {
    pub remote: Vec<String>,
    pub ipv6: bool,
    pub mode: Option<crate::model::RoutingMode>,
    pub tun: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum RulesetPhase {
    Complete,
    FallbackRefilling,
    RefilledPendingRestart,
    FallbackFailed,
}

/// Snapshot of current core runtime status
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreStatusInfo {
    pub lifecycle: CoreLifecycleState,
    pub active_core: Option<CoreType>,
    /// Whether the active primary core exposes a Clash API. Xray does not, so live traffic /
    /// connection monitoring and hot node switching are unavailable under it (`false`);
    /// sing-box and mihomo report `true`. Re-derived whenever `active_core` is assigned.
    #[serde(default)]
    pub supports_clash_api: bool,
    pub pid: Option<u32>,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub started_at: Option<i64>,
    pub requested_port: Option<u16>,
    pub actual_mixed_port: Option<u16>,
    #[serde(default)]
    pub local_sysproxy_port: Option<u16>,
    pub port_reassigned: bool,
    pub config_path: Option<String>,
    #[serde(default)]
    pub upstream_core: Option<CoreType>,
    #[serde(default)]
    pub upstream_pid: Option<u32>,
    #[serde(default)]
    pub relay_port: Option<u16>,
    #[serde(default)]
    pub actual_clash_api_port: Option<u16>,
    #[serde(default)]
    pub tun_routing_warning: Option<String>,
    #[serde(default)]
    pub preferred_node_id: Option<String>,
    #[serde(default)]
    pub runtime_active_node_id: Option<String>,
    #[serde(default)]
    pub is_failover_active: bool,
    #[serde(default)]
    pub failover_reason: Option<String>,
    #[serde(default)]
    pub ipv6_egress_warning: Option<String>,
    #[serde(default)]
    #[cfg_attr(test, ts(optional, type = "number | null"))]
    pub instance_id: Option<u64>,
    /// Monotonically increasing sequence number stamped on every status snapshot transition
    /// across the lifetime of `CoreManager` (never cleared by `clear_session()`), so UI
    /// consumers can discard out-of-order events/IPC replies without heuristic checks.
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number"))]
    pub status_seq: u64,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub startup_timing: Option<StartupTiming>,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub selection_reason: Option<crate::core::SelectionReason>,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub ruleset_phase: Option<RulesetPhase>,
    #[serde(default)]
    pub ruleset_requires_restart: bool,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub ruleset_degraded_items: Option<Vec<String>>,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub ruleset_warning: Option<String>,
}

impl CoreStatusInfo {
    fn clear_session(&mut self) {
        self.instance_id = None;
        // status and doctor fall back to the configured port outside a live
        // session. A previous instance may have used a temporary listener.
        self.actual_mixed_port = None;
        self.local_sysproxy_port = None;
        self.actual_clash_api_port = None;
        self.requested_port = None;
        self.port_reassigned = false;
        self.relay_port = None;
        self.config_path = None;
        self.started_at = None;
        self.startup_timing = None;
        self.selection_reason = None;
        self.ruleset_phase = None;
        self.ruleset_warning = None;
        self.ruleset_requires_restart = false;
        self.ruleset_degraded_items = None;
    }

    fn begin_rulesets(&mut self, items: Vec<String>) {
        self.ruleset_requires_restart = false;
        if items.is_empty() {
            self.ruleset_phase = Some(RulesetPhase::Complete);
            self.ruleset_warning = None;
            self.ruleset_degraded_items = None;
        } else {
            self.ruleset_phase = Some(RulesetPhase::FallbackRefilling);
            self.ruleset_warning = Some("部分规则集未缓存或校验失败，已使用基础分流启动。缺失的广告和自定义规则暂不生效，正在通过本机代理补拉。".into());
            self.ruleset_degraded_items = Some(items);
        }
    }

    /// Re-derives `supports_clash_api` from `active_core` (Xray exposes no Clash API).
    fn sync_supports_clash_api(&mut self) {
        self.supports_clash_api = self.active_core.is_some_and(|core| core != CoreType::Xray);
    }
}

/// Request payload for `core_start`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreStartRequest {
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub selection_reason: Option<crate::core::SelectionReason>,
    #[serde(default)]
    pub core_type: Option<CoreType>,
    #[serde(default)]
    pub config_json: Option<String>,
    #[serde(default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub allow_lan: Option<bool>,
    #[serde(default)]
    pub auto_port_fallback: Option<bool>,
    #[serde(default)]
    pub upstream_core_type: Option<CoreType>,
    #[serde(default)]
    pub upstream_config_json: Option<String>,
    #[serde(default)]
    pub relay_port: Option<u16>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub effective_remote_dns: Option<Vec<String>>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub effective_ipv6: Option<bool>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub tun_mode: Option<bool>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub clash_api_secret: Option<String>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub listener_system_proxy: bool,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub listener_http_port: Option<u16>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub allow_lan_username: Option<String>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub allow_lan_password: Option<String>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub routing_mode: Option<crate::model::RoutingMode>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub tun_excluded_ips: Option<Vec<std::net::IpAddr>>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub config_gen_ms: u64,
    /// Generation of the inputs used to render this plan, never supplied by IPC.
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub planned_generation: Option<u64>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub expected_proxy_tags: Vec<String>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub scene_reconcile_targets: Vec<SceneReconcileTarget>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub preferred_node_id: Option<String>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub runtime_active_node_id: Option<String>,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub is_failover_active: bool,
    #[serde(skip)]
    #[cfg_attr(test, ts(skip))]
    pub failover_reason: Option<String>,
}
/// Event callback sink for broadcasting logs and status transitions to Tauri frontend
pub trait CoreEventSink: Send + Sync {
    fn on_log(&self, entry: &CoreLogEntry);
    fn on_status_change(&self, status: &CoreStatusInfo);
    /// Invoked only after background Supervisor auto-recovery restarts a crashed session.
    fn on_auto_recovered(&self, _status: &CoreStatusInfo) {}
    /// A cache update must never re-apply system proxy settings or restart Android VPN.
    fn on_runtime_detail(&self, _status: &CoreStatusInfo) {}
}

/// Default no-op event sink for unit tests
pub struct NoopEventSink;

impl CoreEventSink for NoopEventSink {
    fn on_log(&self, _entry: &CoreLogEntry) {}
    fn on_status_change(&self, _status: &CoreStatusInfo) {}
}

enum PrimaryChild {
    Local(Box<tokio::process::Child>),
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    Helper(crate::system::helper_client::HelperProcessHandle),
}

impl PrimaryChild {
    fn id(&self) -> Option<u32> {
        match self {
            PrimaryChild::Local(c) => c.id(),
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            PrimaryChild::Helper(h) => Some(h.pid()),
        }
    }

    async fn wait(&mut self) -> std::io::Result<Option<i32>> {
        match self {
            PrimaryChild::Local(c) => c.wait().await.map(|status| status.code()),
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            PrimaryChild::Helper(h) => Ok(h.wait().await),
        }
    }

    fn start_kill(&mut self) {
        match self {
            PrimaryChild::Local(c) => {
                let _ = c.start_kill();
            }
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            PrimaryChild::Helper(h) => h.start_kill(),
        }
    }

    async fn kill_and_wait(&mut self) {
        match self {
            PrimaryChild::Local(c) => {
                let _ = c.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(1), c.wait()).await;
            }
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            PrimaryChild::Helper(h) => {
                h.kill_and_wait(Duration::from_secs(3)).await;
            }
        }
    }

    async fn gracefully_stop(&mut self) {
        match self {
            PrimaryChild::Local(c) => gracefully_stop_child(c).await,
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            PrimaryChild::Helper(h) => h.kill_and_wait(Duration::from_secs(3)).await,
        }
    }

    async fn drain_startup_logs(&self) {
        match self {
            PrimaryChild::Local(_) => {}
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            PrimaryChild::Helper(h) => {
                h.drain_logs_timeout(Duration::from_millis(250)).await;
            }
        }
    }
}

struct RunningChild {
    instance_id: u64,
    child: PrimaryChild,
    upstream_child: Option<tokio::process::Child>,
    upstream_core: Option<CoreType>,
    _job: JobObject,
}

impl Drop for RunningChild {
    fn drop(&mut self) {
        // Safeguard against orphaned core processes if shutdown times out or manager drops early.
        // Calling `start_kill()` on an already-exited `tokio::process::Child` is a safe no-op.
        self.child.start_kill();
        if let Some(ref mut up) = self.upstream_child {
            let _ = up.start_kill();
        }
        self._job.terminate();
    }
}

struct StateInner {
    status: CoreStatusInfo,
    status_seq: u64,
    stopping_intentionally: bool,
    using_tun_helper: bool,
    active_instance_id: u64,
    last_start_request: Option<CoreStartRequest>,
    /// Sliding-window crash timestamps (epoch ms) over the last 10 minutes so periodic crashes
    /// spaced >60s apart cannot loop auto-heal indefinitely.
    crash_timestamps: std::collections::VecDeque<i64>,
    auto_heal: bool,
    config_generation: u64,
    started_generation: Option<u64>,
    active_effective_remote_dns: Option<Vec<String>>,
    active_effective_ipv6: bool,
    active_clash_api_secret: Option<String>,
    active_routing_mode: Option<crate::model::RoutingMode>,
    active_tun_excluded_ips: Option<Vec<std::net::IpAddr>>,
    ipv6_egress_error_count: u32,
}

impl StateInner {
    /// Advances the monotonic status sequence and returns a freshly stamped status snapshot.
    pub(super) fn stamp_status(&mut self) -> CoreStatusInfo {
        self.status_seq = self.status_seq.saturating_add(1);
        self.status.status_seq = self.status_seq;
        self.status.clone()
    }
}

/// Central manager for proxy core processes, logs, telemetry, and capabilities
#[derive(Clone)]
pub struct CoreManager {
    cores_dir: Arc<RwLock<PathBuf>>,
    override_cores_dir: Arc<RwLock<Option<PathBuf>>>,
    work_dir: PathBuf,
    state: Arc<Mutex<StateInner>>,
    lifecycle_lock: Arc<AsyncMutex<()>>,
    /// Serializes manual Clash API hot-switches against automatic failover/failback switches.
    hot_switch_lock: Arc<AsyncMutex<()>>,
    child_holder: Arc<AsyncMutex<Option<RunningChild>>>,
    stop_notify: Arc<Notify>,
    status_changed: tokio::sync::watch::Sender<()>,
    instance_seq: Arc<AtomicU64>,
    connection_sampler: Arc<crate::monitor::connections::ConnectionSampler>,
    logs: LogRingBuffer,
    telemetry: TelemetryTracker,
    capabilities: CoreCapabilitiesRegistry,
    event_sink: Arc<Mutex<Arc<dyn CoreEventSink>>>,
    check_cache: Arc<check_cache::ConfigCheckCache>,
}

impl CoreManager {
    pub fn new(cores_dir: impl Into<PathBuf>, work_dir: impl Into<PathBuf>) -> Self {
        let cores_dir = cores_dir.into();
        let work_dir = work_dir.into();
        let _ = std::fs::create_dir_all(&work_dir);
        crate::storage::atomic::set_owner_only_dir_perms(&work_dir);

        let telemetry = TelemetryTracker::new();
        telemetry.attach_storage_file(work_dir.join("telemetry.json"));
        let check_cache = Arc::new(check_cache::ConfigCheckCache::new(&work_dir));

        let manager = Self {
            cores_dir: Arc::new(RwLock::new(cores_dir)),
            override_cores_dir: Arc::new(RwLock::new(None)),
            work_dir,
            state: Arc::new(Mutex::new(StateInner {
                status: CoreStatusInfo::default(),
                status_seq: 0,
                stopping_intentionally: false,
                using_tun_helper: false,
                active_instance_id: 0,
                last_start_request: None,
                crash_timestamps: std::collections::VecDeque::new(),
                auto_heal: true,
                config_generation: 1,
                started_generation: None,
                active_effective_remote_dns: None,
                active_effective_ipv6: true,
                active_clash_api_secret: None,
                active_routing_mode: None,
                active_tun_excluded_ips: None,
                ipv6_egress_error_count: 0,
            })),
            lifecycle_lock: Arc::new(AsyncMutex::new(())),
            hot_switch_lock: Arc::new(AsyncMutex::new(())),
            child_holder: Arc::new(AsyncMutex::new(None)),
            stop_notify: Arc::new(Notify::new()),
            status_changed: tokio::sync::watch::channel(()).0,
            instance_seq: Arc::new(AtomicU64::new(1)),
            connection_sampler: Arc::default(),
            logs: LogRingBuffer::default(),
            telemetry,
            capabilities: CoreCapabilitiesRegistry::new(),
            event_sink: Arc::new(Mutex::new(Arc::new(NoopEventSink))),
            check_cache,
        };
        // Scrub any credential-bearing runtime configs orphaned by a previous abrupt exit.
        manager.cleanup_runtime_configs();
        manager
    }

    pub fn set_auto_heal(&self, enabled: bool) {
        self.state.lock().auto_heal = enabled;
    }

    pub fn auto_heal(&self) -> bool {
        self.state.lock().auto_heal
    }

    pub fn active_clash_api_secret(&self) -> Option<String> {
        self.state.lock().active_clash_api_secret.clone()
    }

    #[cfg(feature = "cli")]
    pub(crate) fn record_global_mode(&self, mut recovery: CoreStartRequest) {
        let mut guard = self.state.lock();
        guard.active_routing_mode = Some(RoutingMode::Global);
        if recovery.planned_generation == Some(guard.config_generation) {
            guard.started_generation = Some(guard.config_generation);
        }
        guard.status.begin_rulesets(Vec::new());
        recovery
            .preferred_node_id
            .clone_from(&guard.status.preferred_node_id);
        recovery.is_failover_active = guard.status.is_failover_active;
        recovery
            .failover_reason
            .clone_from(&guard.status.failover_reason);
        guard.last_start_request = Some(recovery);
        let status = guard.stamp_status();
        drop(guard);
        self.emit_runtime_detail(&status);
    }

    pub(super) async fn helper_binary_cache_identity(
        &self,
        req: &CoreStartRequest,
        core: CoreType,
    ) -> Option<String> {
        let use_tun_helper = cfg!(any(target_os = "windows", target_os = "macos"))
            && req.tun_mode == Some(true)
            && !crate::system::is_elevated()
            && matches!(core, CoreType::SingBox | CoreType::Mihomo);
        if !use_tun_helper {
            return Some("local".to_string());
        }
        // In Helper TUN mode, bind the check cache to the Helper's actual installed core SHA-256
        // if reachable via cached/fast async ping; otherwise return None (fail-closed: run real check).
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            crate::system::helper_client::helper_core_digest(core)
                .await
                .map(|sha| format!("helper:{sha}"))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Some("local".to_string())
        }
    }

    pub fn ruleset_warning(&self) -> Option<String> {
        let guard = self.state.lock();
        if !matches!(guard.status.lifecycle, CoreLifecycleState::Running)
            || matches!(
                guard.active_routing_mode,
                Some(RoutingMode::Global | RoutingMode::Direct)
            )
        {
            return None;
        }
        guard.status.ruleset_warning.clone()
    }

    pub fn active_routing_mode(&self) -> Option<crate::model::RoutingMode> {
        self.state.lock().active_routing_mode
    }

    pub fn active_tun_excluded_ips(&self) -> Option<Vec<std::net::IpAddr>> {
        self.state.lock().active_tun_excluded_ips.clone()
    }

    /// Returns `true` when the currently starting/running core session was launched in TUN mode
    /// or delegated to the privileged `NovaProxyHelper` service (regardless of whether the user
    /// subsequently toggled `settings.tun_mode` in SQLite without restarting yet).
    pub fn is_active_session_tun(&self) -> bool {
        let guard = self.state.lock();
        matches!(
            guard.status.lifecycle,
            CoreLifecycleState::Running | CoreLifecycleState::Starting
        ) && (guard.using_tun_helper
            || guard
                .last_start_request
                .as_ref()
                .is_some_and(|r| r.tun_mode == Some(true)))
    }

    pub async fn is_tun_or_helper_session_active(&self) -> bool {
        self.is_active_session_tun()
    }

    pub fn update_last_start_request_after_hot_switch(&self, req: CoreStartRequest) {
        let mut guard = self.state.lock();
        guard.last_start_request = Some(req);
    }

    /// Updates crash-recovery metadata and sing-box selector cache tracking immediately after
    /// a manual Clash API hot-switch so subsequent restarts or offline switches never drift.
    pub fn record_hot_switch(&self, core: CoreType, switched_tag: &str, req: CoreStartRequest) {
        let snap = {
            let mut guard = self.state.lock();
            guard
                .status
                .selection_reason
                .clone_from(&req.selection_reason);
            guard.last_start_request = Some(req);
            if !switched_tag.trim().is_empty() {
                let tag = switched_tag.to_string();
                guard.status.preferred_node_id = Some(tag.clone());
                guard.status.runtime_active_node_id = Some(tag);
            }
            guard.status.is_failover_active = false;
            guard.status.failover_reason = None;
            guard.status.ipv6_egress_warning = None;
            guard.ipv6_egress_error_count = 0;
            guard.stamp_status()
        };
        if core == CoreType::SingBox && !switched_tag.trim().is_empty() {
            record_singbox_selector_state(&self.work_dir, Some(switched_tag.to_string()), false);
        }
        self.emit_runtime_detail(&snap);
    }

    /// Updates runtime status after an automatic failover hot-switch WITHOUT overwriting the user's
    /// `preferred_node_id` preference.
    pub fn record_failover_hot_switch(
        &self,
        core: CoreType,
        preferred_id: &str,
        runtime_id: &str,
        reason: &str,
        req: CoreStartRequest,
    ) {
        let snap = {
            let mut guard = self.state.lock();
            guard
                .status
                .selection_reason
                .clone_from(&req.selection_reason);
            guard.last_start_request = Some(req);
            guard.status.preferred_node_id = Some(preferred_id.to_string());
            guard.status.runtime_active_node_id = Some(runtime_id.to_string());
            guard.status.is_failover_active = true;
            guard.status.failover_reason = Some(reason.to_string());
            guard.status.ipv6_egress_warning = None;
            guard.ipv6_egress_error_count = 0;
            guard.stamp_status()
        };
        if core == CoreType::SingBox && !runtime_id.trim().is_empty() {
            record_singbox_selector_state(&self.work_dir, Some(runtime_id.to_string()), false);
        }
        self.emit_runtime_detail(&snap);
    }

    /// Acquires the shared hot-switch serialization lock used by manual `select_active_node`
    /// and background `HealthMonitor` failover/failback switches.
    pub async fn lock_hot_switch(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.hot_switch_lock.clone().lock_owned().await
    }

    /// Promotes the live failover node when the original `preferred_node_id` has been deleted
    /// from the database so UI failover banners do not stay stuck forever waiting for a ghost node.
    pub fn clear_deleted_preferred_failover(&self, active_runtime_id: &str) {
        let snap = {
            let mut guard = self.state.lock();
            if !guard.status.is_failover_active
                || guard.status.runtime_active_node_id.as_deref() != Some(active_runtime_id)
            {
                return;
            }
            guard.status.preferred_node_id = Some(active_runtime_id.to_string());
            guard.status.is_failover_active = false;
            guard.status.failover_reason = None;
            if let Some(ref mut last_req) = guard.last_start_request {
                last_req.preferred_node_id = Some(active_runtime_id.to_string());
                last_req.is_failover_active = false;
                last_req.failover_reason = None;
            }
            guard.stamp_status()
        };
        self.emit_runtime_detail(&snap);
    }

    pub fn reset_crash_count(&self) {
        let mut guard = self.state.lock();
        guard.crash_timestamps.clear();
    }

    /// Bumps the configuration generation counter after DB edits (nodes, routing, DNS, settings)
    /// so active switching avoids using stale in-memory Clash API outbounds.
    pub fn mark_config_dirty(&self) {
        let mut guard = self.state.lock();
        guard.config_generation = guard.config_generation.wrapping_add(1);
    }

    /// Keep a restore transaction mutually exclusive with core start, stop and recovery.
    pub(crate) fn try_lock_lifecycle(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.lifecycle_lock.try_lock().ok()
    }

    pub(crate) fn config_generation(&self) -> u64 {
        self.state.lock().config_generation
    }

    pub fn is_config_dirty(&self) -> bool {
        let guard = self.state.lock();
        match guard.started_generation {
            Some(started) => started != guard.config_generation,
            None => true,
        }
    }

    pub(crate) fn diagnostic_snapshot(&self) -> (CoreStatusInfo, Option<RunningDns>) {
        let guard = self.state.lock();
        let running = matches!(guard.status.lifecycle, CoreLifecycleState::Running);
        let dns = guard
            .active_effective_remote_dns
            .as_ref()
            .filter(|_| running)
            .map(|remote| RunningDns {
                remote: remote.clone(),
                ipv6: guard.active_effective_ipv6,
                mode: guard.active_routing_mode,
                tun: guard.using_tun_helper
                    || guard
                        .last_start_request
                        .as_ref()
                        .is_some_and(|r| r.tun_mode == Some(true)),
            });
        (guard.status.clone(), dns)
    }

    pub fn active_effective_remote_dns(&self) -> Option<Vec<String>> {
        self.state.lock().active_effective_remote_dns.clone()
    }

    pub fn active_effective_ipv6(&self) -> bool {
        self.state.lock().active_effective_ipv6
    }

    pub fn set_event_sink(&self, sink: Arc<dyn CoreEventSink>) {
        *self.event_sink.lock() = sink.clone();
        self.logs.set_live_emitter(Arc::new(move |entry| {
            sink.on_log(entry);
        }));
    }

    pub fn attach_log_writer(&self, writer: PersistentLogWriter) {
        self.logs.attach_file_writer(writer);
    }

    pub fn logs_buffer(&self) -> &LogRingBuffer {
        &self.logs
    }

    pub fn telemetry(&self) -> &TelemetryTracker {
        &self.telemetry
    }

    pub fn set_cores_dir(&self, dir: impl Into<PathBuf>) {
        *self.cores_dir.write() = dir.into();
    }

    pub fn set_override_cores_dir(&self, dir: impl Into<PathBuf>) {
        *self.override_cores_dir.write() = Some(dir.into());
    }

    pub fn cores_dir(&self) -> PathBuf {
        self.cores_dir.read().clone()
    }

    pub fn effective_updater_cores_dir(&self) -> PathBuf {
        self.override_cores_dir
            .read()
            .clone()
            .unwrap_or_else(|| self.cores_dir())
    }

    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }
    pub fn capabilities(&self) -> &CoreCapabilitiesRegistry {
        &self.capabilities
    }

    pub fn binary_path(&self, core: CoreType) -> PathBuf {
        let name = core.binary_name();
        if let Some(ref override_dir) = *self.override_cores_dir.read() {
            let candidate = override_dir.join(name);
            if candidate.exists() {
                return candidate;
            }
        }
        self.cores_dir.read().join(name)
    }

    pub fn available_cores(&self) -> Vec<CoreType> {
        [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray]
            .into_iter()
            .filter(|&c| self.binary_path(c).exists())
            .collect()
    }
    /// Subscribe before reading status so a concurrent transition cannot be lost.
    /// Notifications are invalidations only: the mutex-protected snapshot is authoritative.
    pub(crate) fn status_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.status_changed.subscribe()
    }

    /// The first generated candidate is the disambiguated Mihomo selector tag.
    pub(crate) fn active_mihomo_tag(&self, node_id: &str) -> Option<String> {
        let guard = self.state.lock();
        let req = guard.last_start_request.as_ref()?;
        if req.core_type == Some(CoreType::Mihomo)
            && req.runtime_active_node_id.as_deref() == Some(node_id)
        {
            req.expected_proxy_tags.first().cloned()
        } else {
            None
        }
    }

    pub fn status(&self) -> CoreStatusInfo {
        self.state.lock().status.clone()
    }

    /// Keep the endpoint, scheme and LAN credentials from the same session.
    /// SQLite may already contain a new password or port awaiting restart.
    /// Credentials must never be added to the serialized status.
    pub(crate) fn status_with_listener(&self) -> (CoreStatusInfo, Option<AppSettings>) {
        let guard = self.state.lock();
        let status = guard.status.clone();
        let listener = guard
            .last_start_request
            .as_ref()
            .filter(|_| matches!(status.lifecycle, CoreLifecycleState::Running))
            .map(|req| AppSettings {
                mixed_port: status
                    .actual_mixed_port
                    .or(req.mixed_port)
                    .unwrap_or_default(),
                system_proxy: req.listener_system_proxy,
                http_port: req.listener_http_port,
                allow_lan: req.allow_lan.unwrap_or_default(),
                allow_lan_username: req.allow_lan_username.clone().unwrap_or_default(),
                allow_lan_password: req.allow_lan_password.clone().unwrap_or_default(),
                ..Default::default()
            });
        (status, listener)
    }

    pub fn logs(&self, since_seq: Option<u64>, limit: Option<usize>) -> Vec<CoreLogEntry> {
        self.logs.list(since_seq, limit)
    }

    pub fn clear_logs(&self) {
        self.logs.clear();
    }

    fn emit_log(
        &self,
        core: Option<CoreType>,
        stream: LogStream,
        level: LogLevel,
        msg: impl Into<String>,
    ) {
        let _ = self.logs.push_with_level(core, stream, level, msg);
    }

    fn emit_runtime_detail(&self, status: &CoreStatusInfo) {
        self.status_changed.send_replace(());
        let sink = self.event_sink.lock().clone();
        sink.on_runtime_detail(status);
    }

    fn emit_status(&self, status: &CoreStatusInfo) {
        self.status_changed.send_replace(());
        let sink = self.event_sink.lock().clone();
        sink.on_status_change(status);
    }

    pub(super) fn emit_auto_recovered(&self, status: &CoreStatusInfo) {
        let sink = self.event_sink.lock().clone();
        sink.on_auto_recovered(status);
    }

    fn update_lifecycle(&self, next: CoreLifecycleState) -> Result<CoreStatusInfo, ManagerError> {
        let snapshot = {
            let mut guard = self.state.lock();
            guard.status.lifecycle.transition_to(next)?;
            if matches!(
                guard.status.lifecycle,
                CoreLifecycleState::Stopped | CoreLifecycleState::Crashed { .. }
            ) {
                guard.status.clear_session();
                guard.status.pid = None;
                guard.status.upstream_pid = None;
            }
            guard.stamp_status()
        };
        self.emit_status(&snapshot);
        Ok(snapshot)
    }
    fn mark_crashed(&self, core: Option<CoreType>, exit_code: Option<i32>, reason: &str) {
        if let Some(c) = core {
            self.telemetry.record_crash(c, exit_code, reason);
        }
        self.emit_log(core, LogStream::System, LogLevel::Error, reason);
        let _ = self.update_lifecycle(CoreLifecycleState::Crashed {
            exit_code,
            reason: reason.to_string(),
        });
    }
}
/// Stops a child proxy core gracefully on Unix (SIGTERM -> wait up to 2s -> SIGKILL)
/// so TUN routes and OS DNS are restored cleanly; on Windows terminates and waits.
async fn gracefully_stop_child(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    {
        if let Some(raw) = child
            .id()
            .and_then(|pid| libc::pid_t::try_from(pid).ok())
            .filter(|&pid| pid > 1)
        {
            // SAFETY: The child still owns its unreaped PID. Values >1 can be
            // negated without overflow or selecting kill's special -1/0 modes.
            unsafe {
                if libc::kill(-raw, libc::SIGTERM) != 0 {
                    let _ = libc::kill(raw, libc::SIGTERM);
                }
            }
        }
        if matches!(
            tokio::time::timeout(Duration::from_secs(2), child.wait()).await,
            Ok(Ok(_))
        ) {
            return;
        }
    }
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}
