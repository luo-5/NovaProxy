use crate::core::capabilities::{CapabilityError, CoreCapabilitiesRegistry};
use crate::core::hot_reload::{
    fetch_clash_group_selected_timeout, reconcile_scene_group_selectors,
    reconcile_startup_selector, SceneReconcileTarget,
};
use crate::core::process::{
    build_core_run_command_with_role, check_core_config, default_minimal_singbox_config,
    extract_clash_api_port, find_available_port, patch_relay_outbound_port,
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
}

impl CoreStatusInfo {
    /// Re-derives `supports_clash_api` from `active_core` (Xray exposes no Clash API).
    fn sync_supports_clash_api(&mut self) {
        self.supports_clash_api = self.active_core.is_some_and(|core| core != CoreType::Xray);
    }
}

/// Request payload for `core_start`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreStartRequest {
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

const SINGBOX_SELECTOR_STATE_FILE: &str = "singbox_selector_state.json";
const SINGBOX_CACHE_DB_COMPACT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SingBoxCacheState {
    generation: u64,
    cache_id: String,
    #[serde(default)]
    cached_selected: Option<String>,
    #[serde(default)]
    dirty_or_unverified: bool,
}

impl Default for SingBoxCacheState {
    fn default() -> Self {
        Self {
            generation: 1,
            cache_id: "novaproxy-1".to_string(),
            cached_selected: None,
            dirty_or_unverified: false,
        }
    }
}

fn load_singbox_cache_state(work_dir: &Path) -> Option<SingBoxCacheState> {
    let path = work_dir.join(SINGBOX_SELECTOR_STATE_FILE);
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<SingBoxCacheState>(&raw).ok()
}

fn save_singbox_cache_state(work_dir: &Path, state: &SingBoxCacheState) {
    let path = work_dir.join(SINGBOX_SELECTOR_STATE_FILE);
    if let Ok(bytes) = serde_json::to_vec_pretty(state) {
        let _ = crate::storage::atomic_write_file(&path, &bytes);
    }
}

/// Extracts the configured default outbound tag from sing-box's top-level `"proxy"` selector.
pub fn extract_singbox_default_selector_tag(config_json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(config_json).ok()?;
    let outbounds = val.get("outbounds")?.as_array()?;
    for ob in outbounds {
        let is_proxy_selector = ob.get("tag").and_then(|v| v.as_str()) == Some("proxy")
            && ob.get("type").and_then(|v| v.as_str()) == Some("selector");
        if is_proxy_selector {
            if let Some(def) = ob
                .get("default")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(def.to_string());
            }
            if let Some(first) = ob
                .get("outbounds")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(first.to_string());
            }
        }
    }
    None
}

/// Patches `experimental.cache_file.cache_id` inside a sing-box JSON config when `cache_file` is enabled.
pub fn patch_singbox_cache_id(config_json: &str, cache_id: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(config_json) else {
        return config_json.to_string();
    };
    let Some(cache_file) = val
        .get_mut("experimental")
        .and_then(|e| e.get_mut("cache_file"))
        .and_then(|c| c.as_object_mut())
    else {
        return config_json.to_string();
    };
    if cache_file.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
        return config_json.to_string();
    }
    cache_file.insert(
        "cache_id".to_string(),
        serde_json::Value::String(cache_id.to_string()),
    );
    serde_json::to_string_pretty(&val).unwrap_or_else(|_| config_json.to_string())
}

/// Ensures `sing-box`'s `cache.db` cannot override `"default"` with a stale selector choice from
/// a prior session (or legacy v0.0.7 root bucket), while preserving root `fakeip_*` mappings and
/// reusing the active `cache_id` (and rule_set cache) whenever the target node matches cleanly.
pub fn prepare_singbox_cache_before_start(work_dir: &Path, expected_tag: Option<&str>) -> String {
    let cache_db_path = work_dir.join("cache.db");
    let cache_db_exists = cache_db_path.is_file();

    let mut state = match load_singbox_cache_state(work_dir) {
        Some(existing) => existing,
        None => SingBoxCacheState {
            generation: 1,
            cache_id: "novaproxy-1".to_string(),
            cached_selected: None,
            // If a cache.db already exists without our state file (e.g. upgrade from v0.0.7 or
            // external tampering), start with a fresh namespace (`novaproxy-2`) so no stale
            // selector entry under root or `novaproxy-1` can ever override `default`.
            dirty_or_unverified: cache_db_exists,
        },
    };

    let clean_for_target = !state.dirty_or_unverified
        && match (state.cached_selected.as_deref(), expected_tag) {
            (None, _) => true,
            (Some(cached), Some(target)) => cached == target,
            (Some(_), None) => false,
        };

    if !clean_for_target {
        state.generation = state.generation.saturating_add(1).max(2);
        state.cache_id = format!("novaproxy-{}", state.generation);
        state.cached_selected = None;

        // Compact cache.db if repeated namespace bumps pushed it past 16 MiB.
        if let Ok(meta) = std::fs::metadata(&cache_db_path) {
            if meta.len() > SINGBOX_CACHE_DB_COMPACT_BYTES {
                let _ = std::fs::remove_file(&cache_db_path);
            }
        }
    }

    // Mark dirty before spawning so an abrupt crash/kill forces isolation on the next launch.
    state.dirty_or_unverified = true;
    save_singbox_cache_state(work_dir, &state);
    state.cache_id
}

fn record_singbox_selector_state(work_dir: &Path, selected_tag: Option<String>, clean_stop: bool) {
    let mut state = load_singbox_cache_state(work_dir).unwrap_or_default();
    if let Some(tag) = selected_tag.filter(|s| !s.trim().is_empty()) {
        state.cached_selected = Some(tag);
    }
    if clean_stop {
        state.dirty_or_unverified = false;
    }
    save_singbox_cache_state(work_dir, &state);
}

/// Extensions used by runtime core configs written into `work_dir`.
const RUNTIME_CONFIG_EXTENSIONS: [&str; 3] = [".json", ".yaml", ".yml"];

/// Returns `true` for the runtime config files `runtime_<core>.<ext>` and `runtime_upstream_*`
/// (plus any `.tmp.<uuid>` file an interrupted atomic write left behind). They embed node
/// credentials and must not outlive the core process that reads them.
fn is_runtime_config_file_name(name: &str) -> bool {
    if !name.starts_with("runtime_") {
        return false;
    }
    name.starts_with("runtime_upstream_")
        || RUNTIME_CONFIG_EXTENSIONS
            .iter()
            .any(|ext| name.ends_with(ext) || name.contains(&format!("{ext}.tmp.")))
}

/// Event callback sink for broadcasting logs and status transitions to Tauri frontend
pub trait CoreEventSink: Send + Sync {
    fn on_log(&self, entry: &CoreLogEntry);
    fn on_status_change(&self, status: &CoreStatusInfo);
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

    fn try_wait(&mut self) -> std::io::Result<Option<Option<i32>>> {
        match self {
            PrimaryChild::Local(c) => c.try_wait().map(|opt| opt.map(|s| s.code())),
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            PrimaryChild::Helper(h) => Ok(h.try_wait()),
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
    logs: LogRingBuffer,
    telemetry: TelemetryTracker,
    capabilities: CoreCapabilitiesRegistry,
    event_sink: Arc<Mutex<Arc<dyn CoreEventSink>>>,
}

impl CoreManager {
    pub fn new(cores_dir: impl Into<PathBuf>, work_dir: impl Into<PathBuf>) -> Self {
        let cores_dir = cores_dir.into();
        let work_dir = work_dir.into();
        let _ = std::fs::create_dir_all(&work_dir);
        crate::storage::atomic::set_owner_only_dir_perms(&work_dir);

        let telemetry = TelemetryTracker::new();
        telemetry.attach_storage_file(work_dir.join("telemetry.json"));

        let manager = Self {
            cores_dir: Arc::new(RwLock::new(cores_dir)),
            override_cores_dir: Arc::new(RwLock::new(None)),
            work_dir,
            state: Arc::new(Mutex::new(StateInner {
                status: CoreStatusInfo::default(),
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
            logs: LogRingBuffer::default(),
            telemetry,
            capabilities: CoreCapabilitiesRegistry::new(),
            event_sink: Arc::new(Mutex::new(Arc::new(NoopEventSink))),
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
    pub(crate) fn record_mode(&self, mode: crate::model::RoutingMode) {
        self.state.lock().active_routing_mode = Some(mode);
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
    pub async fn is_tun_or_helper_session_active(&self) -> bool {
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

    pub fn update_last_start_request_after_hot_switch(&self, req: CoreStartRequest) {
        let mut guard = self.state.lock();
        guard.last_start_request = Some(req);
    }

    /// Updates crash-recovery metadata and sing-box selector cache tracking immediately after
    /// a manual Clash API hot-switch so subsequent restarts or offline switches never drift.
    pub fn record_hot_switch(&self, core: CoreType, switched_tag: &str, req: CoreStartRequest) {
        let snap = {
            let mut guard = self.state.lock();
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
            guard.status.clone()
        };
        if core == CoreType::SingBox && !switched_tag.trim().is_empty() {
            record_singbox_selector_state(&self.work_dir, Some(switched_tag.to_string()), false);
        }
        self.emit_status(&snap);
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
            guard.last_start_request = Some(req);
            guard.status.preferred_node_id = Some(preferred_id.to_string());
            guard.status.runtime_active_node_id = Some(runtime_id.to_string());
            guard.status.is_failover_active = true;
            guard.status.failover_reason = Some(reason.to_string());
            guard.status.ipv6_egress_warning = None;
            guard.ipv6_egress_error_count = 0;
            guard.status.clone()
        };
        if core == CoreType::SingBox && !runtime_id.trim().is_empty() {
            record_singbox_selector_state(&self.work_dir, Some(runtime_id.to_string()), false);
        }
        self.emit_status(&snap);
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
            guard.status.clone()
        };
        self.emit_status(&snap);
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

    pub fn is_config_dirty(&self) -> bool {
        let guard = self.state.lock();
        match guard.started_generation {
            Some(started) => started != guard.config_generation,
            None => true,
        }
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

    /// Overwrites and removes the runtime core configs (`runtime_<core>.<ext>` and
    /// `runtime_upstream_*`) left in the work dir. They embed node credentials and must not stay
    /// on disk once no core process is using them. Non-secret state such as `cache.db` and
    /// `singbox_selector_state.json` is left untouched.
    fn cleanup_runtime_configs(&self) {
        let Ok(entries) = std::fs::read_dir(&self.work_dir) else {
            return;
        };
        for entry in entries.flatten() {
            if !entry
                .file_name()
                .to_str()
                .is_some_and(is_runtime_config_file_name)
            {
                continue;
            }
            let path = entry.path();
            // Overwrite before unlinking so a file that cannot be removed (for example one still
            // held open on Windows) at least no longer carries its secret content.
            if let Err(e) = std::fs::write(&path, b"{}").or_else(|_| std::fs::write(&path, b"")) {
                tracing::warn!(
                    target: "novaproxy::core",
                    "Failed to overwrite runtime config {}: {}",
                    path.display(),
                    e
                );
            }
            if let Err(e) = std::fs::remove_file(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        target: "novaproxy::core",
                        "Failed to remove runtime config {}: {}",
                        path.display(),
                        e
                    );
                }
            }
        }
    }

    fn inject_cores_env(&self, cmd: &mut tokio::process::Command) {
        #[cfg(target_os = "windows")]
        {
            let mut dirs = Vec::new();
            if let Some(ref ov) = *self.override_cores_dir.read() {
                dirs.push(ov.clone());
            }
            dirs.push(self.cores_dir());
            if let Some(existing) = std::env::var_os("PATH") {
                let existing_paths: Vec<PathBuf> = std::env::split_paths(&existing).collect();
                dirs.extend(existing_paths);
            }
            if let Ok(joined) = std::env::join_paths(dirs) {
                cmd.env("PATH", joined);
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = cmd;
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

    pub(crate) fn build_scene_reconcile_targets(
        core: CoreType,
        routing: &RoutingSettings,
        nodes: &[ProxyNode],
    ) -> Vec<SceneReconcileTarget> {
        if core == CoreType::Xray || !routing.scene_routing_enabled {
            return Vec::new();
        }
        let mihomo_names = if core == CoreType::Mihomo {
            Some(crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(nodes, routing))
        } else {
            None
        };
        let (auto, direct) = if core == CoreType::Mihomo {
            ("AUTO", "DIRECT")
        } else {
            ("auto", "direct")
        };
        routing
            .scene_groups
            .iter()
            .filter(|g| {
                g.enabled
                    && !(core == CoreType::SingBox
                        && g.target_mode == crate::model::routing::SceneTargetMode::Block)
            })
            .map(|g| {
                // Alternate spellings and raw node names may select a different outbound.
                // Only send the exact tag generated for the running engine.
                let target = match g.target_mode {
                    crate::model::routing::SceneTargetMode::Direct => direct.to_owned(),
                    crate::model::routing::SceneTargetMode::Auto => g
                        .target_group_id
                        .as_deref()
                        .map(crate::service::groups::tag)
                        .unwrap_or_else(|| auto.to_owned()),
                    crate::model::routing::SceneTargetMode::Node => g
                        .target_node_id
                        .as_ref()
                        .and_then(|id| match &mihomo_names {
                            Some(names) => names.get(id),
                            None => nodes.iter().find(|n| n.id == *id).map(|n| &n.id),
                        })
                        .cloned()
                        .unwrap_or_else(|| auto.to_owned()),
                    crate::model::routing::SceneTargetMode::Block => "REJECT".to_owned(),
                };
                SceneReconcileTarget {
                    group_tag: g.id.clone(),
                    expected_candidates: vec![target],
                }
            })
            .collect()
    }

    /// Plans an optimal single-core or two-tier cooperative relay `CoreStartRequest`
    /// for the target node, TUN setting, and installed core binaries.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_start_request(
        &self,
        explicit_core: Option<CoreType>,
        mixed_port: Option<u16>,
        allow_lan: Option<bool>,
        auto_port_fallback: Option<bool>,
        nodes: &[ProxyNode],
        groups: &[NodeGroup],
        settings: &AppSettings,
        dns: &DnsSettings,
        routing: &RoutingSettings,
        active_node_id: Option<&str>,
    ) -> Result<CoreStartRequest, ManagerError> {
        self.plan_start_request_with_resolved_ips(
            explicit_core,
            mixed_port,
            allow_lan,
            auto_port_fallback,
            nodes,
            groups,
            settings,
            dns,
            routing,
            active_node_id,
            &[],
        )
    }

    /// Variant of [`Self::plan_start_request`] that accepts pre-resolved IP addresses
    /// of the active exit node for China Mainland / overseas DNS auto-adaptation.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_start_request_with_resolved_ips(
        &self,
        explicit_core: Option<CoreType>,
        mixed_port: Option<u16>,
        allow_lan: Option<bool>,
        auto_port_fallback: Option<bool>,
        nodes: &[ProxyNode],
        groups: &[NodeGroup],
        settings: &AppSettings,
        dns: &DnsSettings,
        routing: &RoutingSettings,
        active_node_id: Option<&str>,
        resolved_node_ips: &[std::net::IpAddr],
    ) -> Result<CoreStartRequest, ManagerError> {
        let plan_timer = Instant::now();
        let target_node_id = active_node_id.or(settings.active_node_id.as_deref());
        let active_node = match target_node_id {
            Some(req_id) if !req_id.trim().is_empty() => {
                let req_trimmed = req_id.trim();
                let found = nodes
                    .iter()
                    .find(|n| n.id == req_trimmed)
                    .or_else(|| nodes.iter().find(|n| n.name.trim() == req_trimmed));
                match found {
                    Some(node) => Some(node),
                    None if routing.mode == RoutingMode::Direct => None,
                    None => {
                        return Err(ManagerError::MissingActiveNode(req_trimmed.to_string()));
                    }
                }
            }
            _ => nodes.first(),
        };
        let target_node_id = active_node.map(|n| n.id.as_str()).or(target_node_id);

        let (effective_dns, detected_region, dns_adapted) =
            resolve_effective_dns_for_node(dns, active_node, resolved_node_ips);
        if dns_adapted {
            if let Some(node) = active_node {
                tracing::info!(
                    "Auto-adapted DNS for {:?} node '{}' ({}): remote_dns -> {:?}, fallback_dns -> {:?}",
                    detected_region,
                    node.name,
                    node.server,
                    effective_dns.remote_dns,
                    effective_dns.fallback_dns
                );
            }
        }

        // Enforce IPv4-only DNS & egress whenever settings.ipv6 is false, dns.disable_ipv6/Ipv4Only is set,
        // or the active node is an IPv4-only WireGuard/AmneziaWG tunnel.
        let (mut effective_dns, ipv4_only_egress) =
            resolve_effective_ipv4_only_dns(settings, &effective_dns, active_node);
        if should_disable_fake_ip_for_android_root(settings, cfg!(target_os = "android"))
            && effective_dns.fake_ip
        {
            tracing::info!(
                "Disabling runtime Fake-IP in Android root transparent proxy mode ({:?}) to prevent netd physical-interface DNS cache poisoning across disconnects and per-app splits",
                settings.android_per_app_mode
            );
            effective_dns.fake_ip = false;
        }
        let effective_ipv6 = !ipv4_only_egress;
        let requested_tun_mode = settings.tun_mode;
        // NP-P0-05: Always enforce a high-entropy Clash API Bearer secret at runtime when none is configured.
        let effective_clash_secret = settings
            .clash_api_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "{}{}",
                    uuid::Uuid::new_v4().simple(),
                    uuid::Uuid::new_v4().simple()
                )
            });
        let cached_clash_secret = Some(effective_clash_secret.clone());
        let cached_routing_mode = Some(routing.mode);
        let cached_tun_ips = if requested_tun_mode {
            let mut ips = resolved_node_ips.to_vec();
            ips.sort();
            ips.dedup();
            Some(ips)
        } else {
            None
        };
        let dns = &effective_dns;

        let req_port = Some(mixed_port.unwrap_or(settings.mixed_port));
        let req_lan_val = allow_lan.unwrap_or(settings.allow_lan);
        let req_lan = Some(req_lan_val);
        let req_fallback = Some(auto_port_fallback.unwrap_or(settings.auto_port_fallback));

        let available = self.available_cores();
        let is_avail = |core: CoreType| available.is_empty() || available.contains(&core);
        let requested_preferred = explicit_core.or(settings.preferred_core);

        // On Android, VpnService captures system TUN traffic via hev-socks5-tunnel into our local
        // mixed inbound, so child core configs never spawn a privileged kernel TUN inbound.
        let mut effective_settings = settings.clone();
        effective_settings.allow_lan = req_lan_val;
        crate::model::settings::validate_allow_lan_settings(&effective_settings)
            .map_err(ManagerError::InvalidConfig)?;
        let cached_lan_username = Some(effective_settings.allow_lan_username.clone());
        let cached_lan_password = Some(effective_settings.allow_lan_password.clone());
        effective_settings.clash_api_secret = Some(effective_clash_secret);
        #[cfg(target_os = "android")]
        {
            effective_settings.tun_mode = false;
        }
        let settings = &effective_settings;

        let pick_tun_primary = || -> Option<CoreType> {
            if explicit_core == Some(CoreType::Mihomo) && is_avail(CoreType::Mihomo) {
                Some(CoreType::Mihomo)
            } else if is_avail(CoreType::SingBox) {
                Some(CoreType::SingBox)
            } else if is_avail(CoreType::Mihomo) {
                Some(CoreType::Mihomo)
            } else {
                None
            }
        };

        let Some(node) = active_node else {
            let mut chosen = requested_preferred
                .filter(|c| is_avail(*c))
                .or_else(|| {
                    [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray]
                        .into_iter()
                        .find(|&c| is_avail(c))
                })
                .unwrap_or(CoreType::SingBox);

            if settings.tun_mode && chosen == CoreType::Xray {
                chosen = pick_tun_primary().ok_or_else(|| {
                    GeneratorError::Relay(
                        "TUN mode requires sing-box or mihomo binary, which is not installed"
                            .to_string(),
                    )
                })?;
            }

            let config_json = generate_core_config_with_resolved_ips(
                chosen,
                nodes,
                groups,
                settings,
                dns,
                routing,
                target_node_id,
                resolved_node_ips,
            )?;
            return Ok(CoreStartRequest {
                core_type: Some(chosen),
                config_json: Some(config_json),
                mixed_port: req_port,
                allow_lan: req_lan,
                auto_port_fallback: req_fallback,
                effective_remote_dns: Some(effective_dns.remote_dns.clone()),
                effective_ipv6: Some(effective_ipv6),
                tun_mode: Some(requested_tun_mode),
                clash_api_secret: cached_clash_secret,
                allow_lan_username: cached_lan_username,
                allow_lan_password: cached_lan_password,
                routing_mode: cached_routing_mode,
                tun_excluded_ips: cached_tun_ips,
                config_gen_ms: plan_timer.elapsed().as_millis() as u64,
                preferred_node_id: target_node_id.map(str::to_string),
                runtime_active_node_id: None,
                is_failover_active: false,
                failover_reason: None,
                scene_reconcile_targets: Self::build_scene_reconcile_targets(
                    chosen, routing, nodes,
                ),
                ..Default::default()
            });
        };

        let selection =
            self.capabilities
                .select_core_for_node(node, requested_preferred, &available)?;

        let relay_pair: Option<(CoreType, CoreType)> = match selection.core {
            CoreType::Xray => {
                let strict_xray = !settings.tun_mode
                    && (explicit_core == Some(CoreType::Xray)
                        || (explicit_core.is_none()
                            && (node.preferred_core == Some(CoreType::Xray)
                                || settings.preferred_core == Some(CoreType::Xray))));
                if strict_xray {
                    None
                } else if let Some(primary) = pick_tun_primary() {
                    Some((primary, CoreType::Xray))
                } else if settings.tun_mode {
                    return Err(GeneratorError::Relay(
                        "Selected node requires Xray and TUN mode requires sing-box or mihomo as primary router"
                            .to_string(),
                    )
                    .into());
                } else {
                    None
                }
            }
            CoreType::Mihomo => {
                if explicit_core == Some(CoreType::SingBox)
                    && is_avail(CoreType::SingBox)
                    && node.preferred_core != Some(CoreType::Mihomo)
                {
                    Some((CoreType::SingBox, CoreType::Mihomo))
                } else {
                    None
                }
            }
            CoreType::SingBox => None,
        };

        if let Some((primary_core, upstream_core)) = relay_pair {
            let relay_port = find_available_port(18889, false)?;
            let relay = generate_multi_core_relay_with_resolved_ips(
                primary_core,
                upstream_core,
                node,
                nodes,
                groups,
                settings,
                dns,
                routing,
                relay_port,
                resolved_node_ips,
            )?;
            return Ok(CoreStartRequest {
                core_type: Some(relay.primary_core),
                config_json: Some(relay.primary_config),
                mixed_port: req_port,
                allow_lan: req_lan,
                auto_port_fallback: req_fallback,
                upstream_core_type: Some(relay.upstream_core),
                upstream_config_json: Some(relay.upstream_config),
                relay_port: Some(relay.relay_port),
                effective_remote_dns: Some(effective_dns.remote_dns.clone()),
                effective_ipv6: Some(effective_ipv6),
                tun_mode: Some(requested_tun_mode),
                clash_api_secret: cached_clash_secret,
                allow_lan_username: cached_lan_username,
                allow_lan_password: cached_lan_password,
                routing_mode: cached_routing_mode,
                tun_excluded_ips: cached_tun_ips,
                config_gen_ms: plan_timer.elapsed().as_millis() as u64,
                expected_proxy_tags: vec![relay.primary_active_tag.clone()],
                preferred_node_id: Some(node.id.clone()),
                runtime_active_node_id: Some(node.id.clone()),
                is_failover_active: false,
                failover_reason: None,
                scene_reconcile_targets: Self::build_scene_reconcile_targets(
                    relay.primary_core,
                    routing,
                    nodes,
                ),
            });
        }

        let config_json = generate_core_config_with_resolved_ips(
            selection.core,
            nodes,
            groups,
            settings,
            dns,
            routing,
            Some(&node.id),
            resolved_node_ips,
        )?;
        let expected_proxy_tags = match selection.core {
            CoreType::SingBox => vec![node.id.clone()],
            CoreType::Mihomo => {
                let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                    nodes, routing,
                );
                let mut tags = Vec::with_capacity(3);
                if let Some(mname) = mihomo_names.get(&node.id) {
                    tags.push(mname.clone());
                }
                if !tags.contains(&node.id) {
                    tags.push(node.id.clone());
                }
                if !node.name.trim().is_empty() && !tags.contains(&node.name) {
                    tags.push(node.name.clone());
                }
                tags
            }
            CoreType::Xray => Vec::new(),
        };
        let scene_reconcile_targets =
            Self::build_scene_reconcile_targets(selection.core, routing, nodes);
        Ok(CoreStartRequest {
            core_type: Some(selection.core),
            config_json: Some(config_json),
            mixed_port: req_port,
            allow_lan: req_lan,
            auto_port_fallback: req_fallback,
            effective_remote_dns: Some(effective_dns.remote_dns.clone()),
            effective_ipv6: Some(effective_ipv6),
            tun_mode: Some(requested_tun_mode),
            clash_api_secret: cached_clash_secret,
            allow_lan_username: cached_lan_username,
            allow_lan_password: cached_lan_password,
            routing_mode: cached_routing_mode,
            tun_excluded_ips: cached_tun_ips,
            config_gen_ms: plan_timer.elapsed().as_millis() as u64,
            expected_proxy_tags,
            scene_reconcile_targets,
            preferred_node_id: Some(node.id.clone()),
            runtime_active_node_id: Some(node.id.clone()),
            is_failover_active: false,
            failover_reason: None,
            ..Default::default()
        })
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

    fn emit_status(&self, status: &CoreStatusInfo) {
        self.status_changed.send_replace(());
        let sink = self.event_sink.lock().clone();
        sink.on_status_change(status);
    }

    fn update_lifecycle(&self, next: CoreLifecycleState) -> Result<CoreStatusInfo, ManagerError> {
        let snapshot = {
            let mut guard = self.state.lock();
            guard.status.lifecycle.transition_to(next)?;
            if matches!(
                guard.status.lifecycle,
                CoreLifecycleState::Stopped | CoreLifecycleState::Crashed { .. }
            ) {
                guard.status.pid = None;
            }
            guard.status.clone()
        };
        self.emit_status(&snapshot);
        Ok(snapshot)
    }

    fn start_locked_boxed(
        &self,
        req: CoreStartRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<CoreStatusInfo, ManagerError>> + Send + '_>,
    > {
        Box::pin(self.start_locked(req))
    }

    /// Starts the proxy core with pre-flight configuration check, automatic port conflict resolution,
    /// Windows Job Object binding, readiness verification, and real-time stdout/stderr capture.
    pub fn start(
        &self,
        req: CoreStartRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<CoreStatusInfo, ManagerError>> + Send + '_>,
    > {
        Box::pin(async move {
            let _lifecycle = self.lifecycle_lock.lock().await;
            self.start_locked_boxed(req).await
        })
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

    fn inspect_core_output_line(&self, line: &str) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("ipv4 forwarding is enabled on") {
            let snap_opt = {
                let mut guard = self.state.lock();
                if matches!(
                    guard.status.lifecycle,
                    CoreLifecycleState::Running | CoreLifecycleState::Starting
                ) && guard.status.tun_routing_warning.is_none()
                {
                    guard.status.tun_routing_warning = Some(line.trim().to_string());
                    Some(guard.status.clone())
                } else {
                    None
                }
            };
            if let Some(snap) = snap_opt {
                self.emit_status(&snap);
            }
        } else if lower.contains("remote error: no ipv4 address available") {
            let snap_opt = {
                let mut guard = self.state.lock();
                if guard.active_effective_ipv6
                    && matches!(
                        guard.status.lifecycle,
                        CoreLifecycleState::Running | CoreLifecycleState::Starting
                    )
                    && guard.status.ipv6_egress_warning.is_none()
                {
                    guard.ipv6_egress_error_count = guard.ipv6_egress_error_count.saturating_add(1);
                    if guard.ipv6_egress_error_count >= 3 {
                        guard.status.ipv6_egress_warning = Some(
                            "Active node has no IPv6 egress (remote error: no IPv4 address available)"
                                .to_string(),
                        );
                        Some(guard.status.clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(snap) = snap_opt {
                self.emit_status(&snap);
            }
        }
    }

    fn spawn_pipe_log_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
        &self,
        core: CoreType,
        stream: LogStream,
        reader: R,
    ) -> tokio::task::JoinHandle<()> {
        let mgr = self.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                mgr.inspect_core_output_line(&line);
                let _ = mgr.logs.push(Some(core), stream, line);
            }
        })
    }

    fn attach_pipe_readers(
        &self,
        core: CoreType,
        child: &mut tokio::process::Child,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::with_capacity(2);
        if let Some(stdout) = child.stdout.take() {
            handles.push(self.spawn_pipe_log_reader(core, LogStream::Stdout, stdout));
        }

        if let Some(stderr) = child.stderr.take() {
            handles.push(self.spawn_pipe_log_reader(core, LogStream::Stderr, stderr));
        }
        handles
    }

    async fn collect_startup_exit_detail(
        &self,
        core: CoreType,
        since_seq: u64,
        pipe_handles: Vec<tokio::task::JoinHandle<()>>,
    ) -> Option<String> {
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            for handle in pipe_handles {
                let _ = handle.await;
            }
        })
        .await;
        let entries = self.logs.list(Some(since_seq), Some(64));
        extract_startup_failure_detail(&entries, core)
    }

    async fn start_locked(&self, req: CoreStartRequest) -> Result<CoreStatusInfo, ManagerError> {
        let result = self.start_locked_impl(req).await;
        if result.is_err() {
            // The start attempt failed: scrub every runtime config written during it so node
            // credentials never linger on disk while no core is running.
            self.cleanup_runtime_configs();
        }
        result
    }

    async fn start_locked_impl(
        &self,
        req: CoreStartRequest,
    ) -> Result<CoreStatusInfo, ManagerError> {
        let start_total_timer = Instant::now();
        let target_generation = self.state.lock().config_generation;

        // If already running or starting, stop cleanly first while holding lifecycle_lock
        {
            let current = self.state.lock().status.lifecycle.clone();
            if matches!(
                current,
                CoreLifecycleState::Running | CoreLifecycleState::Starting
            ) {
                self.stop_locked().await?;
            }
        }

        let core = req.core_type.unwrap_or(CoreType::SingBox);
        let preferred_port = req.mixed_port.unwrap_or(7890);
        let allow_lan = req.allow_lan.unwrap_or(false);
        if allow_lan {
            let check = AppSettings {
                allow_lan: true,
                allow_lan_username: req.allow_lan_username.clone().unwrap_or_default(),
                allow_lan_password: req.allow_lan_password.clone().unwrap_or_default(),
                ..Default::default()
            };
            crate::model::settings::validate_allow_lan_settings(&check)
                .map_err(ManagerError::InvalidConfig)?;
        }
        let auto_fallback = req.auto_port_fallback.unwrap_or(true);
        let preflight_tun_warning = if req.tun_mode == Some(true) {
            crate::system::format_windows_ipv4_forwarding_warning()
        } else {
            None
        };

        // Transition to Starting
        {
            let mut guard = self.state.lock();
            guard
                .status
                .lifecycle
                .transition_to(CoreLifecycleState::Starting)?;
            guard.status.active_core = Some(core);
            guard.status.sync_supports_clash_api();
            guard.status.pid = None;
            guard.status.started_at = None;
            guard.status.requested_port = Some(preferred_port);
            guard.status.actual_mixed_port = None;
            guard.status.local_sysproxy_port = None;
            guard.status.port_reassigned = false;
            guard.status.upstream_core = req.upstream_core_type;
            guard.status.upstream_pid = None;
            guard.status.relay_port = req.relay_port;
            guard.status.actual_clash_api_port = None;
            guard.status.tun_routing_warning = preflight_tun_warning.clone();
            guard.status.preferred_node_id = req.preferred_node_id.clone();
            guard.status.runtime_active_node_id = req.runtime_active_node_id.clone();
            guard.status.is_failover_active = req.is_failover_active;
            guard.status.failover_reason = req.failover_reason.clone();
            guard.status.ipv6_egress_warning = None;
            guard.ipv6_egress_error_count = 0;
            guard.started_generation = None;
            guard.stopping_intentionally = false;
            guard.using_tun_helper = false;
            guard.active_effective_remote_dns = req.effective_remote_dns.clone();
            guard.active_effective_ipv6 = req.effective_ipv6.unwrap_or(true);
            guard.active_clash_api_secret = req.clash_api_secret.clone();
            guard.active_routing_mode = req.routing_mode;
            guard.active_tun_excluded_ips = req.tun_excluded_ips.clone();
            guard.last_start_request = Some(req.clone());
            let snap = guard.status.clone();
            drop(guard);
            self.emit_status(&snap);
        }

        if let Some(ref warn_msg) = preflight_tun_warning {
            self.emit_log(
                Some(core),
                LogStream::System,
                LogLevel::Warn,
                format!("[TUN Pre-flight] {warn_msg}"),
            );
        }

        self.emit_log(
            Some(core),
            LogStream::System,
            LogLevel::Info,
            format!(
                "Starting core {} (requested port: {})...",
                core, preferred_port
            ),
        );

        let mut raw_config = req
            .config_json
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_minimal_singbox_config(preferred_port));

        let record_start_err = |port_ms: u64, spawn_ms: u64, reassigned: bool, err: &str| {
            self.telemetry.record_core_start(CoreStartSample {
                timestamp: Utc::now().timestamp_millis(),
                core,
                upstream_core: req.upstream_core_type,
                config_gen_ms: req.config_gen_ms,
                port_resolve_ms: port_ms,
                spawn_ms,
                total_ms: start_total_timer.elapsed().as_millis() as u64,
                port_reassigned: reassigned,
                success: false,
                error: Some(err.to_string()),
            });
        };

        if let Err(e) = std::fs::create_dir_all(&self.work_dir) {
            let msg = format!("Failed to prepare runtime dir: {e}");
            self.mark_crashed(Some(core), None, &msg);
            record_start_err(0, 0, false, &msg);
            return Err(ManagerError::Io(e));
        }

        // Optional Stage 0: Prepare, check, and resolve ports for upstream cooperative relay core
        let mut prepared_upstream: Option<(CoreType, PathBuf, PathBuf, u16)> = None;
        let mut reserved_primary_ports: Vec<u16> = Vec::new();
        if let (Some(up_core), Some(up_raw)) = (
            req.upstream_core_type,
            req.upstream_config_json
                .as_ref()
                .filter(|s| !s.trim().is_empty()),
        ) {
            let req_relay = req.relay_port.unwrap_or(18889);
            let mut up_port_res = match resolve_and_patch_core_ports(
                up_core,
                up_raw,
                req_relay,
                false,
                auto_fallback,
            ) {
                Ok(r) => r,
                Err(e) => {
                    self.mark_crashed(Some(up_core), None, &e.to_string());
                    record_start_err(0, 0, false, &e.to_string());
                    return Err(ManagerError::Process(e));
                }
            };
            reserved_primary_ports.push(up_port_res.actual_port);
            if let Some(up_api_port) = extract_clash_api_port(up_core, &up_port_res.config_content)
            {
                reserved_primary_ports.push(up_api_port);
            }
            if up_port_res.actual_port != req_relay {
                self.emit_log(
                    Some(up_core),
                    LogStream::System,
                    LogLevel::Warn,
                    format!(
                        "Upstream relay port {} was in use; reassigned to {}",
                        req_relay, up_port_res.actual_port
                    ),
                );
                raw_config = patch_relay_outbound_port(
                    core,
                    &raw_config,
                    req_relay,
                    up_port_res.actual_port,
                );
            }
            // WP-06: Verify default locked rulesets against rulesets.lock.json SHA-256
            // before writing the upstream runtime config or invoking the core.
            let rulesets_cache_dir = self.work_dir.join("rulesets");
            up_port_res.config_content =
                match crate::core::rulesets::verify_and_rewrite_core_rulesets(
                    up_core,
                    &up_port_res.config_content,
                    &rulesets_cache_dir,
                    &self.work_dir,
                )
                .await
                {
                    Ok(verified_cfg) => verified_cfg,
                    Err(msg) => {
                        self.mark_crashed(Some(up_core), None, &msg);
                        record_start_err(0, 0, false, &msg);
                        return Err(ManagerError::InvalidConfig(msg));
                    }
                };
            let up_ext = if up_core == CoreType::Mihomo {
                "yaml"
            } else {
                "json"
            };
            let up_cfg_path =
                self.work_dir
                    .join(format!("runtime_upstream_{}.{}", up_core.as_str(), up_ext));
            if let Err(e) = crate::storage::atomic::atomic_write_private_file(
                &up_cfg_path,
                up_port_res.config_content.as_bytes(),
            ) {
                let msg = format!("Failed to write upstream config: {e}");
                self.mark_crashed(Some(up_core), None, &msg);
                record_start_err(0, 0, false, &msg);
                return Err(ManagerError::Io(e));
            }
            let up_bin = self.binary_path(up_core);
            if let Err(e) = check_core_config(up_core, &up_bin, &up_cfg_path, &self.work_dir).await
            {
                self.mark_crashed(Some(up_core), None, &e.to_string());
                record_start_err(0, 0, false, &e.to_string());
                return Err(ManagerError::Process(e));
            }
            self.emit_log(
                Some(up_core),
                LogStream::System,
                LogLevel::Info,
                format!(
                    "Upstream cooperative relay check passed for {} (port {})",
                    up_core, up_port_res.actual_port
                ),
            );
            prepared_upstream = Some((up_core, up_bin, up_cfg_path, up_port_res.actual_port));
        }

        // 1. Resolve port conflicts for primary engine while avoiding upstream reserved ports
        let port_timer = Instant::now();
        let mut port_res = match crate::core::process::resolve_and_patch_core_ports_with_reserved(
            core,
            &raw_config,
            preferred_port,
            allow_lan,
            auto_fallback,
            &reserved_primary_ports,
        ) {
            Ok(res) => res,
            Err(e) => {
                self.mark_crashed(Some(core), None, &e.to_string());
                record_start_err(
                    port_timer.elapsed().as_millis() as u64,
                    0,
                    false,
                    &e.to_string(),
                );
                return Err(ManagerError::Process(e));
            }
        };
        let port_resolve_ms = port_timer.elapsed().as_millis() as u64;
        let actual_clash_api_port = extract_clash_api_port(core, &port_res.config_content);
        let local_sysproxy_port =
            crate::core::process::extract_local_sysproxy_port(core, &port_res.config_content);

        // Determine expected startup selector targets (for pre-start cache isolation and post-start verification)
        let expected_proxy_tags: Vec<String> = if !req.expected_proxy_tags.is_empty() {
            req.expected_proxy_tags.clone()
        } else if core == CoreType::SingBox {
            extract_singbox_default_selector_tag(&port_res.config_content)
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };

        // Pre-start sing-box cache_id isolation: guarantees 0ms first-packet fidelity even when
        // cache.db holds a stale selector entry from a prior hot-switch or v0.0.7 upgrade,
        // while keeping root fakeip_* mappings intact.
        if core == CoreType::SingBox {
            let cache_id = prepare_singbox_cache_before_start(
                &self.work_dir,
                expected_proxy_tags.first().map(String::as_str),
            );
            port_res.config_content = patch_singbox_cache_id(&port_res.config_content, &cache_id);
        }

        if port_res.reassigned {
            self.emit_log(
                Some(core),
                LogStream::System,
                LogLevel::Warn,
                format!(
                    "Port {} was in use; automatically switched inbound port to {}",
                    port_res.requested_port, port_res.actual_port
                ),
            );
        }

        // WP-06: Verify default locked rulesets against rulesets.lock.json SHA-256
        // and rewrite the runtime config to reference verified local files before check/spawn.
        let rulesets_cache_dir = self.work_dir.join("rulesets");
        port_res.config_content = match crate::core::rulesets::verify_and_rewrite_core_rulesets(
            core,
            &port_res.config_content,
            &rulesets_cache_dir,
            &self.work_dir,
        )
        .await
        {
            Ok(verified_cfg) => verified_cfg,
            Err(msg) => {
                self.mark_crashed(Some(core), None, &msg);
                record_start_err(port_resolve_ms, 0, port_res.reassigned, &msg);
                return Err(ManagerError::InvalidConfig(msg));
            }
        };

        // 2. Write runtime configuration file into work_dir (UTF-8 without BOM)
        let ext = if core == CoreType::Mihomo {
            "yaml"
        } else {
            "json"
        };
        let config_path = self
            .work_dir
            .join(format!("runtime_{}.{}", core.as_str(), ext));
        if let Err(e) = crate::storage::atomic::atomic_write_private_file(
            &config_path,
            port_res.config_content.as_bytes(),
        ) {
            let msg = format!("Failed to write runtime config: {e}");
            self.mark_crashed(Some(core), None, &msg);
            record_start_err(port_resolve_ms, 0, port_res.reassigned, &msg);
            return Err(ManagerError::Io(e));
        }

        // 3. Run pre-flight `check` command (`sing-box check`, `mihomo -t`, `xray run -test`)
        let spawn_timer = Instant::now();
        let binary_path = self.binary_path(core);
        if let Err(e) = check_core_config(core, &binary_path, &config_path, &self.work_dir).await {
            self.mark_crashed(Some(core), None, &e.to_string());
            record_start_err(
                port_resolve_ms,
                spawn_timer.elapsed().as_millis() as u64,
                port_res.reassigned,
                &e.to_string(),
            );
            return Err(ManagerError::Process(e));
        }

        self.emit_log(
            Some(core),
            LogStream::System,
            LogLevel::Info,
            format!("Configuration check passed for {}", core),
        );

        // 4. Create shared Windows Job Object and spawn upstream + primary processes
        let job = match JobObject::new() {
            Ok(j) => j,
            Err(e) => {
                self.mark_crashed(Some(core), None, &e.to_string());
                record_start_err(
                    port_resolve_ms,
                    spawn_timer.elapsed().as_millis() as u64,
                    port_res.reassigned,
                    &e.to_string(),
                );
                return Err(ManagerError::Process(e));
            }
        };

        let mut upstream_child: Option<tokio::process::Child> = None;
        let mut upstream_pid: Option<u32> = None;
        let mut upstream_core_out: Option<CoreType> = None;
        let mut actual_relay_port: Option<u16> = None;
        let mut upstream_log_seq: Option<u64> = None;

        if let Some((up_core, up_bin, up_cfg_path, relay_p)) = prepared_upstream {
            let up_log_seq = self.logs.latest_seq();
            upstream_log_seq = Some(up_log_seq);
            let mut up_cmd = build_core_run_command_with_role(
                up_core,
                &up_bin,
                &up_cfg_path,
                &self.work_dir,
                true,
            );
            self.inject_cores_env(&mut up_cmd);
            let mut up_proc = match up_cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let reason = format!("Failed to spawn upstream {}: {}", up_core, e);
                    self.mark_crashed(Some(up_core), None, &reason);
                    record_start_err(
                        port_resolve_ms,
                        spawn_timer.elapsed().as_millis() as u64,
                        port_res.reassigned,
                        &reason,
                    );
                    return Err(ManagerError::Io(e));
                }
            };
            let up_pid = up_proc.id().unwrap_or(0);
            if up_pid > 0 {
                if let Err(e) = job.assign_pid(up_pid) {
                    let _ = up_proc.kill().await;
                    job.terminate();
                    self.mark_crashed(Some(up_core), None, &e.to_string());
                    record_start_err(
                        port_resolve_ms,
                        spawn_timer.elapsed().as_millis() as u64,
                        port_res.reassigned,
                        &e.to_string(),
                    );
                    return Err(ManagerError::Process(e));
                }
                upstream_pid = Some(up_pid);
            }
            let mut up_pipe_handles = Some(self.attach_pipe_readers(up_core, &mut up_proc));
            // Poll upstream TCP listener readiness instead of fixed blind sleep
            let mut retry = Duration::from_millis(15);
            let ready_deadline = Instant::now() + Duration::from_millis(1200);
            loop {
                if let Ok(Some(early_exit)) = up_proc.try_wait() {
                    job.terminate();
                    let base = format!(
                        "Upstream {} exited prematurely with code {:?}",
                        up_core,
                        early_exit.code()
                    );
                    let detail = self
                        .collect_startup_exit_detail(
                            up_core,
                            up_log_seq,
                            up_pipe_handles.take().unwrap_or_default(),
                        )
                        .await;
                    let reason = format_startup_exit_reason(base, detail);
                    self.mark_crashed(Some(up_core), early_exit.code(), &reason);
                    record_start_err(
                        port_resolve_ms,
                        spawn_timer.elapsed().as_millis() as u64,
                        port_res.reassigned,
                        &reason,
                    );
                    return Err(ManagerError::Process(ProcessError::SpawnFailed(
                        std::io::Error::other(reason),
                    )));
                }
                if tokio::net::TcpStream::connect(("127.0.0.1", relay_p))
                    .await
                    .is_ok()
                {
                    break;
                }
                if Instant::now() >= ready_deadline {
                    break;
                }
                tokio::time::sleep(
                    retry.min(ready_deadline.saturating_duration_since(Instant::now())),
                )
                .await;
                retry = (retry * 2).min(Duration::from_millis(160));
            }
            upstream_child = Some(up_proc);
            upstream_core_out = Some(up_core);
            actual_relay_port = Some(relay_p);
            self.emit_log(
                Some(up_core),
                LogStream::System,
                LogLevel::Info,
                format!(
                    "Upstream core {} running (PID: {:?}, relay port: {})",
                    up_core, upstream_pid, relay_p
                ),
            );
        }

        let use_tun_helper = cfg!(any(target_os = "windows", target_os = "macos"))
            && req.tun_mode == Some(true)
            && !crate::system::is_elevated()
            && matches!(core, CoreType::SingBox | CoreType::Mihomo);

        let primary_log_seq = self.logs.latest_seq();

        let (mut child, mut primary_pipe_handles): (
            PrimaryChild,
            Option<Vec<tokio::task::JoinHandle<()>>>,
        ) = if use_tun_helper {
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            {
                let mgr_for_log = self.clone();
                let handle = match crate::system::helper_client::HelperProcessHandle::spawn(
                    core,
                    port_res.config_content.clone(),
                    self.work_dir.clone(),
                    move |stream, line| {
                        let mapped = match stream {
                            crate::system::helper_protocol::HelperLogStream::Stdout => {
                                LogStream::Stdout
                            }
                            crate::system::helper_protocol::HelperLogStream::Stderr => {
                                LogStream::Stderr
                            }
                        };
                        mgr_for_log.inspect_core_output_line(&line);
                        let _ = mgr_for_log.logs.push(Some(core), mapped, line);
                    },
                )
                .await
                {
                    Ok(h) => h,
                    Err(reason) => {
                        if let Some(mut up) = upstream_child {
                            let _ = up.kill().await;
                        }
                        job.terminate();
                        let msg = format!("Failed to start {core} via NovaProxyHelper: {reason}");
                        self.mark_crashed(Some(core), None, &msg);
                        record_start_err(
                            port_resolve_ms,
                            spawn_timer.elapsed().as_millis() as u64,
                            port_res.reassigned,
                            &msg,
                        );
                        return Err(ManagerError::Process(ProcessError::SpawnFailed(
                            std::io::Error::other(msg),
                        )));
                    }
                };
                self.emit_log(
                    Some(core),
                    LogStream::System,
                    LogLevel::Info,
                    format!(
                        "Delegated privileged TUN core {} to NovaProxyHelper service (PID: {})",
                        core,
                        handle.pid()
                    ),
                );
                (PrimaryChild::Helper(handle), None)
            }
            #[cfg(not(any(target_os = "windows", target_os = "macos")))]
            {
                unreachable!()
            }
        } else {
            let mut cmd = build_core_run_command_with_role(
                core,
                &binary_path,
                &config_path,
                &self.work_dir,
                false,
            );
            self.inject_cores_env(&mut cmd);
            let mut local_child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    if let Some(mut up) = upstream_child {
                        let _ = up.kill().await;
                    }
                    job.terminate();
                    let reason = format!("Failed to spawn {}: {}", core, e);
                    self.mark_crashed(Some(core), None, &reason);
                    record_start_err(
                        port_resolve_ms,
                        spawn_timer.elapsed().as_millis() as u64,
                        port_res.reassigned,
                        &reason,
                    );
                    return Err(ManagerError::Io(e));
                }
            };

            let local_pid = local_child.id().unwrap_or(0);
            if local_pid > 0 {
                if let Err(e) = job.assign_pid(local_pid) {
                    let _ = local_child.kill().await;
                    if let Some(mut up) = upstream_child {
                        let _ = up.kill().await;
                    }
                    job.terminate();
                    self.mark_crashed(Some(core), None, &e.to_string());
                    record_start_err(
                        port_resolve_ms,
                        spawn_timer.elapsed().as_millis() as u64,
                        port_res.reassigned,
                        &e.to_string(),
                    );
                    return Err(ManagerError::Process(e));
                }
            }

            // 5. Attach primary stdout and stderr readers to ring buffer + event sink
            let pipe_handles = self.attach_pipe_readers(core, &mut local_child);
            (
                PrimaryChild::Local(Box::new(local_child)),
                Some(pipe_handles),
            )
        };

        let pid = child.id().unwrap_or(0);

        // 5.5 Verify primary core does not exit immediately (e.g. missing TUN privilege / bind failure)
        // and wait until its local mixed inbound starts accepting connections (fail closed on timeout).
        // Keep headroom for initial remote rule-set fetches on cold start; ready polling returns immediately.
        let mut retry = Duration::from_millis(20);
        let primary_ready_deadline = Instant::now() + Duration::from_millis(15000);
        let mut primary_ready = false;
        loop {
            if let Ok(Some(early_exit_code)) = child.try_wait() {
                if let Some(mut up) = upstream_child {
                    let _ = up.kill().await;
                    let _ = tokio::time::timeout(Duration::from_secs(1), up.wait()).await;
                }
                job.terminate();
                let base = format!(
                    "Core {} exited prematurely during startup (exit code: {:?})",
                    core, early_exit_code
                );
                let detail = if let Some(handles) = primary_pipe_handles.take() {
                    self.collect_startup_exit_detail(core, primary_log_seq, handles)
                        .await
                } else {
                    child.drain_startup_logs().await;
                    let entries = self.logs.list(Some(primary_log_seq), Some(64));
                    extract_startup_failure_detail(&entries, core)
                };
                let reason = format_startup_exit_reason(base, detail);
                self.mark_crashed(Some(core), early_exit_code, &reason);
                record_start_err(
                    port_resolve_ms,
                    spawn_timer.elapsed().as_millis() as u64,
                    port_res.reassigned,
                    &reason,
                );
                return Err(ManagerError::Process(ProcessError::SpawnFailed(
                    std::io::Error::other(reason),
                )));
            }
            if let Some(ref mut up) = upstream_child {
                if let Ok(Some(up_exit)) = up.try_wait() {
                    child.kill_and_wait().await;
                    job.terminate();
                    let base = format!(
                        "Upstream core {:?} exited while primary {} was starting (exit code: {:?})",
                        upstream_core_out,
                        core,
                        up_exit.code()
                    );
                    let detail = match (upstream_core_out, upstream_log_seq) {
                        (Some(up_core), Some(seq)) => {
                            let entries = self.logs.list(Some(seq), Some(64));
                            extract_startup_failure_detail(&entries, up_core)
                        }
                        _ => None,
                    };
                    let reason = format_startup_exit_reason(base, detail);
                    self.mark_crashed(upstream_core_out, up_exit.code(), &reason);
                    record_start_err(
                        port_resolve_ms,
                        spawn_timer.elapsed().as_millis() as u64,
                        port_res.reassigned,
                        &reason,
                    );
                    return Err(ManagerError::Process(ProcessError::SpawnFailed(
                        std::io::Error::other(reason),
                    )));
                }
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", port_res.actual_port))
                .await
                .is_ok()
            {
                primary_ready = true;
                break;
            }
            if Instant::now() >= primary_ready_deadline {
                break;
            }
            tokio::time::sleep(
                retry.min(primary_ready_deadline.saturating_duration_since(Instant::now())),
            )
            .await;
            retry = (retry * 2).min(Duration::from_millis(160));
        }
        if !primary_ready {
            child.kill_and_wait().await;
            if let Some(mut up) = upstream_child {
                let _ = up.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(1), up.wait()).await;
            }
            job.terminate();
            let reason = format!(
                "Core {} failed to open local mixed port {} within startup deadline",
                core, port_res.actual_port
            );
            self.mark_crashed(Some(core), None, &reason);
            record_start_err(
                port_resolve_ms,
                spawn_timer.elapsed().as_millis() as u64,
                port_res.reassigned,
                &reason,
            );
            return Err(ManagerError::Process(ProcessError::SpawnFailed(
                std::io::Error::other(reason),
            )));
        }

        // 5.6 Post-start Clash API strong verification & self-healing (double insurance):
        // Runs BEFORE transitioning to Running and BEFORE system proxy / Android VPN route
        // traffic into the core, guaranteeing zero silent outbound drift on sing-box & Mihomo.
        if let Some(clash_port) = actual_clash_api_port {
            if !expected_proxy_tags.is_empty() {
                let effective_mode = req.routing_mode.unwrap_or(RoutingMode::Rule);
                let expected_refs: Vec<&str> =
                    expected_proxy_tags.iter().map(String::as_str).collect();
                match reconcile_startup_selector(
                    core,
                    effective_mode,
                    clash_port,
                    req.clash_api_secret.as_deref(),
                    &expected_refs,
                    Duration::from_millis(2000),
                )
                .await
                {
                    Ok(Some(outcome)) if outcome.reconciled => {
                        self.emit_log(
                            Some(core),
                            LogStream::System,
                            LogLevel::Warn,
                            format!(
                                "[Selector Guard] Startup selector '{}' drifted (was {:?}, expected {:?}); reconciled to '{}'",
                                outcome.verified_group,
                                outcome.previous,
                                expected_refs,
                                outcome.selected
                            ),
                        );
                        if core == CoreType::SingBox {
                            record_singbox_selector_state(
                                &self.work_dir,
                                Some(outcome.selected),
                                false,
                            );
                        }
                    }
                    Ok(Some(outcome)) => {
                        tracing::info!(
                            "[Selector Guard] Startup selector '{}' verified on {} -> '{}'",
                            outcome.verified_group,
                            core,
                            outcome.selected
                        );
                        if core == CoreType::SingBox {
                            record_singbox_selector_state(
                                &self.work_dir,
                                Some(outcome.selected),
                                false,
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        child.kill_and_wait().await;
                        if let Some(mut up) = upstream_child {
                            let _ = up.kill().await;
                            let _ = tokio::time::timeout(Duration::from_secs(1), up.wait()).await;
                        }
                        job.terminate();
                        let reason = format!(
                            "[Selector Guard] Startup selector verification failed on {}: {}",
                            core, err
                        );
                        self.mark_crashed(Some(core), None, &reason);
                        record_start_err(
                            port_resolve_ms,
                            spawn_timer.elapsed().as_millis() as u64,
                            port_res.reassigned,
                            &reason,
                        );
                        return Err(ManagerError::Process(ProcessError::SpawnFailed(
                            std::io::Error::other(reason),
                        )));
                    }
                }
            }
            if !req.scene_reconcile_targets.is_empty() {
                let healed = reconcile_scene_group_selectors(
                    core,
                    clash_port,
                    req.clash_api_secret.as_deref(),
                    &req.scene_reconcile_targets,
                    Duration::from_millis(400),
                )
                .await;
                if !healed.is_empty() {
                    self.emit_log(
                        Some(core),
                        LogStream::System,
                        LogLevel::Warn,
                        format!("[Scene Guard] Reconciled {} scene selectors", healed.len()),
                    );
                }
            }
        }

        let instance_id = self.instance_seq.fetch_add(1, Ordering::SeqCst);

        {
            let mut holder = self.child_holder.lock().await;
            *holder = Some(RunningChild {
                instance_id,
                child,
                upstream_child,
                upstream_core: upstream_core_out,
                _job: job,
            });
        }

        // 6. Transition to Running (holding lifecycle_lock guarantees no interleaved stop())
        let transition_res = {
            let mut guard = self.state.lock();
            guard.active_instance_id = instance_id;
            guard
                .status
                .lifecycle
                .transition_to(CoreLifecycleState::Running)
                .map(|()| {
                    guard.using_tun_helper = use_tun_helper;
                    guard.status.pid = Some(pid);
                    guard.status.started_at = Some(Utc::now().timestamp_millis());
                    guard.status.actual_mixed_port = Some(port_res.actual_port);
                    guard.status.local_sysproxy_port = local_sysproxy_port;
                    guard.status.port_reassigned = port_res.reassigned;
                    guard.status.config_path = Some(config_path.display().to_string());
                    guard.status.upstream_core = upstream_core_out;
                    guard.status.upstream_pid = upstream_pid;
                    guard.status.relay_port = actual_relay_port;
                    guard.status.actual_clash_api_port = actual_clash_api_port;
                    guard.started_generation = Some(target_generation);
                    guard.status.clone()
                })
        };
        let running_status = match transition_res {
            Ok(status) => status,
            Err(err) => {
                if let Some(mut running) = self.child_holder.lock().await.take() {
                    running.child.kill_and_wait().await;
                    if let Some(mut up) = running.upstream_child.take() {
                        let _ = up.kill().await;
                    }
                    running._job.terminate();
                }
                return Err(err);
            }
        };
        self.emit_status(&running_status);

        let total_ms = start_total_timer.elapsed().as_millis() as u64;
        let spawn_ms = spawn_timer.elapsed().as_millis() as u64;
        self.telemetry.record_core_start(CoreStartSample {
            timestamp: Utc::now().timestamp_millis(),
            core,
            upstream_core: upstream_core_out,
            config_gen_ms: req.config_gen_ms,
            port_resolve_ms,
            spawn_ms,
            total_ms,
            port_reassigned: port_res.reassigned,
            success: true,
            error: None,
        });

        let _ = self.logs.push_detailed(
            Some(core),
            LogStream::System,
            LogLevel::Info,
            Some("core::manager".to_string()),
            Some(total_ms),
            format!(
                "Core {} is running (PID: {}, mixed port: {}, port_resolve: {}ms, check+spawn: {}ms)",
                core, pid, port_res.actual_port, port_resolve_ms, spawn_ms
            ),
        );

        // 7. Spawn background process exit monitor for unexpected crashes
        let mgr = self.clone();
        tokio::spawn(async move {
            mgr.monitor_child_exit(instance_id, core).await;
        });

        Ok(running_status)
    }

    async fn monitor_child_exit(&self, watched_instance_id: u64, core: CoreType) {
        // Only this task and stop_locked own the child handles after startup. Register
        // before checking the flag, so a concurrent stop always releases the holder.
        let stopping = self.stop_notify.notified();
        let mut holder = self.child_holder.lock().await;
        let Some(running) = holder.as_mut() else {
            return;
        };
        if running.instance_id != watched_instance_id || self.state.lock().stopping_intentionally {
            return;
        }
        let upstream = async {
            match (running.upstream_child.as_mut(), running.upstream_core) {
                (Some(up), Some(kind)) => up.wait().await.map(|s| (kind, s.code())),
                _ => std::future::pending().await,
            }
        };
        let crashed_info = tokio::select! {
            biased;
            _ = stopping => return,
            result = running.child.wait() => result.map(|code| (core, code)),
            result = upstream => result,
        };
        match crashed_info {
            Ok((exited_core, code)) => {
                if let Some(finished) = holder.take() {
                    finished._job.terminate();
                }
                drop(holder);

                let (should_retry, retry_req, backoff_ms, attempt, cleanup_on_abort) = {
                    let mut guard = self.state.lock();
                    if guard.active_instance_id != watched_instance_id
                        || guard.stopping_intentionally
                    {
                        return;
                    }

                    {
                        let now = Utc::now().timestamp_millis();
                        let (recent_1m, recent_10m, allow_recovery) =
                            record_crash_in_sliding_window(&mut guard.crash_timestamps, now);
                        let count = recent_1m as u32;
                        let auto_heal = guard.auto_heal;
                        let req = guard.last_start_request.clone();

                        let reason = format!(
                            "Core {} exited unexpectedly (exit code: {:?})",
                            exited_core, code
                        );
                        self.telemetry.record_crash(exited_core, code, &reason);
                        let _ = guard
                            .status
                            .lifecycle
                            .transition_to(CoreLifecycleState::Crashed {
                                exit_code: code,
                                reason: reason.clone(),
                            });
                        guard.status.pid = None;
                        guard.status.upstream_pid = None;
                        let snap = guard.status.clone();
                        drop(guard);
                        self.emit_log(
                            Some(exited_core),
                            LogStream::System,
                            LogLevel::Error,
                            reason,
                        );
                        self.emit_status(&snap);

                        if auto_heal && allow_recovery && req.is_some() {
                            let backoff = match recent_1m {
                                1 => 1000,
                                2 => 2000,
                                _ => 4000,
                            };
                            (true, req, backoff, count.max(1), false)
                        } else {
                            if !allow_recovery {
                                self.emit_log(
                                        Some(core),
                                        LogStream::System,
                                        LogLevel::Error,
                                        format!(
                                            "[Supervisor] Core {} crashed {} times in 60s ({} times in 10m). Auto-recovery suspended.",
                                            core, recent_1m, recent_10m
                                        ),
                                    );
                            }
                            (false, None, 0, count, true)
                        }
                    }
                };

                if should_retry {
                    if let Some(req) = retry_req {
                        let mgr = self.clone();
                        tokio::spawn(async move {
                            for cur_attempt in attempt..=3 {
                                let delay_ms = match cur_attempt {
                                    1 => backoff_ms,
                                    2 => 2000,
                                    _ => 4000,
                                };
                                mgr.emit_log(
                                        Some(core),
                                        LogStream::System,
                                        LogLevel::Warn,
                                        format!(
                                            "[Supervisor] Auto-recovering core {} in {}ms (attempt {}/3)...",
                                            core, delay_ms, cur_attempt
                                        ),
                                    );
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                let _lifecycle = mgr.lifecycle_lock.lock().await;
                                let can_recover = {
                                    let g = mgr.state.lock();
                                    g.active_instance_id == watched_instance_id
                                        && !g.stopping_intentionally
                                        && matches!(
                                            g.status.lifecycle,
                                            CoreLifecycleState::Crashed { .. }
                                        )
                                };
                                if !can_recover {
                                    break;
                                }
                                match mgr.start_locked_boxed(req.clone()).await {
                                    Ok(_) => {
                                        mgr.emit_log(
                                                Some(core),
                                                LogStream::System,
                                                LogLevel::Info,
                                                format!(
                                                    "[Supervisor] Core {} successfully auto-recovered and running.",
                                                    core
                                                ),
                                            );
                                        break;
                                    }
                                    Err(e) => {
                                        mgr.emit_log(
                                                Some(core),
                                                LogStream::System,
                                                LogLevel::Error,
                                                format!(
                                                    "[Supervisor] Auto-recovery attempt {}/3 failed: {}",
                                                    cur_attempt, e
                                                ),
                                            );
                                        if cur_attempt == 3 {
                                            let should_cleanup = {
                                                let g = mgr.state.lock();
                                                g.status.pid.is_none()
                                                    && g.status.upstream_pid.is_none()
                                                    && matches!(
                                                        g.status.lifecycle,
                                                        CoreLifecycleState::Crashed { .. }
                                                            | CoreLifecycleState::Stopped
                                                    )
                                            };
                                            if should_cleanup {
                                                mgr.cleanup_runtime_configs();
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                } else if cleanup_on_abort {
                    let _lifecycle = self.lifecycle_lock.lock().await;
                    let should_cleanup = {
                        let g = self.state.lock();
                        g.active_instance_id == watched_instance_id
                            && matches!(
                                g.status.lifecycle,
                                CoreLifecycleState::Crashed { .. } | CoreLifecycleState::Stopped
                            )
                    };
                    if should_cleanup {
                        self.cleanup_runtime_configs();
                    }
                }
            }
            Err(e) => {
                if let Some(finished) = holder.take() {
                    finished._job.terminate();
                }
                drop(holder);
                {
                    let guard = self.state.lock();
                    if guard.active_instance_id != watched_instance_id
                        || guard.stopping_intentionally
                    {
                        return;
                    }
                }
                let reason = format!("Error waiting for core {} process: {}", core, e);
                self.telemetry.record_crash(core, None, &reason);
                let _ = self.update_lifecycle(CoreLifecycleState::Crashed {
                    exit_code: None,
                    reason: reason.clone(),
                });
                self.emit_log(Some(core), LogStream::System, LogLevel::Error, reason);
            }
        }
    }

    /// Stops the currently running core process cleanly
    pub async fn stop(&self) -> Result<CoreStatusInfo, ManagerError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await
    }

    async fn stop_locked(&self) -> Result<CoreStatusInfo, ManagerError> {
        let (current_core, pre_stop_clash_api) = {
            let mut guard = self.state.lock();
            match guard.status.lifecycle {
                CoreLifecycleState::Stopped => return Ok(guard.status.clone()),
                CoreLifecycleState::Crashed { .. } => {
                    guard.stopping_intentionally = true;
                    guard
                        .status
                        .lifecycle
                        .transition_to(CoreLifecycleState::Stopped)?;
                    guard.status.pid = None;
                    guard.status.upstream_pid = None;
                    let snap = guard.status.clone();
                    drop(guard);
                    // The crashed core process has already exited; drop its leftover config.
                    self.cleanup_runtime_configs();
                    self.emit_status(&snap);
                    return Ok(snap);
                }
                _ => {
                    guard.stopping_intentionally = true;
                    guard.crash_timestamps.clear();
                    guard
                        .status
                        .lifecycle
                        .transition_to(CoreLifecycleState::Stopping)?;
                    let snap = guard.status.clone();
                    let active_core = guard.status.active_core;
                    let clash_info = guard
                        .status
                        .actual_clash_api_port
                        .map(|p| (p, guard.active_clash_api_secret.clone()));
                    drop(guard);
                    self.emit_status(&snap);
                    (active_core, clash_info)
                }
            }
        };

        // Capture exact last selected outbound from sing-box BEFORE terminating so clean restarts
        // on the same node preserve both FakeIP and RuleSet caches while switching nodes isolates cache_id.
        if current_core == Some(CoreType::SingBox) {
            if let Some((clash_port, clash_secret)) = pre_stop_clash_api {
                if let Ok(actual) = fetch_clash_group_selected_timeout(
                    clash_port,
                    clash_secret.as_deref(),
                    "proxy",
                    Duration::from_millis(200),
                )
                .await
                {
                    record_singbox_selector_state(&self.work_dir, Some(actual), true);
                }
            }
        }

        self.stop_notify.notify_waiters();

        if let Some(mut running) = self.child_holder.lock().await.take() {
            let main_pid = running.child.id();
            running.child.gracefully_stop().await;
            if let Some(pid) = main_pid {
                running._job.remove_pid(pid);
            }
            if let Some(mut up) = running.upstream_child.take() {
                let up_pid = up.id();
                gracefully_stop_child(&mut up).await;
                if let Some(pid) = up_pid {
                    running._job.remove_pid(pid);
                }
            }
            running._job.terminate();
        }

        // Both core processes have exited: remove the runtime configs that embed node credentials.
        self.cleanup_runtime_configs();

        let stopped_status = {
            let mut guard = self.state.lock();
            let _ = guard
                .status
                .lifecycle
                .transition_to(CoreLifecycleState::Stopped);
            guard.status.pid = None;
            guard.status.started_at = None;
            guard.status.upstream_core = None;
            guard.status.upstream_pid = None;
            guard.status.relay_port = None;
            guard.status.actual_clash_api_port = None;
            guard.status.tun_routing_warning = None;
            guard.status.preferred_node_id = None;
            guard.status.runtime_active_node_id = None;
            guard.status.is_failover_active = false;
            guard.status.failover_reason = None;
            guard.status.ipv6_egress_warning = None;
            guard.ipv6_egress_error_count = 0;
            guard.started_generation = None;
            guard.stopping_intentionally = false;
            guard.using_tun_helper = false;
            guard.status.clone()
        };

        self.emit_log(
            current_core,
            LogStream::System,
            LogLevel::Info,
            "Core stopped.",
        );
        self.emit_status(&stopped_status);

        Ok(stopped_status)
    }

    /// Restarts the core with the given request under the same lifecycle mutex
    pub async fn restart(&self, req: CoreStartRequest) -> Result<CoreStatusInfo, ManagerError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await?;
        self.start_locked(req).await
    }
}

const STARTUP_FAILURE_DETAIL_MAX_CHARS: usize = 280;

const AUTO_HEAL_SHORT_WINDOW_MS: i64 = 60_000;
const AUTO_HEAL_LONG_WINDOW_MS: i64 = 600_000;
const AUTO_HEAL_MAX_CRASHES_1M: usize = 3;
const AUTO_HEAL_MAX_CRASHES_10M: usize = 6;

/// Records a crash timestamp into the sliding 10-minute history and returns
/// `(crashes_in_1m, crashes_in_10m, allow_auto_recovery)`.
fn record_crash_in_sliding_window(
    timestamps: &mut std::collections::VecDeque<i64>,
    now_ms: i64,
) -> (usize, usize, bool) {
    while timestamps
        .front()
        .is_some_and(|&ts| now_ms.saturating_sub(ts) > AUTO_HEAL_LONG_WINDOW_MS)
    {
        timestamps.pop_front();
    }
    timestamps.push_back(now_ms);
    let recent_1m = timestamps
        .iter()
        .filter(|&&ts| now_ms.saturating_sub(ts) <= AUTO_HEAL_SHORT_WINDOW_MS)
        .count();
    let recent_10m = timestamps.len();
    let allow = recent_1m <= AUTO_HEAL_MAX_CRASHES_1M && recent_10m <= AUTO_HEAL_MAX_CRASHES_10M;
    (recent_1m, recent_10m, allow)
}

fn normalize_and_truncate_detail(raw: &str) -> Option<String> {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let mut chars = collapsed.chars();
    let head: String = chars
        .by_ref()
        .take(STARTUP_FAILURE_DETAIL_MAX_CHARS)
        .collect();
    if chars.next().is_some() {
        Some(format!("{head}..."))
    } else {
        Some(head)
    }
}

fn extract_startup_failure_detail(entries: &[CoreLogEntry], core: CoreType) -> Option<String> {
    let core_lines: Vec<&CoreLogEntry> = entries
        .iter()
        .filter(|e| {
            e.core == Some(core)
                && matches!(e.stream, LogStream::Stderr | LogStream::Stdout)
                && !e.message.trim().is_empty()
        })
        .collect();
    let picked = core_lines
        .iter()
        .rev()
        .find(|e| e.message.to_ascii_lowercase().contains("fatal"))
        .or_else(|| core_lines.iter().rev().find(|e| e.level == LogLevel::Error))
        .or_else(|| core_lines.last())?;
    normalize_and_truncate_detail(&picked.message)
}

fn format_startup_exit_reason(base: String, detail: Option<String>) -> String {
    match detail {
        Some(d) => format!("{base}: {d}"),
        None => base,
    }
}

/// Stops a child proxy core gracefully on Unix (SIGTERM -> wait up to 2s -> SIGKILL)
/// so TUN routes and OS DNS are restored cleanly; on Windows terminates and waits.
async fn gracefully_stop_child(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            let raw = pid as i32;
            if raw > 0 {
                unsafe {
                    let _ = libc::kill(-raw, libc::SIGTERM);
                    let _ = libc::kill(raw, libc::SIGTERM);
                }
            }
        }
        if tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

/// Returns true when Android root transparent proxy is active (`all`, `only`, or `bypass`).
/// Unlike `VpnService` (which owns an isolated NetID whose DNS cache is cleared on disconnect),
/// root transparent proxy shares the underlying physical interface's `netd` DNS cache.
/// Emitting `198.18.0.0/15` Fake-IPs (TTL 600s) poisons `netd` after stopping root mode or
/// switching per-app modes, and breaks bypassed/unselected apps. Returning real IPs via sing-box
/// `dns-direct` / `dns-remote` (over proxy) + `sniff` keeps zero-leak split routing without
/// poisoning system DNS cache.
fn should_disable_fake_ip_for_android_root(settings: &AppSettings, is_android: bool) -> bool {
    is_android && settings.android_root_mode
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        DnsSettings, ProtocolConfig, RoutingMode, RoutingSettings, ShadowsocksRConfig,
        TransportConfig, VlessConfig,
    };

    #[test]
    fn scene_group_targets_only_use_engine_specific_tags() {
        let mut node = crate::parser::parse_share_link("socks5://example.org:1080").unwrap();
        node.name = "AUTO".to_owned();
        let mut routing = RoutingSettings {
            scene_routing_enabled: true,
            scene_groups: crate::model::default_scene_groups(),
            ..Default::default()
        };
        routing.scene_groups[1].target_mode = crate::model::SceneTargetMode::Direct;
        routing.scene_groups[2].target_mode = crate::model::SceneTargetMode::Node;
        routing.scene_groups[2].target_node_id = Some(node.id.clone());
        for (core, expected) in [
            (CoreType::Mihomo, ["AUTO", "DIRECT", "AUTO (2)"]),
            (CoreType::SingBox, ["auto", "direct", node.id.as_str()]),
        ] {
            let targets = CoreManager::build_scene_reconcile_targets(
                core,
                &routing,
                std::slice::from_ref(&node),
            );
            assert_eq!(targets.len(), 3);
            for (target, tag) in targets.iter().zip(expected) {
                assert_eq!(target.expected_candidates, [tag]);
            }
        }
    }

    #[test]
    fn test_lifecycle_state_machine_transitions() {
        let mut state = CoreLifecycleState::Stopped;

        // Stopped -> Running directly is invalid (must go through Starting)
        assert!(!state.can_transition_to(&CoreLifecycleState::Running));
        assert!(state.transition_to(CoreLifecycleState::Running).is_err());

        // Valid happy path: Stopped -> Starting -> Running -> Stopping -> Stopped
        state.transition_to(CoreLifecycleState::Starting).unwrap();
        state.transition_to(CoreLifecycleState::Running).unwrap();
        state.transition_to(CoreLifecycleState::Stopping).unwrap();
        state.transition_to(CoreLifecycleState::Stopped).unwrap();

        // Crash path: Stopped -> Starting -> Running -> Crashed -> Starting -> Running
        state.transition_to(CoreLifecycleState::Starting).unwrap();
        state.transition_to(CoreLifecycleState::Running).unwrap();
        state
            .transition_to(CoreLifecycleState::Crashed {
                exit_code: Some(1),
                reason: "unexpected exit".to_string(),
            })
            .unwrap();
        state.transition_to(CoreLifecycleState::Starting).unwrap();
        state.transition_to(CoreLifecycleState::Running).unwrap();
    }

    #[test]
    fn test_auto_heal_sliding_window_circuit_breaks_periodic_crashes() {
        let mut history = std::collections::VecDeque::new();
        // Crashes spaced 61s apart evade a naive 60s gap reset, but must trip the 10-minute cap (>6).
        for i in 0..6i64 {
            let (c1m, c10m, allow) = record_crash_in_sliding_window(&mut history, i * 61_000);
            assert_eq!(c1m, 1);
            assert_eq!(c10m, (i + 1) as usize);
            assert!(allow, "crash #{i} should still allow recovery");
        }
        let (c1m, c10m, allow) = record_crash_in_sliding_window(&mut history, 6 * 61_000);
        assert_eq!(c1m, 1);
        assert_eq!(c10m, 7);
        assert!(
            !allow,
            "7th crash within 10 minutes must trip auto-heal circuit breaker"
        );
    }

    #[tokio::test]
    async fn status_wakes_each_observer_even_when_subscribed_before_first_wait() {
        let work = crate::test_support::WorkDir::new();
        let mgr = CoreManager::new(&work.0, &work.0);
        let mut first = mgr.status_changes();
        let mut second = mgr.status_changes();
        assert!(!first.has_changed().unwrap());
        mgr.update_lifecycle(CoreLifecycleState::Starting).unwrap();
        assert!(first.has_changed().unwrap() && second.has_changed().unwrap());
        first.changed().await.unwrap();
        second.changed().await.unwrap();
        assert_eq!(mgr.status().lifecycle, CoreLifecycleState::Starting);
        assert!(!second.has_changed().unwrap());
    }

    #[tokio::test]
    async fn idle_traffic_recorder_registers_once_and_releases_subscription_on_stop() {
        let work = crate::test_support::WorkDir::new();
        let mgr = CoreManager::new(&work.0, &work.0);
        let db = crate::storage::Database::open_in_memory().unwrap();
        let recorder = crate::monitor::TrafficStatsRecorder::new(db);
        for _ in 0..2 {
            recorder.start_loop(mgr.clone());
            recorder.start_loop(mgr.clone());
            assert_eq!(mgr.status_changed.receiver_count(), 1);
            recorder.stop();
            tokio::time::timeout(Duration::from_secs(1), async {
                while mgr.status_changed.receiver_count() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("idle recorder must exit without waiting for its 3s timer");
        }
    }

    #[tokio::test]
    async fn health_monitor_responds_to_setting_changes_without_restart() {
        let work = crate::test_support::WorkDir::new();
        let mgr = CoreManager::new(&work.0, &work.0);
        let db = crate::storage::Database::open_in_memory().unwrap();
        let mut settings = db.get_app_settings().unwrap();
        settings.active_node_id = Some("missing".into());
        db.save_app_settings(&settings).unwrap();
        mgr.update_lifecycle(CoreLifecycleState::Starting).unwrap();
        mgr.update_lifecycle(CoreLifecycleState::Running).unwrap();
        let monitor = Arc::new(
            crate::monitor::health::HealthMonitor::new(db.clone(), mgr).with_config(
                Duration::from_millis(1),
                Duration::from_millis(10),
                100,
            ),
        );
        let task = monitor.clone().start();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(monitor.get_last_result().is_none());
        settings.auto_failover_enabled = true;
        db.save_app_settings(&settings).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while monitor.get_last_result().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("settings should arm the health timer");
        monitor.stop();
        task.await.unwrap();
    }

    #[test]
    fn test_core_status_supports_clash_api_tracks_active_core() {
        let mut status = CoreStatusInfo::default();
        assert!(status.active_core.is_none());
        assert!(!status.supports_clash_api);

        for (core, expected) in [
            (CoreType::SingBox, true),
            (CoreType::Mihomo, true),
            (CoreType::Xray, false),
            (CoreType::SingBox, true),
        ] {
            status.active_core = Some(core);
            status.sync_supports_clash_api();
            assert_eq!(status.supports_clash_api, expected, "core={core:?}");
        }

        // The field is backward compatible for payloads emitted before it existed.
        let mut legacy_value =
            serde_json::to_value(CoreStatusInfo::default()).expect("serialize default status");
        legacy_value
            .as_object_mut()
            .expect("CoreStatusInfo serializes to an object")
            .remove("supports_clash_api");
        let parsed: CoreStatusInfo =
            serde_json::from_value(legacy_value).expect("legacy CoreStatusInfo");
        assert!(!parsed.supports_clash_api);
    }

    #[test]
    fn test_cleanup_runtime_configs_removes_only_runtime_configs() {
        let root = std::env::temp_dir().join(format!(
            "novaproxy_test_cleanup_runtime_{}",
            uuid::Uuid::new_v4()
        ));
        let cores_dir = root.join("cores");
        let work_dir = root.join("work");
        std::fs::create_dir_all(&cores_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        let runtime_configs = [
            "runtime_sing-box.json",
            "runtime_mihomo.yaml",
            "runtime_xray.json",
            "runtime_upstream_xray.json",
            "runtime_upstream_mihomo.yaml.tmp.orphaned",
        ];
        for name in runtime_configs {
            std::fs::write(work_dir.join(name), b"{\"password\":\"secret\"}").unwrap();
        }
        for name in ["cache.db", "singbox_selector_state.json", "telemetry.json"] {
            std::fs::write(work_dir.join(name), b"non-secret-state").unwrap();
        }

        CoreManager::new(cores_dir, work_dir.clone()).cleanup_runtime_configs();

        for name in runtime_configs {
            assert!(
                !work_dir.join(name).exists(),
                "{name} should have been removed"
            );
        }
        for name in ["cache.db", "singbox_selector_state.json", "telemetry.json"] {
            assert_eq!(
                std::fs::read(work_dir.join(name)).unwrap(),
                b"non-secret-state"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_core_manager_new_cleans_stale_runtime_configs() {
        let root = std::env::temp_dir().join(format!(
            "novaproxy_test_new_cleanup_runtime_{}",
            uuid::Uuid::new_v4()
        ));
        let cores_dir = root.join("cores");
        let work_dir = root.join("work");
        std::fs::create_dir_all(&cores_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        let runtime_configs = [
            "runtime_sing-box.json",
            "runtime_mihomo.yaml",
            "runtime_xray.json",
            "runtime_upstream_xray.json",
        ];
        for name in runtime_configs {
            std::fs::write(work_dir.join(name), b"{\"password\":\"secret\"}").unwrap();
        }
        for name in ["cache.db", "singbox_selector_state.json"] {
            std::fs::write(work_dir.join(name), b"keep-state").unwrap();
        }

        let _mgr = CoreManager::new(cores_dir, work_dir.clone());

        for name in runtime_configs {
            assert!(
                !work_dir.join(name).exists(),
                "{name} should have been removed on CoreManager::new"
            );
        }
        for name in ["cache.db", "singbox_selector_state.json"] {
            assert_eq!(std::fs::read(work_dir.join(name)).unwrap(), b"keep-state");
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_plan_start_request_auto_and_multi_core_relay() {
        let test_root =
            std::env::temp_dir().join(format!("novaproxy_test_plan_cores_{}", std::process::id()));
        let cores_dir = test_root.join("cores");
        let work_dir = test_root.join("work");
        std::fs::create_dir_all(&cores_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        for core in [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray] {
            let p = cores_dir.join(core.binary_name());
            if !p.exists() {
                std::fs::write(&p, b"stub").unwrap();
            }
        }
        let mgr = CoreManager::new(cores_dir, work_dir);

        let xhttp_node = ProxyNode {
            id: "node-xhttp".to_string(),
            name: "VLESS XHTTP".to_string(),
            server: "example.invalid".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Vless,
            tls: Some(crate::model::TlsConfig {
                enabled: true,
                server_name: Some("example.invalid".to_string()),
                ..Default::default()
            }),
            transport: Some(TransportConfig::Xhttp {
                host: Some("cdn.example.invalid".to_string()),
                path: "/xhttp".to_string(),
                mode: Some("auto".to_string()),
                extra: None,
            }),
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: None,
                encryption: "none".to_string(),
                packet_encoding: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let ssr_node = ProxyNode {
            id: "node-ssr".to_string(),
            name: "SSR Node".to_string(),
            server: "ssr.example.invalid".to_string(),
            port: 8388,
            protocol: crate::model::ProtocolType::ShadowsocksR,
            tls: None,
            transport: None,
            settings: ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
                method: "aes-256-cfb".to_string(),
                password: "dummy-password".to_string(),
                protocol: "origin".to_string(),
                protocol_param: None,
                obfs: "plain".to_string(),
                obfs_param: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 1,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let settings = AppSettings::default();
        let dns = DnsSettings::default();
        let routing = RoutingSettings {
            mode: RoutingMode::Rule,
            ..Default::default()
        };

        // 1. XHTTP in auto mode relays via sing-box primary + xray upstream
        let req_xhttp = mgr
            .plan_start_request(
                None,
                None,
                None,
                None,
                &[xhttp_node.clone(), ssr_node.clone()],
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-xhttp"),
            )
            .expect("plan xhttp relay");
        assert_eq!(req_xhttp.core_type, Some(CoreType::SingBox));
        assert_eq!(req_xhttp.upstream_core_type, Some(CoreType::Xray));
        assert!(req_xhttp.upstream_config_json.is_some());
        assert!(req_xhttp.relay_port.is_some());
        assert!(req_xhttp.scene_reconcile_targets.is_empty());

        let mut routing_scenes = routing.clone();
        routing_scenes.scene_routing_enabled = true;
        routing_scenes.scene_groups = crate::model::routing::default_scene_groups();
        let req_xhttp_scenes = mgr
            .plan_start_request(
                None,
                None,
                None,
                None,
                &[xhttp_node.clone(), ssr_node.clone()],
                &[],
                &settings,
                &dns,
                &routing_scenes,
                Some("node-xhttp"),
            )
            .expect("plan xhttp relay with scene routing");
        assert_eq!(req_xhttp_scenes.core_type, Some(CoreType::SingBox));
        assert_eq!(req_xhttp_scenes.upstream_core_type, Some(CoreType::Xray));
        assert!(
            !req_xhttp_scenes.scene_reconcile_targets.is_empty(),
            "relay starts must still reconcile enabled scene selectors"
        );

        // 2. XHTTP with explicit Xray and TUN=false runs solo Xray
        let req_xray_solo = mgr
            .plan_start_request(
                Some(CoreType::Xray),
                None,
                None,
                None,
                std::slice::from_ref(&xhttp_node),
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-xhttp"),
            )
            .expect("plan solo xray");
        assert_eq!(req_xray_solo.core_type, Some(CoreType::Xray));
        assert_eq!(req_xray_solo.upstream_core_type, None);

        // 3. XHTTP with explicit Xray + TUN=true upgrades to sing-box primary + xray upstream
        let mut tun_settings = settings.clone();
        tun_settings.tun_mode = true;
        let req_xray_tun = mgr
            .plan_start_request(
                Some(CoreType::Xray),
                None,
                None,
                None,
                &[xhttp_node],
                &[],
                &tun_settings,
                &dns,
                &routing,
                Some("node-xhttp"),
            )
            .expect("plan xhttp under TUN");
        assert_eq!(req_xray_tun.core_type, Some(CoreType::SingBox));
        assert_eq!(req_xray_tun.upstream_core_type, Some(CoreType::Xray));

        // 4. SSR in auto mode switches directly to Mihomo
        let req_ssr = mgr
            .plan_start_request(
                None,
                None,
                None,
                None,
                std::slice::from_ref(&ssr_node),
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-ssr"),
            )
            .expect("plan ssr mihomo");
        assert_eq!(req_ssr.core_type, Some(CoreType::Mihomo));
        assert_eq!(req_ssr.upstream_core_type, None);

        // 5. SSR with explicit SingBox primary relays via SingBox + Mihomo
        let req_ssr_relay = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                None,
                None,
                None,
                &[ssr_node],
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-ssr"),
            )
            .expect("plan ssr relay via sing-box");
        assert_eq!(req_ssr_relay.core_type, Some(CoreType::SingBox));
        assert_eq!(req_ssr_relay.upstream_core_type, Some(CoreType::Mihomo));
    }

    #[tokio::test]
    async fn test_core_manager_start_stop_and_realtime_logs() {
        let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("cores");
        if !cores_dir.join(CoreType::SingBox.binary_name()).exists() {
            return;
        }

        let work_dir =
            std::env::temp_dir().join(format!("novaproxy_test_mgr_work_{}", uuid::Uuid::new_v4()));
        let mgr = CoreManager::new(cores_dir, work_dir);

        let port = find_available_port(29890, false).unwrap();
        let status = mgr
            .start(CoreStartRequest {
                core_type: Some(CoreType::SingBox),
                config_json: Some(default_minimal_singbox_config(port)),
                mixed_port: Some(port),
                allow_lan: Some(false),
                auto_port_fallback: Some(true),
                ..Default::default()
            })
            .await
            .expect("start sing-box minimal config");

        assert_eq!(status.lifecycle, CoreLifecycleState::Running);
        assert_eq!(status.active_core, Some(CoreType::SingBox));
        assert_eq!(status.actual_mixed_port, Some(port));
        assert!(status.pid.unwrap_or(0) > 0);

        // Give sing-box a moment to flush initial startup logs
        tokio::time::sleep(Duration::from_millis(300)).await;

        let logs = mgr.logs(None, None);
        assert!(!logs.is_empty());

        let stopped = mgr.stop().await.expect("stop sing-box");
        assert_eq!(stopped.lifecycle, CoreLifecycleState::Stopped);
        assert!(stopped.pid.is_none());
    }

    #[tokio::test]
    async fn test_core_manager_multi_core_relay_start_and_stop() {
        let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("cores");
        if !cores_dir.join(CoreType::SingBox.binary_name()).exists()
            || !cores_dir.join(CoreType::Xray.binary_name()).exists()
        {
            return;
        }

        let work_dir = std::env::temp_dir().join(format!(
            "novaproxy_test_mgr_relay_work_{}",
            uuid::Uuid::new_v4()
        ));
        let mgr = CoreManager::new(cores_dir, work_dir);

        let mixed_port = find_available_port(29910, false).unwrap();
        let api_port = find_available_port(29960, false).unwrap();
        let mut settings = AppSettings {
            mixed_port,
            clash_api_port: api_port,
            ..Default::default()
        };
        settings.tun_mode = false;
        let dns = DnsSettings {
            fake_ip: false,
            ..Default::default()
        };
        let routing = RoutingSettings {
            ads_block: false,
            cn_direct: false,
            ..Default::default()
        };

        let xhttp_node = ProxyNode {
            id: "relay-live-xhttp".to_string(),
            name: "Live XHTTP Relay".to_string(),
            server: "example.invalid".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Vless,
            tls: Some(crate::model::TlsConfig {
                enabled: true,
                server_name: Some("example.invalid".to_string()),
                ..Default::default()
            }),
            transport: Some(TransportConfig::Xhttp {
                host: Some("cdn.example.invalid".to_string()),
                path: "/xhttp".to_string(),
                mode: Some("auto".to_string()),
                extra: None,
            }),
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: None,
                encryption: "none".to_string(),
                packet_encoding: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let req = mgr
            .plan_start_request(
                None,
                Some(mixed_port),
                Some(false),
                Some(true),
                &[xhttp_node],
                &[],
                &settings,
                &dns,
                &routing,
                Some("relay-live-xhttp"),
            )
            .expect("plan relay start");

        let status = mgr.start(req).await.expect("start dual-core relay");
        assert_eq!(status.lifecycle, CoreLifecycleState::Running);
        assert_eq!(status.active_core, Some(CoreType::SingBox));
        assert_eq!(status.upstream_core, Some(CoreType::Xray));
        assert!(status.pid.unwrap_or(0) > 0);
        assert!(status.upstream_pid.unwrap_or(0) > 0);

        tokio::time::sleep(Duration::from_millis(350)).await;
        let still_running = mgr.status();
        assert_eq!(
            still_running.lifecycle,
            CoreLifecycleState::Running,
            "both sing-box and xray must stay alive past startup: logs={:?}",
            mgr.logs(None, None)
        );

        let stopped = mgr.stop().await.expect("stop dual-core relay");
        assert_eq!(stopped.lifecycle, CoreLifecycleState::Stopped);
        assert!(stopped.pid.is_none());
        assert!(stopped.upstream_pid.is_none());
    }

    #[test]
    fn test_singbox_cache_id_isolation_and_state_transitions() {
        let work_dir =
            std::env::temp_dir().join(format!("novaproxy_cache_iso_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&work_dir).unwrap();

        // 1. Legacy v0.0.7 upgrade: cache.db already exists without selector state file -> must bump cache_id
        std::fs::write(work_dir.join("cache.db"), b"legacy-v007-cache").unwrap();
        let id1 = prepare_singbox_cache_before_start(&work_dir, Some("node-us"));
        assert_eq!(id1, "novaproxy-2");

        // 2. Clean stop on node-us -> same-node restart reuses exact same cache_id (preserves FakeIP + RuleSet)
        record_singbox_selector_state(&work_dir, Some("node-us".to_string()), true);
        let id2 = prepare_singbox_cache_before_start(&work_dir, Some("node-us"));
        assert_eq!(id2, "novaproxy-2");

        // 3. Hot-switched to node-jp, then stopped cleanly, then user switched offline to node-us -> must bump!
        record_singbox_selector_state(&work_dir, Some("node-jp".to_string()), true);
        let id3 = prepare_singbox_cache_before_start(&work_dir, Some("node-us"));
        assert_eq!(id3, "novaproxy-3");

        // 4. Abrupt crash (dirty_or_unverified left true) -> next start must bump cache_id
        let id4 = prepare_singbox_cache_before_start(&work_dir, Some("node-us"));
        assert_eq!(id4, "novaproxy-4");

        // 5. Patch + extract helper check
        let sample = serde_json::json!({
            "experimental": { "cache_file": { "enabled": true, "store_fakeip": true } },
            "outbounds": [{ "type": "selector", "tag": "proxy", "default": "node-us", "outbounds": ["node-us", "node-jp"] }]
        })
        .to_string();
        assert_eq!(
            extract_singbox_default_selector_tag(&sample).as_deref(),
            Some("node-us")
        );
        let patched = patch_singbox_cache_id(&sample, &id4);
        assert!(patched.contains("\"cache_id\": \"novaproxy-4\""));

        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[tokio::test]
    async fn test_singbox_live_cache_db_cannot_override_active_node_on_restart() {
        let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("cores");
        if !cores_dir.join(CoreType::SingBox.binary_name()).exists() {
            return;
        }

        let work_dir =
            std::env::temp_dir().join(format!("novaproxy_sb_drift_{}", uuid::Uuid::new_v4()));
        let mgr = CoreManager::new(&cores_dir, &work_dir);

        let make_node = |id: &str, name: &str, server: &str| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: server.to_string(),
            port: 1080,
            protocol: crate::model::ProtocolType::Socks5,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::Socks5(crate::model::Socks5Config {
                username: None,
                password: None,
                udp: true,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: Some(CoreType::SingBox),
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let nodes = vec![
            make_node("node-us", "US Node", "198.51.100.1"),
            make_node("node-jp", "JP Node", "198.51.100.2"),
        ];
        let mixed_port = find_available_port(36100, false).expect("mixed port");
        let clash_port = find_available_port(36200, false).expect("clash port");
        let settings = AppSettings {
            mixed_port,
            clash_api_port: clash_port,
            tun_mode: false,
            system_proxy: false,
            auto_port_fallback: true,
            preferred_core: Some(CoreType::SingBox),
            ..Default::default()
        };
        let dns = DnsSettings {
            fake_ip: false,
            ..Default::default()
        };
        let routing = RoutingSettings {
            ads_block: false,
            cn_direct: false,
            ..Default::default()
        };

        // Step 1: Start sing-box with node-us, then hot-switch to node-jp so real cache.db persists selected[proxy]=node-jp
        let req1 = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(mixed_port),
                Some(false),
                Some(true),
                &nodes,
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-us"),
            )
            .expect("plan start 1");
        let st1 = mgr.start(req1).await.expect("start 1");
        let api_port1 = st1.actual_clash_api_port.expect("clash api port 1");
        let secret1 = mgr.active_clash_api_secret();
        let now1 = crate::core::fetch_clash_group_selected(api_port1, secret1.as_deref(), "proxy")
            .await
            .expect("fetch proxy 1");
        assert_eq!(now1, "node-us");

        crate::core::try_hot_switch_proxy(api_port1, secret1.as_deref(), "proxy", "node-jp")
            .await
            .expect("hot switch to node-jp");
        let now1_after =
            crate::core::fetch_clash_group_selected(api_port1, secret1.as_deref(), "proxy")
                .await
                .expect("fetch proxy after hot switch");
        assert_eq!(now1_after, "node-jp");
        assert!(
            work_dir.join("cache.db").is_file(),
            "sing-box must have persisted cache.db"
        );

        // Stop cleanly (captures node-jp in singbox_selector_state.json)
        mgr.stop().await.expect("stop 1");

        // Step 2: Offline switch back to node-us and restart in the SAME work_dir (with poisoned cache.db!)
        let req2 = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(mixed_port),
                Some(false),
                Some(true),
                &nodes,
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-us"),
            )
            .expect("plan start 2");
        let st2 = mgr.start(req2).await.expect("start 2");
        let api_port2 = st2.actual_clash_api_port.expect("clash api port 2");
        let secret2 = mgr.active_clash_api_secret();
        let now2 = crate::core::fetch_clash_group_selected(api_port2, secret2.as_deref(), "proxy")
            .await
            .expect("fetch proxy 2");
        assert_eq!(
            now2, "node-us",
            "stale cache.db entry (node-jp) MUST NOT override configured active node (node-us)"
        );

        // Clean stop on node-us, record cache_id before step 3
        mgr.stop().await.expect("stop 2");
        let state_after_stop2 = load_singbox_cache_state(&work_dir).expect("state after stop 2");
        assert_eq!(
            state_after_stop2.cached_selected.as_deref(),
            Some("node-us")
        );
        assert!(!state_after_stop2.dirty_or_unverified);

        // Step 3: Same-node restart on node-us must REUSE the exact same cache_id
        let req3 = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(mixed_port),
                Some(false),
                Some(true),
                &nodes,
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-us"),
            )
            .expect("plan start 3");
        let st3 = mgr.start(req3).await.expect("start 3");
        let api_port3 = st3.actual_clash_api_port.expect("clash api port 3");
        let secret3 = mgr.active_clash_api_secret();
        let state_after_start3 = load_singbox_cache_state(&work_dir).expect("state after start 3");
        assert_eq!(
            state_after_start3.cache_id, state_after_stop2.cache_id,
            "same-node clean restart should reuse cache_id to keep FakeIP & RuleSet cache warm"
        );
        let now3 = crate::core::fetch_clash_group_selected(api_port3, secret3.as_deref(), "proxy")
            .await
            .expect("fetch proxy 3");
        assert_eq!(now3, "node-us");

        mgr.stop().await.expect("stop 3");
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn test_plan_start_request_missing_active_node_fails_closed() {
        let work = crate::test_support::WorkDir::new();
        let mgr = CoreManager::new(std::env::temp_dir(), &work.0);
        let nodes = vec![ProxyNode {
            id: "node-jp".to_string(),
            name: "JP-Node".to_string(),
            server: "198.51.100.10".to_string(),
            port: 28881,
            protocol: crate::model::ProtocolType::Vless,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Vless(VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: None,
                encryption: "none".to_string(),
                packet_encoding: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        }];
        let err = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(17890),
                Some(false),
                Some(true),
                &nodes,
                &[],
                &AppSettings::default(),
                &DnsSettings::default(),
                &RoutingSettings::default(),
                Some("deleted-us-node-id"),
            )
            .expect_err(
                "explicit missing active_node_id must NOT silently fall back to nodes.first()",
            );
        assert!(
            matches!(err, ManagerError::MissingActiveNode(ref id) if id == "deleted-us-node-id"),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn test_running_child_drop_terminates_live_subprocess() {
        #[cfg(target_os = "windows")]
        let child = tokio::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn dummy ping child");
        #[cfg(not(target_os = "windows"))]
        let child = tokio::process::Command::new("sleep")
            .arg("30")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn dummy sleep child");

        let pid = child.id().expect("child should have pid");
        let job = JobObject::new().expect("create job object");
        let _ = job.assign_pid(pid);
        {
            let _guard = RunningChild {
                instance_id: 1,
                child: PrimaryChild::Local(Box::new(child)),
                upstream_child: None,
                upstream_core: None,
                _job: job,
            };
            // Drop _guard immediately without calling stop()
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Verify process is no longer alive (best-effort OS check)
        #[cfg(target_os = "windows")]
        {
            let out = std::process::Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                .output();
            if let Ok(output) = out {
                let text = String::from_utf8_lossy(&output.stdout);
                assert!(
                    !text.contains(&pid.to_string()),
                    "child pid {pid} should have been terminated on RunningChild drop"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_collect_startup_exit_detail_drains_pipe_and_prioritizes_fatal() {
        use tokio::io::AsyncWriteExt;

        let test_root = std::env::temp_dir().join(format!(
            "novaproxy_test_startup_detail_{}",
            uuid::Uuid::new_v4()
        ));
        let mgr = CoreManager::new(test_root.join("cores"), test_root.join("work"));
        let since_seq = mgr.logs.latest_seq();

        let (mut writer, reader) = tokio::io::duplex(4096);
        let handle = mgr.spawn_pipe_log_reader(CoreType::SingBox, LogStream::Stderr, reader);
        writer
            .write_all(
                b"INFO starting core\n\
WARN something non-fatal\n\
FATAL[0000] start service:   reality verification\tfailed\n\
INFO trailing shutdown line\n",
            )
            .await
            .expect("write simulated stderr");
        writer.shutdown().await.expect("close writer");
        drop(writer);

        let detail = mgr
            .collect_startup_exit_detail(CoreType::SingBox, since_seq, vec![handle])
            .await
            .expect("should extract FATAL detail");
        assert_eq!(
            detail,
            "FATAL[0000] start service: reality verification failed"
        );
        let reason = format_startup_exit_reason(
            "Core sing-box exited prematurely during startup (exit code: Some(1))".to_string(),
            Some(detail),
        );
        assert!(reason.contains("reality verification failed"));

        // Verify safe truncation on long multi-byte Chinese text without panicking
        let long_cn = "致命错误".repeat(100);
        let truncated = normalize_and_truncate_detail(&long_cn).expect("truncated detail");
        assert!(truncated.ends_with("..."));
        assert_eq!(
            truncated.chars().count(),
            STARTUP_FAILURE_DETAIL_MAX_CHARS + 3
        );
        let _ = std::fs::remove_dir_all(&test_root);
    }

    #[tokio::test]
    async fn test_manager_rejects_allow_lan_without_credentials() {
        let test_root =
            std::env::temp_dir().join(format!("novaproxy_lan_auth_mgr_{}", uuid::Uuid::new_v4()));
        let mgr = CoreManager::new(test_root.join("cores"), test_root.join("work"));
        let settings = AppSettings {
            allow_lan: true,
            ..Default::default()
        };
        let err = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(17890),
                Some(true),
                Some(true),
                &[],
                &[],
                &settings,
                &DnsSettings::default(),
                &RoutingSettings::default(),
                None,
            )
            .expect_err("plan_start_request must reject allow_lan without creds");
        assert!(matches!(err, ManagerError::InvalidConfig(_)));

        let start_err = mgr
            .start(CoreStartRequest {
                core_type: Some(CoreType::SingBox),
                allow_lan: Some(true),
                ..Default::default()
            })
            .await
            .expect_err("start must reject allow_lan without creds");
        assert!(matches!(start_err, ManagerError::InvalidConfig(_)));
        assert!(matches!(
            mgr.status().lifecycle,
            CoreLifecycleState::Stopped
        ));

        let ok_settings = AppSettings {
            allow_lan: true,
            allow_lan_username: "lanuser".to_string(),
            allow_lan_password: "lanpassword".to_string(),
            ..Default::default()
        };
        let req = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(17890),
                Some(true),
                Some(true),
                &[],
                &[],
                &ok_settings,
                &DnsSettings::default(),
                &RoutingSettings::default(),
                None,
            )
            .expect("plan_start_request should succeed with valid LAN creds");
        assert_eq!(req.allow_lan, Some(true));
        assert_eq!(req.allow_lan_username.as_deref(), Some("lanuser"));
        assert_eq!(req.allow_lan_password.as_deref(), Some("lanpassword"));
        let _ = std::fs::remove_dir_all(&test_root);
    }

    #[test]
    fn test_android_root_disables_runtime_fake_ip() {
        let mut settings = AppSettings::default();
        assert!(!should_disable_fake_ip_for_android_root(&settings, true));

        settings.android_root_mode = true;
        settings.android_per_app_mode = crate::model::settings::AndroidProxyAppMode::All;
        assert!(should_disable_fake_ip_for_android_root(&settings, true));
        assert!(!should_disable_fake_ip_for_android_root(&settings, false));

        settings.android_per_app_mode = crate::model::settings::AndroidProxyAppMode::Only;
        assert!(should_disable_fake_ip_for_android_root(&settings, true));

        settings.android_per_app_mode = crate::model::settings::AndroidProxyAppMode::Bypass;
        assert!(should_disable_fake_ip_for_android_root(&settings, true));

        settings.android_root_mode = false;
        assert!(!should_disable_fake_ip_for_android_root(&settings, true));
    }
}
