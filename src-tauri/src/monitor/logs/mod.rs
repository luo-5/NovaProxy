mod ring;
mod sanitize;
pub mod terminal;
#[cfg(test)]
mod tests;
mod tracing_layer;
mod writer;

pub use ring::{LiveLogEmitter, LogRingBuffer};
pub use sanitize::{
    infer_log_level, is_sensitive_key_name, redact_json_value, redact_yaml_value,
    sanitize_config_text, sanitize_log_message,
};
pub use tracing_layer::NovaTracingLayer;
pub use writer::{compute_log_dir_bytes, list_log_files, read_log_file_tail, PersistentLogWriter};

use crate::model::{AppSettings, CoreType, LogLevel, RoutingMode};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(test)]
use ts_rs::TS;

pub const DEFAULT_LOG_RING_CAPACITY: usize = 2000;
pub(crate) const MAX_LOG_RECORD_BYTES: usize = 16 * 1024;
pub(crate) const OVERSIZED_LOG_RECORD: &str = "日志内容过长，已省略本条记录";

/// Apply the per-record budget to log and telemetry samples, not whole
/// configuration exports. Never expose the middle of a truncated credential.
pub(super) fn sanitize_record(input: String) -> String {
    if input.len() > MAX_LOG_RECORD_BYTES {
        return OVERSIZED_LOG_RECORD.into();
    }
    let text = sanitize::sanitize_owned(input);
    if text.len() > MAX_LOG_RECORD_BYTES {
        return OVERSIZED_LOG_RECORD.into();
    }
    text
}

pub(super) fn sanitize_component(input: String) -> String {
    let mut component = sanitize_record(input);
    component.retain(|c| !c.is_control());
    component
}
pub const NORMAL_MAX_LOG_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const VERBOSE_MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;
pub const NORMAL_MAX_ROTATED_ARCHIVES: usize = 4;
pub const VERBOSE_MAX_ROTATED_ARCHIVES: usize = 6;

pub(super) const LOG_WRITER_QUEUE_CAPACITY: usize = 4096;
pub(super) const LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(200);
pub(super) const LOG_ROTATION_RETRY_BACKOFF: Duration = Duration::from_secs(5);
pub(super) const LOG_DEDUP_WINDOW: Duration = Duration::from_secs(2);
pub(super) const LOG_DEDUP_ALLOW_BURST: u32 = 3;
pub(super) const LOG_RATE_LIMIT_PER_SEC: u32 = 250;
pub const VERBOSE_LOG_RATE_LIMIT_PER_SEC: u32 = 800;

static VERBOSE_LOGGING: AtomicBool = AtomicBool::new(false);
static LIVE_LOG_STREAM_ENABLED: AtomicBool = AtomicBool::new(false);

pub fn set_verbose_logging(enabled: bool) {
    VERBOSE_LOGGING.store(enabled, Ordering::Relaxed);
}

pub fn is_verbose_logging() -> bool {
    VERBOSE_LOGGING.load(Ordering::Relaxed)
}

pub fn set_live_log_stream_enabled(enabled: bool) {
    LIVE_LOG_STREAM_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn is_live_log_stream_enabled() -> bool {
    LIVE_LOG_STREAM_ENABLED.load(Ordering::Relaxed)
}

pub fn current_max_log_file_bytes() -> u64 {
    if is_verbose_logging() {
        VERBOSE_MAX_LOG_FILE_BYTES
    } else {
        NORMAL_MAX_LOG_FILE_BYTES
    }
}

pub fn current_max_rotated_archives() -> usize {
    if is_verbose_logging() {
        VERBOSE_MAX_ROTATED_ARCHIVES
    } else {
        NORMAL_MAX_ROTATED_ARCHIVES
    }
}

pub fn current_log_rate_limit_per_sec() -> u32 {
    if is_verbose_logging() {
        VERBOSE_LOG_RATE_LIMIT_PER_SEC
    } else {
        LOG_RATE_LIMIT_PER_SEC
    }
}

/// Formats a single-line sanitized diagnostic environment banner for verbose logging sessions.
pub fn format_verbose_env_banner(
    app_version: &str,
    settings: &AppSettings,
    active_core: Option<CoreType>,
    node_summary: Option<&str>,
) -> String {
    let ver = app_version.trim().trim_start_matches(['v', 'V']);
    let routing_mode = match settings.routing_mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    };
    let core_str = active_core
        .map(|c| c.as_str())
        .or_else(|| settings.preferred_core.as_ref().map(|c| c.as_str()))
        .unwrap_or("auto");
    let saved_level = settings.log_level.as_str();
    let effective_level = settings.effective_log_level().as_str();
    let rotation_quota = if settings.should_enable_verbose_logging() {
        "10 MiB x 6"
    } else {
        "4 MiB x 4"
    };
    let node_part = node_summary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" node={}", sanitize_log_message(s)))
        .unwrap_or_default();
    sanitize_log_message(&format!(
        "[verbose-diag] v{ver} os={}/{} core={core_str} mode={routing_mode} tun={} root={} sysproxy={} ipv6={} ports=mixed:{}/api:{} level={saved_level}/effective:{effective_level} rotation=\"{rotation_quota}\"{node_part}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        settings.tun_mode,
        settings.android_root_mode,
        settings.system_proxy,
        settings.ipv6,
        settings.mixed_port,
        settings.clash_api_port,
    ))
}

/// Origin stream of a log line
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "lowercase")]
pub enum LogStream {
    Stdout,
    Stderr,
    System,
    App,
    Frontend,
}

/// Structured log entry stored in the ring buffer, written to disk, and emitted over Tauri IPC
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreLogEntry {
    #[cfg_attr(test, ts(type = "number"))]
    pub seq: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub timestamp: i64,
    pub core: Option<CoreType>,
    pub stream: LogStream,
    pub level: LogLevel,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub duration_ms: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct LogFileInfo {
    pub name: String,
    #[cfg_attr(test, ts(type = "number"))]
    pub size_bytes: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub modified_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct DiagnosticBundleResult {
    pub path: String,
    pub filename: String,
    #[cfg_attr(test, ts(type = "number"))]
    pub size_bytes: u64,
}
