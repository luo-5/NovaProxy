mod ring;
mod sanitize;
#[cfg(test)]
mod tests;
mod tracing_layer;
mod writer;

pub use ring::{LiveLogEmitter, LogRingBuffer};
pub use sanitize::{
    infer_log_level, is_sensitive_key_name, redact_json_value, sanitize_log_message,
};
pub use tracing_layer::NovaTracingLayer;
pub use writer::{compute_log_dir_bytes, list_log_files, read_log_file_tail, PersistentLogWriter};

use crate::model::{CoreType, LogLevel};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(test)]
use ts_rs::TS;

pub const DEFAULT_LOG_RING_CAPACITY: usize = 2000;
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

static VERBOSE_LOGGING: AtomicBool = AtomicBool::new(false);

pub fn set_verbose_logging(enabled: bool) {
    VERBOSE_LOGGING.store(enabled, Ordering::Relaxed);
}

pub fn is_verbose_logging() -> bool {
    VERBOSE_LOGGING.load(Ordering::Relaxed)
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
