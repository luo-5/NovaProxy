//! Traffic, connection, latency, telemetry, and log monitoring
//! Implemented in Phases P1-P8+.

pub mod connections;
pub mod exit_check;
pub mod health;
pub mod latency;
pub mod logs;
pub mod telemetry;
pub mod traffic;
pub mod traffic_stats;

pub use connections::{
    close_clash_connection, fetch_clash_connections, try_fetch_clash_connections,
};
pub use exit_check::{
    check_node_exit_health_impl, ExitCheckCancelStore, ExitCheckCancelToken, NodeExitCheckReport,
    ServiceCheckStatus, ServiceReachabilityItem, ThroughputCheckResult,
};
pub use health::{FailoverEvent, HealthAlertEvent, HealthCheckResult, HealthError, HealthMonitor};
pub use latency::{
    tcp_ping, test_nodes_batch, test_nodes_batch_with_dns, test_single_node_latency,
    test_single_node_latency_with_context, test_single_node_latency_with_dns,
    test_single_node_latency_with_dns_and_mihomo_name, LatencyTestMode, DEFAULT_LATENCY_TEST_URL,
    DEFAULT_TCP_TIMEOUT_MS, DEFAULT_URL_TIMEOUT_MS,
};
pub use logs::{
    compute_log_dir_bytes, current_log_rate_limit_per_sec, current_max_log_file_bytes,
    current_max_rotated_archives, format_verbose_env_banner, is_live_log_stream_enabled,
    is_verbose_logging, list_log_files, read_log_file_tail, redact_json_value, redact_yaml_value,
    sanitize_config_text, sanitize_log_message, set_live_log_stream_enabled, set_verbose_logging,
    CoreLogEntry, DiagnosticBundleResult, LogFileInfo, LogRingBuffer, LogStream, NovaTracingLayer,
    PersistentLogWriter, DEFAULT_LOG_RING_CAPACITY, NORMAL_MAX_LOG_FILE_BYTES,
    NORMAL_MAX_ROTATED_ARCHIVES, VERBOSE_LOG_RATE_LIMIT_PER_SEC, VERBOSE_MAX_LOG_FILE_BYTES,
    VERBOSE_MAX_ROTATED_ARCHIVES,
};
pub use telemetry::{
    CoreStartSample, CrashSample, FrontendErrorSample, InsightSeverity, OptimizationInsight,
    ProtocolLatencyStats, TelemetrySummary, TelemetryTracker,
};
pub use traffic::{fetch_clash_traffic, TrafficSnapshot};
pub use traffic_stats::{ConnectionTrafficDeltaTracker, TrafficStatsRecorder};
