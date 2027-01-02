use crate::model::{CoreType, LogLevel};
use chrono::Utc;
use parking_lot::RwLock;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    current_log_rate_limit_per_sec, infer_log_level, is_verbose_logging, sanitize_component,
    sanitize_record, CoreLogEntry, LogStream, PersistentLogWriter, DEFAULT_LOG_RING_CAPACITY,
    LOG_DEDUP_ALLOW_BURST, LOG_DEDUP_WINDOW,
};

pub type LiveLogEmitter = Arc<dyn Fn(&CoreLogEntry) + Send + Sync>;

struct LogThrottleState {
    last_core: Option<CoreType>,
    last_stream: Option<LogStream>,
    last_key: String,
    last_sample: String,
    repeat_count: u32,
    suppressed_count: u64,
    window_start: Instant,
    rate_window_start: Instant,
    rate_count: u32,
    rate_dropped: u64,
    last_health_hint: Option<Instant>,
}

impl Default for LogThrottleState {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            last_core: None,
            last_stream: None,
            last_key: String::new(),
            last_sample: String::new(),
            repeat_count: 0,
            suppressed_count: 0,
            window_start: now,
            rate_window_start: now,
            rate_count: 0,
            rate_dropped: 0,
            last_health_hint: None,
        }
    }
}

/// Normalizes a core output line for duplicate-storm folding by stripping leading timestamps
/// and numeric connection IDs (`[459636933 13ms]`, `+0800 2026-...`, `INFO[0001]`).
pub(super) fn normalize_dedup_key(msg: &str) -> String {
    let mut s = msg.trim();
    // Strip leading ISO/sing-box timestamp prefix like `+0800 2026-12-06 00:12:34 ` or `2026-12-06T... `
    if s.starts_with('+') || s.starts_with('-') {
        if let Some(after_tz) = s.find(' ') {
            let rest = s[after_tz + 1..].trim_start();
            if rest.len() >= 19
                && rest.is_char_boundary(19)
                && rest.as_bytes()[0..4].iter().all(u8::is_ascii_digit)
                && rest.as_bytes()[4] == b'-'
                && rest.as_bytes()[7] == b'-'
                && rest.as_bytes()[10] == b' '
                && rest.as_bytes()[13] == b':'
                && rest.as_bytes()[16] == b':'
            {
                if let Some(after_ts) = rest.get(19..) {
                    s = after_ts.trim_start();
                }
            }
        }
    } else if s.len() >= 19
        && s.as_bytes()[0..4].iter().all(u8::is_ascii_digit)
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && matches!(s.as_bytes()[10], b' ' | b'T')
    {
        if let Some(sp) = s.find(' ') {
            let tail = s[sp + 1..].trim_start();
            if tail.len() >= 8
                && tail.is_char_boundary(8)
                && tail.as_bytes()[0..2].iter().all(u8::is_ascii_digit)
                && tail.as_bytes()[2] == b':'
                && tail.as_bytes()[5] == b':'
            {
                if let Some(after_time) = tail.get(8..) {
                    s = after_time.trim_start();
                }
            } else {
                s = tail;
            }
        }
    }

    // Strip leading bracketed connection/sequence numbers like `[123456 12ms]`
    let mut out = String::with_capacity(s.len().min(200));
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '[' {
            let mut inner = String::new();
            let mut closed = false;
            while let Some(&nc) = chars.peek() {
                chars.next();
                if nc == ']' {
                    closed = true;
                    break;
                }
                inner.push(nc);
            }
            if closed
                && inner.chars().all(|ic| {
                    ic.is_ascii_digit()
                        || ic.is_whitespace()
                        || matches!(ic, 'm' | 's' | '.' | 'µ' | 'u' | 'n')
                })
            {
                out.push_str("[#]");
            } else {
                out.push('[');
                out.push_str(&inner);
                if closed {
                    out.push(']');
                }
            }
        } else {
            out.push(c);
        }
        if out.len() >= 200 {
            break;
        }
    }
    out
}

/// Filters out untagged benign stderr lines (which `infer_log_level` defaults to `Warn`)
/// so only genuine error/warning/connection-failure lines wake passive health checks.
fn is_health_warning_signal(level: LogLevel, message: &str) -> bool {
    if level == LogLevel::Error {
        return true;
    }
    if level != LogLevel::Warn {
        return false;
    }
    let lower = message.to_ascii_lowercase();
    [
        "fail",
        "error",
        "err",
        "timeout",
        "timed out",
        "refused",
        "reset",
        "eof",
        "unreachable",
        "closed",
        "dial",
        "handshake",
        "broken pipe",
        "no route",
        "warn",
        "wrn",
        "reject",
        "disconnect",
        "unable",
        "denied",
        "invalid",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

struct RingInner {
    capacity: usize,
    next_seq: u64,
    entries: VecDeque<CoreLogEntry>,
    file_writer: Option<PersistentLogWriter>,
    live_emitter: Option<LiveLogEmitter>,
    throttle: LogThrottleState,
}

/// Thread-safe bounded ring buffer for core & application logs with optional persistent rolling disk writer.
#[derive(Clone)]
pub struct LogRingBuffer {
    inner: Arc<RwLock<RingInner>>,
    updates: tokio::sync::watch::Sender<()>,
    core_warnings: tokio::sync::watch::Sender<()>,
}

impl Default for LogRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_LOG_RING_CAPACITY)
    }
}

impl LogRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            updates: tokio::sync::watch::channel(()).0,
            core_warnings: tokio::sync::watch::channel(()).0,
            inner: Arc::new(RwLock::new(RingInner {
                capacity: cap,
                next_seq: 1,
                entries: VecDeque::with_capacity(cap),
                file_writer: None,
                live_emitter: None,
                throttle: LogThrottleState::default(),
            })),
        }
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.updates.subscribe()
    }

    pub(crate) fn core_warnings(&self) -> tokio::sync::watch::Receiver<()> {
        self.core_warnings.subscribe()
    }

    pub fn attach_file_writer(&self, writer: PersistentLogWriter) {
        self.inner.write().file_writer = Some(writer);
    }

    pub fn flush_file_writer(&self) {
        let writer_opt = self.inner.read().file_writer.clone();
        if let Some(writer) = writer_opt {
            writer.flush();
        }
    }

    pub fn set_live_emitter(&self, emitter: LiveLogEmitter) {
        self.inner.write().live_emitter = Some(emitter);
    }

    pub fn latest_seq(&self) -> u64 {
        self.inner.read().next_seq.saturating_sub(1)
    }

    pub fn log_dir(&self) -> Option<PathBuf> {
        self.inner
            .read()
            .file_writer
            .as_ref()
            .map(|w| w.log_dir().to_path_buf())
    }

    pub fn push(
        &self,
        core: Option<CoreType>,
        stream: LogStream,
        message: impl Into<String>,
    ) -> CoreLogEntry {
        let msg = message.into();
        let level = infer_log_level(&msg, stream);
        self.push_with_level(core, stream, level, msg)
    }

    pub fn push_with_level(
        &self,
        core: Option<CoreType>,
        stream: LogStream,
        level: LogLevel,
        message: impl Into<String>,
    ) -> CoreLogEntry {
        self.push_detailed(core, stream, level, None, None, message)
    }

    pub fn push_detailed(
        &self,
        core: Option<CoreType>,
        stream: LogStream,
        level: LogLevel,
        source: Option<String>,
        duration_ms: Option<u64>,
        message: impl Into<String>,
    ) -> CoreLogEntry {
        let source = source.map(sanitize_component);
        let sanitized = sanitize_record(message.into());
        let now_ms = Utc::now().timestamp_millis();
        let is_core_stream = matches!(stream, LogStream::Stdout | LogStream::Stderr);

        let (to_dispatch, return_entry, writer_opt, emitter_opt) = {
            let mut guard = self.inner.write();
            let mut emitted: Vec<CoreLogEntry> = Vec::new();

            let push_one = |g: &mut RingInner,
                            c: Option<CoreType>,
                            st: LogStream,
                            lv: LogLevel,
                            src: Option<String>,
                            dur: Option<u64>,
                            msg: String|
             -> CoreLogEntry {
                let seq = g.next_seq;
                g.next_seq += 1;
                let e = CoreLogEntry {
                    seq,
                    timestamp: now_ms,
                    core: c,
                    stream: st,
                    level: lv,
                    source: src,
                    duration_ms: dur,
                    message: msg,
                };
                if g.entries.len() >= g.capacity {
                    g.entries.pop_front();
                }
                g.entries.push_back(e.clone());
                e
            };

            if is_core_stream {
                let now = Instant::now();
                // A diagnostic hint only. The health monitor still confirms with
                // its own probes. Exclude app logs, benign untagged stderr lines,
                // and coalesce warning bursts.
                if core.is_some()
                    && is_health_warning_signal(level, &sanitized)
                    && self.core_warnings.receiver_count() > 0
                    && guard
                        .throttle
                        .last_health_hint
                        .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(30))
                {
                    guard.throttle.last_health_hint = Some(now);
                    self.core_warnings.send_replace(());
                }
                // 1. Per-second core stream rate guard
                if now.duration_since(guard.throttle.rate_window_start) >= Duration::from_secs(1) {
                    let prev_dropped = guard.throttle.rate_dropped;
                    guard.throttle.rate_window_start = now;
                    guard.throttle.rate_count = 0;
                    guard.throttle.rate_dropped = 0;
                    if prev_dropped > 0 {
                        let summary = push_one(
                            &mut guard,
                            core,
                            LogStream::System,
                            LogLevel::Warn,
                            Some("monitor::logs".to_string()),
                            None,
                            format!(
                                "[rate-limited {prev_dropped} noisy core log lines in the last 1s]"
                            ),
                        );
                        emitted.push(summary);
                    }
                }

                // 2. Duplicate line folding within 2s window
                // Never collapse/deduplicate Error or Warn entries in verbose mode so distinct errors/stacks stay intact.
                let bypass_dedup =
                    is_verbose_logging() && matches!(level, LogLevel::Error | LogLevel::Warn);
                if bypass_dedup {
                    if guard.throttle.suppressed_count > 0 {
                        let count = guard.throttle.suppressed_count;
                        let sample = guard.throttle.last_sample.clone();
                        let prev_core = guard.throttle.last_core;
                        let summary = push_one(
                            &mut guard,
                            prev_core,
                            LogStream::System,
                            LogLevel::Warn,
                            Some("monitor::logs".to_string()),
                            None,
                            format!("[suppressed {count} duplicate log lines] {sample}"),
                        );
                        emitted.push(summary);
                        guard.throttle.suppressed_count = 0;
                    }
                    guard.throttle.last_stream = None;
                    guard.throttle.last_key.clear();
                    guard.throttle.repeat_count = 0;
                } else {
                    let key = normalize_dedup_key(&sanitized);
                    let same_as_last = guard.throttle.last_core == core
                        && guard.throttle.last_stream == Some(stream)
                        && guard.throttle.last_key == key
                        && now.duration_since(guard.throttle.window_start) < LOG_DEDUP_WINDOW;

                    if same_as_last {
                        guard.throttle.repeat_count = guard.throttle.repeat_count.saturating_add(1);
                        if guard.throttle.repeat_count > LOG_DEDUP_ALLOW_BURST {
                            guard.throttle.suppressed_count =
                                guard.throttle.suppressed_count.saturating_add(1);
                            let placeholder = CoreLogEntry {
                                seq: guard.next_seq.saturating_sub(1),
                                timestamp: now_ms,
                                core,
                                stream,
                                level,
                                source,
                                duration_ms,
                                message: sanitized,
                            };
                            let w = guard.file_writer.clone();
                            let em = guard.live_emitter.clone();
                            drop(guard);
                            if !emitted.is_empty() {
                                self.updates.send_replace(());
                            }
                            for e in &emitted {
                                if let Some(ref writer) = w {
                                    writer.write_entry(e);
                                }
                                if let Some(ref emitter) = em {
                                    emitter(e);
                                }
                            }
                            return placeholder;
                        }
                    } else {
                        if guard.throttle.suppressed_count > 0 {
                            let count = guard.throttle.suppressed_count;
                            let sample = guard.throttle.last_sample.clone();
                            let prev_core = guard.throttle.last_core;
                            let summary = push_one(
                                &mut guard,
                                prev_core,
                                LogStream::System,
                                LogLevel::Warn,
                                Some("monitor::logs".to_string()),
                                None,
                                format!("[suppressed {count} duplicate log lines] {sample}"),
                            );
                            emitted.push(summary);
                        }
                        guard.throttle.last_core = core;
                        guard.throttle.last_stream = Some(stream);
                        guard.throttle.last_key = key;
                        guard.throttle.last_sample = sanitized.chars().take(160).collect();
                        guard.throttle.repeat_count = 1;
                        guard.throttle.suppressed_count = 0;
                        guard.throttle.window_start = now;
                    }
                }

                guard.throttle.rate_count = guard.throttle.rate_count.saturating_add(1);
                if guard.throttle.rate_count > current_log_rate_limit_per_sec()
                    && !matches!(level, LogLevel::Error)
                {
                    guard.throttle.rate_dropped = guard.throttle.rate_dropped.saturating_add(1);
                    let placeholder = CoreLogEntry {
                        seq: guard.next_seq.saturating_sub(1),
                        timestamp: now_ms,
                        core,
                        stream,
                        level,
                        source,
                        duration_ms,
                        message: sanitized,
                    };
                    let w = guard.file_writer.clone();
                    let em = guard.live_emitter.clone();
                    drop(guard);
                    if !emitted.is_empty() {
                        self.updates.send_replace(());
                    }
                    for e in &emitted {
                        if let Some(ref writer) = w {
                            writer.write_entry(e);
                        }
                        if let Some(ref emitter) = em {
                            emitter(e);
                        }
                    }
                    return placeholder;
                }
            }

            let entry = push_one(
                &mut guard,
                core,
                stream,
                level,
                source,
                duration_ms,
                sanitized,
            );
            (
                emitted,
                entry,
                guard.file_writer.clone(),
                guard.live_emitter.clone(),
            )
        };

        self.updates.send_replace(());
        for entry in to_dispatch.iter().chain(std::iter::once(&return_entry)) {
            if let Some(ref writer) = writer_opt {
                writer.write_entry(entry);
            }
            if let Some(ref emitter) = emitter_opt {
                emitter(entry);
            }
        }
        return_entry
    }

    /// Retrieves log entries optionally filtered by `since_seq` (exclusive) and `limit`:
    /// - When `since_seq` is `None`: returns the most recent `limit` entries in ascending order (tail).
    /// - When `since_seq` is `Some(since)`: returns the earliest unread `limit` entries strictly after
    ///   `since` in ascending order so cursor-based incremental backfills never skip intermediate bursts.
    pub fn list(&self, since_seq: Option<u64>, limit: Option<usize>) -> Vec<CoreLogEntry> {
        let guard = self.inner.read();
        let max_len = limit.unwrap_or(usize::MAX);
        let start = match since_seq {
            Some(seq) => guard.entries.partition_point(|entry| entry.seq <= seq),
            None => guard.entries.len().saturating_sub(max_len),
        };
        guard
            .entries
            .iter()
            .skip(start)
            .take(max_len)
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        let mut guard = self.inner.write();
        guard.entries.clear();
        // Folded messages belong to the cleared history. Preserve health
        // cooldowns and the current rate budget, but forget pending summaries.
        let throttle = &mut guard.throttle;
        throttle.last_core = None;
        throttle.last_stream = None;
        throttle.last_key.clear();
        throttle.last_sample.clear();
        throttle.repeat_count = 0;
        throttle.suppressed_count = 0;
        throttle.rate_dropped = 0;
        drop(guard);
        self.updates.send_replace(());
    }

    pub fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().entries.is_empty()
    }
}
