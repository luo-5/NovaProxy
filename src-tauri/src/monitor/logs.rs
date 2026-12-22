use crate::model::{CoreType, LogLevel};
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::field::{Field, Visit};
use tracing::Subscriber;
use tracing_subscriber::layer::{Context, Layer};
#[cfg(test)]
use ts_rs::TS;

pub const DEFAULT_LOG_RING_CAPACITY: usize = 2000;
pub const NORMAL_MAX_LOG_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const VERBOSE_MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;
pub const NORMAL_MAX_ROTATED_ARCHIVES: usize = 4;
pub const VERBOSE_MAX_ROTATED_ARCHIVES: usize = 6;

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

/// Substrings that must appear (ASCII case-insensitively) for any redaction pass to match.
/// When none are present, `sanitize_log_message` returns early without allocating dozens of
/// temporary lowercase copies per log line.
const SANITIZE_TRIGGER_TOKENS: &[&str] = &[
    "://",
    "password",
    "secret",
    "token",
    "psk",
    "private",
    "preshared",
    "pre_shared",
    "pre-shared",
    "passphrase",
    "auth",
    "obfs",
    "pbk=",
    "sid=",
    "short_id",
    "shortid",
    "short-id",
    "uuid",
    "salamander",
    "bearer ",
    "key",
    "\"id\":",
];

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let ndl = needle.as_bytes();
    if ndl.is_empty() {
        return true;
    }
    hay.len() >= ndl.len() && hay.windows(ndl.len()).any(|w| w.eq_ignore_ascii_case(ndl))
}

/// Redacts common credential patterns (passwords, bearer tokens, URI user:pass, PSKs,
/// private keys, JSON secrets, Mihomo YAML secrets) before storing or exporting logs
/// while preserving host/port/latency troubleshooting metadata.
pub fn sanitize_log_message(input: &str) -> String {
    if !SANITIZE_TRIGGER_TOKENS
        .iter()
        .any(|needle| contains_ascii_case_insensitive(input, needle))
    {
        return input.to_string();
    }

    // 1. Mask `scheme://credentials@host` userinfo payloads & opaque base64 proxy URIs (`vmess://`, `ssr://`)
    let mut masked = if input.contains("://") {
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(scheme_idx) = rest.find("://") {
            let prefix = &rest[..scheme_idx];
            let scheme_start = prefix
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                .map(|i| i + 1)
                .unwrap_or(0);
            let scheme = prefix[scheme_start..].to_ascii_lowercase();

            let split_at = scheme_idx + 3;
            out.push_str(&rest[..split_at]);
            rest = &rest[split_at..];

            let boundary = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']'))
                .unwrap_or(rest.len());
            let segment = &rest[..boundary];

            if matches!(scheme.as_str(), "vmess" | "ssr") && !segment.is_empty() {
                out.push_str("***REDACTED***");
                rest = &rest[boundary..];
                continue;
            }

            // Only inspect the authority portion before query/fragment (`?` or `#`)
            let authority_end = segment.find(['?', '#']).unwrap_or(segment.len());
            let authority = &segment[..authority_end];
            let allows_slash_in_userinfo =
                matches!(scheme.as_str(), "wireguard" | "wg" | "awg" | "masque");

            let at_opt = if allows_slash_in_userinfo {
                authority.rfind('@')
            } else {
                authority
                    .find('@')
                    .filter(|&idx| !authority[..idx].contains('/'))
            };

            if let Some(at_idx) = at_opt {
                if at_idx > 0 {
                    out.push_str("***");
                    out.push_str(&segment[at_idx..]);
                    rest = &rest[boundary..];
                    continue;
                }
            }
            out.push_str(segment);
            rest = &rest[boundary..];
        }
        out.push_str(rest);
        out
    } else {
        input.to_string()
    };

    // 2. Mask query secret key-value fields case-insensitively with word-boundary guards
    if masked.contains('=') {
        for key in [
            "password=",
            "secret=",
            "token=",
            "psk=",
            "private_key=",
            "preshared_key=",
            "pre_shared_key=",
            "clash_api_secret=",
            "auth_key=",
            "auth_str=",
            "auth=",
            "obfs-password=",
            "obfs_password=",
            "pbk=",
            "sid=",
            "short_id=",
            "shortid=",
            "private_key_passphrase=",
            "salamander=",
            "uuid=",
        ] {
            masked = mask_query_key(&masked, key);
        }
    }

    // 3. Mask JSON secret key-value fields (sing-box, Xray, app configs) with proper escape handling
    if masked.contains('"') && masked.contains(':') {
        for json_key in [
            "\"password\":",
            "\"uuid\":",
            "\"psk\":",
            "\"private_key\":",
            "\"preshared_key\":",
            "\"pre_shared_key\":",
            "\"clash_api_secret\":",
            "\"secret\":",
            "\"auth_key\":",
            "\"auth_str\":",
            "\"private_key_passphrase\":",
            "\"short_id\":",
            "\"secretkey\":",
            "\"presharedkey\":",
            "\"shortid\":",
            "\"auth\":",
            "\"obfs_password\":",
            "\"salamander\":",
        ] {
            masked = mask_json_key(&masked, json_key, false);
        }
        // Xray uses `"id"` for VLESS/VMess user UUIDs/credentials; redact non-numeric credential-like values
        masked = mask_json_key(&masked, "\"id\":", true);
    }

    // 4. Mask Mihomo / YAML credential lines (`password:`, `private-key:`, `uuid:`, `secret:`, etc.)
    if masked.contains(':') {
        masked = mask_yaml_keys(&masked);
    }

    // 5. Mask all occurrences of `Bearer <token>` case-insensitively
    masked = mask_bearer_tokens(&masked);

    masked
}

fn mask_query_key(text: &str, needle: &str) -> String {
    if !contains_ascii_case_insensitive(text, needle) {
        return text.to_string();
    }
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(needle) {
        let key_start = cursor + rel;
        let boundary_ok = key_start == 0
            || !(bytes[key_start - 1].is_ascii_alphanumeric() || bytes[key_start - 1] == b'_');
        let val_start = key_start + needle.len();
        if !boundary_ok {
            result.push_str(&text[cursor..val_start]);
            cursor = val_start;
            continue;
        }
        result.push_str(&text[cursor..val_start]);
        let val_tail = &text[val_start..];
        let val_end = val_tail
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | '#' | '"' | '\'' | ')' | ']'))
            .unwrap_or(val_tail.len());
        if val_end > 0 {
            result.push_str("***");
        }
        cursor = val_start + val_end;
    }
    result.push_str(&text[cursor..]);
    result
}

fn find_unescaped_json_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
            }
            b'"' => return Some(i),
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn mask_json_key(text: &str, needle: &str, only_credential_like: bool) -> String {
    if !contains_ascii_case_insensitive(text, needle) {
        return text.to_string();
    }
    let lower = text.to_ascii_lowercase();
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(needle) {
        let key_start = cursor + rel;
        let after_colon = key_start + needle.len();
        let tail = &text[after_colon..];
        let ws_len = tail.len() - tail.trim_start().len();
        let quote_idx = after_colon + ws_len;
        result.push_str(&text[cursor..quote_idx]);
        if text[quote_idx..].starts_with('"') {
            if let Some(close_rel) = find_unescaped_json_quote(&text[quote_idx + 1..]) {
                let raw_val = &text[quote_idx + 1..quote_idx + 1 + close_rel];
                let should_redact = if only_credential_like {
                    raw_val.len() >= 8 && !raw_val.chars().all(|c| c.is_ascii_digit())
                } else {
                    !raw_val.is_empty()
                };
                if should_redact {
                    result.push_str("\"***REDACTED***\"");
                } else {
                    result.push_str(&text[quote_idx..quote_idx + 1 + close_rel + 1]);
                }
                cursor = quote_idx + 1 + close_rel + 1;
                continue;
            }
        }
        cursor = quote_idx;
    }
    result.push_str(&text[cursor..]);
    result
}

fn is_sensitive_yaml_key(key: &str) -> bool {
    matches!(
        key,
        "password"
            | "uuid"
            | "private-key"
            | "private_key"
            | "preshared-key"
            | "pre-shared-key"
            | "preshared_key"
            | "pre_shared_key"
            | "secret"
            | "obfs-password"
            | "obfs_password"
            | "psk"
            | "key"
            | "auth-str"
            | "auth_str"
            | "auth-key"
            | "auth_key"
            | "short-id"
            | "short_id"
            | "passphrase"
            | "private-key-passphrase"
            | "private_key_passphrase"
            | "token"
            | "auth"
            | "salamander"
    )
}

fn mask_yaml_keys(text: &str) -> String {
    if !text.contains(':') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        let (line, ending) = if let Some(stripped) = chunk.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = chunk.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (chunk, "")
        };

        let trimmed_start = line.trim_start();
        // Skip JSON lines / quoted keys already handled by mask_json_key
        if trimmed_start.starts_with('"')
            || trimmed_start.starts_with('{')
            || trimmed_start.starts_with('#')
        {
            out.push_str(chunk);
            continue;
        }

        let leading_len = line.len() - trimmed_start.len();
        let after_list_prefix = trimmed_start.strip_prefix("- ").unwrap_or(trimmed_start);
        let prefix_len = leading_len + (trimmed_start.len() - after_list_prefix.len());

        if let Some(colon_rel) = after_list_prefix.find(':') {
            let raw_key = &after_list_prefix[..colon_rel];
            let norm_key = raw_key
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_ascii_lowercase();
            let after_colon = &after_list_prefix[colon_rel + 1..];
            // Ensure YAML mapping syntax (`key: value` or `key:` with space/tab/end, not `scheme://`)
            let is_mapping_colon = after_colon.is_empty()
                || after_colon.starts_with(' ')
                || after_colon.starts_with('\t');
            if is_mapping_colon && is_sensitive_yaml_key(&norm_key) {
                let val_trimmed = after_colon.trim();
                let is_empty_or_container = val_trimmed.is_empty()
                    || val_trimmed.starts_with('{')
                    || val_trimmed.starts_with('[')
                    || val_trimmed.starts_with('|')
                    || val_trimmed.starts_with('>')
                    || matches!(
                        val_trimmed,
                        "null" | "~" | "\"\"" | "''" | "\"***REDACTED***\"" | "***REDACTED***"
                    );
                if !is_empty_or_container {
                    out.push_str(&line[..prefix_len + colon_rel + 1]);
                    out.push_str(" \"***REDACTED***\"");
                    out.push_str(ending);
                    continue;
                }
            }
        }

        out.push_str(chunk);
    }
    out
}

fn mask_bearer_tokens(text: &str) -> String {
    if !contains_ascii_case_insensitive(text, "bearer ") {
        return text.to_string();
    }
    let lower = text.to_ascii_lowercase();
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("bearer ") {
        let idx = cursor + rel;
        let token_start = idx + "bearer ".len();
        result.push_str(&text[cursor..token_start]);
        let tail = &text[token_start..];
        let token_end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ')'))
            .unwrap_or(tail.len());
        if token_end > 0 {
            result.push_str("***REDACTED***");
        }
        cursor = token_start + token_end;
    }
    result.push_str(&text[cursor..]);
    result
}

fn contains_word_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let tlen = token.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(token) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_ok = idx + tlen == bytes.len() || !bytes[idx + tlen].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + tlen;
    }
    false
}

/// Infers log level from a raw core output line (sing-box, mihomo, Xray)
pub fn infer_log_level(line: &str, stream: LogStream) -> LogLevel {
    let upper = line.to_ascii_uppercase();
    // Match explicit structured level tags first so body text (e.g., DNS `NOERROR` or
    // debug messages mentioning "error") does not override the core's true log level.
    if upper.contains("FATAL")
        || upper.contains("PANIC")
        || upper.contains("LEVEL=ERROR")
        || upper.contains("[ERROR]")
        || upper.contains(" ERROR ")
        || upper.contains(" ERR ")
    {
        LogLevel::Error
    } else if upper.contains("LEVEL=WARNING")
        || upper.contains("LEVEL=WARN")
        || upper.contains("[WARNING]")
        || upper.contains("[WARN]")
        || upper.contains(" WARN ")
        || upper.contains(" WRN ")
        || upper.starts_with("WARN")
    {
        LogLevel::Warn
    } else if upper.contains("LEVEL=DEBUG")
        || upper.contains("[DEBUG]")
        || upper.contains(" DEBUG ")
        || upper.contains(" DBG ")
        || upper.starts_with("DEBUG")
    {
        LogLevel::Debug
    } else if upper.contains("LEVEL=TRACE")
        || upper.contains("[TRACE]")
        || upper.contains(" TRACE ")
        || upper.starts_with("TRACE")
    {
        LogLevel::Trace
    } else if upper.contains("LEVEL=INFO")
        || upper.contains("[INFO]")
        || upper.contains(" INFO ")
        || upper.contains(" INF ")
        || upper.starts_with("INFO")
    {
        LogLevel::Info
    } else if contains_word_token(&upper, "ERROR") {
        LogLevel::Error
    } else if contains_word_token(&upper, "WARN") || contains_word_token(&upper, "WARNING") {
        LogLevel::Warn
    } else if contains_word_token(&upper, "DEBUG") {
        LogLevel::Debug
    } else if contains_word_token(&upper, "TRACE") {
        LogLevel::Trace
    } else if contains_word_token(&upper, "INFO") {
        LogLevel::Info
    } else {
        match stream {
            LogStream::Stderr => LogLevel::Warn,
            LogStream::Stdout | LogStream::System | LogStream::App | LogStream::Frontend => {
                LogLevel::Info
            }
        }
    }
}

const LOG_WRITER_QUEUE_CAPACITY: usize = 4096;
const LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(200);
const LOG_ROTATION_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const LOG_DEDUP_WINDOW: Duration = Duration::from_secs(2);
const LOG_DEDUP_ALLOW_BURST: u32 = 3;
const LOG_RATE_LIMIT_PER_SEC: u32 = 250;

enum LogWriterCommand {
    Entry(CoreLogEntry),
    Flush(SyncSender<()>),
}

struct FileSinkState {
    log_dir: PathBuf,
    text_writer: Option<BufWriter<File>>,
    text_bytes: u64,
    text_rot_backoff_until: Option<Instant>,
    json_writer: Option<BufWriter<File>>,
    json_bytes: u64,
    json_rot_backoff_until: Option<Instant>,
    dirty: bool,
    pending_since_flush: usize,
    last_flush: Instant,
}

impl FileSinkState {
    fn open(dir: PathBuf) -> std::io::Result<Self> {
        fs::create_dir_all(&dir)?;

        let text_path = dir.join("novaproxy.log");
        let text_bytes = fs::metadata(&text_path).map(|m| m.len()).unwrap_or(0);
        let text_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&text_path)?;

        let json_path = dir.join("events.jsonl");
        let json_bytes = fs::metadata(&json_path).map(|m| m.len()).unwrap_or(0);
        let json_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&json_path)?;

        Ok(Self {
            log_dir: dir,
            text_writer: Some(BufWriter::with_capacity(32 * 1024, text_file)),
            text_bytes,
            text_rot_backoff_until: None,
            json_writer: Some(BufWriter::with_capacity(32 * 1024, json_file)),
            json_bytes,
            json_rot_backoff_until: None,
            dirty: false,
            pending_since_flush: 0,
            last_flush: Instant::now(),
        })
    }

    fn flush_now(&mut self) {
        if !self.dirty {
            return;
        }
        if let Some(ref mut w) = self.text_writer {
            let _ = w.flush();
        }
        if let Some(ref mut w) = self.json_writer {
            let _ = w.flush();
        }
        self.dirty = false;
        self.pending_since_flush = 0;
        self.last_flush = Instant::now();
    }

    fn try_rotate_or_truncate(
        dir: &Path,
        stem: &str,
        ext: &str,
        writer_slot: &mut Option<BufWriter<File>>,
        bytes_slot: &mut u64,
        backoff_slot: &mut Option<Instant>,
    ) {
        let now = Instant::now();
        if let Some(until) = *backoff_slot {
            if now < until {
                return;
            }
        }
        if let Some(ref mut w) = writer_slot {
            let _ = w.flush();
        }
        *writer_slot = None;

        let active_path = dir.join(format!("{stem}.{ext}"));
        if rotate_log_archive(dir, stem, ext) {
            if let Ok(f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&active_path)
            {
                *writer_slot = Some(BufWriter::with_capacity(32 * 1024, f));
                *bytes_slot = fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
                *backoff_slot = None;
                return;
            }
        }

        // Fallback when Windows holds a reader handle preventing rename: truncate in-place
        if let Ok(f) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&active_path)
        {
            *writer_slot = Some(BufWriter::with_capacity(32 * 1024, f));
            *bytes_slot = 0;
            *backoff_slot = None;
            return;
        }

        // Neither rename nor truncate succeeded; preserve actual byte size and back off
        if let Ok(f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active_path)
        {
            *writer_slot = Some(BufWriter::with_capacity(32 * 1024, f));
        }
        *bytes_slot = fs::metadata(&active_path)
            .map(|m| m.len())
            .unwrap_or(*bytes_slot);
        *backoff_slot = Some(now + LOG_ROTATION_RETRY_BACKOFF);
    }

    fn write_entry(&mut self, entry: &CoreLogEntry) {
        let max_file_bytes = current_max_log_file_bytes();
        if self.text_bytes >= max_file_bytes {
            Self::try_rotate_or_truncate(
                &self.log_dir,
                "novaproxy",
                "log",
                &mut self.text_writer,
                &mut self.text_bytes,
                &mut self.text_rot_backoff_until,
            );
        }

        if self.json_bytes >= max_file_bytes {
            Self::try_rotate_or_truncate(
                &self.log_dir,
                "events",
                "jsonl",
                &mut self.json_writer,
                &mut self.json_bytes,
                &mut self.json_rot_backoff_until,
            );
        }

        let ts_str = DateTime::<Utc>::from_timestamp_millis(entry.timestamp)
            .map(|dt| dt.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
            .unwrap_or_else(|| entry.timestamp.to_string());
        let src_tag = entry
            .source
            .as_deref()
            .or_else(|| entry.core.as_ref().map(|c| c.as_str()))
            .unwrap_or("system");
        let dur_suffix = entry
            .duration_ms
            .map(|d| format!(" ({d}ms)"))
            .unwrap_or_default();
        let level_label = format!("{:?}", entry.level).to_ascii_uppercase();
        let line = format!(
            "{ts_str} [{level_label:<5}] [{src_tag}]{dur_suffix} {}\n",
            entry.message
        );

        // Guard against unbounded file growth when rotation is temporarily blocked by a locked handle
        let text_blocked = self.text_bytes >= max_file_bytes.saturating_mul(2)
            && !matches!(entry.level, LogLevel::Error);
        if !text_blocked {
            if let Some(ref mut w) = self.text_writer {
                if w.write_all(line.as_bytes()).is_ok() {
                    self.text_bytes = self.text_bytes.saturating_add(line.len() as u64);
                    self.dirty = true;
                }
            }
        }

        let json_blocked = self.json_bytes >= max_file_bytes.saturating_mul(2)
            && !matches!(entry.level, LogLevel::Error);
        if !json_blocked {
            if let Ok(json_line) = serde_json::to_string(entry) {
                let bytes = format!("{json_line}\n");
                if let Some(ref mut w) = self.json_writer {
                    if w.write_all(bytes.as_bytes()).is_ok() {
                        self.json_bytes = self.json_bytes.saturating_add(bytes.len() as u64);
                        self.dirty = true;
                    }
                }
            }
        }

        self.pending_since_flush += 1;
        if self.pending_since_flush >= 64
            || matches!(entry.level, LogLevel::Error)
            || self.last_flush.elapsed() >= LOG_FLUSH_INTERVAL
        {
            self.flush_now();
        }
    }
}

/// Asynchronous batched size-rotating dual log writer (`novaproxy.log` + `events.jsonl`)
#[derive(Clone)]
pub struct PersistentLogWriter {
    log_dir: PathBuf,
    tx: SyncSender<LogWriterCommand>,
    dropped: Arc<AtomicU64>,
}

impl PersistentLogWriter {
    pub fn open(log_dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = log_dir.into();
        let mut sink = FileSinkState::open(dir.clone())?;
        let (tx, rx) = mpsc::sync_channel::<LogWriterCommand>(LOG_WRITER_QUEUE_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_bg = dropped.clone();

        std::thread::Builder::new()
            .name("novaproxy-log-writer".to_string())
            .spawn(move || loop {
                match rx.recv_timeout(LOG_FLUSH_INTERVAL) {
                    Ok(cmd) => {
                        let mut handle_cmd = |c: LogWriterCommand| match c {
                            LogWriterCommand::Entry(entry) => {
                                let dropped_now = dropped_bg.swap(0, Ordering::Relaxed);
                                if dropped_now > 0 {
                                    sink.write_entry(&CoreLogEntry {
                                        seq: entry.seq,
                                        timestamp: entry.timestamp,
                                        core: None,
                                        stream: LogStream::System,
                                        level: LogLevel::Warn,
                                        source: Some("monitor::logs".to_string()),
                                        duration_ms: None,
                                        message: format!(
                                            "[log writer] dropped {dropped_now} queued log lines under burst load"
                                        ),
                                    });
                                }
                                sink.write_entry(&entry);
                            }
                            LogWriterCommand::Flush(ack) => {
                                sink.flush_now();
                                let _ = ack.try_send(());
                            }
                        };
                        handle_cmd(cmd);

                        // Drain queued batch without blocking
                        for _ in 0..128 {
                            match rx.try_recv() {
                                Ok(next_cmd) => handle_cmd(next_cmd),
                                Err(_) => break,
                            }
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        sink.flush_now();
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        sink.flush_now();
                        break;
                    }
                }
            })?;

        Ok(Self {
            log_dir: dir,
            tx,
            dropped,
        })
    }

    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }

    pub fn write_entry(&self, entry: &CoreLogEntry) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(LogWriterCommand::Entry(entry.clone()))
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(LogWriterCommand::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

fn rotate_log_archive(dir: &Path, stem: &str, ext: &str) -> bool {
    let active = dir.join(format!("{stem}.{ext}"));
    let max_archives = current_max_rotated_archives();
    for idx in (1..=max_archives).rev() {
        let src = if idx == 1 {
            active.clone()
        } else {
            dir.join(format!("{stem}.{}.{ext}", idx - 1))
        };
        let dst = dir.join(format!("{stem}.{idx}.{ext}"));
        if src.exists() {
            if dst.exists() {
                let _ = fs::remove_file(&dst);
            }
            if fs::rename(&src, &dst).is_err() && idx == 1 {
                return false;
            }
        }
    }
    !active.exists()
}

pub fn compute_log_dir_bytes(log_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(log_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

pub fn list_log_files(log_dir: &Path) -> Vec<LogFileInfo> {
    let Ok(entries) = fs::read_dir(log_dir) else {
        return Vec::new();
    };
    let mut files: Vec<LogFileInfo> = entries
        .flatten()
        .filter_map(|entry| {
            let meta = entry.metadata().ok()?;
            if !meta.is_file() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let modified_at = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            Some(LogFileInfo {
                name,
                size_bytes: meta.len(),
                modified_at,
            })
        })
        .collect();
    files.sort_by(|a, b| b.modified_at.cmp(&a.modified_at).then(a.name.cmp(&b.name)));
    files
}

pub fn read_log_file_tail(
    log_dir: &Path,
    file_name: &str,
    tail_lines: usize,
) -> Result<String, String> {
    use std::io::{Read, Seek, SeekFrom};

    let safe_name = Path::new(file_name)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Invalid log file name".to_string())?;
    let target = log_dir.join(safe_name);
    if !target.exists() {
        return Err(format!("Log file not found: {safe_name}"));
    }
    let max_lines = tail_lines.clamp(1, 2000);
    // NP-P2-02: Backward chunked tail read (64 KiB chunks, capped at 4 MiB) to avoid loading huge log files into RAM.
    let mut file = fs::File::open(&target).map_err(|e| e.to_string())?;
    let file_len = file.metadata().map_err(|e| e.to_string())?.len();
    if file_len == 0 {
        return Ok(String::new());
    }
    const CHUNK_SIZE: u64 = 64 * 1024;
    const MAX_TAIL_BYTES: usize = 4 * 1024 * 1024;
    let mut pos = file_len;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut newline_count: usize = 0;

    while pos > 0 && newline_count <= max_lines && total_bytes < MAX_TAIL_BYTES {
        let to_read = pos.min(CHUNK_SIZE) as usize;
        pos -= to_read as u64;
        file.seek(SeekFrom::Start(pos)).map_err(|e| e.to_string())?;
        let mut chunk = vec![0u8; to_read];
        file.read_exact(&mut chunk).map_err(|e| e.to_string())?;
        newline_count += chunk.iter().filter(|&&b| b == b'\n').count();
        total_bytes += chunk.len();
        chunks.push(chunk);
    }

    let mut collected = Vec::with_capacity(total_bytes);
    for chunk in chunks.into_iter().rev() {
        collected.extend_from_slice(&chunk);
    }

    let content = String::from_utf8_lossy(&collected);
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    Ok(sanitize_log_message(&lines[start..].join("\n")))
}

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
        }
    }
}

/// Normalizes a core output line for duplicate-storm folding by stripping leading timestamps
/// and numeric connection IDs (`[459636933 13ms]`, `+0800 2026-...`, `INFO[0001]`).
fn normalize_dedup_key(msg: &str) -> String {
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
        let sanitized = sanitize_log_message(&message.into());
        let now_ms = Utc::now().timestamp_millis();
        let is_core_stream = matches!(stream, LogStream::Stdout | LogStream::Stderr);

        let (to_dispatch, return_entry, writer_opt, emitter_opt) = {
            let mut guard = self.inner.write();
            let mut emitted: Vec<CoreLogEntry> = Vec::with_capacity(3);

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

                guard.throttle.rate_count = guard.throttle.rate_count.saturating_add(1);
                if guard.throttle.rate_count > LOG_RATE_LIMIT_PER_SEC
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
            emitted.push(entry.clone());
            (
                emitted,
                entry,
                guard.file_writer.clone(),
                guard.live_emitter.clone(),
            )
        };

        for entry in &to_dispatch {
            if let Some(ref writer) = writer_opt {
                writer.write_entry(entry);
            }
            if let Some(ref emitter) = emitter_opt {
                emitter(entry);
            }
        }
        return_entry
    }

    /// Retrieves log entries optionally filtered by `since_seq` (exclusive) and `limit` (most recent N)
    pub fn list(&self, since_seq: Option<u64>, limit: Option<usize>) -> Vec<CoreLogEntry> {
        let guard = self.inner.read();
        let matches = |e: &&CoreLogEntry| since_seq.map(|s| e.seq > s).unwrap_or(true);
        match limit {
            Some(max_len) => {
                let mut out: Vec<CoreLogEntry> = guard
                    .entries
                    .iter()
                    .rev()
                    .filter(matches)
                    .take(max_len)
                    .cloned()
                    .collect();
                out.reverse();
                out
            }
            None => guard
                .entries
                .iter()
                .filter(|e| since_seq.map(|s| e.seq > s).unwrap_or(true))
                .cloned()
                .collect(),
        }
    }

    pub fn clear(&self) {
        let mut guard = self.inner.write();
        guard.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().entries.is_empty()
    }
}

/// Captures Rust `tracing` events from NovaProxy subsystems into `LogRingBuffer` + persistent rolling disk logs.
pub struct NovaTracingLayer {
    ring: LogRingBuffer,
}

impl NovaTracingLayer {
    pub fn new(ring: LogRingBuffer) -> Self {
        Self { ring }
    }
}

#[derive(Default)]
struct TracingFieldVisitor {
    message: Option<String>,
    duration_ms: Option<u64>,
    extra: Vec<String>,
}

impl Visit for TracingFieldVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "duration_ms" {
            self.duration_ms = Some(value);
        } else {
            self.extra.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == "duration_ms" && value >= 0 {
            self.duration_ms = Some(value as u64);
        } else {
            self.extra.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.extra.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{:?}", value));
        } else {
            self.extra.push(format!("{}={:?}", field.name(), value));
        }
    }
}

impl<S: Subscriber> Layer<S> for NovaTracingLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let target = meta.target();
        let is_ours = target.starts_with("novaproxy");
        let level = match *meta.level() {
            tracing::Level::ERROR => LogLevel::Error,
            tracing::Level::WARN => LogLevel::Warn,
            tracing::Level::INFO => LogLevel::Info,
            tracing::Level::DEBUG => LogLevel::Debug,
            tracing::Level::TRACE => LogLevel::Trace,
        };

        let verbose = is_verbose_logging();
        if !verbose {
            // In normal mode keep noisy third-party crate logs and our own debug/trace diagnostics out of disk logs
            if (!is_ours && matches!(level, LogLevel::Info | LogLevel::Debug | LogLevel::Trace))
                || (is_ours && matches!(level, LogLevel::Debug | LogLevel::Trace))
            {
                return;
            }
        } else if !is_ours && !matches!(level, LogLevel::Warn | LogLevel::Error) {
            return;
        }

        let mut visitor = TracingFieldVisitor::default();
        event.record(&mut visitor);

        let short_source = target
            .strip_prefix("novaproxy_lib::")
            .or_else(|| target.strip_prefix("novaproxy::"))
            .unwrap_or(target)
            .to_string();

        let mut body = match (visitor.message, visitor.extra.is_empty()) {
            (Some(msg), true) => msg,
            (Some(msg), false) => format!("{msg} | {}", visitor.extra.join(", ")),
            (None, false) => visitor.extra.join(", "),
            (None, true) => meta.name().to_string(),
        };
        if verbose && is_ours {
            if let Some(file) = meta.file() {
                if let Some(line) = meta.line() {
                    body.push_str(&format!(" @{file}:{line}"));
                } else {
                    body.push_str(&format!(" @{file}"));
                }
            }
        }

        self.ring.push_detailed(
            None,
            LogStream::App,
            level,
            Some(short_source),
            visitor.duration_ms,
            body,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ring_buffer_capacity_and_filtering() {
        let buf = LogRingBuffer::new(16);
        for i in 1..=25 {
            buf.push(
                Some(CoreType::SingBox),
                LogStream::Stdout,
                format!("INFO[000{}] line {}", i, i),
            );
        }

        assert_eq!(buf.len(), 16);
        let all = buf.list(None, None);
        assert_eq!(all.first().unwrap().seq, 10);
        assert_eq!(all.last().unwrap().seq, 25);

        let since_20 = buf.list(Some(20), None);
        assert_eq!(since_20.len(), 5);
        assert_eq!(since_20[0].seq, 21);

        let last_3 = buf.list(None, Some(3));
        assert_eq!(last_3.len(), 3);
        assert_eq!(last_3[0].seq, 23);
    }

    #[test]
    fn test_log_level_inference() {
        assert_eq!(
            infer_log_level("FATAL[0000] decode config failed", LogStream::Stderr),
            LogLevel::Error
        );
        assert_eq!(
            infer_log_level("WARN[0001] deprecated option", LogStream::Stdout),
            LogLevel::Warn
        );
        assert_eq!(
            infer_log_level("INFO[0000] sing-box started", LogStream::Stdout),
            LogLevel::Info
        );
        assert_eq!(
            infer_log_level(
                "time=\"2026-11-07\" level=debug msg=\"dns\"",
                LogStream::Stdout
            ),
            LogLevel::Debug
        );
        assert_eq!(
            infer_log_level(
                "+0800 2026-11-28 19:19:46 DEBUG [459636933 13ms] dns: exchanged example.com NOERROR 600",
                LogStream::Stdout
            ),
            LogLevel::Debug
        );
    }

    #[test]
    fn test_sanitize_log_message_redacts_secrets() {
        let raw = "Connecting vless://11111111-2222-3333-4444-555555555555@vpn.example.invalid:443?password=mySecretPw&token=abc123 Authorization: Bearer super_secret_token {\"uuid\":\"secret-uuid\"}";
        let clean = sanitize_log_message(raw);
        assert!(!clean.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!clean.contains("mySecretPw"));
        assert!(!clean.contains("abc123"));
        assert!(!clean.contains("super_secret_token"));
        assert!(!clean.contains("secret-uuid"));
        assert!(clean.contains("vpn.example.invalid:443"));
        let cdn_url =
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/cn.srs";
        assert_eq!(sanitize_log_message(cdn_url), cdn_url);
    }

    #[test]
    fn test_persistent_log_writer_and_tail_read() {
        let dir = std::env::temp_dir().join("novaproxy_test_persistent_logs");
        let _ = fs::remove_dir_all(&dir);
        let writer = PersistentLogWriter::open(&dir).expect("open log writer");

        let ring = LogRingBuffer::new(32);
        ring.attach_file_writer(writer);
        ring.push_detailed(
            Some(CoreType::SingBox),
            LogStream::System,
            LogLevel::Info,
            Some("core::manager".to_string()),
            Some(142),
            "Started proxy with password=secret_pw",
        );
        ring.flush_file_writer();

        let files = list_log_files(&dir);
        assert!(files.iter().any(|f| f.name == "novaproxy.log"));
        assert!(files.iter().any(|f| f.name == "events.jsonl"));

        let tail = read_log_file_tail(&dir, "novaproxy.log", 10).expect("read log tail");
        assert!(tail.contains("[core::manager] (142ms)"));
        assert!(!tail.contains("secret_pw"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sanitize_all_cores_credentials_and_yaml() {
        let singbox = r#"{"pre_shared_key":"wg-psk-123","auth_key":"tuic-auth","auth_str":"hy1-auth","private_key_passphrase":"ssh\"pass","short_id":"a1b2c3d4"}"#;
        let clean_sb = sanitize_log_message(singbox);
        assert!(!clean_sb.contains("wg-psk-123"));
        assert!(!clean_sb.contains("tuic-auth"));
        assert!(!clean_sb.contains("hy1-auth"));
        assert!(!clean_sb.contains("ssh\\\"pass"));
        assert!(!clean_sb.contains("a1b2c3d4"));

        let xray = r#"{"secretKey":"xray-sec","preSharedKey":"xray-psk","id":"11111111-2222-3333-4444-555555555555","auth":"xray-auth","shortId":"deadbeef"}"#;
        let clean_xr = sanitize_log_message(xray);
        assert!(!clean_xr.contains("xray-sec"));
        assert!(!clean_xr.contains("xray-psk"));
        assert!(!clean_xr.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!clean_xr.contains("xray-auth"));
        assert!(!clean_xr.contains("deadbeef"));

        let mihomo_yaml = "secret: api-secret-99\nproxies:\n  - name: WG\n    private-key: abc/def+123=\n    preshared-key: psk999\n    password: mihomo_pw\n    uuid: 99999999-aaaa-bbbb-cccc-dddddddddddd\n    obfs-password: obfs_pw\n";
        let clean_yaml = sanitize_log_message(mihomo_yaml);
        assert!(!clean_yaml.contains("api-secret-99"));
        assert!(!clean_yaml.contains("abc/def+123="));
        assert!(!clean_yaml.contains("psk999"));
        assert!(!clean_yaml.contains("mihomo_pw"));
        assert!(!clean_yaml.contains("99999999-aaaa-bbbb-cccc-dddddddddddd"));
        assert!(!clean_yaml.contains("obfs_pw"));
        assert!(clean_yaml.contains("name: WG"));

        let multi_bearer = "Authorization: Bearer tok_one and proxy Authorization: Bearer tok_two";
        let clean_bearer = sanitize_log_message(multi_bearer);
        assert!(!clean_bearer.contains("tok_one"));
        assert!(!clean_bearer.contains("tok_two"));

        let wg_uri = "wireguard://ab/cd+ef==@8.163.94.138:41820?preshared_key=wgpsk#GZ";
        let clean_wg = sanitize_log_message(wg_uri);
        assert!(!clean_wg.contains("ab/cd+ef=="));
        assert!(!clean_wg.contains("wgpsk"));
        assert!(clean_wg.contains("8.163.94.138:41820"));

        let vmess_uri = "import vmess://eyJ2IjoiMiIsInBzIjoic2VjcmV0In0= done";
        let clean_vmess = sanitize_log_message(vmess_uri);
        assert!(!clean_vmess.contains("eyJ2IjoiMiIsInBzIjoic2VjcmV0In0="));
    }

    #[test]
    fn test_duplicate_log_storm_folding() {
        let buf = LogRingBuffer::new(100);
        for i in 0..50 {
            buf.push(
                Some(CoreType::SingBox),
                LogStream::Stdout,
                format!("+0800 2026-12-06 00:12:{:02} WARN [{i} 1ms] IPv4 forwarding is enabled on WLAN", i % 60),
            );
        }
        buf.push(
            Some(CoreType::SingBox),
            LogStream::Stdout,
            "+0800 2026-12-06 00:13:00 INFO sing-box recovered",
        );
        let entries = buf.list(None, None);
        // First 3 emitted + 1 summary + 1 final line = 5 entries instead of 51
        assert_eq!(entries.len(), 5);
        assert!(entries
            .iter()
            .any(|e| e.message.contains("suppressed 47 duplicate")));
    }

    #[test]
    fn test_verbose_logging_toggle() {
        let original = is_verbose_logging();

        set_verbose_logging(false);
        assert!(!is_verbose_logging());
        assert_eq!(current_max_log_file_bytes(), NORMAL_MAX_LOG_FILE_BYTES);
        assert_eq!(current_max_rotated_archives(), NORMAL_MAX_ROTATED_ARCHIVES);

        set_verbose_logging(true);
        assert!(is_verbose_logging());
        assert_eq!(current_max_log_file_bytes(), VERBOSE_MAX_LOG_FILE_BYTES);
        assert_eq!(current_max_rotated_archives(), VERBOSE_MAX_ROTATED_ARCHIVES);

        set_verbose_logging(false);
        assert!(!is_verbose_logging());
        assert_eq!(current_max_log_file_bytes(), NORMAL_MAX_LOG_FILE_BYTES);
        assert_eq!(current_max_rotated_archives(), NORMAL_MAX_ROTATED_ARCHIVES);

        set_verbose_logging(original);
        assert_eq!(is_verbose_logging(), original);
    }

    #[test]
    fn test_tracing_layer_respects_runtime_verbose_flag() {
        use tracing_subscriber::layer::SubscriberExt;

        let original = is_verbose_logging();
        let ring = LogRingBuffer::new(64);
        let subscriber = tracing_subscriber::registry().with(NovaTracingLayer::new(ring.clone()));

        tracing::subscriber::with_default(subscriber, || {
            set_verbose_logging(false);
            tracing::debug!(target: "novaproxy::test", "hidden_in_normal_mode");
            tracing::info!(target: "novaproxy::test", "visible_in_normal_mode");

            set_verbose_logging(true);
            tracing::debug!(target: "novaproxy::test", "visible_in_verbose_mode");
            tracing::trace!(target: "novaproxy::test", "trace_in_verbose_mode");
        });

        set_verbose_logging(original);

        let entries = ring.list(None, None);
        assert!(entries
            .iter()
            .any(|e| e.message.contains("visible_in_normal_mode")));
        assert!(!entries
            .iter()
            .any(|e| e.message.contains("hidden_in_normal_mode")));
        let dbg_entry = entries
            .iter()
            .find(|e| e.message.contains("visible_in_verbose_mode"))
            .expect("debug event should be captured in verbose mode");
        assert!(dbg_entry.message.contains('@'));
        assert!(entries
            .iter()
            .any(|e| e.message.contains("trace_in_verbose_mode")));
    }

    #[test]
    fn test_normalize_dedup_key_multibyte_utf8_no_panic() {
        // NP-P0-02: multibyte UTF-8 characters straddling byte indices 19 and 8 must never panic.
        let samples = [
            "+0800 2026-12-06 中文测试日志消息🚀",
            "-0500 2026-12-06 12:34:5🎉hello",
            "2026-12-06 12:中文测试消息",
            "2026-12-06T12:34:56 12:🎉hello",
            "+0800 2026-12-06 00:12:34 [12345 10ms] normal line",
            "2026-12-06 00:12:34 normal line",
        ];
        for sample in samples {
            let key = normalize_dedup_key(sample);
            assert!(
                !key.is_empty(),
                "dedup key should be non-empty for {sample}"
            );
        }
        assert_eq!(
            normalize_dedup_key("+0800 2026-12-06 00:12:34 [12345 10ms] hello"),
            normalize_dedup_key("2026-12-06 01:02:03 [99999 20ms] hello")
        );
    }

    #[test]
    fn test_sanitize_fast_path_keeps_benign_lines_and_redacts_triggers() {
        let benign =
            "2026-12-06 00:12:34 INFO [sing-box] outbound/vless: connected example.com:443";
        assert_eq!(sanitize_log_message(benign), benign);
        assert!(sanitize_log_message("GET https://user:pass@example.com/path").contains("***"));
        assert!(sanitize_log_message("password=hunter2").contains("password=***"));
        assert!(
            sanitize_log_message("Authorization: Bearer abcdef123456").contains("***REDACTED***")
        );
        assert!(sanitize_log_message("  password: hunter2").contains("***REDACTED***"));
        assert!(sanitize_log_message("  key: some-secret").contains("***REDACTED***"));
        assert!(
            sanitize_log_message(r#"  "id": "11111111-2222-3333-4444-555555555555""#)
                .contains("***REDACTED***")
        );
    }

    #[test]
    fn test_log_list_combined_since_and_limit_keeps_ascending_order() {
        let buf = LogRingBuffer::new(16);
        for i in 1..=12 {
            buf.push(None, LogStream::System, format!("line {i}"));
        }
        let since_5_limit_3 = buf.list(Some(5), Some(3));
        let seqs: Vec<u64> = since_5_limit_3.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![10, 11, 12]);
        assert!(buf.list(None, Some(0)).is_empty());
        assert_eq!(buf.list(Some(100), Some(10)).len(), 0);
    }

    #[test]
    fn test_read_log_file_tail_multi_chunk_preserves_exact_line_order() {
        let dir = std::env::temp_dir().join(format!(
            "novaproxy_multichunk_tail_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("multi.log");
        // Write > 160 KiB across 3+ 64 KiB chunks so reverse chunk assembly is exercised
        let mut content = String::with_capacity(200_000);
        for i in 0..2200 {
            content.push_str(&format!(
                "line-{i:04} padding-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
            ));
        }
        fs::write(&file_path, &content).unwrap();

        let tail = read_log_file_tail(&dir, "multi.log", 1200).unwrap();
        let lines: Vec<&str> = tail.lines().collect();
        assert_eq!(lines.len(), 1200);
        assert!(lines.first().unwrap().starts_with("line-1000 "));
        assert!(lines.last().unwrap().starts_with("line-2199 "));

        let _ = fs::remove_dir_all(&dir);
    }
}
