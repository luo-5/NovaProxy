use chrono::{DateTime, Utc};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    current_max_log_file_bytes, current_max_rotated_archives, is_verbose_logging,
    sanitize_log_message, CoreLogEntry, LogFileInfo, LogStream, LOG_FLUSH_INTERVAL,
    LOG_ROTATION_RETRY_BACKOFF, LOG_WRITER_QUEUE_CAPACITY,
};
use crate::model::LogLevel;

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

        // Rotation failed (e.g. a reader holds a lock on Windows): preserve existing logs instead
        // of truncating in place, re-open for append, and back off before retrying.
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
        let seq_suffix = if is_verbose_logging() {
            format!(" #{}", entry.seq)
        } else {
            String::new()
        };
        let level_label = format!("{:?}", entry.level).to_ascii_uppercase();
        let line = format!(
            "{ts_str} [{level_label:<5}] [{src_tag}]{dur_suffix}{seq_suffix} {}\n",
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
                let next = if sink.dirty {
                    rx.recv_timeout(LOG_FLUSH_INTERVAL.saturating_sub(sink.last_flush.elapsed()))
                } else {
                    rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
                };
                match next {
                    Ok(cmd) => {
                        let mut handle_cmd = |c: LogWriterCommand| match c {
                            LogWriterCommand::Entry(entry) => {
                                let dropped_now = dropped_bg.swap(0, Ordering::Relaxed);
                                if dropped_now > 0 {
                                    sink.write_entry(&CoreLogEntry {
                                        seq: 0,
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
        let mut cmd = LogWriterCommand::Flush(ack_tx);
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match self.tx.try_send(cmd) {
                Ok(()) => {
                    let _ = ack_rx.recv_timeout(Duration::from_secs(2));
                    return;
                }
                Err(TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    cmd = returned;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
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

fn live_file_metadata(entry: &fs::DirEntry) -> Option<fs::Metadata> {
    #[cfg(windows)]
    {
        if !entry.file_type().ok()?.is_file() {
            return None;
        }
        // On Windows NTFS, FindFirstFileW / DirEntry::metadata() can report stale cached sizes
        // (often 0 bytes) for log files still held open by the background writer. Querying the
        // opened handle via File::metadata() (GetFileInformationByHandle) returns the live length.
        File::open(entry.path())
            .and_then(|file| file.metadata())
            .or_else(|_| entry.metadata())
            .ok()
            .filter(|m| m.is_file())
    }
    #[cfg(not(windows))]
    {
        entry.metadata().ok().filter(|m| m.is_file())
    }
}

pub fn compute_log_dir_bytes(log_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(log_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter_map(|e| live_file_metadata(&e))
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
            let meta = live_file_metadata(&entry)?;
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
        if file.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        let mut chunk = vec![0u8; to_read];
        let mut filled = 0;
        while filled < to_read {
            match file.read(&mut chunk[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if filled == 0 {
            break;
        }
        chunk.truncate(filled);
        newline_count += chunk.iter().filter(|&&b| b == b'\n').count();
        total_bytes += chunk.len();
        chunks.push(chunk);
    }

    let mut collected = Vec::with_capacity(total_bytes);
    for chunk in chunks.into_iter().rev() {
        collected.extend_from_slice(&chunk);
    }

    // If we did not start from byte 0, align to the next clean line/UTF-8 boundary so a >4 MiB
    // slice never produces a corrupted leading multi-byte character or half-line.
    let (slice, truncated_single_line) = if pos > 0 {
        if let Some(first_nl) = collected.iter().position(|&b| b == b'\n') {
            (&collected[first_nl + 1..], false)
        } else {
            let mut utf8_start = 0;
            while utf8_start < collected.len() && (collected[utf8_start] & 0xC0) == 0x80 {
                utf8_start += 1;
            }
            (&collected[utf8_start..], true)
        }
    } else {
        (collected.as_slice(), false)
    };

    let content = String::from_utf8_lossy(slice);
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let mut joined = lines[start..].join("\n");
    if truncated_single_line && !joined.is_empty() {
        joined = format!("[truncated long line] {joined}");
    }
    Ok(sanitize_log_message(&joined))
}
