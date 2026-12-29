//! Runtime file cleanup, subprocess environment, output readers and startup diagnostics.

use super::*;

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

impl CoreManager {
    /// Overwrites and removes the runtime core configs (`runtime_<core>.<ext>` and
    /// `runtime_upstream_*`) left in the work dir. They embed node credentials and must not stay
    /// on disk once no core process is using them. Non-secret state such as `cache.db` and
    /// `singbox_selector_state.json` is left untouched.
    pub(super) fn cleanup_runtime_configs(&self) {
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

    pub(super) fn inject_cores_env(&self, cmd: &mut tokio::process::Command) {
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

    pub(super) fn inspect_core_output_line(&self, line: &str) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("ipv4 forwarding is enabled on") {
            let snap_opt = {
                let mut guard = self.state.lock();
                if matches!(
                    guard.status.lifecycle,
                    CoreLifecycleState::Running | CoreLifecycleState::Starting
                ) && guard.status.tun_routing_warning.is_none()
                {
                    guard.status.tun_routing_warning =
                        Some(crate::monitor::sanitize_log_message(line.trim()));
                    Some(guard.status.clone())
                } else {
                    None
                }
            };
            if let Some(snap) = snap_opt {
                self.emit_runtime_detail(&snap);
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
                self.emit_runtime_detail(&snap);
            }
        }
    }

    pub(super) fn spawn_pipe_log_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
        &self,
        core: CoreType,
        stream: LogStream,
        reader: R,
    ) -> tokio::task::JoinHandle<()> {
        let mgr = self.clone();
        tokio::spawn(async move {
            use crate::monitor::logs::{MAX_LOG_RECORD_BYTES, OVERSIZED_LOG_RECORD};
            use tokio::io::AsyncReadExt;
            let mut reader = BufReader::new(reader);
            let mut bytes = Vec::new();
            let mut skipping_oversized = false;
            loop {
                bytes.clear();
                // A bad line must neither grow without bound nor close the
                // child's stdout/stderr. Allow two extra bytes for CRLF.
                let mut limited = (&mut reader).take((MAX_LOG_RECORD_BYTES + 2) as u64);
                match limited.read_until(b'\n', &mut bytes).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let terminated = bytes.last() == Some(&b'\n');
                if skipping_oversized {
                    skipping_oversized = !terminated;
                    continue;
                }
                if terminated {
                    bytes.pop();
                    if bytes.last() == Some(&b'\r') {
                        bytes.pop();
                    }
                }
                if bytes.len() > MAX_LOG_RECORD_BYTES {
                    mgr.logs.push(Some(core), stream, OVERSIZED_LOG_RECORD);
                    skipping_oversized = !terminated;
                    continue;
                }
                let line = std::str::from_utf8(&bytes).unwrap_or("日志编码无效，已省略本条记录");
                mgr.inspect_core_output_line(line);
                mgr.logs.push(Some(core), stream, line);
            }
        })
    }

    pub(super) fn attach_pipe_readers(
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

    pub(super) async fn collect_startup_exit_detail(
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
}
pub(super) const STARTUP_FAILURE_DETAIL_MAX_CHARS: usize = 280;

pub(super) fn normalize_and_truncate_detail(raw: &str) -> Option<String> {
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

pub(super) fn extract_startup_failure_detail(
    entries: &[CoreLogEntry],
    core: CoreType,
) -> Option<String> {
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

pub(super) fn format_startup_exit_reason(base: String, detail: Option<String>) -> String {
    match detail {
        Some(d) => format!("{base}: {d}"),
        None => base,
    }
}

#[tokio::test]
async fn pipe_reader_recovers_after_invalid_utf8_and_oversized_unterminated_output() {
    let root = crate::test_support::WorkDir::new();
    let mgr = CoreManager::new(&root.0, root.0.join("runtime"));
    let mut input = b"first\n\xff\xfe\n".to_vec();
    mgr.state.lock().status.lifecycle = CoreLifecycleState::Running;
    input.resize(input.len() + 256 * 1024, b'x');
    input.extend_from_slice(b"\nIPv4 forwarding is enabled on test token=test-fixture");
    input.extend_from_slice(b"\nrecovered\r\nlast");
    mgr.spawn_pipe_log_reader(
        CoreType::SingBox,
        LogStream::Stdout,
        std::io::Cursor::new(input),
    )
    .await
    .unwrap();
    let warning = mgr.state.lock().status.tun_routing_warning.clone().unwrap();
    assert!(!warning.contains("test-fixture"));
    let rows = mgr.logs.list(None, None);
    assert_eq!(rows.last().unwrap().message, "last");
    assert!(rows.iter().any(|r| r.message == "recovered"));
    assert!(rows.iter().all(|r| r.message.len() <= 16 * 1024));
    assert!(rows.iter().any(|r| r.message.contains("过长")));
}
