use super::read_bounded_line;
use crate::core::process::build_core_run_command_with_role;
use crate::model::CoreType;
use crate::storage::atomic::atomic_write_private_file;
use crate::system::helper_protocol::{
    compute_file_sha256_sync, validate_helper_config_for_work_dir, validate_helper_core,
    validate_work_dir_against_policy, verify_unix_peer_uid, HelperCoreDigest, HelperEvent,
    HelperLogStream, HelperPolicy, HelperPongData, HelperRequest, HELPER_PROTOCOL_VERSION,
    MAX_IPC_LINE_BYTES,
};
use std::ffi::CString;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};

#[derive(Debug, Clone)]
pub struct HelperServerConfig {
    pub pipe_name: String,
    pub cores_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub policy: HelperPolicy,
}

struct ActiveSession {
    id: u64,
    core: CoreType,
    pid: u32,
    preempt: Arc<Notify>,
}

struct ServerState {
    cfg: HelperServerConfig,
    installed_cores: Vec<HelperCoreDigest>,
    active: AsyncMutex<Option<ActiveSession>>,
    session_cleared: Notify,
    lifecycle: AsyncMutex<()>,
    next_session_id: std::sync::atomic::AtomicU64,
    shutdown: Arc<Notify>,
}

fn restrict_helper_socket(sock_path: &Path, owner_uid: Option<u32>) -> std::io::Result<()> {
    if let Some(uid) = owner_uid {
        let c_path = CString::new(sock_path.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "helper socket path contains interior NUL",
            )
        })?;
        // SAFETY: CString rejects interior NUL and remains live through chown.
        // The all-ones gid requests no group change.
        let rc = unsafe { libc::chown(c_path.as_ptr(), uid, !0 as libc::gid_t) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))
}

fn scan_installed_cores(cores_dir: &Path) -> Vec<HelperCoreDigest> {
    let mut out = Vec::new();
    for core in [CoreType::SingBox, CoreType::Mihomo] {
        let Ok(name) = validate_helper_core(core) else {
            continue;
        };
        let path = cores_dir.join(name);
        if path.is_file() {
            if let Ok(sha256) = compute_file_sha256_sync(&path) {
                out.push(HelperCoreDigest { core, sha256 });
            }
        }
    }
    out
}

fn scrub_runtime_dir(runtime_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(runtime_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&p) {
                    let zeros = vec![0u8; (meta.len() as usize).min(64 * 1024)];
                    let _ = f.write_all(&zeros);
                }
            }
            let _ = std::fs::remove_file(&p);
        }
    }
}

/// Returns ownership of `cache.db` inside the user's `work_dir` to `owner_uid` via
/// `open(O_NOFOLLOW) + fstat(S_IFREG && st_nlink == 1 && st_uid == 0) + fchown`, preventing
/// both symlink/APFS-hardlink privilege escalation and `root:0600` permission lockouts when
/// switching back to unprivileged system-proxy mode.
fn restore_work_dir_cache_ownership(work_dir: &Path, owner_uid: Option<u32>) {
    let Some(uid) = owner_uid else {
        return;
    };
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(work_dir.join("cache.db"))
    else {
        return;
    };
    let Ok(metadata) = file.metadata() else {
        return;
    };
    if metadata.is_file() && metadata.nlink() == 1 && metadata.uid() == 0 {
        // SAFETY: file owns the same descriptor checked by metadata() and stays
        // open throughout fchown. The all-ones gid preserves its existing group.
        if unsafe { libc::fchown(file.as_raw_fd(), uid, !0 as libc::gid_t) } != 0 {
            tracing::warn!("Could not restore helper cache ownership");
        }
    }
}

async fn write_event(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    event: &HelperEvent,
) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(event)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await
}

async fn preempt_active_session(state: &Arc<ServerState>) -> bool {
    let preempt = {
        let guard = state.active.lock().await;
        guard.as_ref().map(|s| (s.id, s.preempt.clone()))
    };
    let Some((old_id, notify)) = preempt else {
        return true;
    };
    notify.notify_waiters();
    notify.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let cleared = state.session_cleared.notified();
        tokio::pin!(cleared);
        cleared.as_mut().enable();
        let still_same = state
            .active
            .lock()
            .await
            .as_ref()
            .is_some_and(|s| s.id == old_id);
        if !still_same {
            return true;
        }
        if tokio::time::timeout_at(deadline, cleared).await.is_err() {
            return !state
                .active
                .lock()
                .await
                .as_ref()
                .is_some_and(|s| s.id == old_id);
        }
    }
}

struct UmaskGuard(libc::mode_t);

impl UmaskGuard {
    fn push(mask: libc::mode_t) -> Self {
        // SAFETY: umask accepts a scalar mask. The guard spans only synchronous
        // listener setup, before this server starts accepting client tasks.
        let prev = unsafe { libc::umask(mask) };
        Self(prev)
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: self.0 is the previous mask returned by umask for this guard.
        unsafe {
            libc::umask(self.0);
        }
    }
}

fn kill_process_group(pid: u32, force: bool) {
    if pid <= 1 || pid > i32::MAX as u32 {
        return;
    }
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    // SAFETY: the validated child PID fits pid_t and its negation selects
    // only its process group. Neither 0 nor -1 can reach kill.
    unsafe {
        let _ = libc::kill(-(pid as i32), sig);
        let _ = libc::kill(pid as i32, sig);
    }
}

async fn build_pong(state: &Arc<ServerState>) -> HelperPongData {
    let (running_core, running_pid) = {
        let guard = state.active.lock().await;
        match guard.as_ref() {
            Some(s) => (Some(s.core), Some(s.pid)),
            None => (None, None),
        }
    };
    HelperPongData {
        protocol_version: HELPER_PROTOCOL_VERSION,
        helper_version: state.cfg.policy.helper_version.clone(),
        installed_cores: state.installed_cores.clone(),
        allowed_work_dir: state.cfg.policy.allowed_work_dir.clone(),
        running_core,
        running_pid,
    }
}

async fn handle_client(stream: UnixStream, state: Arc<ServerState>) {
    let cred = match stream.peer_cred() {
        Ok(c) => c,
        Err(_) => return,
    };
    if let Err(err) = verify_unix_peer_uid(cred.uid(), state.cfg.policy.owner_uid) {
        eprintln!("novaproxy-helper rejected Unix socket client: {err}");
        return;
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(64 * 1024, read_half);

    let first_line = match tokio::time::timeout(
        Duration::from_secs(10),
        read_bounded_line(&mut reader, MAX_IPC_LINE_BYTES),
    )
    .await
    {
        Ok(Ok(Some(l))) => l,
        _ => return,
    };
    let req = match serde_json::from_str::<HelperRequest>(first_line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_event(
                &mut write_half,
                &HelperEvent::Error {
                    message: format!("Invalid helper IPC request: {e}"),
                },
            )
            .await;
            return;
        }
    };

    match req {
        HelperRequest::Ping | HelperRequest::Status => {
            let pong = build_pong(&state).await;
            let _ = write_event(&mut write_half, &HelperEvent::Pong(pong)).await;
        }
        HelperRequest::Stop => {
            let _gate = state.lifecycle.lock().await;
            let event = if preempt_active_session(&state).await {
                scrub_runtime_dir(&state.cfg.runtime_dir);
                HelperEvent::Stopped
            } else {
                HelperEvent::Error {
                    message: "Previous helper core is still stopping".into(),
                }
            };
            let _ = write_event(&mut write_half, &event).await;
        }
        HelperRequest::Start {
            core,
            config_content,
            work_dir,
        } => {
            let bin_name = match validate_helper_core(core) {
                Ok(n) => n,
                Err(msg) => {
                    let _ =
                        write_event(&mut write_half, &HelperEvent::Error { message: msg }).await;
                    return;
                }
            };
            let validated_work_dir = match validate_work_dir_against_policy(
                Path::new(&work_dir),
                Path::new(&state.cfg.policy.allowed_work_dir),
            ) {
                Ok(p) => p,
                Err(msg) => {
                    let _ =
                        write_event(&mut write_half, &HelperEvent::Error { message: msg }).await;
                    return;
                }
            };
            if let Err(msg) = validate_helper_config_for_work_dir(
                core,
                &config_content,
                Some(&validated_work_dir),
            ) {
                let _ = write_event(&mut write_half, &HelperEvent::Error { message: msg }).await;
                return;
            }
            let core_bin = state.cfg.cores_dir.join(bin_name);
            let bin_ok = std::fs::symlink_metadata(&core_bin)
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false);
            if !bin_ok {
                let _ = write_event(
                    &mut write_half,
                    &HelperEvent::Error {
                        message: format!(
                            "Core binary '{bin_name}' is not installed in helper store"
                        ),
                    },
                )
                .await;
                return;
            }

            let _gate = state.lifecycle.lock().await;
            if !preempt_active_session(&state).await {
                let _ = write_event(
                    &mut write_half,
                    &HelperEvent::Error {
                        message: "Previous helper core is still stopping".to_string(),
                    },
                )
                .await;
                return;
            }

            // validate_helper_core above admits only sing-box and mihomo.
            let ext = if core == CoreType::Mihomo {
                "yaml"
            } else {
                "json"
            };
            let cfg_path = state
                .cfg
                .runtime_dir
                .join(format!("runtime_{}.{}", core.as_str(), ext));
            if let Err(e) = atomic_write_private_file(&cfg_path, config_content.as_bytes()) {
                let _ = write_event(
                    &mut write_half,
                    &HelperEvent::Error {
                        message: format!("Failed to write helper runtime config: {e}"),
                    },
                )
                .await;
                return;
            }

            let mut cmd = build_core_run_command_with_role(
                core,
                &core_bin,
                &cfg_path,
                &validated_work_dir,
                false,
            );
            cmd.stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .env("NOVAPROXY_CORES_DIR", &state.cfg.cores_dir);
            cmd.process_group(0);

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let _ = std::fs::remove_file(&cfg_path);
                    let _ = write_event(
                        &mut write_half,
                        &HelperEvent::Error {
                            message: format!("Failed to spawn {bin_name}: {e}"),
                        },
                    )
                    .await;
                    return;
                }
            };
            let pid = child.id().unwrap_or(0);
            let session_id = state
                .next_session_id
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let preempt = Arc::new(Notify::new());
            {
                let mut guard = state.active.lock().await;
                *guard = Some(ActiveSession {
                    id: session_id,
                    core,
                    pid,
                    preempt: preempt.clone(),
                });
            }

            if write_event(&mut write_half, &HelperEvent::Started { pid })
                .await
                .is_err()
            {
                kill_process_group(pid, true);
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                let mut guard = state.active.lock().await;
                if guard.as_ref().is_some_and(|s| s.id == session_id) {
                    restore_work_dir_cache_ownership(
                        &validated_work_dir,
                        state.cfg.policy.owner_uid,
                    );
                    scrub_runtime_dir(&state.cfg.runtime_dir);
                    *guard = None;
                    drop(guard);
                    state.session_cleared.notify_waiters();
                }
                return;
            }
            drop(_gate);

            let (log_tx, mut log_rx) = mpsc::channel::<(HelperLogStream, String)>(256);
            if let Some(stdout) = child.stdout.take() {
                let tx = log_tx.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if tx.send((HelperLogStream::Stdout, line)).await.is_err() {
                            break;
                        }
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                let tx = log_tx.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stderr).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if tx.send((HelperLogStream::Stderr, line)).await.is_err() {
                            break;
                        }
                    }
                });
            }
            drop(log_tx);

            let mut logs_open = true;
            let mut client_alive = true;
            let mut stopped_by_request = false;
            let mut exit_code: Option<i32> = None;
            let mut read_tmp = [0u8; 1024];
            let mut read_extra: Vec<u8> = Vec::new();

            loop {
                tokio::select! {
                    biased;
                    _ = preempt.notified() => {
                        kill_process_group(pid, false);
                        let waited = tokio::time::timeout(Duration::from_millis(1200), child.wait()).await;
                        exit_code = match waited {
                            Ok(res) => res.ok().and_then(|s| s.code()),
                            Err(_) => {
                                kill_process_group(pid, true);
                                tokio::time::timeout(Duration::from_secs(2), child.wait())
                                    .await
                                    .ok()
                                    .and_then(Result::ok)
                                    .and_then(|s| s.code())
                            }
                        };
                        stopped_by_request = true;
                        break;
                    }
                    _ = state.shutdown.notified() => {
                        kill_process_group(pid, true);
                        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                        client_alive = false;
                        break;
                    }
                    status = child.wait() => {
                        exit_code = status.ok().and_then(|s| s.code());
                        let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                        while logs_open && tokio::time::Instant::now() < drain_deadline {
                            match tokio::time::timeout(Duration::from_millis(50), log_rx.recv()).await {
                                Ok(Some((stream, line))) => {
                                    if write_event(&mut write_half, &HelperEvent::Log { stream, line }).await.is_err() {
                                        client_alive = false;
                                        break;
                                    }
                                }
                                _ => {
                                    logs_open = false;
                                }
                            }
                        }
                        break;
                    }
                    maybe_log = log_rx.recv(), if logs_open => {
                        match maybe_log {
                            Some((stream, line)) => {
                                if write_event(&mut write_half, &HelperEvent::Log { stream, line }).await.is_err() {
                                    client_alive = false;
                                    kill_process_group(pid, true);
                                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                                    break;
                                }
                            }
                            None => logs_open = false,
                        }
                    }
                    read_res = reader.read(&mut read_tmp) => {
                        match read_res {
                            Ok(0) | Err(_) => {
                                client_alive = false;
                                kill_process_group(pid, true);
                                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                                break;
                            }
                            Ok(n) => {
                                read_extra.extend_from_slice(&read_tmp[..n]);
                                if read_extra.len() > 64 * 1024 {
                                    read_extra.clear();
                                }
                                let mut stop_requested = false;
                                while let Some(pos) = read_extra.iter().position(|&b| b == b'\n') {
                                    let line_bytes: Vec<u8> = read_extra.drain(..=pos).collect();
                                    let line_str = String::from_utf8_lossy(&line_bytes);
                                    if let Ok(HelperRequest::Stop) =
                                        serde_json::from_str::<HelperRequest>(line_str.trim())
                                    {
                                        stop_requested = true;
                                        break;
                                    }
                                }
                                if stop_requested {
                                    kill_process_group(pid, false);
                                    let waited = tokio::time::timeout(Duration::from_millis(1200), child.wait()).await;
                                    exit_code = match waited {
                                        Ok(res) => res.ok().and_then(|s| s.code()),
                                        Err(_) => {
                                            kill_process_group(pid, true);
                                            tokio::time::timeout(Duration::from_secs(2), child.wait())
                                                .await
                                                .ok()
                                                .and_then(Result::ok)
                                                .and_then(|s| s.code())
                                        }
                                    };
                                    stopped_by_request = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            {
                let mut guard = state.active.lock().await;
                if guard.as_ref().is_some_and(|s| s.id == session_id) {
                    restore_work_dir_cache_ownership(
                        &validated_work_dir,
                        state.cfg.policy.owner_uid,
                    );
                    scrub_runtime_dir(&state.cfg.runtime_dir);
                    *guard = None;
                    drop(guard);
                    state.session_cleared.notify_waiters();
                }
            }

            if client_alive {
                if stopped_by_request {
                    let _ = write_event(&mut write_half, &HelperEvent::Stopped).await;
                }
                let _ = write_event(&mut write_half, &HelperEvent::Exited { exit_code }).await;
            }
        }
    }
}

pub async fn run_helper_pipe_server(
    cfg: HelperServerConfig,
    shutdown: Arc<Notify>,
) -> std::io::Result<()> {
    let _ = std::fs::create_dir_all(&cfg.runtime_dir);
    scrub_runtime_dir(&cfg.runtime_dir);
    let sock_path = PathBuf::from(&cfg.pipe_name);
    if std::fs::symlink_metadata(&sock_path).is_ok() {
        let _ = std::fs::remove_file(&sock_path);
    }
    // Restrict umask before bind() so the socket is created 0600 (root-only) atomically,
    // eliminating the brief world-accessible window prior to chown/chmod.
    let listener = {
        let _umask = UmaskGuard::push(0o177);
        UnixListener::bind(&sock_path)?
    };
    restrict_helper_socket(&sock_path, cfg.policy.owner_uid)?;

    let installed_cores = scan_installed_cores(&cfg.cores_dir);
    let state = Arc::new(ServerState {
        cfg,
        installed_cores,
        active: AsyncMutex::new(None),
        session_cleared: Notify::new(),
        lifecycle: AsyncMutex::new(()),
        next_session_id: std::sync::atomic::AtomicU64::new(1),
        shutdown: shutdown.clone(),
    });

    loop {
        tokio::select! {
            biased;
            _ = shutdown.notified() => {
                let _gate = state.lifecycle.lock().await;
                let _ = preempt_active_session(&state).await;
                scrub_runtime_dir(&state.cfg.runtime_dir);
                let _ = std::fs::remove_file(&sock_path);
                break;
            }
            res = listener.accept() => {
                let (stream, _) = res?;
                let st = state.clone();
                tokio::spawn(async move {
                    handle_client(stream, st).await;
                });
            }
        }
    }
    Ok(())
}
