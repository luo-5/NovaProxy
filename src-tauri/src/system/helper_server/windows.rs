use super::read_bounded_line;
use crate::core::process::{build_core_run_command_with_role, JobObject};
use crate::model::CoreType;
use crate::storage::atomic::{apply_windows_sddl_dacl, atomic_write_file};
use crate::system::helper_protocol::{
    build_pipe_sddl, compute_file_sha256_sync, validate_helper_config_for_work_dir,
    validate_helper_core, validate_work_dir_against_policy, HelperCoreDigest, HelperEvent,
    HelperLogStream, HelperPolicy, HelperPongData, HelperRequest, HELPER_ADMIN_ONLY_FILE_SDDL,
    HELPER_PROTOCOL_VERSION, MAX_IPC_LINE_BYTES,
};
use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};

#[derive(Debug, Clone)]
pub struct HelperServerConfig {
    pub pipe_name: String,
    pub cores_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub policy: HelperPolicy,
    pub apply_admin_acl: bool,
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

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
}

struct LocalMem(*mut c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this guard uniquely owns the non-null security descriptor
            // allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn create_pipe_instance(
    pipe_name: &str,
    owner_sid: &str,
    is_first: bool,
) -> std::io::Result<NamedPipeServer> {
    let mut opts = ServerOptions::new();
    opts.pipe_mode(PipeMode::Byte)
        .reject_remote_clients(true)
        .first_pipe_instance(is_first);

    if owner_sid.trim().is_empty() {
        return opts.create(pipe_name);
    }

    let sddl = build_pipe_sddl(owner_sid)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: *mut c_void = std::ptr::null_mut();
    // SAFETY: the SID-validated SDDL is NUL-terminated, sd is writable,
    // and the optional size pointer is null. Revision 1 is SDDL_REVISION_1.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let _sd_guard = LocalMem(sd);
    let mut sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    // SAFETY: sa has the C layout and size of SECURITY_ATTRIBUTES. Its
    // descriptor stays owned by _sd_guard until this synchronous call returns.
    unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SecurityAttributes).cast::<c_void>(),
        )
    }
}

fn scan_installed_cores(cores_dir: &Path) -> Vec<HelperCoreDigest> {
    let mut out = Vec::new();
    for core in [CoreType::SingBox, CoreType::Mihomo] {
        if let Ok(bin_name) = validate_helper_core(core) {
            let path = cores_dir.join(bin_name);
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
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.starts_with("runtime_") {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(&path) {
            let wipe_len = meta.len().min(64 * 1024) as usize;
            if wipe_len > 0 {
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&path) {
                    let _ = f.write_all(&vec![0u8; wipe_len]);
                    let _ = f.flush();
                }
            }
        }
        let _ = std::fs::remove_file(&path);
    }
}

async fn send_event<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    event: &HelperEvent,
) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(event)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await
}

async fn build_pong(state: &ServerState) -> HelperPongData {
    let (running_core, running_pid) = {
        let active = state.active.lock().await;
        match active.as_ref() {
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

async fn preempt_active_session(state: &ServerState) -> bool {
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

/// Scrubs the helper runtime config BEFORE releasing `state.active` ownership so a preempting
/// `Start` session waiting in `preempt_active_session` can never write its new config first and
/// have it wiped by the retiring session.
async fn finalize_active_session(state: &ServerState, session_id: u64) {
    let mut active = state.active.lock().await;
    if active.as_ref().is_some_and(|s| s.id == session_id) {
        scrub_runtime_dir(&state.cfg.runtime_dir);
        *active = None;
        drop(active);
        state.session_cleared.notify_waiters();
    }
}

fn spawn_pipe_forwarder<R: AsyncRead + Unpin + Send + 'static>(
    reader: R,
    stream: HelperLogStream,
    tx: mpsc::Sender<(HelperLogStream, String)>,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if tx.send((stream, line)).await.is_err() {
                break;
            }
        }
    });
}

async fn handle_client(pipe: NamedPipeServer, state: Arc<ServerState>) {
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::with_capacity(64 * 1024, read_half);

    let first_line = match tokio::time::timeout(
        Duration::from_secs(10),
        read_bounded_line(&mut reader, MAX_IPC_LINE_BYTES),
    )
    .await
    {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return,
        Ok(Err(e)) => {
            let _ = send_event(
                &mut write_half,
                &HelperEvent::Error {
                    message: e.to_string(),
                },
            )
            .await;
            return;
        }
        Err(_) => return,
    };

    let req: HelperRequest = match serde_json::from_str(&first_line) {
        Ok(r) => r,
        Err(e) => {
            let _ = send_event(
                &mut write_half,
                &HelperEvent::Error {
                    message: format!("Invalid request JSON: {e}"),
                },
            )
            .await;
            return;
        }
    };

    match req {
        HelperRequest::Ping | HelperRequest::Status => {
            let pong = build_pong(&state).await;
            let _ = send_event(&mut write_half, &HelperEvent::Pong(pong)).await;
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
            let _ = send_event(&mut write_half, &event).await;
        }
        HelperRequest::Start {
            core,
            config_content,
            work_dir,
        } => {
            let bin_name = match validate_helper_core(core) {
                Ok(n) => n,
                Err(msg) => {
                    let _ = send_event(&mut write_half, &HelperEvent::Error { message: msg }).await;
                    return;
                }
            };
            let allowed_work_dir = PathBuf::from(&state.cfg.policy.allowed_work_dir);
            let validated_work_dir =
                match validate_work_dir_against_policy(Path::new(&work_dir), &allowed_work_dir) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ =
                            send_event(&mut write_half, &HelperEvent::Error { message: msg }).await;
                        return;
                    }
                };
            if let Err(msg) = validate_helper_config_for_work_dir(
                core,
                &config_content,
                Some(&validated_work_dir),
            ) {
                let _ = send_event(&mut write_half, &HelperEvent::Error { message: msg }).await;
                return;
            }
            let bin_path = state.cfg.cores_dir.join(bin_name);
            let bin_ok = std::fs::symlink_metadata(&bin_path)
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false);
            if !bin_ok {
                let _ = send_event(
                        &mut write_half,
                        &HelperEvent::Error {
                            message: format!(
                                "Core binary '{bin_name}' is not installed inside helper cores directory"
                            ),
                        },
                    )
                    .await;
                return;
            }

            // Stop any previously active core before launching the new one.
            let _gate = state.lifecycle.lock().await;
            if !preempt_active_session(&state).await {
                let _ = send_event(
                    &mut write_half,
                    &HelperEvent::Error {
                        message: "Previous helper core is still stopping".to_string(),
                    },
                )
                .await;
                return;
            }

            if let Err(e) = std::fs::create_dir_all(&state.cfg.runtime_dir) {
                let _ = send_event(
                    &mut write_half,
                    &HelperEvent::Error {
                        message: format!("Failed to create helper runtime dir: {e}"),
                    },
                )
                .await;
                return;
            }
            let ext = if core == CoreType::Mihomo {
                "yaml"
            } else {
                "json"
            };
            let cfg_path = state
                .cfg
                .runtime_dir
                .join(format!("runtime_{}.{}", core.as_str(), ext));
            if let Err(e) = atomic_write_file(&cfg_path, config_content.as_bytes()) {
                let _ = send_event(
                    &mut write_half,
                    &HelperEvent::Error {
                        message: format!("Failed to write helper runtime config: {e}"),
                    },
                )
                .await;
                return;
            }
            if state.cfg.apply_admin_acl {
                let _ = apply_windows_sddl_dacl(&cfg_path, HELPER_ADMIN_ONLY_FILE_SDDL);
            }

            let job = match JobObject::new() {
                Ok(j) => j,
                Err(e) => {
                    scrub_runtime_dir(&state.cfg.runtime_dir);
                    let _ = send_event(
                        &mut write_half,
                        &HelperEvent::Error {
                            message: format!("Failed to initialize Job Object: {e}"),
                        },
                    )
                    .await;
                    return;
                }
            };

            let mut cmd = build_core_run_command_with_role(
                core,
                &bin_path,
                &cfg_path,
                &validated_work_dir,
                false,
            );
            let orig_path = std::env::var_os("PATH").unwrap_or_default();
            let mut path_buf = state.cfg.cores_dir.as_os_str().to_os_string();
            if !orig_path.is_empty() {
                path_buf.push(";");
                path_buf.push(orig_path);
            }
            cmd.env("PATH", path_buf);

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    scrub_runtime_dir(&state.cfg.runtime_dir);
                    let _ = send_event(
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
            if pid > 0 {
                if let Err(e) = job.assign_pid(pid) {
                    let _ = child.kill().await;
                    job.terminate();
                    scrub_runtime_dir(&state.cfg.runtime_dir);
                    let _ = send_event(
                        &mut write_half,
                        &HelperEvent::Error {
                            message: format!("Failed to bind core PID to Job Object: {e}"),
                        },
                    )
                    .await;
                    return;
                }
            }

            let session_id = state
                .next_session_id
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let preempt = Arc::new(Notify::new());
            {
                let mut active = state.active.lock().await;
                *active = Some(ActiveSession {
                    id: session_id,
                    core,
                    pid,
                    preempt: preempt.clone(),
                });
            }
            if send_event(&mut write_half, &HelperEvent::Started { pid })
                .await
                .is_err()
            {
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                job.terminate();
                finalize_active_session(&state, session_id).await;
                return;
            }
            drop(_gate);

            let (log_tx, mut log_rx) = mpsc::channel::<(HelperLogStream, String)>(256);
            if let Some(stdout) = child.stdout.take() {
                spawn_pipe_forwarder(stdout, HelperLogStream::Stdout, log_tx.clone());
            }
            if let Some(stderr) = child.stderr.take() {
                spawn_pipe_forwarder(stderr, HelperLogStream::Stderr, log_tx.clone());
            }
            drop(log_tx);

            let mut client_alive = true;
            let mut exit_code: Option<i32> = None;
            let mut stop_requested = false;
            let mut preempted = false;
            let mut logs_open = true;
            let mut read_extra = Vec::new();
            let mut read_tmp = [0u8; 4096];

            let core_exited_naturally = loop {
                tokio::select! {
                    biased;
                    _ = state.shutdown.notified() => {
                        stop_requested = true;
                        preempted = true;
                        break false;
                    }
                    _ = preempt.notified() => {
                        stop_requested = true;
                        preempted = true;
                        break false;
                    }
                    read_res = reader.read(&mut read_tmp) => {
                        match read_res {
                            Ok(0) | Err(_) => {
                                // Client closed pipe or crashed: kill managed core immediately.
                                client_alive = false;
                                break false;
                            }
                            Ok(n) => {
                                read_extra.extend_from_slice(&read_tmp[..n]);
                                if read_extra.len() > 64 * 1024 {
                                    read_extra.clear();
                                }
                                while let Some(pos) = read_extra.iter().position(|&b| b == b'\n') {
                                    let line_bytes: Vec<u8> = read_extra.drain(..=pos).collect();
                                    let line_str = String::from_utf8_lossy(&line_bytes);
                                    if let Ok(HelperRequest::Stop) = serde_json::from_str::<HelperRequest>(line_str.trim()) {
                                        stop_requested = true;
                                        break;
                                    }
                                }
                                if stop_requested {
                                    break false;
                                }
                            }
                        }
                    }
                    maybe_log = log_rx.recv(), if logs_open => {
                        match maybe_log {
                            Some((stream, line)) => {
                                if client_alive
                                    && send_event(
                                        &mut write_half,
                                        &HelperEvent::Log { stream, line },
                                    )
                                    .await
                                    .is_err()
                                {
                                    client_alive = false;
                                    break false;
                                }
                            }
                            None => {
                                logs_open = false;
                            }
                        }
                    }
                    wait_res = child.wait() => {
                        exit_code = wait_res.ok().and_then(|s| s.code());
                        break true;
                    }
                }
            };

            if !core_exited_naturally {
                let _ = child.kill().await;
                let wait_res = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                exit_code = wait_res.ok().and_then(Result::ok).and_then(|s| s.code());
            }
            job.terminate();

            // Drain remaining buffered log lines briefly before sending Exited (skip on
            // preemption/shutdown so the incoming session isn't delayed by 200ms).
            if client_alive && !preempted {
                let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                while tokio::time::Instant::now() < drain_deadline {
                    match tokio::time::timeout(Duration::from_millis(40), log_rx.recv()).await {
                        Ok(Some((stream, line))) => {
                            if send_event(&mut write_half, &HelperEvent::Log { stream, line })
                                .await
                                .is_err()
                            {
                                client_alive = false;
                                break;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }

            finalize_active_session(&state, session_id).await;

            if client_alive {
                if stop_requested {
                    let _ = send_event(&mut write_half, &HelperEvent::Stopped).await;
                }
                let _ = send_event(&mut write_half, &HelperEvent::Exited { exit_code }).await;
            }
        }
    }
}

/// Runs the Named Pipe server loop until `shutdown` is notified.
pub async fn run_helper_pipe_server(
    cfg: HelperServerConfig,
    shutdown: Arc<Notify>,
) -> std::io::Result<()> {
    run_helper_pipe_server_with_ready(cfg, shutdown, || {}).await
}

/// Runs the Named Pipe server loop, invoking `on_ready` only AFTER installed cores have been
/// scanned and the first Named Pipe instance is bound and accepting connections.
pub async fn run_helper_pipe_server_with_ready(
    cfg: HelperServerConfig,
    shutdown: Arc<Notify>,
    on_ready: impl FnOnce(),
) -> std::io::Result<()> {
    let _ = std::fs::create_dir_all(&cfg.runtime_dir);
    scrub_runtime_dir(&cfg.runtime_dir);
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

    let mut server = create_pipe_instance(&state.cfg.pipe_name, &state.cfg.policy.owner_sid, true)?;
    on_ready();

    loop {
        tokio::select! {
            biased;
            _ = shutdown.notified() => {
                let _gate = state.lifecycle.lock().await;
                let _ = preempt_active_session(&state).await;
                scrub_runtime_dir(&state.cfg.runtime_dir);
                break;
            }
            res = server.connect() => {
                res?;
                let next_server = create_pipe_instance(
                    &state.cfg.pipe_name,
                    &state.cfg.policy.owner_sid,
                    false,
                )?;
                let connected = std::mem::replace(&mut server, next_server);
                let st = state.clone();
                tokio::spawn(async move {
                    handle_client(connected, st).await;
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preempt_waits_for_runtime_scrub_and_stale_finalize_preserves_new_config() {
        let dir = crate::test_support::WorkDir::new();
        let runtime_dir = dir.0.join("runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let cfg_file = runtime_dir.join("runtime_sing-box.json");
        std::fs::write(&cfg_file, br#"{"old":"secret"}"#).unwrap();

        let preempt = Arc::new(Notify::new());
        let state = Arc::new(ServerState {
            cfg: HelperServerConfig {
                pipe_name: r"\\.\pipe\novaproxy-helper-test".into(),
                cores_dir: dir.0.clone(),
                runtime_dir: runtime_dir.clone(),
                policy: HelperPolicy {
                    protocol_version: HELPER_PROTOCOL_VERSION,
                    helper_version: "0.2.34".into(),
                    owner_sid: "S-1-5-21-1-2-3-1001".into(),
                    owner_uid: None,
                    allowed_work_dir: dir.0.to_string_lossy().into_owned(),
                    core_hashes: Default::default(),
                },
                apply_admin_acl: false,
            },
            installed_cores: Vec::new(),
            active: AsyncMutex::new(Some(ActiveSession {
                id: 1,
                core: CoreType::SingBox,
                pid: 4242,
                preempt: preempt.clone(),
            })),
            session_cleared: Notify::new(),
            lifecycle: AsyncMutex::new(()),
            next_session_id: std::sync::atomic::AtomicU64::new(2),
            shutdown: Arc::new(Notify::new()),
        });

        let retiring_state = state.clone();
        let retiring = tokio::spawn(async move {
            preempt.notified().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            finalize_active_session(&retiring_state, 1).await;
        });

        assert!(preempt_active_session(&state).await);
        assert!(
            !cfg_file.exists(),
            "old runtime config must already be scrubbed before preempt_active_session returns"
        );

        std::fs::write(&cfg_file, br#"{"new":"fresh-session"}"#).unwrap();
        {
            let mut active = state.active.lock().await;
            *active = Some(ActiveSession {
                id: 2,
                core: CoreType::SingBox,
                pid: 5252,
                preempt: Arc::new(Notify::new()),
            });
        }
        retiring.await.unwrap();

        // A late/duplicate finalize from session 1 must never erase session 2's config.
        finalize_active_session(&state, 1).await;
        assert_eq!(
            std::fs::read_to_string(&cfg_file).unwrap(),
            r#"{"new":"fresh-session"}"#
        );
    }
}
