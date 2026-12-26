//! Windows Named Pipe server engine shared by `novaproxy-helper.exe` and integration tests.

#[cfg(target_os = "windows")]
mod imp {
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
        // SDDL_REVISION_1 == 1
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
        // SAFETY: `sa` and the underlying SD allocation remain alive for the duration of
        // `create_with_security_attributes_raw`.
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
                        let _ = f.sync_all();
                    }
                }
            }
            let _ = std::fs::remove_file(&path);
        }
    }

    async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
        reader: &mut R,
        max_bytes: usize,
    ) -> std::io::Result<Option<String>> {
        let mut buf = Vec::new();
        let mut total = 0usize;
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                total = total.saturating_add(take);
                if total > max_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "IPC line exceeds maximum allowed size",
                    ));
                }
                buf.extend_from_slice(&available[..pos]);
                reader.consume(take);
                break;
            }
            let len = available.len();
            total = total.saturating_add(len);
            if total > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC line exceeds maximum allowed size",
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
        while buf.last() == Some(&b'\r') {
            buf.pop();
        }
        String::from_utf8(buf)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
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
        for _ in 0..40 {
            let still_same = state
                .active
                .lock()
                .await
                .as_ref()
                .is_some_and(|s| s.id == old_id);
            if !still_same {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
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
                let _ = preempt_active_session(&state).await;
                scrub_runtime_dir(&state.cfg.runtime_dir);
                let _ = send_event(&mut write_half, &HelperEvent::Stopped).await;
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
                            send_event(&mut write_half, &HelperEvent::Error { message: msg }).await;
                        return;
                    }
                };
                let allowed_work_dir = PathBuf::from(&state.cfg.policy.allowed_work_dir);
                let validated_work_dir =
                    match validate_work_dir_against_policy(Path::new(&work_dir), &allowed_work_dir)
                    {
                        Ok(p) => p,
                        Err(msg) => {
                            let _ =
                                send_event(&mut write_half, &HelperEvent::Error { message: msg })
                                    .await;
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
                let cfg_path =
                    state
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
                    job.terminate();
                    let mut active = state.active.lock().await;
                    if active.as_ref().is_some_and(|s| s.id == session_id) {
                        *active = None;
                    }
                    scrub_runtime_dir(&state.cfg.runtime_dir);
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
                let mut logs_open = true;
                let mut read_extra = Vec::new();
                let mut read_tmp = [0u8; 4096];

                let core_exited_naturally = loop {
                    tokio::select! {
                        biased;
                        _ = state.shutdown.notified() => {
                            stop_requested = true;
                            break false;
                        }
                        _ = preempt.notified() => {
                            stop_requested = true;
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

                // Drain remaining buffered log lines briefly before sending Exited.
                if client_alive {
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

                {
                    let mut active = state.active.lock().await;
                    if active.as_ref().is_some_and(|s| s.id == session_id) {
                        *active = None;
                    }
                }
                scrub_runtime_dir(&state.cfg.runtime_dir);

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
        let _ = std::fs::create_dir_all(&cfg.runtime_dir);
        scrub_runtime_dir(&cfg.runtime_dir);
        let installed_cores = scan_installed_cores(&cfg.cores_dir);
        let state = Arc::new(ServerState {
            cfg,
            installed_cores,
            active: AsyncMutex::new(None),
            lifecycle: AsyncMutex::new(()),
            next_session_id: std::sync::atomic::AtomicU64::new(1),
            shutdown: shutdown.clone(),
        });

        let mut server =
            create_pipe_instance(&state.cfg.pipe_name, &state.cfg.policy.owner_sid, true)?;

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
}

#[cfg(target_os = "windows")]
pub use imp::{run_helper_pipe_server, HelperServerConfig};

#[cfg(target_os = "macos")]
mod imp_macos {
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
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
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
        let cache_path = work_dir.join("cache.db");
        let Ok(c_path) = CString::new(cache_path.as_os_str().as_bytes()) else {
            return;
        };
        unsafe {
            let fd = libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            if fd < 0 {
                return;
            }
            let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
            if libc::fstat(fd, st.as_mut_ptr()) == 0 {
                let st = st.assume_init();
                let is_reg = (st.st_mode & libc::S_IFMT) == libc::S_IFREG;
                if is_reg && st.st_nlink == 1 && st.st_uid == 0 {
                    let _ = libc::fchown(fd, uid, !0 as libc::gid_t);
                }
            }
            let _ = libc::close(fd);
        }
    }

    async fn read_bounded_line<R: AsyncRead + Unpin>(
        reader: &mut BufReader<R>,
        max_bytes: usize,
    ) -> std::io::Result<Option<String>> {
        let mut buf = Vec::new();
        let mut limited = reader.take((max_bytes + 1) as u64);
        let n = limited.read_until(b'\n', &mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        if buf.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("IPC message exceeds maximum size of {max_bytes} bytes"),
            ));
        }
        let text = String::from_utf8(buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Some(text))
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
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let still_same = state
                .active
                .lock()
                .await
                .as_ref()
                .is_some_and(|s| s.id == old_id);
            if !still_same {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    }

    struct UmaskGuard(libc::mode_t);

    impl UmaskGuard {
        fn push(mask: libc::mode_t) -> Self {
            let prev = unsafe { libc::umask(mask) };
            Self(prev)
        }
    }

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    fn kill_process_group(pid: u32, force: bool) {
        if pid == 0 || pid > i32::MAX as u32 {
            return;
        }
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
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
                let _ = preempt_active_session(&state).await;
                scrub_runtime_dir(&state.cfg.runtime_dir);
                let _ = write_event(&mut write_half, &HelperEvent::Stopped).await;
            }
            HelperRequest::Start {
                core,
                config_content,
                work_dir,
            } => {
                let bin_name = match validate_helper_core(core) {
                    Ok(n) => n,
                    Err(msg) => {
                        let _ = write_event(&mut write_half, &HelperEvent::Error { message: msg })
                            .await;
                        return;
                    }
                };
                let validated_work_dir = match validate_work_dir_against_policy(
                    Path::new(&work_dir),
                    Path::new(&state.cfg.policy.allowed_work_dir),
                ) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = write_event(&mut write_half, &HelperEvent::Error { message: msg })
                            .await;
                        return;
                    }
                };
                if let Err(msg) = validate_helper_config_for_work_dir(
                    core,
                    &config_content,
                    Some(&validated_work_dir),
                ) {
                    let _ =
                        write_event(&mut write_half, &HelperEvent::Error { message: msg }).await;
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

                let _ = std::fs::create_dir_all(&state.cfg.runtime_dir);
                let cfg_filename = match core {
                    CoreType::SingBox => "runtime_sing-box.json",
                    CoreType::Mihomo => "runtime_mihomo.yaml",
                    CoreType::Xray => unreachable!(),
                };
                let cfg_path = state.cfg.runtime_dir.join(cfg_filename);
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
                unsafe {
                    cmd.pre_exec(|| {
                        let _ = libc::setpgid(0, 0);
                        Ok(())
                    });
                }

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
                    let _ = child.wait().await;
                    restore_work_dir_cache_ownership(
                        &validated_work_dir,
                        state.cfg.policy.owner_uid,
                    );
                    scrub_runtime_dir(&state.cfg.runtime_dir);
                    let mut guard = state.active.lock().await;
                    if guard.as_ref().is_some_and(|s| s.id == session_id) {
                        *guard = None;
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
                let mut read_tmp = [0u8; 1024];
                let mut read_extra: Vec<u8> = Vec::new();

                loop {
                    tokio::select! {
                        biased;
                        _ = preempt.notified() => {
                            kill_process_group(pid, false);
                            let waited = tokio::time::timeout(Duration::from_millis(1200), child.wait()).await;
                            if waited.is_err() {
                                kill_process_group(pid, true);
                                let _ = child.wait().await;
                            }
                            let _ = write_event(&mut write_half, &HelperEvent::Stopped).await;
                            break;
                        }
                        _ = state.shutdown.notified() => {
                            kill_process_group(pid, true);
                            let _ = child.wait().await;
                            break;
                        }
                        status = child.wait() => {
                            let exit_code = status.ok().and_then(|s| s.code());
                            let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                            while logs_open && tokio::time::Instant::now() < drain_deadline {
                                match tokio::time::timeout(Duration::from_millis(50), log_rx.recv()).await {
                                    Ok(Some((stream, line))) => {
                                        let _ = write_event(&mut write_half, &HelperEvent::Log { stream, line }).await;
                                    }
                                    _ => {
                                        logs_open = false;
                                    }
                                }
                            }
                            let _ = write_event(&mut write_half, &HelperEvent::Exited { exit_code }).await;
                            break;
                        }
                        maybe_log = log_rx.recv(), if logs_open => {
                            match maybe_log {
                                Some((stream, line)) => {
                                    if write_event(&mut write_half, &HelperEvent::Log { stream, line }).await.is_err() {
                                        kill_process_group(pid, true);
                                        let _ = child.wait().await;
                                        break;
                                    }
                                }
                                None => logs_open = false,
                            }
                        }
                        read_res = reader.read(&mut read_tmp) => {
                            match read_res {
                                Ok(0) | Err(_) => {
                                    kill_process_group(pid, true);
                                    let _ = child.wait().await;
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
                                        if waited.is_err() {
                                            kill_process_group(pid, true);
                                            let _ = child.wait().await;
                                        }
                                        let _ = write_event(&mut write_half, &HelperEvent::Stopped).await;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                restore_work_dir_cache_ownership(&validated_work_dir, state.cfg.policy.owner_uid);
                scrub_runtime_dir(&state.cfg.runtime_dir);
                let mut guard = state.active.lock().await;
                if guard.as_ref().is_some_and(|s| s.id == session_id) {
                    *guard = None;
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
}

#[cfg(target_os = "macos")]
pub use imp_macos::{run_helper_pipe_server, HelperServerConfig};
