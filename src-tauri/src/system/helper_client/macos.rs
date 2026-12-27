use super::transport::{finish_reader, read_stop_reply, write_request};
use crate::model::CoreType;
use crate::system::helper_protocol::{
    build_macos_osascript_admin_shell, compute_file_sha256_sync,
    helper_core_binary_name_for_platform, helper_needs_sync, macos_bundled_helper_candidates,
    HelperEvent, HelperLogStream, HelperPongData, HelperRequest, HelperServiceInfo,
    MACOS_HELPER_BIN_PATH, MACOS_HELPER_SOCKET_PATH,
};
use crate::system::service::{query_service_state, ServiceState};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, WriteHalf};
use tokio::net::UnixStream;
use tokio::sync::{Mutex as AsyncMutex, Notify};

fn collect_local_core_hashes(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
) -> BTreeMap<CoreType, String> {
    let mut map = BTreeMap::new();
    for core in [CoreType::SingBox, CoreType::Mihomo] {
        let Ok(bin_name) = helper_core_binary_name_for_platform(core, false) else {
            continue;
        };
        let found = override_cores_dir
            .map(|d| d.join(bin_name))
            .filter(|p| p.is_file())
            .or_else(|| {
                let p = cores_dir.join(bin_name);
                p.is_file().then_some(p)
            });
        if let Some(p) = found {
            if let Ok(hash) = compute_file_sha256_sync(&p) {
                map.insert(core, hash);
            }
        }
    }
    map
}

pub fn resolve_bundled_helper_exe(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
) -> Option<PathBuf> {
    let current_exe = std::env::current_exe().ok();
    macos_bundled_helper_candidates(cores_dir, override_cores_dir, current_exe.as_deref())
        .into_iter()
        .find(|p| p.is_file())
}

async fn connect_socket(sock_path: &str, timeout: Duration) -> Result<UnixStream, String> {
    tokio::time::timeout(timeout, UnixStream::connect(sock_path))
        .await
        .map_err(|_| "Timed out connecting to macOS NovaProxyHelper socket".to_string())?
        .map_err(|e| format!("Failed connecting to macOS NovaProxyHelper socket: {e}"))
}

pub async fn ping_helper_on(sock_path: &str, timeout: Duration) -> Result<HelperPongData, String> {
    tokio::time::timeout(timeout, async {
        let stream = connect_socket(sock_path, timeout).await?;
        let (read_half, mut write_half) = tokio::io::split(stream);
        write_request(&mut write_half, &HelperRequest::Ping).await?;
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("Read Pong failed: {e}"))?;
        if n == 0 {
            return Err("macOS NovaProxyHelper closed socket before Pong".to_string());
        }
        match serde_json::from_str::<HelperEvent>(line.trim())
            .map_err(|e| format!("Invalid Pong payload: {e}"))?
        {
            HelperEvent::Pong(data) => Ok(data),
            HelperEvent::Error { message } => Err(message),
            other => Err(format!("Unexpected helper reply to Ping: {other:?}")),
        }
    })
    .await
    .map_err(|_| "Timed out waiting for macOS NovaProxyHelper Pong".to_string())?
}

pub async fn ping_helper(timeout: Duration) -> Result<HelperPongData, String> {
    ping_helper_on(MACOS_HELPER_SOCKET_PATH, timeout).await
}

pub fn ping_helper_blocking(timeout: Duration) -> Result<HelperPongData, String> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(ping_helper(timeout)))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Build helper ping runtime: {e}"))?;
        rt.block_on(ping_helper(timeout))
    }
}

pub async fn stop_helper_core_on(sock_path: &str, timeout: Duration) -> Result<(), String> {
    tokio::time::timeout(timeout, async {
        let stream = connect_socket(sock_path, timeout).await?;
        let (read_half, mut write_half) = tokio::io::split(stream);
        write_request(&mut write_half, &HelperRequest::Stop).await?;
        read_stop_reply(read_half).await
    })
    .await
    .map_err(|_| "Timed out stopping core via macOS NovaProxyHelper".to_string())?
}

pub fn stop_helper_core_blocking(timeout: Duration) -> Result<(), String> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| {
            handle.block_on(stop_helper_core_on(MACOS_HELPER_SOCKET_PATH, timeout))
        })
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Build helper stop runtime: {e}"))?;
        rt.block_on(stop_helper_core_on(MACOS_HELPER_SOCKET_PATH, timeout))
    }
}

pub struct HelperProcessHandle {
    pid: u32,
    exit_state: Arc<Mutex<Option<Option<i32>>>>,
    exit_notify: Arc<Notify>,
    logs_done: Arc<Notify>,
    logs_finished: Arc<std::sync::atomic::AtomicBool>,
    writer: Arc<AsyncMutex<Option<WriteHalf<UnixStream>>>>,
    reader_task: Option<tokio::task::JoinHandle<()>>,
}

impl HelperProcessHandle {
    pub async fn spawn<F>(
        core: CoreType,
        config_content: String,
        work_dir: PathBuf,
        mut on_log: F,
    ) -> Result<Self, String>
    where
        F: FnMut(HelperLogStream, String) + Send + 'static,
    {
        let stream = connect_socket(MACOS_HELPER_SOCKET_PATH, Duration::from_secs(3)).await?;
        let (read_half, mut write_half) = tokio::io::split(stream);
        let req = HelperRequest::Start {
            core,
            config_content,
            work_dir: work_dir.to_string_lossy().to_string(),
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            write_request(&mut write_half, &req),
        )
        .await
        .map_err(|_| "发送辅助服务启动请求超时")??;

        let mut reader = BufReader::with_capacity(64 * 1024, read_half);
        let mut first_line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut first_line))
            .await
            .map_err(|_| "Timed out waiting for macOS NovaProxyHelper Started reply".to_string())?
            .map_err(|e| format!("Failed reading Started reply: {e}"))?;
        if n == 0 {
            return Err("macOS NovaProxyHelper closed socket before starting core".to_string());
        }
        let pid = match serde_json::from_str::<HelperEvent>(first_line.trim())
            .map_err(|e| format!("Invalid Started reply: {e}"))?
        {
            HelperEvent::Started { pid } => pid,
            HelperEvent::Error { message } => return Err(message),
            other => return Err(format!("Unexpected helper reply to Start: {other:?}")),
        };

        let exit_state = Arc::new(Mutex::new(None));
        let exit_notify = Arc::new(Notify::new());
        let logs_done = Arc::new(Notify::new());
        let logs_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = Arc::new(AsyncMutex::new(Some(write_half)));

        let es = exit_state.clone();
        let en = exit_notify.clone();
        let ld = logs_done.clone();
        let lf = logs_finished.clone();
        let reader_task = tokio::spawn(async move {
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(ev) = serde_json::from_str::<HelperEvent>(line.trim()) {
                            match ev {
                                HelperEvent::Log { stream, line: text } => {
                                    on_log(stream, text);
                                }
                                HelperEvent::Exited { exit_code } => {
                                    *es.lock() = Some(exit_code);
                                    en.notify_waiters();
                                    break;
                                }
                                HelperEvent::Stopped => {
                                    *es.lock() = Some(Some(0));
                                    en.notify_waiters();
                                    break;
                                }
                                HelperEvent::Error { message } => {
                                    on_log(HelperLogStream::Stderr, message);
                                }
                                HelperEvent::Pong(_) | HelperEvent::Started { .. } => {}
                            }
                        }
                    }
                }
            }
            {
                let mut guard = es.lock();
                if guard.is_none() {
                    *guard = Some(None);
                    en.notify_waiters();
                }
            }
            lf.store(true, std::sync::atomic::Ordering::SeqCst);
            ld.notify_waiters();
        });

        Ok(Self {
            pid,
            exit_state,
            exit_notify,
            logs_done,
            logs_finished,
            writer,
            reader_task: Some(reader_task),
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn try_wait(&self) -> Option<Option<i32>> {
        *self.exit_state.lock()
    }

    /// Await the reader's exit event, including EOF without an exit code.
    pub async fn wait(&self) -> Option<i32> {
        // Register first so an exit between reading the state and awaiting is not lost.
        let exit = self.exit_notify.notified();
        tokio::pin!(exit);
        exit.as_mut().enable();
        if let Some(code) = self.try_wait() {
            return code;
        }
        exit.await;
        self.try_wait().flatten()
    }

    pub async fn drain_logs_timeout(&self, timeout: Duration) {
        let notified = self.logs_done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.logs_finished.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let _ = tokio::time::timeout(timeout, notified).await;
    }

    pub async fn kill_and_wait(&mut self, timeout: Duration) {
        let exit_fut = self.exit_notify.notified();
        tokio::pin!(exit_fut);
        exit_fut.as_mut().enable();
        let _ = tokio::time::timeout(timeout, async {
            if let Some(mut w) = self.writer.lock().await.take() {
                let _ = write_request(&mut w, &HelperRequest::Stop).await;
                let _ = w.shutdown().await;
            }
            if self.try_wait().is_none() {
                exit_fut.await;
            }
        })
        .await;
        if let Some(task) = self.reader_task.take() {
            finish_reader(task, Duration::from_millis(300)).await;
        }
    }

    pub fn start_kill(&mut self) {
        if let Ok(mut w_guard) = self.writer.try_lock() {
            let _ = w_guard.take();
        }
        if let Some(task) = self.reader_task.take() {
            task.abort();
        }
    }
}

impl Drop for HelperProcessHandle {
    fn drop(&mut self) {
        self.start_kill();
    }
}

fn run_osascript_admin(exe: &Path, args: &[String]) -> Result<(), String> {
    let script = build_macos_osascript_admin_shell(exe, args);
    let output = std::process::Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| format!("Failed to invoke osascript for admin authorization: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "macOS administrator authorization cancelled or failed".to_string()
        } else {
            format!("macOS helper elevation failed: {stderr}")
        });
    }
    Ok(())
}

pub fn inspect_helper_service(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
    work_dir: &Path,
) -> HelperServiceInfo {
    let app_version = env!("CARGO_PKG_VERSION").to_string();
    let bundled_helper_present =
        resolve_bundled_helper_exe(cores_dir, override_cores_dir).is_some();
    let service_state = query_service_state().unwrap_or(ServiceState::NotInstalled);
    let local_hashes = collect_local_core_hashes(cores_dir, override_cores_dir);

    if service_state == ServiceState::NotInstalled {
        let detail = if bundled_helper_present {
            "com.novaproxy.helper LaunchDaemon is not installed. Install once for passwordless utun TUN mode.".to_string()
        } else {
            "novaproxy-helper binary is not bundled in this build; relaunch with admin rights for TUN.".to_string()
        };
        return HelperServiceInfo {
            supported: true,
            service_state,
            reachable: false,
            needs_sync: false,
            helper_version: None,
            app_version,
            protocol_version: None,
            installed_cores: Vec::new(),
            bundled_helper_present,
            active_core: None,
            active_pid: None,
            detail,
        };
    }

    // Probe the Unix socket even if `launchctl` reported `Stopped`, because non-root GUI
    // contexts may still reach an active LaunchDaemon socket cleanly.
    match ping_helper_blocking(Duration::from_millis(350)) {
        Ok(pong) => {
            let needs_sync = helper_needs_sync(&app_version, work_dir, &local_hashes, &pong);
            let installed_cores = pong.installed_cores.iter().map(|c| c.core).collect();
            let detail = if needs_sync {
                format!(
                        "com.novaproxy.helper v{} is running but out of sync with app v{}; click Sync/Upgrade.",
                        pong.helper_version, app_version
                    )
            } else {
                format!(
                    "com.novaproxy.helper v{} ready (passwordless utun TUN enabled).",
                    pong.helper_version
                )
            };
            HelperServiceInfo {
                supported: true,
                service_state: ServiceState::Running,
                reachable: true,
                needs_sync,
                helper_version: Some(pong.helper_version),
                app_version,
                protocol_version: Some(pong.protocol_version),
                installed_cores,
                bundled_helper_present,
                active_core: pong.running_core,
                active_pid: pong.running_pid,
                detail,
            }
        }
        Err(err) => {
            if service_state != ServiceState::Running {
                let detail = match service_state {
                    ServiceState::Stopped => {
                        "com.novaproxy.helper LaunchDaemon is installed but stopped.".to_string()
                    }
                    ServiceState::Paused => {
                        "com.novaproxy.helper LaunchDaemon is paused.".to_string()
                    }
                    _ => format!("com.novaproxy.helper socket is unreachable: {err}"),
                };
                return HelperServiceInfo {
                    supported: true,
                    service_state,
                    reachable: false,
                    needs_sync: false,
                    helper_version: None,
                    app_version,
                    protocol_version: None,
                    installed_cores: Vec::new(),
                    bundled_helper_present,
                    active_core: None,
                    active_pid: None,
                    detail,
                };
            }
            HelperServiceInfo {
                supported: true,
                service_state,
                reachable: false,
                needs_sync: true,
                helper_version: None,
                app_version,
                protocol_version: None,
                installed_cores: Vec::new(),
                bundled_helper_present,
                active_core: None,
                active_pid: None,
                detail: format!(
                    "com.novaproxy.helper is listed by launchctl but socket is unreachable: {err}"
                ),
            }
        }
    }
}

pub fn install_or_sync_helper_service(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
    work_dir: &Path,
) -> Result<HelperServiceInfo, String> {
    let helper_exe = resolve_bundled_helper_exe(cores_dir, override_cores_dir)
        .ok_or_else(|| "novaproxy-helper binary not found in this installation".to_string())?;
    // SAFETY: geteuid returns a scalar and requires no caller-owned storage.
    let owner_uid = unsafe { libc::geteuid() };
    let pick_core = |name: &str| -> Option<PathBuf> {
        override_cores_dir
            .map(|d| d.join(name))
            .filter(|p| p.is_file())
            .or_else(|| {
                let p = cores_dir.join(name);
                p.is_file().then_some(p)
            })
    };
    std::fs::create_dir_all(work_dir)
        .map_err(|e| format!("Failed to prepare runtime directory: {e}"))?;

    let mut args = vec![
        "install".to_string(),
        "--owner-uid".to_string(),
        owner_uid.to_string(),
        "--work-dir".to_string(),
        work_dir.to_string_lossy().to_string(),
    ];
    let mut has_core = false;
    if let Some(sb) = pick_core("sing-box") {
        args.push("--sing-box".to_string());
        args.push(sb.to_string_lossy().to_string());
        has_core = true;
    }
    if let Some(mh) = pick_core("mihomo") {
        args.push("--mihomo".to_string());
        args.push(mh.to_string_lossy().to_string());
        has_core = true;
    }
    if !has_core {
        return Err(
            "No sing-box or mihomo binary available to stage into LaunchDaemon helper".to_string(),
        );
    }
    run_osascript_admin(&helper_exe, &args)?;
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut delay = Duration::from_millis(150);
    while Instant::now() < deadline {
        if ping_helper_blocking(Duration::from_millis(250)).is_ok() {
            break;
        }
        std::thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
        delay = (delay * 2).min(Duration::from_millis(750));
    }
    Ok(inspect_helper_service(
        cores_dir,
        override_cores_dir,
        work_dir,
    ))
}

pub fn uninstall_helper_service(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
    work_dir: &Path,
) -> Result<HelperServiceInfo, String> {
    let installed_bin = PathBuf::from(MACOS_HELPER_BIN_PATH);
    let runner = resolve_bundled_helper_exe(cores_dir, override_cores_dir)
        .or_else(|| installed_bin.is_file().then_some(installed_bin))
        .ok_or_else(|| "novaproxy-helper not found to uninstall LaunchDaemon".to_string())?;
    run_osascript_admin(&runner, &["uninstall".to_string()])?;
    Ok(inspect_helper_service(
        cores_dir,
        override_cores_dir,
        work_dir,
    ))
}

#[cfg(test)]
#[tokio::test]
async fn stop_over_unix_socket_requires_the_matching_reply_and_closes_on_timeout() {
    for reply in [
        Some("{\"event\":\"stopped\"}\n"),
        Some("{\"event\":\"started\",\"pid\":123}\n"),
        Some(""),
        None,
    ] {
        // Keep the filename short enough for Darwin's sockaddr_un.sun_path.
        let id = uuid::Uuid::new_v4().as_u64_pair().0;
        let path = std::env::temp_dir().join(format!("np-{id:x}"));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(
                serde_json::from_str::<HelperRequest>(&line).unwrap(),
                HelperRequest::Stop
            );
            if let Some(frame) = reply {
                reader.get_mut().write_all(frame.as_bytes()).await.unwrap();
                reader.get_mut().shutdown().await.unwrap();
            } else {
                // No reply. The client's deadline must close the connection.
                assert_eq!(reader.read_line(&mut line).await.unwrap(), 0);
            }
        };
        let timeout = if reply.is_some() {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(150)
        };
        let outcome = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(stop_helper_core_on(path.to_str().unwrap(), timeout), server)
        })
        .await;
        std::fs::remove_file(path).unwrap();
        let (result, ()) = outcome.unwrap();
        assert_eq!(result.is_ok(), reply == Some("{\"event\":\"stopped\"}\n"));
    }
}
