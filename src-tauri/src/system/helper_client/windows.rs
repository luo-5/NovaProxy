use crate::model::CoreType;
use crate::storage::atomic::current_windows_user_sid;
use crate::system::helper_protocol::{
    compute_file_sha256_sync, helper_install_root, helper_needs_sync, HelperEvent, HelperLogStream,
    HelperPongData, HelperRequest, HelperServiceInfo, HELPER_PIPE_NAME,
};
use crate::system::service::{query_service_state, ServiceState};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, WriteHalf};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::sync::{Mutex as AsyncMutex, Notify};

const ERROR_PIPE_BUSY: i32 = 231;
const ERROR_CANCELLED: u32 = 1223;
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const WAIT_OBJECT_0: u32 = 0;

#[repr(C)]
struct ShellExecuteInfoW {
    cb_size: u32,
    f_mask: u32,
    hwnd: *mut c_void,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: *mut c_void,
    lp_id_list: *mut c_void,
    lp_class: *const u16,
    hkey_class: *mut c_void,
    dw_hot_key: u32,
    h_icon_or_monitor: *mut c_void,
    h_process: *mut c_void,
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

struct ProcessHandleGuard(*mut c_void);

impl Drop for ProcessHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SEE_MASK_NOCLOSEPROCESS transferred this non-null process
            // handle to the guard, which releases it exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn to_wide(s: &OsStr) -> Result<Vec<u16>, String> {
    let mut wide: Vec<_> = s.encode_wide().collect();
    if wide.contains(&0) {
        return Err("Helper invocation contains an interior NUL".into());
    }
    wide.push(0);
    Ok(wide)
}

fn quote_windows_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.extend(std::iter::repeat_n('\\', backslashes));
            backslashes = 0;
            out.push(ch);
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Runs `exe` with `args` elevated via UAC (or directly if already elevated) and waits up to
/// `timeout` for completion, returning its exit code.
fn run_elevated_and_wait(exe: &Path, args: &[String], timeout: Duration) -> Result<u32, String> {
    if crate::system::is_elevated() {
        let status = std::process::Command::new(exe)
            .args(args)
            .status()
            .map_err(|e| format!("Failed to run {}: {e}", exe.display()))?;
        return Ok(status.code().unwrap_or(1) as u32);
    }

    let exe_wide = to_wide(exe.as_os_str())?;
    let verb_wide = to_wide(OsStr::new("runas"))?;
    let joined = args
        .iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let params_wide = to_wide(OsStr::new(&joined))?;

    // SAFETY: the C-layout struct is fully initialized. All UTF-16 strings
    // remain live through ShellExecuteExW. The guard keeps the returned handle
    // open for the wait and exit-code read into a writable DWORD.
    unsafe {
        let mut info = ShellExecuteInfoW {
            cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: std::ptr::null_mut(),
            lp_verb: verb_wide.as_ptr(),
            lp_file: exe_wide.as_ptr(),
            lp_parameters: if args.is_empty() {
                std::ptr::null()
            } else {
                params_wide.as_ptr()
            },
            lp_directory: std::ptr::null(),
            n_show: 0, // SW_HIDE
            h_inst_app: std::ptr::null_mut(),
            lp_id_list: std::ptr::null_mut(),
            lp_class: std::ptr::null(),
            hkey_class: std::ptr::null_mut(),
            dw_hot_key: 0,
            h_icon_or_monitor: std::ptr::null_mut(),
            h_process: std::ptr::null_mut(),
        };

        let ok = ShellExecuteExW(&mut info);
        if ok == 0 {
            let code = GetLastError();
            if code == ERROR_CANCELLED {
                return Err("Administrator authorization was cancelled by user".to_string());
            }
            return Err(format!(
                "ShellExecuteExW(runas) failed for helper (error code {code})"
            ));
        }
        if info.h_process.is_null() {
            return Ok(0);
        }
        let _guard = ProcessHandleGuard(info.h_process);
        let wait_ms = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        let wait_res = WaitForSingleObject(info.h_process, wait_ms);
        if wait_res != WAIT_OBJECT_0 {
            return Err("Timed out waiting for NovaProxyHelper elevated setup".to_string());
        }
        let mut exit_code: u32 = 1;
        if GetExitCodeProcess(info.h_process, &mut exit_code) == 0 {
            return Err(format!(
                "Failed to query NovaProxyHelper setup exit code (error {})",
                GetLastError()
            ));
        }
        Ok(exit_code)
    }
}

pub fn resolve_bundled_helper_exe(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
) -> Option<PathBuf> {
    let mut candidates = Vec::with_capacity(4);
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("novaproxy-helper.exe"));
            candidates.push(
                parent
                    .join("resources")
                    .join("cores")
                    .join("novaproxy-helper.exe"),
            );
        }
    }
    candidates.push(cores_dir.join("novaproxy-helper.exe"));
    if let Some(ov) = override_cores_dir {
        candidates.push(ov.join("novaproxy-helper.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn resolve_effective_file(
    name: &str,
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(ov) = override_cores_dir {
        let p = ov.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    let bundled = cores_dir.join(name);
    if bundled.is_file() {
        return Some(bundled);
    }
    None
}

fn collect_local_core_hashes(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
) -> BTreeMap<CoreType, String> {
    let mut hashes = BTreeMap::new();
    for (core, bin_name) in [
        (CoreType::SingBox, "sing-box.exe"),
        (CoreType::Mihomo, "mihomo.exe"),
    ] {
        if let Some(path) = resolve_effective_file(bin_name, cores_dir, override_cores_dir) {
            if let Ok(sha) = compute_file_sha256_sync(&path) {
                hashes.insert(core, sha);
            }
        }
    }
    hashes
}

async fn connect_pipe(pipe_name: &str, timeout: Duration) -> Result<NamedPipeClient, String> {
    let deadline = Instant::now() + timeout;
    let mut delay = Duration::from_millis(25);
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                if Instant::now() >= deadline {
                    return Err(format!("Named pipe '{pipe_name}' busy timeout"));
                }
                tokio::time::sleep(delay.min(deadline.saturating_duration_since(Instant::now())))
                    .await;
                delay = (delay * 2).min(Duration::from_millis(250));
            }
            Err(e) => {
                return Err(format!(
                    "Failed to connect to helper pipe '{pipe_name}': {e}"
                ))
            }
        }
    }
}

async fn write_request(
    writer: &mut WriteHalf<NamedPipeClient>,
    req: &HelperRequest,
) -> Result<(), String> {
    let mut buf = serde_json::to_vec(req).map_err(|e| format!("Serialize request: {e}"))?;
    buf.push(b'\n');
    writer
        .write_all(&buf)
        .await
        .map_err(|e| format!("Write helper pipe: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("Flush helper pipe: {e}"))
}

pub async fn ping_helper_on(pipe_name: &str, timeout: Duration) -> Result<HelperPongData, String> {
    tokio::time::timeout(timeout, async {
        let client = connect_pipe(pipe_name, timeout).await?;
        let (read_half, mut write_half) = tokio::io::split(client);
        write_request(&mut write_half, &HelperRequest::Ping).await?;
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("Read helper ping reply: {e}"))?;
        if n == 0 {
            return Err("Helper closed pipe before replying to Ping".to_string());
        }
        match serde_json::from_str::<HelperEvent>(line.trim())
            .map_err(|e| format!("Invalid helper ping reply: {e}"))?
        {
            HelperEvent::Pong(pong) => Ok(pong),
            HelperEvent::Error { message } => Err(message),
            other => Err(format!("Unexpected helper reply to Ping: {other:?}")),
        }
    })
    .await
    .map_err(|_| "Timed out pinging NovaProxyHelper service".to_string())?
}

pub async fn ping_helper(timeout: Duration) -> Result<HelperPongData, String> {
    ping_helper_on(HELPER_PIPE_NAME, timeout).await
}

pub fn ping_helper_blocking(timeout: Duration) -> Result<HelperPongData, String> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(ping_helper(timeout)))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Build ping runtime: {e}"))?;
        rt.block_on(ping_helper(timeout))
    }
}

pub async fn stop_helper_core_on(pipe_name: &str, timeout: Duration) -> Result<(), String> {
    tokio::time::timeout(timeout, async {
        let client = connect_pipe(pipe_name, timeout).await?;
        let (read_half, mut write_half) = tokio::io::split(client);
        write_request(&mut write_half, &HelperRequest::Stop).await?;
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("Read helper stop reply: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        match serde_json::from_str::<HelperEvent>(line.trim())
            .map_err(|e| format!("Invalid helper stop reply: {e}"))?
        {
            HelperEvent::Stopped => Ok(()),
            HelperEvent::Error { message } => Err(message),
            _ => Ok(()),
        }
    })
    .await
    .map_err(|_| "Timed out stopping core via NovaProxyHelper".to_string())?
}

pub fn stop_helper_core_blocking(timeout: Duration) -> Result<(), String> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| {
            handle.block_on(stop_helper_core_on(HELPER_PIPE_NAME, timeout))
        })
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Build stop runtime: {e}"))?;
        rt.block_on(stop_helper_core_on(HELPER_PIPE_NAME, timeout))
    }
}

/// Streaming client handle representing a single proxy core hosted by `NovaProxyHelper`.
/// Dropping this handle closes the pipe write half, instructing the service to immediately
/// terminate the core and scrub its temporary runtime config.
pub struct HelperProcessHandle {
    pid: u32,
    exit_state: Arc<Mutex<Option<Option<i32>>>>,
    exit_notify: Arc<Notify>,
    logs_done: Arc<Notify>,
    logs_finished: Arc<std::sync::atomic::AtomicBool>,
    writer: Arc<AsyncMutex<Option<WriteHalf<NamedPipeClient>>>>,
    reader_task: Option<tokio::task::JoinHandle<()>>,
}

impl HelperProcessHandle {
    pub async fn spawn_on<F>(
        pipe_name: &str,
        core: CoreType,
        config_content: String,
        work_dir: PathBuf,
        mut on_log: F,
    ) -> Result<Self, String>
    where
        F: FnMut(HelperLogStream, String) + Send + 'static,
    {
        let client = connect_pipe(pipe_name, Duration::from_secs(3)).await?;
        let (read_half, mut write_half) = tokio::io::split(client);
        let req = HelperRequest::Start {
            core,
            config_content,
            work_dir: work_dir.to_string_lossy().to_string(),
        };
        write_request(&mut write_half, &req).await?;

        let mut reader = BufReader::with_capacity(64 * 1024, read_half);
        let mut first_line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut first_line))
            .await
            .map_err(|_| "Timed out waiting for NovaProxyHelper Started reply".to_string())?
            .map_err(|e| format!("Failed reading NovaProxyHelper Started reply: {e}"))?;
        if n == 0 {
            return Err("NovaProxyHelper closed pipe before starting core".to_string());
        }

        let pid = match serde_json::from_str::<HelperEvent>(first_line.trim())
            .map_err(|e| format!("Invalid NovaProxyHelper Started reply: {e}"))?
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
                    Ok(0) | Err(_) => {
                        let mut g = es.lock();
                        if g.is_none() {
                            *g = Some(None);
                        }
                        en.notify_waiters();
                        break;
                    }
                    Ok(_) => {
                        let Ok(ev) = serde_json::from_str::<HelperEvent>(line.trim()) else {
                            continue;
                        };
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
                                let mut g = es.lock();
                                if g.is_none() {
                                    *g = Some(Some(0));
                                }
                                en.notify_waiters();
                            }
                            HelperEvent::Error { message } => {
                                on_log(HelperLogStream::Stderr, format!("HELPER ERROR: {message}"));
                            }
                            HelperEvent::Pong(_) | HelperEvent::Started { .. } => {}
                        }
                    }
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

    pub async fn spawn<F>(
        core: CoreType,
        config_content: String,
        work_dir: PathBuf,
        on_log: F,
    ) -> Result<Self, String>
    where
        F: FnMut(HelperLogStream, String) + Send + 'static,
    {
        Self::spawn_on(HELPER_PIPE_NAME, core, config_content, work_dir, on_log).await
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
        {
            let mut w_guard = self.writer.lock().await;
            if let Some(mut w) = w_guard.take() {
                let _ = write_request(&mut w, &HelperRequest::Stop).await;
                let _ = w.shutdown().await;
                drop(w);
            }
        }
        if self.try_wait().is_none() {
            let _ = tokio::time::timeout(timeout, exit_fut).await;
        }
        if let Some(task) = self.reader_task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(300), task).await;
        }
    }

    pub fn start_kill(&mut self) {
        if let Ok(mut w_guard) = self.writer.try_lock() {
            // Dropping the pipe write handle triggers EOF on the helper side -> instant kill.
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

    if service_state != ServiceState::Running {
        let detail = match service_state {
            ServiceState::NotInstalled => {
                if bundled_helper_present {
                    "NovaProxyHelper service is not installed. Install once to enable UAC-free TUN switching.".to_string()
                } else {
                    "NovaProxyHelper binary is not bundled in this build; relaunch as Administrator for TUN.".to_string()
                }
            }
            ServiceState::Stopped => {
                "NovaProxyHelper service is installed but stopped.".to_string()
            }
            ServiceState::Paused => "NovaProxyHelper service is paused.".to_string(),
            ServiceState::Running => unreachable!(),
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

    match ping_helper_blocking(Duration::from_millis(350)) {
        Ok(pong) => {
            let needs_sync = helper_needs_sync(&app_version, work_dir, &local_hashes, &pong);
            let installed_cores = pong.installed_cores.iter().map(|c| c.core).collect();
            let detail = if needs_sync {
                format!(
                        "NovaProxyHelper v{} is running but out of sync with app v{} or core binaries; click Sync/Upgrade.",
                        pong.helper_version, app_version
                    )
            } else {
                format!(
                    "NovaProxyHelper v{} ready (UAC-free TUN enabled).",
                    pong.helper_version
                )
            };
            HelperServiceInfo {
                supported: true,
                service_state,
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
        Err(err) => HelperServiceInfo {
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
            detail: format!("NovaProxyHelper service is running but pipe is unreachable: {err}"),
        },
    }
}

pub fn install_or_sync_helper_service(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
    work_dir: &Path,
) -> Result<HelperServiceInfo, String> {
    let bundled = resolve_bundled_helper_exe(cores_dir, override_cores_dir)
        .ok_or_else(|| "novaproxy-helper.exe was not found next to the application".to_string())?;
    let owner_sid = current_windows_user_sid()
        .ok_or_else(|| "Failed to determine current Windows user SID".to_string())?;
    let singbox = resolve_effective_file("sing-box.exe", cores_dir, override_cores_dir)
        .ok_or_else(|| "sing-box.exe is required before installing NovaProxyHelper".to_string())?;
    let mihomo = resolve_effective_file("mihomo.exe", cores_dir, override_cores_dir);
    let wintun = resolve_effective_file("wintun.dll", cores_dir, override_cores_dir);

    std::fs::create_dir_all(work_dir)
        .map_err(|e| format!("Failed to prepare runtime directory: {e}"))?;

    let mut args = vec![
        "install".to_string(),
        "--owner-sid".to_string(),
        owner_sid,
        "--work-dir".to_string(),
        work_dir.to_string_lossy().to_string(),
        "--sing-box".to_string(),
        singbox.to_string_lossy().to_string(),
    ];
    if let Some(m) = mihomo {
        args.push("--mihomo".to_string());
        args.push(m.to_string_lossy().to_string());
    }
    if let Some(w) = wintun {
        args.push("--wintun".to_string());
        args.push(w.to_string_lossy().to_string());
    }

    let code = run_elevated_and_wait(&bundled, &args, Duration::from_secs(90))?;
    if code != 0 {
        return Err(format!(
            "NovaProxyHelper installation failed (exit code {code})"
        ));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delay = Duration::from_millis(150);
    while Instant::now() < deadline {
        if ping_helper_blocking(Duration::from_millis(300)).is_ok() {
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
    let installed_exe = helper_install_root().join("novaproxy-helper.exe");
    let runner = resolve_bundled_helper_exe(cores_dir, override_cores_dir)
        .or_else(|| installed_exe.is_file().then_some(installed_exe))
        .ok_or_else(|| "novaproxy-helper.exe not found to uninstall service".to_string())?;

    let args = vec!["uninstall".to_string()];
    let code = run_elevated_and_wait(&runner, &args, Duration::from_secs(60))?;
    if code != 0 {
        return Err(format!(
            "NovaProxyHelper uninstallation failed (exit code {code})"
        ));
    }
    Ok(inspect_helper_service(
        cores_dir,
        override_cores_dir,
        work_dir,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_utf16_requires_one_terminal_nul() {
        assert!(to_wide(OsStr::new("a\0b")).is_err());
        let wide = to_wide(OsStr::new("测试🌏")).unwrap();
        assert_eq!(wide.last(), Some(&0));
        assert_eq!(
            String::from_utf16(&wide[..wide.len() - 1]).unwrap(),
            "测试🌏"
        );
    }
}
