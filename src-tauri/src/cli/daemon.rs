use super::*;
use crate::{
    core::{CoreEventSink, CoreLifecycleState, CoreManager, CoreStatusInfo},
    monitor::{self, HealthMonitor, TrafficStatsRecorder},
    service::subscription,
    storage::Database,
    system::{NetworkChangeListener, SystemProxyManager},
};
use std::{
    io::Write,
    process::{Command, Stdio},
};
use tokio::sync::{Mutex, Notify};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

pub struct Runtime {
    pub state: AppState,
    pub online: bool,
    pub socket: PathBuf,
    pub mode: String,
    pub key_path: Option<PathBuf>,
    pub serial: Mutex<()>,
    pub closing: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl Runtime {
    pub(super) fn for_test(root: &Path) -> Self {
        let db = crate::storage::Database::open_in_memory().unwrap();
        Runtime {
            state: AppState {
                core_manager: crate::core::CoreManager::new(root, root.join("runtime")),
                sysproxy_manager: crate::system::SystemProxyManager::new(),
                traffic_stats: monitor::TrafficStatsRecorder::new(db.clone()),
                db,
                app_data_dir: root.to_path_buf(),
                app_update_cancel: Default::default(),
                app_update_in_progress: Default::default(),
                exit_check_cancel: Default::default(),
                #[cfg(feature = "gui")]
                deep_link_tickets: Default::default(),
            },
            online: false,
            socket: root.join("cli.sock"),
            mode: "file".to_string(),
            key_path: Some(root.join("master.key")),
            serial: Default::default(),
            closing: Default::default(),
        }
    }
}

struct Events {
    rt: std::sync::Weak<Runtime>,
    sysproxy_was_active_on_crash: std::sync::atomic::AtomicBool,
}
impl Events {
    fn new(rt: std::sync::Weak<Runtime>) -> Self {
        Self {
            rt,
            sysproxy_was_active_on_crash: std::sync::atomic::AtomicBool::new(false),
        }
    }
}
impl CoreEventSink for Events {
    fn on_log(&self, _: &monitor::CoreLogEntry) {}
    fn on_status_change(&self, s: &CoreStatusInfo) {
        if let Some(rt) = self.rt.upgrade() {
            match s.lifecycle {
                CoreLifecycleState::Stopped => {
                    self.sysproxy_was_active_on_crash
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                }
                CoreLifecycleState::Crashed { .. } => {
                    let _ = rt.state.traffic_stats.flush_and_reset();
                    let was_active = rt.state.sysproxy_manager.is_active();
                    self.sysproxy_was_active_on_crash
                        .store(was_active, std::sync::atomic::Ordering::SeqCst);
                    if was_active {
                        let _ = rt.state.sysproxy_manager.restore_original();
                    }
                }
                _ => {}
            }
        }
    }
    fn on_auto_recovered(&self, s: &CoreStatusInfo) {
        let Some(rt) = self.rt.upgrade() else {
            return;
        };
        let cur = rt.state.core_manager.status();
        if cur.lifecycle != CoreLifecycleState::Running || cur.instance_id != s.instance_id {
            return;
        }
        if self
            .sysproxy_was_active_on_crash
            .swap(false, std::sync::atomic::Ordering::SeqCst)
            && !rt.state.core_manager.is_active_session_tun()
        {
            if let Some(port) = cur.local_sysproxy_port.or(cur.actual_mixed_port) {
                let _ = rt
                    .state
                    .sysproxy_manager
                    .set_proxy(&format!("127.0.0.1:{port}"), None);
            }
        }
    }
}

pub fn open(ctx: &Context, cmd: &Cmd, online: bool) -> Result<Runtime> {
    ipc::directory(&ctx.dir)?;
    let _guard = ipc::lock(&ctx.dir.join(".key.lock"))?;
    let (mode, migrate) = match cmd {
        Cmd::Init {
            key_mode,
            migrate_to_keyring,
            ..
        } => (key_mode.as_str(), *migrate_to_keyring),
        _ => ("auto", false),
    };
    let path = ctx.dir.join("novaproxy.db");
    let fresh = !keyring::exists(&path)?;
    for file in [
        "novaproxy.db",
        "novaproxy.db-shm",
        "novaproxy.db-wal",
        "runtime",
        "logs",
        "logs/novaproxy.log",
        "logs/events.jsonl",
        "cores.lock.json",
        "novaproxy.db-journal",
        "cores",
    ] {
        if ctx.dir.join(file).is_symlink() {
            return Err(Error(3, "拒绝数据目录中的符号链接".into()));
        }
    }
    let source = keyring::prepare_cli_master_key(ctx, mode, migrate)?;
    source.install();
    let db = Database::open(path)
        .map_err(|_| Error(4, "数据库无法打开，请检查密钥和文件权限".into()))?;
    if fresh {
        db.modify_app_settings_atomic(false, false, |s| {
            s.system_proxy = false;
            Ok((true, ()))
        })
        .safe("初始化设置失败")?
    }
    let app = db
        .get_app_settings_strict()
        .map_err(|_| Error(4, "设置解密失败，请检查密钥".into()))?;
    // Do not let a wrong external key create mixed-key rows in an existing GUI database.
    if !fresh {
        db.list_nodes()
            .map_err(|_| Error(4, "节点解密失败，请检查主密钥".into()))?;
        db.list_subscriptions()
            .map_err(|_| Error(4, "订阅解密失败，请检查主密钥".into()))?;
    }
    monitor::set_verbose_logging(app.should_enable_verbose_logging());
    let exe = std::env::current_exe()?;
    let bundled = runtime::resolve_cores_dir_from_candidates(
        exe.parent(),
        None,
        Path::new(env!("CARGO_MANIFEST_DIR")),
    );
    let core_manager = CoreManager::new(bundled, ctx.dir.join("runtime"));
    core_manager.set_override_cores_dir(ctx.dir.join("cores"));
    if online {
        core_manager.attach_log_writer(monitor::PersistentLogWriter::open(ctx.dir.join("logs"))?);
        let _ = tracing_subscriber::registry()
            .with(monitor::NovaTracingLayer::new(
                core_manager.logs_buffer().clone(),
            ))
            .try_init();
    }
    let state = AppState {
        traffic_stats: TrafficStatsRecorder::new(db.clone()),
        db,
        core_manager,
        sysproxy_manager: SystemProxyManager::new(),
        app_data_dir: ctx.dir.clone(),
        app_update_cancel: Default::default(),
        app_update_in_progress: Default::default(),
        exit_check_cancel: Default::default(),
        #[cfg(feature = "gui")]
        deep_link_tickets: Default::default(),
    };
    Ok(Runtime {
        state,
        online,
        socket: ctx.socket.clone(),
        mode: source.mode,
        key_path: source.path,
        serial: Mutex::new(()),
        closing: Default::default(),
    })
}

#[cfg(windows)]
mod win_inherit {
    use std::ffi::c_void;

    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;

    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn GetHandleInformation(h_object: *mut c_void, lpdw_flags: *mut u32) -> i32;
        fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
    }

    /// Temporarily clears `HANDLE_FLAG_INHERIT` on the parent's standard handles
    /// so spawning a detached background daemon never holds caller stdout/stderr
    /// pipes open on Windows (e.g. PowerShell `$x = & novaproxy-cli up` or
    /// Python `subprocess.run(..., capture_output=True)`).
    pub(super) struct NonInheritableStdioGuard {
        restored: Vec<*mut c_void>,
    }

    impl NonInheritableStdioGuard {
        pub(super) fn new() -> Self {
            let invalid = -1isize as *mut c_void;
            let mut restored = Vec::with_capacity(3);
            for kind in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                // SAFETY: GetStdHandle accepts documented Win32 standard handle constants.
                let handle = unsafe { GetStdHandle(kind) };
                if handle.is_null() || handle == invalid {
                    continue;
                }
                let mut flags = 0u32;
                // SAFETY: `handle` is non-null and not INVALID_HANDLE_VALUE, and `flags` is valid writable storage.
                let ok = unsafe { GetHandleInformation(handle, &mut flags) };
                if ok != 0 && (flags & HANDLE_FLAG_INHERIT) != 0 {
                    // SAFETY: clearing HANDLE_FLAG_INHERIT leaves the handle open and only prevents inheritance across CreateProcess.
                    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } != 0 {
                        restored.push(handle);
                    }
                }
            }
            Self { restored }
        }
    }

    impl Drop for NonInheritableStdioGuard {
        fn drop(&mut self) {
            for handle in self.restored.drain(..) {
                // SAFETY: restores HANDLE_FLAG_INHERIT on standard handles that were inheritable when this guard was constructed.
                unsafe {
                    SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
            }
        }
    }
}

pub async fn spawn(ctx: &Context) -> Result<ipc::Client> {
    ipc::directory(&ctx.dir)?;
    let _guard = ipc::lock(&ctx.dir.join(".spawn.lock")).ok();
    let mut child = None;
    if _guard.is_some() {
        if let Some(c) = ipc::connect(ctx).await? {
            return Ok(c);
        }
        let _keys = ipc::lock(&ctx.dir.join(".key.lock"))?;
        let key = keyring::prepare_cli_master_key(ctx, "auto", false)?;
        let stdin_mode = if key.mode == "passphrase" {
            Stdio::piped()
        } else {
            Stdio::null()
        };
        let mut p = Command::new(std::env::current_exe()?);
        p.arg("daemon")
            .arg("--auto-spawned")
            .arg("--data-dir")
            .arg(&ctx.dir)
            .arg("--socket")
            .arg(&ctx.socket)
            .stdin(stdin_mode)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(f) = &ctx.args.key_file {
            p.arg("--key-file").arg(f);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: the child captures no parent state. Between fork and exec
            // it only calls async-signal-safe setsid and reads errno on failure.
            unsafe {
                p.pre_exec(|| {
                    if libc::setsid() < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                });
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP (DETACHED_PROCESS conflicts with CREATE_NO_WINDOW).
            p.creation_flags(0x0800_0200);
        }
        let mut c = {
            #[cfg(windows)]
            let _no_inherit = win_inherit::NonInheritableStdioGuard::new();
            p.spawn()?
        };
        if let Some(mut input) = c.stdin.take() {
            if key.mode == "passphrase" {
                input.write_all(key.key.as_ref().ok_or_else(offline)?.as_slice())?
            }
        }
        child = Some(c);
    }
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Some(c) = ipc::connect(ctx).await? {
            return Ok(c);
        }
        if let Some(c) = child.as_mut() {
            if c.try_wait()?.is_some() {
                return Err(offline());
            }
        }
    }
    if let Some(mut c) = child {
        let _ = c.kill();
        let _ = c.wait();
    }
    Err(offline())
}

async fn refresh(rt: Arc<Runtime>) {
    subscription::run_scheduler(
        &rt.state.db,
        &rt.state.core_manager,
        Some(&rt.serial),
        |_| {},
    )
    .await;
}

pub async fn serve(ctx: &mut Context, auto: bool, start: Option<Up>) -> Result<u8> {
    ipc::directory(&ctx.dir)?;
    let _guard = ipc::lock(&ctx.dir.join(".daemon.lock"))?;
    let rt = Arc::new(open(ctx, &Cmd::Ping, true)?);
    drop(ctx.pass.take());
    let server = ipc::Server::bind(ctx, auto).await?;
    let s = &rt.state;
    s.core_manager
        .set_event_sink(Arc::new(Events::new(Arc::downgrade(&rt))));
    let health = Arc::new(HealthMonitor::new(s.db.clone(), s.core_manager.clone()));
    let h = health.clone();
    let net = Arc::new(
        NetworkChangeListener::with_telemetry(
            s.sysproxy_manager.clone(),
            s.core_manager.telemetry().clone(),
        )
        .with_core_activity(s.core_manager.clone())
        .with_change_callback(move || h.notify_network_or_resume_event("network_interface_change")),
    );
    let _ = net.clone().start();
    let monitor = health.clone().start();
    s.traffic_stats.start_loop(s.core_manager.clone());
    let subscriptions = tokio::spawn(refresh(rt.clone()));
    let quit = Arc::new(Notify::new());
    // Register all handlers before starting children. A signal during startup remains pending.
    #[cfg(unix)]
    let (mut term, mut interrupt, mut hangup) = {
        use tokio::signal::unix::{signal, SignalKind};
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
            signal(SignalKind::hangup())?,
        )
    };
    let signal = async {
        #[cfg(unix)]
        return tokio::select! {
            _=term.recv()=>0,
            _=interrupt.recv()=>130,
            _=hangup.recv()=>0,
        };
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            130
        }
    };
    tokio::pin!(signal);
    let mut tasks = tokio::task::JoinSet::new();
    let code = async {
        if let Some(up) = start {
            let reply = commands::execute(&rt, Cmd::Up(up)).await?;
            output::print(reply, ctx.args.json, false)
        }
        loop {
            tokio::select! {
                code=&mut signal=>break Ok(code),
                _=quit.notified()=>break Ok(0),
                Some(_)=tasks.join_next()=>{},
                accepted=server.listener.accept()=>{
                    let (stream,_)=accepted?;
                    if tasks.len()<64{
                        if let Ok(c)=server.accept(stream){
                            tasks.spawn(ipc::handle(c,rt.clone(),quit.clone(),auto));
                        }
                    }
                }
            }
        }
    }
    .await;
    s.exit_check_cancel.cancel_current();
    tasks.shutdown().await;
    health.stop();
    net.stop();
    monitor.abort();
    subscriptions.abort();
    let _ = tokio::join!(monitor, subscriptions);
    s.traffic_stats.stop();
    let _ = runtime::core_stop(&(), s).await;
    let _ = s.traffic_stats.flush_and_reset();
    if s.sysproxy_manager.is_active() {
        let _ = s.sysproxy_manager.restore_original();
    }
    s.core_manager.logs_buffer().flush_file_writer();
    drop(server);
    code
}
