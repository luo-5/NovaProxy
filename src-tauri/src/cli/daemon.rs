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
}

struct Events(std::sync::Weak<Runtime>);
impl CoreEventSink for Events {
    fn on_log(&self, _: &monitor::CoreLogEntry) {}
    fn on_status_change(&self, s: &CoreStatusInfo) {
        if let Some(rt) = self.0.upgrade() {
            match s.lifecycle {
                CoreLifecycleState::Crashed { .. } => {
                    let _ = rt.state.traffic_stats.flush_and_reset();
                    let _ = rt.state.sysproxy_manager.restore_original();
                }
                CoreLifecycleState::Running => runtime::sync_sysproxy_after_start(&rt.state, s),
                _ => {}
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
    })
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
        let mut p = Command::new(std::env::current_exe()?);
        p.arg("daemon")
            .arg("--auto-spawned")
            .arg("--data-dir")
            .arg(&ctx.dir)
            .arg("--socket")
            .arg(&ctx.socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(f) = &ctx.args.key_file {
            p.arg("--key-file").arg(f);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // setsid is async-signal-safe.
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
            p.creation_flags(0x08000008);
        }
        let mut c = p.spawn()?;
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
    let mut startup = true;
    tokio::time::sleep(Duration::from_secs(15)).await;
    loop {
        let s = &rt.state;
        if let Ok(subs) = s.db.list_subscriptions() {
            for sub in subs {
                if subscription::should_auto_refresh_subscription(
                    &sub,
                    chrono::Utc::now().timestamp(),
                    startup,
                ) {
                    let _guard = rt.serial.lock().await;
                    let _ =
                        subscription::refresh_subscription_by_id(&s.db, &s.core_manager, &sub.id)
                            .await;
                    if !startup {
                        break;
                    }
                }
            }
        }
        startup = false;
        tokio::time::sleep(Duration::from_secs(300)).await
    }
}

pub async fn serve(ctx: &mut Context, auto: bool, start: Option<Up>) -> Result<u8> {
    ipc::directory(&ctx.dir)?;
    let _guard = ipc::lock(&ctx.dir.join(".daemon.lock"))?;
    let rt = Arc::new(open(ctx, &Cmd::Ping, true)?);
    drop(ctx.pass.take());
    let server = ipc::Server::bind(ctx, auto).await?;
    let s = &rt.state;
    s.core_manager
        .set_event_sink(Arc::new(Events(Arc::downgrade(&rt))));
    let health = Arc::new(HealthMonitor::new(s.db.clone(), s.core_manager.clone()));
    let h = health.clone();
    let net = Arc::new(
        NetworkChangeListener::with_telemetry(
            s.sysproxy_manager.clone(),
            s.core_manager.telemetry().clone(),
        )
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
