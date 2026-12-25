pub mod commands;
pub mod core;
pub mod generator;
pub mod model;
pub mod monitor;
pub mod parser;
pub mod storage;
pub mod system;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use commands::preview_deep_link_subscription;
use commands::AppState;
use core::{CoreEventSink, CoreManager, CoreStatusInfo};
use monitor::{
    set_verbose_logging, CoreLogEntry, HealthMonitor, NovaTracingLayer, PersistentLogWriter,
    TrafficStatsRecorder,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use storage::Database;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use system::{
    acquire_single_instance_with_retry, can_use_tun_on_host, extract_deep_link_from_args,
    has_cli_flag, register_url_schemes_with_options, SingleInstanceGuard, SingleInstanceOutcome,
};
use system::{NetworkChangeListener, SystemProxyManager};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::menu::{MenuBuilder, MenuItemBuilder};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent};
#[cfg(target_os = "android")]
use tauri_plugin_android_vpn::AndroidVpnExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

struct TauriEventSink {
    app_handle: AppHandle,
}

impl CoreEventSink for TauriEventSink {
    fn on_log(&self, entry: &CoreLogEntry) {
        // Avoid waking up a tray-hidden desktop WebView with live log events;
        // logs remain safely buffered in LogRingBuffer and disk files.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(win) = self.app_handle.get_webview_window("main") {
            if matches!(win.is_visible(), Ok(false)) {
                return;
            }
        }
        let _ = self.app_handle.emit("core://log", entry);
    }

    fn on_status_change(&self, status: &CoreStatusInfo) {
        let _ = self.app_handle.emit("core://status", status);
        // Automatically roll back system proxy / Android VPN on unexpected crash so the host
        // never gets stranded pointing at a dead loopback port, and re-sync system proxy if
        // auto-recovery reassigned the mixed inbound port.
        if let Some(state) = self.app_handle.try_state::<AppState>() {
            match status.lifecycle {
                core::CoreLifecycleState::Crashed { .. } => {
                    if state.sysproxy_manager.is_active() {
                        if let Err(err) = state.sysproxy_manager.restore_original() {
                            tracing::warn!(
                                "Failed to restore system proxy after core crash: {}",
                                err
                            );
                        }
                    }
                    #[cfg(target_os = "android")]
                    {
                        commands::stop_android_traffic_notifier();
                        if let Err(err) = self.app_handle.android_vpn().stop_vpn() {
                            tracing::warn!("Failed to stop Android VPN after core crash: {}", err);
                        }
                    }
                }
                core::CoreLifecycleState::Running => {
                    if let Ok(settings) = state.db.get_app_settings() {
                        if settings.system_proxy && !settings.tun_mode {
                            let port = status
                                .local_sysproxy_port
                                .or(status.actual_mixed_port)
                                .unwrap_or(settings.mixed_port);
                            let srv = format!("127.0.0.1:{}", port);
                            if let Err(err) = state.sysproxy_manager.set_proxy(&srv, None) {
                                tracing::warn!(
                                    "Failed to re-sync system proxy after core recovery: {}",
                                    err
                                );
                            }
                        }
                        #[cfg(target_os = "android")]
                        if settings.tun_mode {
                            if let Err(err) = commands::sync_android_vpn_after_start(
                                &self.app_handle,
                                &state,
                                status,
                            ) {
                                tracing::warn!(
                                    "Failed to re-sync Android VPN after core recovery: {}",
                                    err
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

struct RuntimeHandles {
    health_monitor: Arc<HealthMonitor>,
    net_listener: Arc<NetworkChangeListener>,
    traffic_stats: TrafficStatsRecorder,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    single_instance: parking_lot::Mutex<Option<SingleInstanceGuard>>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    app_data_dir: PathBuf,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    deep_link_handle: Arc<OnceLock<AppHandle>>,
    shutdown_done: AtomicBool,
}

pub(crate) fn release_single_instance_lock(app: &AppHandle) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Some(handles) = app.try_state::<RuntimeHandles>() {
        if let Some(guard) = handles.single_instance.lock().as_ref() {
            guard.release_lock();
        }
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = app;
}

pub(crate) fn reacquire_single_instance_lock(app: &AppHandle) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Some(handles) = app.try_state::<RuntimeHandles>() {
        let mut slot = handles.single_instance.lock();
        let needs_reacquire = slot.as_ref().map(|g| g.listen_port() == 0).unwrap_or(true);
        if needs_reacquire {
            let cb_handle = handles.deep_link_handle.clone();
            if let Ok(SingleInstanceOutcome::Primary(guard)) = acquire_single_instance_with_retry(
                &handles.app_data_dir,
                None,
                false,
                move |incoming_uri| {
                    if let Some(app) = cb_handle.get() {
                        handle_incoming_deep_link(app, incoming_uri);
                    }
                },
            ) {
                *slot = Some(guard);
            }
        }
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = app;
}

static PANIC_SYSPROXY: OnceLock<SystemProxyManager> = OnceLock::new();
static PENDING_DEEP_LINKS: OnceLock<parking_lot::Mutex<Vec<String>>> = OnceLock::new();

fn pending_deep_links_queue() -> &'static parking_lot::Mutex<Vec<String>> {
    PENDING_DEEP_LINKS.get_or_init(|| parking_lot::Mutex::new(Vec::new()))
}

pub(crate) fn queue_pending_deep_link(uri: String) {
    let trimmed = uri.trim().to_string();
    if trimmed.is_empty() {
        return;
    }
    let mut q = pending_deep_links_queue().lock();
    if !q.contains(&trimmed) {
        q.push(trimmed);
    }
}

pub(crate) fn drain_pending_deep_links() -> Vec<String> {
    let mut q = pending_deep_links_queue().lock();
    std::mem::take(&mut *q)
}

fn install_sysproxy_panic_hook(sysproxy: SystemProxyManager) {
    let _ = PANIC_SYSPROXY.set(sysproxy);
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(sp) = PANIC_SYSPROXY.get() {
            let _ = sp.restore_original();
        }
        previous_hook(info);
    }));
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn focus_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn handle_incoming_deep_link(app: &AppHandle, uri: Option<String>) {
    focus_main_window(app);
    if let Some(raw_uri) = uri {
        let Some(state) = app.try_state::<AppState>() else {
            // B-08: AppState/DB not yet managed (warm startup race); buffer for frontend drain
            queue_pending_deep_link(raw_uri);
            return;
        };
        match preview_deep_link_subscription(&state.db, &state.deep_link_tickets, &raw_uri) {
            Ok(Some(pending)) => {
                let _ = app.emit("app://deep-link", &pending);
            }
            Ok(None) => {
                tracing::warn!(
                    "Ignored unrecognized deep-link URI: {}",
                    parser::redact_url_query(&raw_uri)
                );
            }
            Err(err) => {
                tracing::error!("Failed to parse deep-link subscription: {}", err);
            }
        }
    }
}

fn perform_graceful_shutdown(app: &AppHandle) {
    if let Some(handles) = app.try_state::<RuntimeHandles>() {
        if handles.shutdown_done.swap(true, Ordering::SeqCst) {
            return;
        }
        handles.health_monitor.stop();
        handles.net_listener.stop();
        handles.traffic_stats.stop();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(ref guard) = *handles.single_instance.lock() {
            guard.shutdown();
        }
    }

    #[cfg(target_os = "android")]
    if let Ok(status) = app.android_vpn().get_vpn_status() {
        if status.running {
            let _ = app.android_vpn().stop_vpn();
        }
    }

    if let Some(state) = app.try_state::<AppState>() {
        let cm = state.core_manager.clone();
        let sp = state.sysproxy_manager.clone();
        tauri::async_runtime::block_on(async move {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(4), cm.stop()).await;
        });
        let _ = sp.restore_original();
    } else if let Some(sp) = PANIC_SYSPROXY.get() {
        let _ = sp.restore_original();
    }
}

fn dir_has_core_binary(dir: &std::path::Path) -> bool {
    [
        model::CoreType::SingBox,
        model::CoreType::Mihomo,
        model::CoreType::Xray,
    ]
    .iter()
    .any(|core| dir.join(core.binary_name()).is_file())
}

fn resolve_cores_dir_from_candidates(
    exe_dir: Option<&std::path::Path>,
    resource_dir: Option<&std::path::Path>,
    manifest_dir: &std::path::Path,
) -> PathBuf {
    let mut candidates = Vec::with_capacity(5);
    if let Some(dir) = exe_dir {
        candidates.push(dir.join("resources").join("cores"));
        candidates.push(dir.join("cores"));
    }
    if let Some(dir) = resource_dir {
        candidates.push(dir.join("resources").join("cores"));
        candidates.push(dir.join("cores"));
    }
    candidates.push(manifest_dir.join("resources").join("cores"));

    if let Some(found) = candidates.iter().find(|p| dir_has_core_binary(p)) {
        return found.clone();
    }
    if let Some(found) = candidates.iter().find(|p| p.is_dir()) {
        return found.clone();
    }
    manifest_dir.join("resources").join("cores")
}

fn resolve_cores_dir(app: &tauri::App) -> PathBuf {
    #[cfg(target_os = "android")]
    if let Ok(Some(native_dir)) = app.android_vpn().get_native_lib_dir() {
        let candidate = PathBuf::from(native_dir);
        if candidate.exists() {
            return candidate;
        }
    }

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let resource_dir = app.path().resource_dir().ok();
    resolve_cores_dir_from_candidates(
        exe_dir.as_deref(),
        resource_dir.as_deref(),
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

const APP_DATA_DIR_NAME: &str = "NovaProxy";

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let (
        desktop_data_dir,
        initial_deep_link,
        is_elevated_relaunch,
        enable_tun_flag,
        auto_connect_flag,
        start_minimized_flag,
    ) = {
        let args: Vec<String> = std::env::args().collect();
        // B-09: Respect --data-dir <path> passed during pkexec/osascript elevated relaunch
        // so root process never switches to /root and loses user's database.
        let cli_data_dir = args
            .windows(2)
            .find_map(|w| (w[0] == "--data-dir").then(|| PathBuf::from(&w[1])));
        let data_dir = cli_data_dir.unwrap_or_else(|| {
            dirs::data_local_dir()
                .unwrap_or_else(std::env::temp_dir)
                .join(APP_DATA_DIR_NAME)
        });
        (
            data_dir,
            extract_deep_link_from_args(&args),
            has_cli_flag(&args, "--elevated-relaunch"),
            has_cli_flag(&args, "--enable-tun"),
            has_cli_flag(&args, "--auto-connect"),
            has_cli_flag(&args, "--minimized"),
        )
    };
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Err(err) = std::fs::create_dir_all(&desktop_data_dir) {
        eprintln!("Failed to create app data directory: {}", err);
        return;
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    let (
        initial_deep_link,
        is_elevated_relaunch,
        enable_tun_flag,
        auto_connect_flag,
        start_minimized_flag,
    ): (Option<String>, bool, bool, bool, bool) = (None, false, false, false, false);
    let _ = (is_elevated_relaunch, start_minimized_flag);

    let deferred_app_handle: Arc<OnceLock<AppHandle>> = Arc::new(OnceLock::new());
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let callback_handle = deferred_app_handle.clone();

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let single_instance_guard = match acquire_single_instance_with_retry(
        &desktop_data_dir,
        initial_deep_link.as_deref(),
        is_elevated_relaunch,
        move |incoming_uri| {
            if let Some(app) = callback_handle.get() {
                handle_incoming_deep_link(app, incoming_uri);
            } else if let Some(uri) = incoming_uri {
                queue_pending_deep_link(uri);
            }
        },
    ) {
        Ok(SingleInstanceOutcome::ForwardedToExisting) => {
            return;
        }
        Ok(SingleInstanceOutcome::Primary(guard)) => Some(guard),
        Err(err) => {
            eprintln!("Single-instance guard unavailable: {}", err);
            None
        }
    };

    let sysproxy_manager = SystemProxyManager::new();
    install_sysproxy_panic_hook(sysproxy_manager.clone());

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let app_data_setup_opt = Some(desktop_data_dir);
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let app_data_setup_opt: Option<PathBuf> = None;

    let initial_link_setup = initial_deep_link;
    let handle_slot = deferred_app_handle.clone();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let deep_link_slot = deferred_app_handle;
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let mut guard_slot = single_instance_guard;

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_android_vpn::init())
        .setup(move |app| {
            let app_data_dir = match app_data_setup_opt {
                Some(dir) => dir,
                None => app
                    .path()
                    .app_local_data_dir()
                    .or_else(|_| app.path().app_data_dir())
                    .unwrap_or_else(|_| std::env::temp_dir().join(APP_DATA_DIR_NAME)),
            };
            std::fs::create_dir_all(&app_data_dir)?;
            storage::atomic::set_owner_only_dir_perms(&app_data_dir);

            #[cfg(target_os = "android")]
            {
                let key_b64 = app
                    .android_vpn()
                    .get_or_create_master_key()
                    .map_err(|e| {
                        std::io::Error::other(format!(
                            "Failed to load AndroidKeyStore master key: {e}"
                        ))
                    })?;
                storage::secrets::install_platform_key_base64(&key_b64).map_err(|e| {
                    std::io::Error::other(format!(
                        "Failed to install AndroidKeyStore master key: {e}"
                    ))
                })?;
            }

            let db_path = app_data_dir.join("novaproxy.db");
            let db = Database::open(&db_path)
                .map_err(|e| std::io::Error::other(format!("Failed to open database: {}", e)))?;

            // Defer 24h-throttled database integrity verification & VACUUM INTO snapshot backup
            // off the synchronous setup path (and after initial UI burst) using a detached RO WAL
            // connection so first paint and foreground IPCs are never blocked.
            {
                let bg_db = db.clone();
                let backup_path = app_data_dir.join("novaproxy.backup.db");
                let _ = std::thread::Builder::new()
                    .name("novaproxy-db-maintenance".to_string())
                    .spawn(move || {
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        let backup_fresh = match std::fs::metadata(&backup_path)
                            .and_then(|m| m.modified())
                        {
                            Ok(mtime) => match mtime.elapsed() {
                                Ok(age) => age < std::time::Duration::from_secs(24 * 3600),
                                // Future mtime (wall-clock rolled backwards): treat conservatively as fresh
                                Err(_) => true,
                            },
                            Err(_) => false,
                        };
                        if backup_fresh {
                            return;
                        }
                        match bg_db.check_integrity() {
                            Ok(true) => {
                                if let Err(err) = bg_db.backup_database(&backup_path) {
                                    tracing::warn!(
                                        target: "novaproxy::storage",
                                        error = %err,
                                        "Failed to create background database snapshot backup"
                                    );
                                }
                            }
                            Ok(false) => {
                                tracing::warn!(
                                    target: "novaproxy::storage",
                                    "SQLite integrity_check failed; preserving existing backup without overwriting"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    target: "novaproxy::storage",
                                    error = %err,
                                    "SQLite integrity_check error; skipping backup overwrite"
                                );
                            }
                        }
                    });
            }

            let cores_dir = resolve_cores_dir(app);
            let work_dir = app_data_dir.join("runtime");
            let core_manager = CoreManager::new(cores_dir, work_dir);

            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            core_manager.set_override_cores_dir(app_data_dir.join("cores"));

            let settings_read = db.get_app_settings_strict();
            #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(unused_mut))]
            let mut loaded_settings: crate::model::AppSettings = settings_read.unwrap_or_default();
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if enable_tun_flag
                && (can_use_tun_on_host(&core_manager.cores_dir())
                    || can_use_tun_on_host(&core_manager.effective_updater_cores_dir()))
            {
                // Never overwrite a quarantined corrupt row on boot; only persist if DB row was valid
                if db.get_app_settings_strict().is_ok() {
                    let _ = db.modify_app_settings_atomic(false, false, |s| {
                        s.tun_mode = true;
                        s.system_proxy = false;
                        Ok((true, ()))
                    });
                }
                loaded_settings.tun_mode = true;
                loaded_settings.system_proxy = false;
            }
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let _ = enable_tun_flag;

            set_verbose_logging(loaded_settings.should_enable_verbose_logging());

            // Initialize persistent rolling log files + tracing layer before starting monitors
            let log_dir = app_data_dir.join("logs");
            match PersistentLogWriter::open(&log_dir) {
                Ok(writer) => core_manager.attach_log_writer(writer),
                Err(err) => eprintln!("Failed to initialize persistent log writer: {}", err),
            }
            let _ = tracing_subscriber::registry()
                .with(NovaTracingLayer::new(core_manager.logs_buffer().clone()))
                .try_init();

            let sink = Arc::new(TauriEventSink {
                app_handle: app.handle().clone(),
            });
            core_manager.set_event_sink(sink);

            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                let register_clash = db
                    .get_app_settings()
                    .map(|s| s.register_clash_scheme)
                    .unwrap_or(false);
                let _ = register_url_schemes_with_options(register_clash);
            }

            // Background monitors: active node health probe & network interface changes
            let failover_app = app.handle().clone();
            let alert_app = app.handle().clone();
            let health_monitor = Arc::new(
                HealthMonitor::new(db.clone(), core_manager.clone())
                    .with_failover_callback(move |event, restarted_status| {
                        let _ = failover_app.emit("core://failover", event);
                        if let Some(status) = restarted_status {
                            if let Some(state) = failover_app.try_state::<AppState>() {
                                commands::sync_sysproxy_after_start(&state, status);
                                let _ = commands::sync_android_vpn_after_start(
                                    &failover_app,
                                    &state,
                                    status,
                                );
                            }
                        }
                    })
                    .with_health_alert_callback(move |alert| {
                        let _ = alert_app.emit("core://health-alert", alert);
                    }),
            );
            tauri::async_runtime::spawn(health_monitor.clone().run_loop());

            // NP-P2-02: Lightweight background subscription auto-refresh scheduler.
            // Runs one startup pass (15s after boot) for subscriptions configured as
            // `SUBSCRIPTION_REFRESH_ON_STARTUP`, then checks every 5 minutes and refreshes
            // at most one overdue periodic subscription per tick (anti-storm).
            {
                let sub_db = db.clone();
                let sub_cm = core_manager.clone();
                let sub_app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                    if let Ok(subs) = sub_db.list_subscriptions() {
                        let now_secs = chrono::Utc::now().timestamp();
                        for sub in subs {
                            if !should_auto_refresh_subscription(&sub, now_secs, true) {
                                continue;
                            }
                            match commands::refresh_subscription_by_id(&sub_db, &sub_cm, &sub.id)
                                .await
                            {
                                Ok(_) => {
                                    let _ = sub_app.emit("subscription://auto-refreshed", &sub.id);
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        target: "novaproxy::subscription",
                                        subscription_id = %sub.id,
                                        error = %err,
                                        "Startup subscription refresh failed"
                                    );
                                }
                            }
                        }
                    }

                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    // Consume the immediate initial tick so periodic checks begin 5 minutes later.
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let now_secs = chrono::Utc::now().timestamp();
                        let Ok(subs) = sub_db.list_subscriptions() else {
                            continue;
                        };
                        for sub in subs {
                            if !should_auto_refresh_subscription(&sub, now_secs, false) {
                                continue;
                            }
                            match commands::refresh_subscription_by_id(&sub_db, &sub_cm, &sub.id)
                                .await
                            {
                                Ok(_) => {
                                    let _ = sub_app.emit("subscription://auto-refreshed", &sub.id);
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        target: "novaproxy::subscription",
                                        subscription_id = %sub.id,
                                        error = %err,
                                        "Background subscription auto-refresh failed"
                                    );
                                }
                            }
                            // Refresh at most one overdue subscription per tick (anti-storm).
                            break;
                        }
                    }
                });
            }

            let hm_for_net = health_monitor.clone();
            let net_listener = Arc::new(
                NetworkChangeListener::with_telemetry(
                    sysproxy_manager.clone(),
                    core_manager.telemetry().clone(),
                )
                .with_change_callback(move || {
                    hm_for_net.notify_network_or_resume_event("network_interface_change");
                }),
            );
            if let Err(err) = net_listener.clone().start() {
                tracing::error!(error = %err, "Failed to start network change listener");
            }

            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                let toggle_i =
                    MenuItemBuilder::with_id("toggle", "Show / Hide Window").build(app)?;
                let quit_i = MenuItemBuilder::with_id("quit", "Exit").build(app)?;
                let menu = MenuBuilder::new(app)
                    .item(&toggle_i)
                    .separator()
                    .item(&quit_i)
                    .build()?;

                let mut tray_builder = TrayIconBuilder::new().menu(&menu).tooltip("NovaProxy");
                if let Some(icon) = app.default_window_icon().cloned().or_else(|| {
                    image::load_from_memory(include_bytes!("../icons/tray.png"))
                        .ok()
                        .map(|img| {
                            let rgba = img.to_rgba8();
                            let (w, h) = rgba.dimensions();
                            tauri::image::Image::new_owned(rgba.into_raw(), w, h)
                        })
                }) {
                    tray_builder = tray_builder.icon(icon);
                }
                let _tray = tray_builder
                    .on_menu_event(|app, event| match event.id().as_ref() {
                        "quit" => {
                            perform_graceful_shutdown(app);
                            app.exit(0);
                        }
                        "toggle" => {
                            if let Some(win) = app.get_webview_window("main") {
                                let visible_and_unminimized = win.is_visible().unwrap_or(false)
                                    && !win.is_minimized().unwrap_or(false);
                                if visible_and_unminimized {
                                    let _ = win.hide();
                                } else {
                                    let _ = win.unminimize();
                                    let _ = win.show();
                                    let _ = win.set_focus();
                                }
                            }
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(win) = app.get_webview_window("main") {
                                let visible_and_unminimized = win.is_visible().unwrap_or(false)
                                    && !win.is_minimized().unwrap_or(false);
                                if visible_and_unminimized {
                                    let _ = win.hide();
                                } else {
                                    let _ = win.unminimize();
                                    let _ = win.show();
                                    let _ = win.set_focus();
                                }
                            }
                        }
                    })
                    .build(app)?;
            }

            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if start_minimized_flag {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            let traffic_stats = TrafficStatsRecorder::new(db.clone());
            traffic_stats.start_loop(core_manager.clone());

            let app_data_dir_for_handles = app_data_dir.clone();
            let _ = &app_data_dir_for_handles;
            app.manage(AppState {
                db,
                core_manager,
                sysproxy_manager: sysproxy_manager.clone(),
                traffic_stats: traffic_stats.clone(),
                app_data_dir,
                app_update_cancel: Arc::new(AtomicBool::new(false)),
                app_update_in_progress: Arc::new(AtomicBool::new(false)),
                exit_check_cancel: crate::monitor::ExitCheckCancelStore::default(),
                deep_link_tickets: commands::DeepLinkTicketStore::default(),
            });

            app.manage(RuntimeHandles {
                health_monitor,
                net_listener,
                traffic_stats,
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                single_instance: parking_lot::Mutex::new(guard_slot.take()),
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                app_data_dir: app_data_dir_for_handles,
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                deep_link_handle: deep_link_slot,
                shutdown_done: AtomicBool::new(false),
            });

            let _ = handle_slot.set(app.handle().clone());

            if auto_connect_flag {
                let auto_app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                    let state = auto_app.state::<AppState>();
                    let _ = commands::core_start(auto_app.clone(), state, None).await;
                });
            }

            if let Some(uri) = initial_link_setup {
                // B-08: Buffer cold-start deep link so the frontend can reliably drain it once mounted
                queue_pending_deep_link(uri);
            }

            tracing::info!(
                os = std::env::consts::OS,
                arch = std::env::consts::ARCH,
                "NovaProxy runtime initialized"
            );

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_app_version,
            commands::get_platform_info,
            commands::core_default_config,
            commands::core_start,
            commands::core_stop,
            commands::core_restart,
            commands::core_status,
            commands::core_logs,
            commands::core_clear_logs,
            commands::get_telemetry_summary,
            commands::get_log_files,
            commands::read_log_file,
            commands::open_log_directory,
            commands::get_effective_runtime_config,
            commands::log_frontend_event,
            commands::export_diagnostic_bundle,
            commands::prepare_android_vpn,
            commands::get_android_vpn_status,
            commands::check_android_root_available,
            commands::cleanup_android_root_rules,
            commands::list_android_installed_apps,
            commands::take_android_pending_tile_action,
            commands::parse_link,
            commands::export_node_link,
            commands::parse_subscription_text,
            commands::import_clipboard_nodes,
            commands::import_config_file,
            commands::import_config_content,
            commands::list_groups,
            commands::list_nodes,
            commands::upsert_node,
            commands::delete_node,
            commands::list_subscriptions,
            commands::upsert_subscription,
            commands::delete_subscription,
            commands::refresh_subscription,
            commands::encode_node_qr,
            commands::decode_qr_image_base64,
            commands::scan_screen_qr,
            commands::read_clipboard_text,
            commands::write_clipboard_text,
            commands::scan_mobile_qr,
            commands::pick_mobile_qr_image,
            commands::get_routing_settings,
            commands::save_routing_settings,
            commands::get_default_scene_groups,
            commands::switch_scene_group_target,
            commands::simulate_routing_rule,
            commands::list_routing_rules,
            commands::upsert_routing_rule,
            commands::delete_routing_rule,
            commands::reorder_routing_rules,
            commands::get_dns_settings,
            commands::save_dns_settings,
            commands::generate_config,
            commands::get_sysproxy_status,
            commands::set_sysproxy,
            commands::is_process_elevated,
            commands::request_admin_relaunch,
            commands::get_autostart_status,
            commands::set_autostart_status,
            commands::handle_deep_link_url,
            commands::take_pending_deep_links,
            commands::confirm_deep_link_subscription,
            commands::cancel_deep_link_subscription,
            commands::get_app_settings,
            commands::save_app_settings,
            commands::patch_app_settings,
            commands::test_node_latency,
            commands::test_all_nodes_latency,
            commands::check_node_exit_health,
            commands::cancel_node_exit_check,
            commands::select_active_node,
            commands::get_core_traffic,
            commands::get_traffic_stats,
            commands::clear_traffic_stats,
            commands::get_core_connections,
            commands::close_core_connection,
            commands::get_service_status,
            commands::get_helper_service_info,
            commands::install_tun_service,
            commands::uninstall_tun_service,
            commands::check_wintun_status,
            commands::grant_tun_capabilities,
            commands::get_url_scheme_status,
            commands::set_clash_url_scheme,
            commands::get_core_versions,
            commands::check_core_update,
            commands::install_core_update,
            commands::get_components_health,
            commands::install_wintun_driver,
            commands::check_app_update,
            commands::download_and_install_app_update,
            commands::cancel_app_update_download,
            commands::check_database_integrity,
            commands::backup_database,
            commands::export_diagnostics_report,
        ]);

    match builder.build(tauri::generate_context!()) {
        Ok(app) => {
            app.run(|app_handle, event| match event {
                RunEvent::Exit => {
                    perform_graceful_shutdown(app_handle);
                }
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                RunEvent::Opened { urls } => {
                    for url in urls {
                        handle_incoming_deep_link(app_handle, Some(url.to_string()));
                    }
                }
                _ => {}
            });
        }
        Err(err) => {
            tracing::error!(error = %err, "Failed to initialize NovaProxy Tauri runtime");
            eprintln!("Failed to initialize NovaProxy Tauri runtime: {}", err);
            if let Some(sp) = PANIC_SYSPROXY.get() {
                let _ = sp.restore_original();
            }
        }
    }
}

/// Normalizes Unix timestamps stored as seconds (current) or legacy milliseconds into seconds.
fn normalize_unix_secs(raw: i64) -> i64 {
    if raw > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

/// Evaluates whether a subscription should be refreshed during the startup pass or a periodic tick.
/// Uses Unix seconds to match `subscriptions.updated_at` (`Utc::now().timestamp()`).
fn should_auto_refresh_subscription(
    sub: &model::Subscription,
    now_secs: i64,
    startup_pass: bool,
) -> bool {
    if !sub.enabled || sub.url.starts_with(crate::parser::LOCAL_CONFIG_URL_PREFIX) {
        return false;
    }
    let mins = sub
        .update_interval_mins
        .unwrap_or(model::SUBSCRIPTION_REFRESH_MANUAL);
    if mins == model::SUBSCRIPTION_REFRESH_MANUAL {
        return false;
    }
    if mins == model::SUBSCRIPTION_REFRESH_ON_STARTUP {
        return startup_pass;
    }
    if startup_pass {
        return false;
    }
    let interval_secs = (mins as i64).saturating_mul(60);
    let last_secs = normalize_unix_secs(sub.updated_at.unwrap_or(0));
    now_secs.saturating_sub(last_secs) >= interval_secs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sub(
        update_interval_mins: Option<u32>,
        updated_at: Option<i64>,
    ) -> model::Subscription {
        model::Subscription {
            id: "sub-1".to_string(),
            name: "Sample".to_string(),
            url: "https://example.com/sub".to_string(),
            enabled: true,
            user_agent: None,
            update_interval_mins,
            use_proxy: false,
            updated_at,
            upload: None,
            download: None,
            total: None,
            expire: None,
            home_url: None,
            sort_order: 0,
            allow_insecure_http: false,
        }
    }

    #[test]
    fn test_subscription_refresh_modes_and_seconds_unit() {
        let now = 1_800_000_000i64;

        // Manual (None or Some(0)) never auto-refreshes
        for mode in [None, Some(model::SUBSCRIPTION_REFRESH_MANUAL)] {
            let sub = sample_sub(mode, Some(0));
            assert!(!should_auto_refresh_subscription(&sub, now, true));
            assert!(!should_auto_refresh_subscription(&sub, now, false));
        }

        // Startup-only (Some(1)) refreshes only on startup pass
        let startup_sub = sample_sub(Some(model::SUBSCRIPTION_REFRESH_ON_STARTUP), Some(now));
        assert!(should_auto_refresh_subscription(&startup_sub, now, true));
        assert!(!should_auto_refresh_subscription(&startup_sub, now, false));

        // Disabled or local subscriptions never auto-refresh
        let mut disabled = sample_sub(Some(model::SUBSCRIPTION_REFRESH_ON_STARTUP), Some(0));
        disabled.enabled = false;
        assert!(!should_auto_refresh_subscription(&disabled, now, true));
        let mut local = sample_sub(Some(60), Some(0));
        local.url = format!("{}local.yaml", crate::parser::LOCAL_CONFIG_URL_PREFIX);
        assert!(!should_auto_refresh_subscription(&local, now, false));

        // Periodic (Some(720)): respects second-level timestamps (fixes ms vs s 5-min storm bug)
        let fresh_periodic = sample_sub(Some(720), Some(now - 300));
        assert!(!should_auto_refresh_subscription(
            &fresh_periodic,
            now,
            true
        ));
        assert!(!should_auto_refresh_subscription(
            &fresh_periodic,
            now,
            false
        ));

        let due_periodic = sample_sub(Some(720), Some(now - 720 * 60));
        assert!(should_auto_refresh_subscription(&due_periodic, now, false));

        // Legacy millisecond timestamps are normalized to seconds
        let fresh_ms = sample_sub(Some(720), Some((now - 300) * 1000));
        assert!(!should_auto_refresh_subscription(&fresh_ms, now, false));
        let due_ms = sample_sub(Some(720), Some((now - 720 * 60) * 1000));
        assert!(should_auto_refresh_subscription(&due_ms, now, false));
    }

    #[test]
    fn test_resolve_cores_dir_prefers_portable_exe_sibling() {
        let root =
            std::env::temp_dir().join(format!("novaproxy_cores_dir_test_{}", uuid::Uuid::new_v4()));
        let bin = model::CoreType::SingBox.binary_name();

        // Scenario A: portable exe sibling contains core binary, no resource_dir
        let exe_a = root.join("case_a").join("exe");
        let exe_a_cores = exe_a.join("resources").join("cores");
        std::fs::create_dir_all(&exe_a_cores).unwrap();
        std::fs::write(exe_a_cores.join(bin), b"stub").unwrap();
        let manifest_a = root.join("case_a").join("manifest");
        assert_eq!(
            resolve_cores_dir_from_candidates(Some(&exe_a), None, &manifest_a),
            exe_a_cores
        );

        // Scenario B: both exe sibling and resource_dir contain core binary -> exe sibling wins
        let exe_b = root.join("case_b").join("exe");
        let exe_b_cores = exe_b.join("resources").join("cores");
        let res_b = root.join("case_b").join("res");
        let res_b_cores = res_b.join("resources").join("cores");
        std::fs::create_dir_all(&exe_b_cores).unwrap();
        std::fs::create_dir_all(&res_b_cores).unwrap();
        std::fs::write(exe_b_cores.join(bin), b"portable").unwrap();
        std::fs::write(res_b_cores.join(bin), b"system").unwrap();
        let manifest_b = root.join("case_b").join("manifest");
        assert_eq!(
            resolve_cores_dir_from_candidates(Some(&exe_b), Some(&res_b), &manifest_b),
            exe_b_cores
        );

        // Scenario C: empty exe sibling dir does not shadow resource_dir with real binary
        let exe_c = root.join("case_c").join("exe");
        let exe_c_cores = exe_c.join("resources").join("cores");
        let res_c = root.join("case_c").join("res");
        let res_c_cores = res_c.join("resources").join("cores");
        std::fs::create_dir_all(&exe_c_cores).unwrap();
        std::fs::create_dir_all(&res_c_cores).unwrap();
        std::fs::write(res_c_cores.join(bin), b"system").unwrap();
        let manifest_c = root.join("case_c").join("manifest");
        assert_eq!(
            resolve_cores_dir_from_candidates(Some(&exe_c), Some(&res_c), &manifest_c),
            res_c_cores
        );

        // Scenario D: neither exe_dir nor resource_dir exists -> falls back to manifest_dir
        let exe_d = root.join("case_d").join("missing_exe");
        let res_d = root.join("case_d").join("missing_res");
        let manifest_d = root.join("case_d").join("manifest");
        assert_eq!(
            resolve_cores_dir_from_candidates(Some(&exe_d), Some(&res_d), &manifest_d),
            manifest_d.join("resources").join("cores")
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
