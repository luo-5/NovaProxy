#[cfg(any(target_os = "android", test))]
use crate::core::CoreLifecycleState;
use crate::core::{CoreStartRequest, CoreStatusInfo};
use crate::model::DnsSettings;
use crate::monitor::{
    fetch_clash_traffic, test_nodes_batch_with_dns, CoreLogEntry, LatencyTestMode,
    DEFAULT_LATENCY_TEST_URL, DEFAULT_TCP_TIMEOUT_MS, DEFAULT_URL_TIMEOUT_MS,
};
use std::time::Duration;
use tauri::{AppHandle, State};
use tauri_plugin_android_vpn::{AndroidVpnExt, AndroidVpnStatus};
use tauri_plugin_ios_vpn::{IosVpnExt, IosVpnStatus};

#[cfg(target_os = "android")]
static ANDROID_TRAFFIC_NOTIFIER: parking_lot::Mutex<Option<tokio::sync::watch::Sender<()>>> =
    parking_lot::Mutex::new(None);

#[cfg(target_os = "android")]
pub(crate) fn stop_android_traffic_notifier() {
    *ANDROID_TRAFFIC_NOTIFIER.lock() = None;
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
pub(crate) fn stop_android_traffic_notifier() {}

#[cfg(target_os = "android")]
pub(crate) fn start_android_traffic_notifier(
    app: &AppHandle,
    state: &AppState,
    status: &CoreStatusInfo,
) {
    // Replacing or dropping this sender wakes even a notifier with no speed timer.
    let (owner, stopped) = tokio::sync::watch::channel(());
    *ANDROID_TRAFFIC_NOTIFIER.lock() = Some(owner);
    let app_handle = app.clone();
    let core_manager = state.core_manager.clone();
    let db = state.db.clone();
    let port = status
        .actual_clash_api_port
        .filter(|_| status.supports_clash_api);
    let secret = core_manager.active_clash_api_secret();

    tauri::async_runtime::spawn(android_notification_loop(
        db,
        stopped,
        core_manager.status_changes(),
        move || core_manager.status(),
        port,
        secret,
        move |update| {
            let _ = app_handle.android_vpn().update_traffic_notification(update);
        },
    ));
}

#[cfg(any(target_os = "android", test))]
async fn android_notification_loop(
    db: crate::storage::Database,
    mut stopped: tokio::sync::watch::Receiver<()>,
    mut status: tokio::sync::watch::Receiver<()>,
    current: impl Fn() -> CoreStatusInfo,
    port: Option<u16>,
    secret: Option<String>,
    notify: impl Fn(tauri_plugin_android_vpn::TrafficNotificationUpdate),
) {
    let mut nodes = db.node_edits();
    let mut subscriptions = db.subscription_changes();
    let mut settings = db.settings_changes();
    let mut label = None;
    let mut reload = true;
    let mut sample = true;
    let mut next_sample = tokio::time::Instant::now();
    loop {
        let cur = current();
        if stopped.has_changed().is_err() || cur.lifecycle != CoreLifecycleState::Running {
            break;
        }
        let mut renamed = false;
        if reload {
            // Subscribe before reading. A concurrent edit remains pending on the watch.
            if let Ok(name) = android_node_name(&db, cur.runtime_active_node_id.as_deref()) {
                renamed = label != name;
                label = name;
                reload = false;
            }
        }
        if sample || renamed {
            let snap = match port {
                Some(port) if sample => fetch_clash_traffic(port, secret.as_deref()).await,
                _ => Default::default(),
            };
            if stopped.has_changed().is_err() {
                break;
            }
            notify(tauri_plugin_android_vpn::TrafficNotificationUpdate {
                active_node_name: label.clone(),
                up_bps: snap.up,
                down_bps: snap.down,
                supports_speed: port.is_some(),
                preserve_rates: !sample,
            });
            if sample {
                next_sample = tokio::time::Instant::now() + Duration::from_secs(2);
            }
        }
        sample = false;
        tokio::select! {
            _ = stopped.changed() => break,
            _ = nodes.changed() => reload = true,
            _ = subscriptions.changed() => reload = true,
            _ = settings.changed(), if cur.runtime_active_node_id.is_none() => reload = true,
            _ = status.changed() => reload = true,
            _ = async { tokio::time::sleep_until(next_sample).await }, if port.is_some() => sample = true,
            _ = async { tokio::time::sleep(Duration::from_secs(30)).await }, if reload && port.is_none() => (),
        }
    }
}

#[cfg(any(target_os = "android", test))]
fn android_node_name(
    db: &crate::storage::Database,
    runtime_id: Option<&str>,
) -> crate::storage::StorageResult<Option<String>> {
    if let Some(id) = runtime_id {
        return db.runtime_node_name(id);
    }
    db.node_display_name(db.get_app_settings()?.active_node_id.as_deref())
}

#[cfg(target_os = "android")]
fn sync_android_tile_node_name(app: &AppHandle, state: &AppState, node_id: &str) {
    let node_name = state.db.runtime_node_name(node_id).ok().flatten();
    let _ = app.android_vpn().update_tile_state(node_name.as_deref());
    let status = state.core_manager.status();
    if matches!(status.lifecycle, CoreLifecycleState::Running) {
        let _ = app.android_vpn().update_traffic_notification(
            tauri_plugin_android_vpn::TrafficNotificationUpdate {
                active_node_name: node_name,
                up_bps: 0,
                down_bps: 0,
                supports_speed: status.supports_clash_api,
                preserve_rates: true,
            },
        );
    }
}

#[test]
fn android_notification_prefers_runtime_id_and_tracks_same_id_renames() {
    let db = crate::storage::Database::open_in_memory().unwrap();
    let preferred = crate::parser::parse_share_link("socks5://127.0.0.1:1080#preferred").unwrap();
    let runtime = crate::parser::parse_share_link("socks5://127.0.0.1:1081#runtime").unwrap();
    db.upsert_node(&preferred).unwrap();
    db.upsert_node(&runtime).unwrap();
    let mut settings = db.get_app_settings().unwrap();
    settings.active_node_id = Some(preferred.name.clone());
    db.save_app_settings(&settings).unwrap();
    assert_eq!(android_node_name(&db, None).unwrap(), Some(preferred.name));
    let (owner, stopped) = tokio::sync::watch::channel(());
    let (_live, status) = tokio::sync::watch::channel(());
    let (updates, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let listener = android_notification_loop(
        db.clone(),
        stopped,
        status,
        || CoreStatusInfo {
            lifecycle: CoreLifecycleState::Running,
            runtime_active_node_id: Some(runtime.id.clone()),
            ..Default::default()
        },
        None,
        None,
        |update| updates.send(update).unwrap(),
    );
    // A core with no traffic API should only wake on events. No timer driver is available.
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(async {
            tokio::pin!(listener);
            for expected in ["runtime", "renamed"] {
                if expected == "renamed" {
                    crate::service::nodes::edit(&db, &runtime.id, |n| n.name = "renamed".into())
                        .unwrap();
                }
                tokio::select! {
                    biased;
                    _ = &mut listener => panic!("notifier stopped unexpectedly"),
                    _ = tokio::task::yield_now() => (),
                }
                let update = rx.try_recv().unwrap();
                assert_eq!(update.active_node_name.as_deref(), Some(expected));
                assert_eq!(update.preserve_rates, expected == "renamed");
            }
            db.delete_node(&runtime.id).unwrap();
            crate::service::nodes::edit(&db, &preferred.id, |node| node.name = runtime.id.clone())
                .unwrap();
            assert_eq!(android_node_name(&db, Some(&runtime.id)).unwrap(), None);
            assert_eq!(
                db.node_display_name(Some(&runtime.id)).unwrap().as_deref(),
                Some(runtime.id.as_str())
            );
            drop(owner);
            tokio::select! {
                biased;
                _ = listener => (),
                _ = tokio::task::yield_now() => panic!("notifier stayed alive after stop"),
            }
        });
}

#[cfg(not(target_os = "android"))]
fn sync_android_tile_node_name(_app: &AppHandle, _state: &AppState, _node_id: &str) {}

use super::{run_blocking, AppState};
pub(crate) use crate::service::runtime::*;
impl Platform for AppHandle {
    fn stop_vpn(&self) {
        stop_android_vpn_if_active(self)
    }
    fn sync_vpn(&self, state: &AppState, status: &CoreStatusInfo) -> Result<(), String> {
        sync_android_vpn_after_start(self, state, status)
    }
    fn tile(&self, state: &AppState, id: &str) {
        sync_android_tile_node_name(self, state, id)
    }
}
pub(super) fn rollback_proxies_on_failure(app: &AppHandle, state: &AppState) {
    stop_android_vpn_if_active(app);
    if state.sysproxy_manager.is_active() {
        if let Err(e) = state.sysproxy_manager.restore_original() {
            tracing::warn!("Failed to restore system proxy on failure rollback: {}", e);
        }
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn extract_dns_ip_from_entry(entry: &str, allow_ipv6: bool) -> Option<String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Ok(parsed) = url::Url::parse(trimmed) {
        parsed.host_str()?.trim_matches(['[', ']']).to_string()
    } else if let Some(stripped) = trimmed.strip_prefix('[') {
        stripped.split(']').next()?.to_string()
    } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
        trimmed.to_string()
    } else if let Some((host, port)) = trimmed.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && !host.contains(':') {
            host.to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };

    let ip = candidate.parse::<std::net::IpAddr>().ok()?;
    if !allow_ipv6 && ip.is_ipv6() {
        return None;
    }
    Some(ip.to_string())
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(super) const ANDROID_VPN_VIRTUAL_DNS_V4: &str = "172.19.0.2";

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(super) fn select_android_vpn_tun_dns(
    hijack_dns: bool,
    active_remote: Option<&[String]>,
    dns: Option<&DnsSettings>,
    allow_ipv6: bool,
) -> String {
    if hijack_dns {
        // Use the virtual TUN peer IP instead of a public resolver (8.8.8.8 / 1.1.1.1) so Android 9+
        // Opportunistic Private DNS (DoT TCP/853) cannot bypass sing-box `hijack-dns`, Fake-IP,
        // AAAA suppression, and domestic/overseas DNS split routing.
        return ANDROID_VPN_VIRTUAL_DNS_V4.to_string();
    }
    select_android_vpn_dns(active_remote, dns, allow_ipv6)
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(super) fn select_android_vpn_dns(
    active_remote: Option<&[String]>,
    dns: Option<&DnsSettings>,
    allow_ipv6: bool,
) -> String {
    let pick_ip = |list: &[String]| -> Option<String> {
        list.iter()
            .find_map(|entry| extract_dns_ip_from_entry(entry, allow_ipv6))
    };

    let remote_is_domestic = active_remote
        .and_then(|list| list.first())
        .or_else(|| dns.and_then(|d| d.remote_dns.first()))
        .map(|entry| crate::generator::dns::is_domestic_dns_entry(entry))
        .unwrap_or(false);

    if let Some(ip) = active_remote.and_then(pick_ip) {
        return ip;
    }

    if remote_is_domestic {
        if let Some(ip) = dns.and_then(|d| pick_ip(&d.domestic_dns)) {
            return ip;
        }
        return "223.5.5.5".to_string();
    }

    if let Some(ip) = dns.and_then(|d| pick_ip(&d.remote_dns)) {
        return ip;
    }
    "1.1.1.1".to_string()
}

pub(crate) fn sync_android_vpn_after_start(
    app: &AppHandle,
    state: &AppState,
    status: &CoreStatusInfo,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        if !matches!(status.lifecycle, CoreLifecycleState::Running) {
            return Ok(());
        }
        let settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
        let vpn = app.android_vpn();
        // NP-P1-03: Respect Android Direct / local-port-only mode (`tun_mode == false`).
        if !settings.tun_mode {
            let _ = vpn.stop_vpn();
            return Ok(());
        }
        let use_root_mode = settings.android_root_mode;
        // Root availability is verified inside `start_vpn(root_mode = true)` to avoid double `su` prompts.
        if !use_root_mode && !vpn.prepare_vpn()? {
            return Err("Android VPN permission was denied by user".to_string());
        }
        let dns = state.db.get_dns_settings().ok();
        let active_remote = state.core_manager.active_effective_remote_dns();
        let effective_ipv6 = state.core_manager.active_effective_ipv6();
        let dns_server = Some(select_android_vpn_tun_dns(
            true,
            active_remote.as_deref(),
            dns.as_ref(),
            effective_ipv6,
        ));
        let port = status.actual_mixed_port.unwrap_or(settings.mixed_port);
        let log_file = Some(
            state
                .app_data_dir
                .join("logs")
                .join("hev-socks5-tunnel.log")
                .to_string_lossy()
                .to_string(),
        );
        let effective_log_level = settings.effective_log_level().as_str().to_string();
        let active_node_name =
            android_node_name(&state.db, status.runtime_active_node_id.as_deref())
                .ok()
                .flatten();
        vpn.start_vpn(tauri_plugin_android_vpn::StartVpnOptions {
            mixed_port: port,
            ipv6: effective_ipv6,
            mtu: 8500,
            dns_server,
            log_file,
            log_level: Some(effective_log_level),
            root_mode: use_root_mode,
            per_app_mode: Some(settings.android_per_app_mode.as_str().to_string()),
            per_app_packages: settings.android_per_app_packages.clone(),
            active_node_name,
        })?;
        start_android_traffic_notifier(app, state, status);
    }
    #[cfg(not(target_os = "android"))]
    let _ = (app, state, status);
    Ok(())
}

pub(super) fn stop_android_vpn_if_active(app: &AppHandle) {
    #[cfg(target_os = "android")]
    {
        stop_android_traffic_notifier();
        if let Err(err) = app.android_vpn().stop_vpn() {
            tracing::warn!("Failed to stop Android VpnService: {}", err);
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
}

#[tauri::command]
pub async fn core_start(
    app: AppHandle,
    state: State<'_, AppState>,
    request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    #[cfg(target_os = "ios")]
    {
        return super::ios_core::core_start(&app, &state, request).await;
    }
    #[cfg(not(target_os = "ios"))]
    crate::service::runtime::core_start(&app, &state, request).await
}
#[tauri::command]
pub async fn core_stop(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreStatusInfo, String> {
    #[cfg(target_os = "ios")]
    {
        return super::ios_core::core_stop(&app, &state).await;
    }
    #[cfg(not(target_os = "ios"))]
    crate::service::runtime::core_stop(&app, &state).await
}
#[tauri::command]
pub async fn core_restart(
    app: AppHandle,
    state: State<'_, AppState>,
    request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    #[cfg(target_os = "ios")]
    {
        return super::ios_core::core_restart(&app, &state, request).await;
    }
    #[cfg(not(target_os = "ios"))]
    crate::service::runtime::core_restart(&app, &state, request).await
}
#[tauri::command]
pub fn core_status(app: AppHandle, state: State<'_, AppState>) -> Result<CoreStatusInfo, String> {
    #[cfg(target_os = "ios")]
    {
        let _ = state;
        return super::ios_core::core_status(&app);
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = app;
        Ok(state.core_manager.status())
    }
}

#[tauri::command]
pub fn core_logs(
    state: State<'_, AppState>,
    since_seq: Option<u64>,
    limit: Option<usize>,
) -> Result<Vec<CoreLogEntry>, String> {
    Ok(state.core_manager.logs(since_seq, limit))
}

#[tauri::command]
pub fn core_clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    state.core_manager.clear_logs();
    Ok(())
}

#[tauri::command]
pub async fn test_node_latency(
    state: State<'_, AppState>,
    id: String,
    mode: Option<LatencyTestMode>,
    test_url: Option<String>,
) -> Result<Option<i64>, String> {
    crate::service::runtime::test_node_latency(&state, id, mode, test_url).await
}
#[tauri::command]
pub async fn test_all_nodes_latency(
    state: State<'_, AppState>,
    mode: Option<LatencyTestMode>,
    test_url: Option<String>,
) -> Result<Vec<(String, Option<i64>)>, String> {
    let db_read = state.db.clone();
    let (nodes, settings, dns_settings) = run_blocking(move || {
        let nodes = db_read.list_nodes().map_err(|e| e.to_string())?;
        let settings = db_read.get_app_settings().map_err(|e| e.to_string())?;
        let dns_settings = db_read.get_dns_settings().ok();
        Ok((nodes, settings, dns_settings))
    })
    .await?;
    let eff_mode = mode.unwrap_or(LatencyTestMode::Tcp);
    let url = test_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_LATENCY_TEST_URL);
    if eff_mode == LatencyTestMode::Url {
        crate::parser::validate_public_http_url(url, false)?;
    }
    let timeout = match eff_mode {
        LatencyTestMode::Tcp => Duration::from_millis(DEFAULT_TCP_TIMEOUT_MS),
        LatencyTestMode::Url => Duration::from_millis(DEFAULT_URL_TIMEOUT_MS),
    };

    Ok(test_nodes_batch_with_dns(
        &state.db,
        &state.core_manager,
        nodes,
        &settings,
        dns_settings.as_ref(),
        eff_mode,
        url,
        timeout,
    )
    .await)
}

#[tauri::command]
pub async fn select_active_node(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), String> {
    #[cfg(target_os = "ios")]
    {
        return super::ios_core::select_active_node(&app, &state, id).await;
    }
    #[cfg(not(target_os = "ios"))]
    hot_switch_or_restart_node(&app, &state, id).await
}
#[tauri::command]
pub async fn get_core_traffic(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "ios")]
    let clash_creds = {
        let _ = &state;
        super::ios_core::resolve_clash_api_credentials()
    };
    #[cfg(not(target_os = "ios"))]
    let clash_creds = resolve_running_clash_api(&state);
    let Some((port, secret)) = clash_creds else {
        return Ok(serde_json::json!({ "up": 0, "down": 0 }));
    };
    let snap = fetch_clash_traffic(port, secret.as_deref()).await;
    serde_json::to_value(snap).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_traffic_stats(
    state: State<'_, AppState>,
    days: Option<u32>,
) -> Result<crate::storage::TrafficStatsSummary, String> {
    let recorder = state.traffic_stats.clone();
    let window = days.unwrap_or(7);
    run_blocking(move || recorder.query_summary(window)).await
}

#[tauri::command]
pub async fn clear_traffic_stats(state: State<'_, AppState>) -> Result<(), String> {
    let recorder = state.traffic_stats.clone();
    run_blocking(move || recorder.clear_all()).await
}

#[tauri::command]
pub async fn get_core_connections(
    state: State<'_, AppState>,
    expected_instance_id: Option<u64>,
) -> Result<serde_json::Value, String> {
    state
        .core_manager
        .connection_snapshot(expected_instance_id)
        .await
        .map(std::sync::Arc::unwrap_or_clone)
}

#[tauri::command]
pub async fn close_core_connection(
    state: State<'_, AppState>,
    id: Option<String>,
    expected_instance_id: Option<u64>,
) -> Result<(), String> {
    state
        .core_manager
        .close_connection(expected_instance_id, id.as_deref())
        .await
}

#[tauri::command]
pub fn prepare_android_vpn(app: AppHandle) -> Result<bool, String> {
    app.android_vpn().prepare_vpn()
}

#[tauri::command]
pub fn get_android_vpn_status(app: AppHandle) -> Result<AndroidVpnStatus, String> {
    app.android_vpn().get_vpn_status()
}

#[tauri::command]
pub fn prepare_ios_vpn(app: AppHandle) -> Result<bool, String> {
    app.ios_vpn().prepare_vpn()
}

#[tauri::command]
pub fn get_ios_vpn_status(app: AppHandle) -> Result<IosVpnStatus, String> {
    app.ios_vpn().get_vpn_status()
}
