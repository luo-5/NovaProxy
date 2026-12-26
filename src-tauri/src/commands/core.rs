#[cfg(target_os = "android")]
use crate::core::CoreLifecycleState;
use crate::core::{CoreStartRequest, CoreStatusInfo};
use crate::model::DnsSettings;
use crate::monitor::{
    close_clash_connection, fetch_clash_connections, fetch_clash_traffic,
    test_nodes_batch_with_dns, CoreLogEntry, LatencyTestMode, DEFAULT_LATENCY_TEST_URL,
    DEFAULT_TCP_TIMEOUT_MS, DEFAULT_URL_TIMEOUT_MS,
};
use std::time::Duration;
use tauri::{AppHandle, State};
use tauri_plugin_android_vpn::{AndroidVpnExt, AndroidVpnStatus};

#[cfg(target_os = "android")]
static ANDROID_TRAFFIC_NOTIFY_GEN: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(target_os = "android")]
pub(crate) fn stop_android_traffic_notifier() {
    ANDROID_TRAFFIC_NOTIFY_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
    let gen = ANDROID_TRAFFIC_NOTIFY_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    let app_handle = app.clone();
    let core_manager = state.core_manager.clone();
    let db = state.db.clone();
    let supports_speed = status.supports_clash_api;
    let clash_port = status.actual_clash_api_port;
    let clash_secret = core_manager.active_clash_api_secret();
    let mut last_node_id = status.runtime_active_node_id.clone();
    let initial_node_name = android_node_name(&db, last_node_id.as_deref());

    tauri::async_runtime::spawn(async move {
        if !supports_speed {
            let _ = app_handle.android_vpn().update_traffic_notification(
                tauri_plugin_android_vpn::TrafficNotificationUpdate {
                    active_node_name: initial_node_name,
                    up_bps: 0,
                    down_bps: 0,
                    supports_speed: false,
                    preserve_rates: false,
                },
            );
            return;
        }
        let Some(port) = clash_port else {
            return;
        };
        let mut last_node = initial_node_name;
        loop {
            if ANDROID_TRAFFIC_NOTIFY_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen {
                break;
            }
            let cur = core_manager.status();
            if !matches!(cur.lifecycle, CoreLifecycleState::Running) {
                break;
            }
            if last_node_id != cur.runtime_active_node_id {
                last_node_id = cur.runtime_active_node_id;
                last_node = android_node_name(&db, last_node_id.as_deref());
            }
            let snap = fetch_clash_traffic(port, clash_secret.as_deref()).await;
            if ANDROID_TRAFFIC_NOTIFY_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen {
                break;
            }
            let _ = app_handle.android_vpn().update_traffic_notification(
                tauri_plugin_android_vpn::TrafficNotificationUpdate {
                    active_node_name: last_node.clone(),
                    up_bps: snap.up,
                    down_bps: snap.down,
                    supports_speed: true,
                    preserve_rates: false,
                },
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

#[cfg(target_os = "android")]
fn android_node_name(db: &crate::storage::Database, runtime_id: Option<&str>) -> Option<String> {
    let fallback = if runtime_id.is_none() {
        db.get_app_settings().ok()?.active_node_id
    } else {
        None
    };
    let id = runtime_id.or(fallback.as_deref()).map(str::trim);
    if let Some(node) = id.and_then(|id| db.get_node(id).ok().flatten()) {
        return Some(node.name);
    }
    // Legacy selections used display names, and an empty selection uses the first row.
    db.node_display_name(id).ok().flatten()
}

#[cfg(target_os = "android")]
fn sync_android_tile_node_name(app: &AppHandle, state: &AppState, node_id: &str) {
    let node_name = state.db.node_display_name(Some(node_id)).ok().flatten();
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
            android_node_name(&state.db, status.runtime_active_node_id.as_deref());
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
    crate::service::runtime::core_start(&app, &state, request).await
}
#[tauri::command]
pub async fn core_stop(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreStatusInfo, String> {
    crate::service::runtime::core_stop(&app, &state).await
}
#[tauri::command]
pub async fn core_restart(
    app: AppHandle,
    state: State<'_, AppState>,
    request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    crate::service::runtime::core_restart(&app, &state, request).await
}
#[tauri::command]
pub fn core_status(state: State<'_, AppState>) -> Result<CoreStatusInfo, String> {
    Ok(state.core_manager.status())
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
    hot_switch_or_restart_node(&app, &state, id).await
}
#[tauri::command]
pub async fn get_core_traffic(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let Some((port, secret)) = resolve_running_clash_api(&state) else {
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
pub async fn get_core_connections(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let Some((port, secret)) = resolve_running_clash_api(&state) else {
        return Ok(serde_json::json!({
            "downloadTotal": 0,
            "uploadTotal": 0,
            "connections": []
        }));
    };
    Ok(fetch_clash_connections(port, secret.as_deref()).await)
}

#[tauri::command]
pub async fn close_core_connection(
    state: State<'_, AppState>,
    id: Option<String>,
) -> Result<(), String> {
    let Some((port, secret)) = resolve_running_clash_api(&state) else {
        return Ok(());
    };
    close_clash_connection(port, secret.as_deref(), id.as_deref()).await
}

#[tauri::command]
pub fn prepare_android_vpn(app: AppHandle) -> Result<bool, String> {
    app.android_vpn().prepare_vpn()
}

#[tauri::command]
pub fn get_android_vpn_status(app: AppHandle) -> Result<AndroidVpnStatus, String> {
    app.android_vpn().get_vpn_status()
}
