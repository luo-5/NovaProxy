//! Tauri IPC commands
//! Thin bridge between frontend requests and backend services.

use crate::core::{
    check_app_update_with_fallback as fetch_app_release_update_with_fallback,
    default_minimal_singbox_config, download_app_update_installer_with_fallback,
    download_wintun_dll, summarize_components_health, AppReleaseCheckResult,
    AppUpdateInstallResult, AppUpdateProgress, ComponentsHealth, CoreBinaryStatus,
    CoreLifecycleState, CoreManager, CoreStartRequest, CoreStatusInfo, CoreUpdateCheckResult,
    CoreUpdateResult, CoreUpdater,
};
use crate::model::{
    AppSettings, CoreType, DnsSettings, LogLevel, NodeGroup, ProxyNode, RoutingSettings, RuleItem,
    Subscription,
};
use crate::monitor::{
    close_clash_connection, fetch_clash_connections, fetch_clash_traffic, list_log_files,
    read_log_file_tail, sanitize_log_message, set_verbose_logging, test_nodes_batch_with_dns,
    test_single_node_latency_with_dns_and_mihomo_name, CoreLogEntry, DiagnosticBundleResult,
    LatencyTestMode, LogFileInfo, LogStream, TelemetrySummary, DEFAULT_LATENCY_TEST_URL,
    DEFAULT_TCP_TIMEOUT_MS, DEFAULT_URL_TIMEOUT_MS,
};
use crate::parser::base64::decode_base64_permissive;
use crate::parser::qrcode::{
    decode_qr_from_image_bytes, decode_qr_from_screen, encode_node_qr_svg,
};
use crate::parser::{
    apply_userinfo_to_subscription, fetch_and_parse_subscription, import_local_config_into_db,
    node_to_share_link, parse_share_link, parse_subscription_content, LocalConfigImportResult,
    SubscriptionParseReport,
};
use crate::storage::Database;
use crate::system::{
    check_wintun_status_with_dirs, detect_platform_info,
    get_url_scheme_status as probe_url_scheme_status, is_autostart_enabled, is_elevated,
    parse_deep_link, query_service_state, relaunch_as_admin, set_autostart,
    set_clash_url_scheme as apply_clash_url_scheme, PlatformInfo, ServiceState, SysProxySnapshot,
    SystemProxyManager, UrlSchemeStatus, WintunStatus,
};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
#[cfg(target_os = "android")]
use tauri::Manager;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_android_vpn::{AndroidQrScanResult, AndroidVpnExt, AndroidVpnStatus};

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub core_manager: CoreManager,
    pub sysproxy_manager: SystemProxyManager,
    pub app_data_dir: PathBuf,
    pub app_update_cancel: Arc<AtomicBool>,
    pub app_update_in_progress: Arc<AtomicBool>,
}

/// Offloads blocking SQLite, filesystem, parsing, QR, or OS calls onto Tokio's blocking pool
/// so Tauri IPC commands never stall the UI / main event loop (especially on Android).
pub(crate) async fn run_blocking<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("Background task panicked: {e}"))?
}

#[tauri::command]
pub fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[tauri::command]
pub fn get_platform_info() -> PlatformInfo {
    detect_platform_info()
}

#[tauri::command]
pub fn core_default_config(mixed_port: Option<u16>) -> String {
    default_minimal_singbox_config(mixed_port.unwrap_or(7890))
}

fn find_target_node<'a>(
    nodes: &'a [ProxyNode],
    settings: &AppSettings,
    active_node_id: Option<&str>,
) -> Option<&'a ProxyNode> {
    let target_node_id = active_node_id.or(settings.active_node_id.as_deref());
    match target_node_id {
        Some(req_id) if !req_id.trim().is_empty() => {
            let trimmed = req_id.trim();
            nodes
                .iter()
                .find(|n| n.id == trimmed)
                .or_else(|| nodes.iter().find(|n| n.name.trim() == trimmed))
        }
        _ => nodes.first(),
    }
}

async fn resolve_target_node_ips(
    nodes: &[ProxyNode],
    settings: &AppSettings,
    dns: &DnsSettings,
    active_node_id: Option<&str>,
) -> Vec<std::net::IpAddr> {
    if !dns.auto_adapt_node_dns || !dns.enabled {
        return Vec::new();
    }
    let Some(node) = find_target_node(nodes, settings, active_node_id) else {
        return Vec::new();
    };
    let host = node
        .server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return Vec::new();
    }
    let port = if node.port > 0 { node.port } else { 443 };
    let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_millis(800),
        tokio::net::lookup_host((host, port)),
    )
    .await
    else {
        return Vec::new();
    };
    addrs.map(|addr| addr.ip()).take(8).collect()
}

pub(crate) fn sync_sysproxy_after_start(state: &AppState, status: &CoreStatusInfo) {
    if !matches!(status.lifecycle, CoreLifecycleState::Running) {
        return;
    }
    if let Ok(settings) = state.db.get_app_settings() {
        if settings.system_proxy {
            let port = status.actual_mixed_port.unwrap_or(settings.mixed_port);
            let srv = format!("127.0.0.1:{}", port);
            if let Err(e) = state.sysproxy_manager.set_proxy(&srv, None) {
                tracing::warn!("Failed to apply system proxy after core start: {}", e);
            }
        }
    }
}

/// Selects the safest fallback node when the previously active node was deleted/removed:
/// 1. Same subscription (preferring compatible region -> lowest positive latency -> `sort_order`)
/// 2. Compatible region across remaining nodes (never falling back from Overseas to ChinaMainland)
/// 3. First available node
pub(crate) fn pick_fallback_node<'a>(
    nodes: &'a [ProxyNode],
    preferred_sub_id: Option<&str>,
    preferred_region: Option<crate::generator::dns::NodeRegion>,
) -> Option<&'a ProxyNode> {
    use crate::generator::dns::{detect_node_region, is_domestic_or_lan_node, NodeRegion};

    if nodes.is_empty() {
        return None;
    }

    let region_compatible = |candidate: &ProxyNode| -> bool {
        let Some(pref) = preferred_region else {
            return true;
        };
        let cand_region = detect_node_region(&candidate.server, &[]);
        let cand_domestic = is_domestic_or_lan_node(candidate, &[]);
        match pref {
            NodeRegion::ChinaMainland => cand_region == NodeRegion::ChinaMainland || cand_domestic,
            NodeRegion::Overseas | NodeRegion::Unknown => {
                cand_region != NodeRegion::ChinaMainland && !cand_domestic
            }
        }
    };

    let rank_slice = |pool: Vec<&'a ProxyNode>| -> Option<&'a ProxyNode> {
        let mut ranked = pool;
        ranked.sort_by(|a, b| {
            let a_exact_reg = preferred_region
                .map(|r| detect_node_region(&a.server, &[]) == r)
                .unwrap_or(false);
            let b_exact_reg = preferred_region
                .map(|r| detect_node_region(&b.server, &[]) == r)
                .unwrap_or(false);
            b_exact_reg
                .cmp(&a_exact_reg)
                .then_with(
                    || match (a.latency.filter(|&v| v > 0), b.latency.filter(|&v| v > 0)) {
                        (Some(la), Some(lb)) => la.cmp(&lb),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    },
                )
                .then_with(|| a.sort_order.cmp(&b.sort_order))
        });
        ranked.into_iter().next()
    };

    if let Some(sub_id) = preferred_sub_id {
        let same_sub_compat: Vec<&ProxyNode> = nodes
            .iter()
            .filter(|n| n.subscription_id.as_deref() == Some(sub_id) && region_compatible(n))
            .collect();
        if let Some(chosen) = rank_slice(same_sub_compat) {
            return Some(chosen);
        }
    }

    if preferred_region.is_some() {
        // NP-P1-04: Region compatibility is a hard boundary — never fall back from Overseas to ChinaMainland.
        let compat_any: Vec<&ProxyNode> = nodes.iter().filter(|n| region_compatible(n)).collect();
        return rank_slice(compat_any);
    }

    rank_slice(nodes.iter().collect())
}

fn clear_stale_active_node(state: &AppState, deleted_node_id: Option<&str>) {
    if let Ok(mut settings) = state.db.get_app_settings() {
        let should_clear = match (deleted_node_id, settings.active_node_id.as_deref()) {
            (Some(target), Some(active)) => target == active,
            (None, Some(active)) => matches!(state.db.get_node(active), Ok(None)),
            _ => false,
        };
        if should_clear {
            settings.active_node_id = None;
            let _ = state.db.save_app_settings(&settings);
        }
    }
}

/// Keeps SQLite `active_node_id` in sync with a smart fallback node when `active_node_id`
/// was previously unset or stale (never blindly defaulting to `sort_order=0` domestic node
/// when overseas subscription nodes exist).
fn ensure_active_node_persisted_when_unset(state: &AppState) {
    if let (Ok(mut settings), Ok(nodes)) = (state.db.get_app_settings(), state.db.list_nodes()) {
        let valid_active = settings
            .active_node_id
            .as_deref()
            .is_some_and(|id| nodes.iter().any(|n| n.id == id));
        if !valid_active {
            if let Some(chosen) = pick_fallback_node(&nodes, None, None) {
                settings.active_node_id = Some(chosen.id.clone());
                let _ = state.db.save_app_settings(&settings);
            }
        }
    }
}

fn rollback_proxies_on_failure(app: &AppHandle, state: &AppState) {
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
fn select_android_vpn_dns(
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
        if !vpn.prepare_vpn()? {
            return Err("Android VPN permission was denied by user".to_string());
        }
        let dns = state.db.get_dns_settings().ok();
        let active_remote = state.core_manager.active_effective_remote_dns();
        let effective_ipv6 = state.core_manager.active_effective_ipv6();
        let dns_server = Some(select_android_vpn_dns(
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
        vpn.start_vpn(tauri_plugin_android_vpn::StartVpnOptions {
            mixed_port: port,
            ipv6: effective_ipv6,
            mtu: 8500,
            dns_server,
            log_file,
            log_level: Some(effective_log_level),
        })?;
    }
    #[cfg(not(target_os = "android"))]
    let _ = (app, state, status);
    Ok(())
}

fn stop_android_vpn_if_active(app: &AppHandle) {
    #[cfg(target_os = "android")]
    if let Err(err) = app.android_vpn().stop_vpn() {
        tracing::warn!("Failed to stop Android VpnService: {}", err);
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
}

/// On desktop platforms (Windows/Linux/macOS), if a lean install lacks an optional secondary core
/// (`xray` or `mihomo`) required by the selected node/protocol, automatically downloads and
/// SHA-256 verifies it on demand before launching the core.
/// Android is strictly W^X (nativeLibraryDir only) so this is a no-op there.
async fn ensure_required_cores_installed(
    state: &AppState,
    req: &CoreStartRequest,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        let _ = (state, req);
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    {
        let mut needed: Vec<CoreType> = Vec::with_capacity(2);
        if let Some(primary) = req.core_type {
            needed.push(primary);
        }
        if let Some(upstream) = req.upstream_core_type {
            if !needed.contains(&upstream) {
                needed.push(upstream);
            }
        }

        for core in needed {
            if state.core_manager.binary_path(core).exists() {
                continue;
            }
            tracing::info!(
                "Optional core '{}' not installed locally; downloading on demand with SHA-256 verification...",
                core
            );
            let updater = build_core_updater(state);
            let proxy_url = resolve_updater_proxy_url(state, None);
            updater
                .update_core(core, proxy_url.as_deref(), None)
                .await
                .map_err(|e| {
                    format!(
                        "Required core '{}' is not installed and automatic download failed: {}. You can install it manually in Settings -> Core Updates.",
                        core, e
                    )
                })?;
        }
        Ok(())
    }
}

async fn plan_core_request_with_auto_download(
    state: &AppState,
    explicit_core: Option<CoreType>,
    mixed_port: Option<u16>,
    allow_lan: Option<bool>,
    auto_port_fallback: Option<bool>,
    active_node_id: Option<&str>,
) -> Result<CoreStartRequest, String> {
    let app_settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
    let groups = state.db.list_groups().map_err(|e| e.to_string())?;
    let dns = state.db.get_dns_settings().map_err(|e| e.to_string())?;
    let mut routing = state.db.get_routing_settings().map_err(|e| e.to_string())?;
    routing.mode = app_settings.routing_mode;
    let resolved_ips = resolve_target_node_ips(&nodes, &app_settings, &dns, active_node_id).await;

    match state.core_manager.plan_start_request_with_resolved_ips(
        explicit_core,
        mixed_port,
        allow_lan,
        auto_port_fallback,
        &nodes,
        &groups,
        &app_settings,
        &dns,
        &routing,
        active_node_id,
        &resolved_ips,
    ) {
        Ok(req) => Ok(req),
        #[cfg(not(target_os = "android"))]
        Err(crate::core::ManagerError::Capability(
            crate::core::CapabilityError::NoAvailableCore { supported, .. },
        )) if !supported.is_empty() => {
            let needed = supported[0];
            tracing::info!(
                "Active node requires optional core '{}'; downloading on demand with SHA-256 check...",
                needed
            );
            let updater = build_core_updater(state);
            let proxy_url = resolve_updater_proxy_url(state, None);
            updater
                .update_core(needed, proxy_url.as_deref(), None)
                .await
                .map_err(|e| {
                    format!(
                        "Selected node requires '{}' which is not installed and automatic download failed: {}",
                        needed, e
                    )
                })?;
            state
                .core_manager
                .plan_start_request_with_resolved_ips(
                    explicit_core,
                    mixed_port,
                    allow_lan,
                    auto_port_fallback,
                    &nodes,
                    &groups,
                    &app_settings,
                    &dns,
                    &routing,
                    active_node_id,
                    &resolved_ips,
                )
                .map_err(|e| e.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
pub async fn core_start(
    app: AppHandle,
    state: State<'_, AppState>,
    request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    let mut req = request.unwrap_or_default();
    let auto_planned = req.config_json.is_none();
    if auto_planned {
        req = plan_core_request_with_auto_download(
            &state,
            req.core_type,
            req.mixed_port,
            req.allow_lan,
            req.auto_port_fallback,
            None,
        )
        .await?;
    }
    ensure_required_cores_installed(&state, &req).await?;
    let status = match state.core_manager.start(req).await {
        Ok(s) => s,
        Err(e) => {
            rollback_proxies_on_failure(&app, &state);
            return Err(e.to_string());
        }
    };
    if auto_planned {
        ensure_active_node_persisted_when_unset(&state);
    }
    sync_sysproxy_after_start(&state, &status);
    if let Err(err) = sync_android_vpn_after_start(&app, &state, &status) {
        let _ = state.core_manager.stop().await;
        rollback_proxies_on_failure(&app, &state);
        return Err(err);
    }
    Ok(status)
}

#[tauri::command]
pub async fn core_stop(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreStatusInfo, String> {
    // NP-P1-03: Stop core FIRST, then tear down Android VPN & desktop sysproxy so a failed core
    // stop never leaves traffic blackholed without an active VPN tunnel.
    let status = state.core_manager.stop().await.map_err(|e| e.to_string())?;
    stop_android_vpn_if_active(&app);
    if state.sysproxy_manager.is_active() {
        if let Err(e) = state.sysproxy_manager.restore_original() {
            tracing::warn!(
                "Failed to restore original system proxy on core stop: {}",
                e
            );
        }
    }
    Ok(status)
}

#[tauri::command]
pub async fn core_restart(
    app: AppHandle,
    state: State<'_, AppState>,
    request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    stop_android_vpn_if_active(&app);
    let mut req = request.unwrap_or_default();
    let auto_planned = req.config_json.is_none();
    if auto_planned {
        req = plan_core_request_with_auto_download(
            &state,
            req.core_type,
            req.mixed_port,
            req.allow_lan,
            req.auto_port_fallback,
            None,
        )
        .await?;
    }
    ensure_required_cores_installed(&state, &req).await?;
    let status = match state.core_manager.restart(req).await {
        Ok(s) => s,
        Err(e) => {
            rollback_proxies_on_failure(&app, &state);
            return Err(e.to_string());
        }
    };
    if auto_planned {
        ensure_active_node_persisted_when_unset(&state);
    }
    sync_sysproxy_after_start(&state, &status);
    if let Err(err) = sync_android_vpn_after_start(&app, &state, &status) {
        let _ = state.core_manager.stop().await;
        rollback_proxies_on_failure(&app, &state);
        return Err(err);
    }
    Ok(status)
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

// ==================== Phase P2: Share Links, Subscriptions & QR Code ====================

#[tauri::command]
pub async fn parse_link(uri: String) -> Result<ProxyNode, String> {
    run_blocking(move || parse_share_link(&uri).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn export_node_link(node: ProxyNode) -> Result<String, String> {
    run_blocking(move || node_to_share_link(&node).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn parse_subscription_text(content: String) -> Result<SubscriptionParseReport, String> {
    run_blocking(move || parse_subscription_content(&content).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn import_clipboard_nodes(
    state: State<'_, AppState>,
    content: String,
) -> Result<SubscriptionParseReport, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let mut report = parse_subscription_content(&content).map_err(|e| e.to_string())?;
        let parsed_nodes = report.nodes.clone();
        let saved = state
            .db
            .import_manual_nodes(report.nodes)
            .map_err(|e| e.to_string())?;
        report.groups = state
            .db
            .sync_groups(None, &parsed_nodes, &saved, report.groups)
            .map_err(|e| e.to_string())?;
        report.nodes = saved;
        state.core_manager.mark_config_dirty();
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn import_config_file(
    state: State<'_, AppState>,
    path: String,
) -> Result<LocalConfigImportResult, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        use std::io::Read as _;

        const MAX_LOCAL_CONFIG_BYTES: u64 = 10 * 1024 * 1024;
        const ALLOWED_EXTS: &[&str] = &["yaml", "yml", "json", "txt", "conf", "ini", "sub", "uri"];

        let p = std::path::Path::new(&path);
        let sym_meta = std::fs::symlink_metadata(p)
            .map_err(|e| format!("Failed to inspect config file: {e}"))?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return Err("Dropped item must be a regular non-symlink file".to_string());
        }
        let ext_ok = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| ALLOWED_EXTS.contains(&e.to_ascii_lowercase().as_str()))
            .unwrap_or(false);
        if !ext_ok {
            return Err(
                "Unsupported config file extension (allowed: .yaml, .yml, .json, .txt, .conf, .ini, .sub, .uri)"
                    .to_string(),
            );
        }
        if sym_meta.len() > MAX_LOCAL_CONFIG_BYTES {
            return Err("Local config file exceeds maximum size of 10 MiB".to_string());
        }
        let file =
            std::fs::File::open(p).map_err(|e| format!("Failed to open config file: {e}"))?;
        let mut buf = Vec::with_capacity(sym_meta.len().min(MAX_LOCAL_CONFIG_BYTES) as usize);
        file.take(MAX_LOCAL_CONFIG_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed to read config file: {e}"))?;
        if buf.len() as u64 > MAX_LOCAL_CONFIG_BYTES {
            return Err("Local config file exceeds maximum size of 10 MiB".to_string());
        }
        let content = String::from_utf8(buf)
            .map_err(|_| "Local config file is not valid UTF-8 text".to_string())?;
        let res = import_local_config_into_db(&state.db, &path, &content)?;
        state.core_manager.mark_config_dirty();
        tracing::info!(
            target: "novaproxy::import",
            "Imported local config file '{}' ({} nodes, replaced={})",
            res.subscription.name,
            res.report.nodes.len(),
            res.replaced_existing
        );
        Ok(res)
    })
    .await
}

#[tauri::command]
pub async fn import_config_content(
    state: State<'_, AppState>,
    file_name: String,
    content: String,
) -> Result<LocalConfigImportResult, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let res = import_local_config_into_db(&state.db, &file_name, &content)?;
        state.core_manager.mark_config_dirty();
        tracing::info!(
            target: "novaproxy::import",
            "Imported local config content '{}' ({} nodes, replaced={})",
            res.subscription.name,
            res.report.nodes.len(),
            res.replaced_existing
        );
        Ok(res)
    })
    .await
}

#[tauri::command]
pub async fn list_groups(state: State<'_, AppState>) -> Result<Vec<NodeGroup>, String> {
    let db = state.db.clone();
    run_blocking(move || db.list_groups().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn list_nodes(
    state: State<'_, AppState>,
    subscription_id: Option<String>,
) -> Result<Vec<ProxyNode>, String> {
    let db = state.db.clone();
    run_blocking(move || match subscription_id {
        Some(sub_id) => db
            .list_nodes_by_subscription(&sub_id)
            .map_err(|e| e.to_string()),
        None => db.list_nodes().map_err(|e| e.to_string()),
    })
    .await
}

#[tauri::command]
pub async fn upsert_node(state: State<'_, AppState>, node: ProxyNode) -> Result<ProxyNode, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state.db.upsert_node(&node).map_err(|e| e.to_string())?;
        state.core_manager.mark_config_dirty();
        Ok(node)
    })
    .await
}

#[tauri::command]
pub async fn delete_node(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let deleted = state.db.delete_node(&id).map_err(|e| e.to_string())?;
        if deleted {
            clear_stale_active_node(&state, Some(&id));
            state.core_manager.mark_config_dirty();
        }
        Ok(deleted)
    })
    .await
}

#[tauri::command]
pub async fn list_subscriptions(state: State<'_, AppState>) -> Result<Vec<Subscription>, String> {
    let db = state.db.clone();
    run_blocking(move || db.list_subscriptions().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn upsert_subscription(
    state: State<'_, AppState>,
    subscription: Subscription,
) -> Result<Subscription, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .upsert_subscription(&subscription)
            .map_err(|e| e.to_string())?;
        state.core_manager.mark_config_dirty();
        Ok(subscription)
    })
    .await
}

#[tauri::command]
pub async fn delete_subscription(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let deleted = state
            .db
            .delete_subscription(&id)
            .map_err(|e| e.to_string())?;
        if deleted {
            clear_stale_active_node(&state, None);
            state.core_manager.mark_config_dirty();
        }
        Ok(deleted)
    })
    .await
}

fn subscription_refresh_mutex(id: &str) -> Arc<tokio::sync::Mutex<()>> {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static LOCKS: OnceLock<parking_lot::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let mut map = LOCKS
        .get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
        .lock();
    map.entry(id.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Shared single-flight subscription refresh implementation used by both the IPC command
/// and the background auto-refresh scheduler (NP-P1-06 / NP-P2-02).
pub async fn refresh_subscription_by_id(
    db: &Database,
    core_manager: &CoreManager,
    id: &str,
) -> Result<SubscriptionParseReport, String> {
    let lock = subscription_refresh_mutex(id);
    let _guard = lock.lock().await;

    let mut sub = db
        .get_subscription(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Subscription not found: {id}"))?;

    if sub.url.starts_with(crate::parser::LOCAL_CONFIG_URL_PREFIX) {
        return Err(
            "Local imported config cannot be refreshed online; drag or select a local file to update it."
                .to_string(),
        );
    }

    let core_status = core_manager.status();
    let local_port = if matches!(core_status.lifecycle, CoreLifecycleState::Running) {
        core_status.actual_mixed_port.or(core_status.requested_port)
    } else {
        None
    };

    let (mut report, user_info) = match fetch_and_parse_subscription(&sub, local_port, 15, 2).await
    {
        Ok(res) => {
            core_manager.telemetry().record_subscription_refresh(true);
            res
        }
        Err(err) => {
            core_manager.telemetry().record_subscription_refresh(false);
            tracing::warn!(
                target: "novaproxy::subscription",
                "Failed to refresh subscription '{}': {}",
                sub.name,
                err
            );
            return Err(err.to_string());
        }
    };
    tracing::info!(
        target: "novaproxy::subscription",
        "Refreshed subscription '{}': {} nodes",
        sub.name,
        report.nodes.len()
    );

    apply_userinfo_to_subscription(&mut sub, &user_info);
    db.upsert_subscription(&sub).map_err(|e| e.to_string())?;

    let prev_settings = db.get_app_settings().ok();
    let prev_active_node = prev_settings
        .as_ref()
        .and_then(|s| s.active_node_id.as_deref())
        .and_then(|nid| db.get_node(nid).ok().flatten());
    let prev_sub_id = prev_active_node
        .as_ref()
        .and_then(|n| n.subscription_id.clone());
    let prev_region = prev_active_node
        .as_ref()
        .map(|n| crate::generator::dns::detect_node_region(&n.server, &[]));

    let parsed_nodes = report.nodes.clone();
    let synced_nodes = db
        .sync_subscription_nodes(&sub.id, report.nodes)
        .map_err(|e| e.to_string())?;

    report.groups = db
        .sync_groups(Some(&sub.id), &parsed_nodes, &synced_nodes, report.groups)
        .map_err(|e| e.to_string())?;
    report.nodes = synced_nodes;

    if let Ok(mut settings) = db.get_app_settings() {
        if let Some(ref active_id) = settings.active_node_id {
            let still_exists = matches!(db.get_node(active_id), Ok(Some(_)));
            if !still_exists {
                let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
                let preferred_sub = prev_sub_id.as_deref().or(Some(sub.id.as_str()));
                if let Some(fallback) = pick_fallback_node(&all_nodes, preferred_sub, prev_region) {
                    tracing::info!(
                        target: "novaproxy::subscription",
                        "Previously selected node '{}' was removed by subscription '{}'; falling back to '{}' ({})",
                        active_id,
                        sub.name,
                        fallback.name,
                        fallback.id
                    );
                    settings.active_node_id = Some(fallback.id.clone());
                } else {
                    settings.active_node_id = None;
                }
                let _ = db.save_app_settings(&settings);
            }
        }
    }
    core_manager.mark_config_dirty();
    Ok(report)
}

#[tauri::command]
pub async fn refresh_subscription(
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionParseReport, String> {
    refresh_subscription_by_id(&state.db, &state.core_manager, &id).await
}

#[tauri::command]
pub async fn encode_node_qr(node: ProxyNode) -> Result<String, String> {
    run_blocking(move || encode_node_qr_svg(&node).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn decode_qr_image_base64(image_base64: String) -> Result<Vec<String>, String> {
    run_blocking(move || {
        const MAX_QR_BASE64_BYTES: usize = 12 * 1024 * 1024;
        if image_base64.len() > MAX_QR_BASE64_BYTES {
            return Err("QR image payload exceeds maximum allowed size".to_string());
        }
        let payload = image_base64
            .split_once(',')
            .map(|(_, b64)| b64)
            .unwrap_or(&image_base64);
        let bytes = decode_base64_permissive(payload).map_err(|e| e.to_string())?;
        decode_qr_from_image_bytes(&bytes).map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub async fn scan_screen_qr() -> Result<Vec<String>, String> {
    run_blocking(|| decode_qr_from_screen().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub fn read_clipboard_text(app: AppHandle) -> Result<String, String> {
    app.android_vpn().read_clipboard_text()
}

#[tauri::command]
pub fn write_clipboard_text(app: AppHandle, text: String) -> Result<(), String> {
    app.android_vpn().write_clipboard_text(&text)
}

#[tauri::command]
pub fn scan_mobile_qr(app: AppHandle) -> Result<AndroidQrScanResult, String> {
    app.android_vpn().scan_qr_code()
}

#[tauri::command]
pub fn pick_mobile_qr_image(app: AppHandle) -> Result<AndroidQrScanResult, String> {
    app.android_vpn().pick_and_decode_qr_image()
}

// ==================== Phase P3: Routing, DNS & Config Generation ====================

#[tauri::command]
pub async fn get_routing_settings(state: State<'_, AppState>) -> Result<RoutingSettings, String> {
    let db = state.db.clone();
    run_blocking(move || db.get_routing_settings().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn save_routing_settings(
    state: State<'_, AppState>,
    mut settings: RoutingSettings,
) -> Result<RoutingSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        if let Some(raw_mirror) = settings.ruleset_mirror_base.as_deref() {
            let trimmed = raw_mirror.trim();
            if trimmed.is_empty() {
                settings.ruleset_mirror_base = None;
            } else {
                let normalized = crate::generator::routing::normalize_ruleset_mirror_base(Some(
                    trimmed,
                ))
                .ok_or_else(|| {
                    "Invalid ruleset_mirror_base: expected a clean http:// or https:// base URL without query, fragment, or whitespace".to_string()
                })?;
                settings.ruleset_mirror_base = Some(normalized);
            }
        }
        state
            .db
            .save_routing_settings(&settings)
            .map_err(|e| e.to_string())?;
        if let Ok(mut app_settings) = state.db.get_app_settings() {
            if app_settings.routing_mode != settings.mode {
                app_settings.routing_mode = settings.mode;
                if let Err(e) = state.db.save_app_settings(&app_settings) {
                    tracing::warn!("Failed to sync routing_mode into app_settings: {}", e);
                }
            }
        }
        state.core_manager.mark_config_dirty();
        Ok(settings)
    })
    .await
}

#[tauri::command]
pub async fn list_routing_rules(state: State<'_, AppState>) -> Result<Vec<RuleItem>, String> {
    let db = state.db.clone();
    run_blocking(move || db.list_routing_rules().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn upsert_routing_rule(
    state: State<'_, AppState>,
    rule: RuleItem,
) -> Result<RuleItem, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .upsert_routing_rule(&rule)
            .map_err(|e| e.to_string())?;
        state.core_manager.mark_config_dirty();
        Ok(rule)
    })
    .await
}

#[tauri::command]
pub async fn delete_routing_rule(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let deleted = state
            .db
            .delete_routing_rule(&id)
            .map_err(|e| e.to_string())?;
        if deleted {
            state.core_manager.mark_config_dirty();
        }
        Ok(deleted)
    })
    .await
}

#[tauri::command]
pub async fn reorder_routing_rules(
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<(), String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .reorder_routing_rules(&ids)
            .map_err(|e| e.to_string())?;
        state.core_manager.mark_config_dirty();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn get_dns_settings(state: State<'_, AppState>) -> Result<DnsSettings, String> {
    let db = state.db.clone();
    run_blocking(move || db.get_dns_settings().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn save_dns_settings(
    state: State<'_, AppState>,
    settings: DnsSettings,
) -> Result<DnsSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .save_dns_settings(&settings)
            .map_err(|e| e.to_string())?;
        let expected_ipv6 =
            !(settings.disable_ipv6 || settings.strategy == crate::model::DnsStrategy::Ipv4Only);
        if let Ok(mut app_settings) = state.db.get_app_settings() {
            if app_settings.ipv6 != expected_ipv6 {
                app_settings.ipv6 = expected_ipv6;
                if let Err(e) = state.db.save_app_settings(&app_settings) {
                    tracing::warn!("Failed to sync ipv6 into app_settings: {}", e);
                }
            }
        }
        state.core_manager.mark_config_dirty();
        Ok(settings)
    })
    .await
}

#[tauri::command]
pub async fn generate_config(
    state: State<'_, AppState>,
    core_type: Option<CoreType>,
    active_node_id: Option<String>,
) -> Result<String, String> {
    let app_settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
    let groups = state.db.list_groups().map_err(|e| e.to_string())?;
    let dns = state.db.get_dns_settings().map_err(|e| e.to_string())?;
    let mut routing = state.db.get_routing_settings().map_err(|e| e.to_string())?;
    routing.mode = app_settings.routing_mode;
    let resolved_ips =
        resolve_target_node_ips(&nodes, &app_settings, &dns, active_node_id.as_deref()).await;

    let planned = state
        .core_manager
        .plan_start_request_with_resolved_ips(
            core_type,
            None,
            None,
            None,
            &nodes,
            &groups,
            &app_settings,
            &dns,
            &routing,
            active_node_id.as_deref(),
            &resolved_ips,
        )
        .map_err(|e| e.to_string())?;
    Ok(planned.config_json.unwrap_or_default())
}

// ==================== Phase P4: System Proxy, TUN & Deep Links ====================

#[tauri::command]
pub async fn get_sysproxy_status() -> Result<SysProxySnapshot, String> {
    run_blocking(|| SystemProxyManager::query_current().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn set_sysproxy(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<SysProxySnapshot, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let mut settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
        let status = state.core_manager.status();
        let is_running = matches!(status.lifecycle, CoreLifecycleState::Running);

        // NP-P1-01: Apply OS proxy mutation FIRST before persisting preference; when disabling
        // without owning the active snapshot, NEVER clear an unrelated third-party/corporate proxy.
        let snap = if enabled {
            if is_running {
                let active_port = status.actual_mixed_port.unwrap_or(settings.mixed_port);
                let srv = format!("127.0.0.1:{}", active_port);
                state
                    .sysproxy_manager
                    .set_proxy(&srv, None)
                    .map_err(|e| e.to_string())?
            } else {
                // Core is stopped: persist preference without pointing OS proxy to a dead port.
                SystemProxyManager::query_current().map_err(|e| e.to_string())?
            }
        } else if state.sysproxy_manager.is_active() {
            state
                .sysproxy_manager
                .restore_original()
                .map_err(|e| e.to_string())?;
            SystemProxyManager::query_current().map_err(|e| e.to_string())?
        } else {
            // Clear orphaned loopback proxy ONLY if it actually points to our configured/active port.
            let cur = SystemProxyManager::query_current().map_err(|e| e.to_string())?;
            let points_to_local_mixed = cur.enabled
                && cur.server.as_deref().is_some_and(|srv| {
                    let s = srv.trim().to_ascii_lowercase();
                    let expected_port = status.actual_mixed_port.unwrap_or(settings.mixed_port);
                    s == format!("127.0.0.1:{expected_port}")
                        || s == format!("localhost:{expected_port}")
                        || s == format!("[::1]:{expected_port}")
                        || s == format!("127.0.0.1:{}", settings.mixed_port)
                        || s == format!("localhost:{}", settings.mixed_port)
                        || s == format!("[::1]:{}", settings.mixed_port)
                });
            if points_to_local_mixed {
                state
                    .sysproxy_manager
                    .clear_proxy()
                    .map_err(|e| e.to_string())?
            } else {
                cur
            }
        };

        settings.system_proxy = enabled;
        if let Err(err) = state.db.save_app_settings(&settings) {
            // Roll back OS proxy change if persisting preference failed.
            if enabled && state.sysproxy_manager.is_active() {
                let _ = state.sysproxy_manager.restore_original();
            }
            return Err(err.to_string());
        }

        Ok(snap)
    })
    .await
}

#[tauri::command]
pub async fn is_process_elevated() -> Result<bool, String> {
    run_blocking(|| Ok(is_elevated())).await
}

#[tauri::command]
pub async fn request_admin_relaunch(
    app: AppHandle,
    state: State<'_, AppState>,
    enable_tun: Option<bool>,
    auto_connect: Option<bool>,
) -> Result<(), String> {
    stop_android_vpn_if_active(&app);
    let _ = state.core_manager.stop().await;
    if state.sysproxy_manager.is_active() {
        let _ = state.sysproxy_manager.restore_original();
    }

    crate::release_single_instance_lock(&app);

    let data_dir_str = state.app_data_dir.to_string_lossy().to_string();
    let mut args = vec!["--elevated-relaunch", "--data-dir", data_dir_str.as_str()];
    if enable_tun.unwrap_or(false) {
        args.push("--enable-tun");
    }
    if auto_connect.unwrap_or(false) {
        args.push("--auto-connect");
    }

    if let Err(err) = relaunch_as_admin(&args) {
        crate::reacquire_single_instance_lock(&app);
        return Err(err.to_string());
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        app_handle.exit(0);
    });
    Ok(())
}

#[tauri::command]
pub async fn get_autostart_status() -> Result<bool, String> {
    run_blocking(|| is_autostart_enabled().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn set_autostart_status(enabled: bool) -> Result<bool, String> {
    run_blocking(move || set_autostart(enabled).map_err(|e| e.to_string())).await
}

/// Helper used by both IPC command and background deep-link wakeup to store a subscription URL.
/// NP-P1-06: Deduplicates by normalized subscription URL so repeated deep-link deliveries never
/// create duplicate subscription rows.
pub fn enqueue_deep_link_subscription(
    db: &Database,
    uri: &str,
) -> Result<Option<Subscription>, String> {
    let Some(action) = parse_deep_link(uri) else {
        return Ok(None);
    };

    let normalized_url = action.subscription_url.trim();
    if let Ok(existing_list) = db.list_subscriptions() {
        if let Some(mut existing) = existing_list
            .into_iter()
            .find(|s| s.url.trim().eq_ignore_ascii_case(normalized_url))
        {
            if let Some(ref new_name) = action.name {
                if !new_name.trim().is_empty() {
                    existing.name = new_name.trim().to_string();
                }
            }
            existing.enabled = true;
            db.upsert_subscription(&existing)
                .map_err(|e| e.to_string())?;
            return Ok(Some(existing));
        }
    }

    let sub = Subscription {
        id: format!("sub-{}", uuid::Uuid::new_v4()),
        name: action
            .name
            .unwrap_or_else(|| "Imported Subscription".to_string()),
        url: normalized_url.to_string(),
        enabled: true,
        user_agent: Some("clash.meta".to_string()),
        update_interval_mins: Some(1440),
        use_proxy: false,
        updated_at: None,
        upload: None,
        download: None,
        total: None,
        expire: None,
        home_url: None,
        sort_order: 0,
    };

    db.upsert_subscription(&sub).map_err(|e| e.to_string())?;
    Ok(Some(sub))
}

#[tauri::command]
pub fn take_pending_deep_links(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<Subscription>, String> {
    #[cfg_attr(not(target_os = "android"), allow(unused_mut))]
    let mut raw_uris = crate::drain_pending_deep_links();
    #[cfg(target_os = "android")]
    {
        if let Ok(android_urls) = app.android_vpn().take_pending_deep_links() {
            for u in android_urls {
                if !raw_uris.contains(&u) {
                    raw_uris.push(u);
                }
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
    let mut imported = Vec::new();
    for uri in raw_uris {
        if let Ok(Some(sub)) = enqueue_deep_link_subscription(&state.db, &uri) {
            imported.push(sub);
        }
    }
    Ok(imported)
}

#[tauri::command]
pub async fn handle_deep_link_url(
    state: State<'_, AppState>,
    uri: String,
) -> Result<Option<Subscription>, String> {
    enqueue_deep_link_subscription(&state.db, &uri)
}

// ==================== Phase P5: App Settings, Latency & Traffic ====================

#[tauri::command]
pub async fn get_app_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let db = state.db.clone();
    run_blocking(move || db.get_app_settings().map_err(|e| e.to_string())).await
}

fn sync_dns_ipv6_from_app_settings(db: &crate::storage::Database, ipv6: bool) {
    if let Ok(mut dns_settings) = db.get_dns_settings() {
        let mut changed = false;
        if ipv6 {
            if dns_settings.disable_ipv6 {
                dns_settings.disable_ipv6 = false;
                changed = true;
            }
            if dns_settings.strategy == crate::model::DnsStrategy::Ipv4Only {
                dns_settings.strategy = crate::model::DnsStrategy::PreferIpv4;
                changed = true;
            }
        } else {
            if !dns_settings.disable_ipv6 {
                dns_settings.disable_ipv6 = true;
                changed = true;
            }
            if dns_settings.strategy != crate::model::DnsStrategy::Ipv4Only {
                dns_settings.strategy = crate::model::DnsStrategy::Ipv4Only;
                changed = true;
            }
        }
        if changed {
            if let Err(e) = db.save_dns_settings(&dns_settings) {
                tracing::warn!("Failed to sync ipv6 into dns_settings: {}", e);
            }
        }
    }
}

#[tauri::command]
pub async fn save_app_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        state
            .db
            .save_app_settings(&settings)
            .map_err(|e| e.to_string())?;
        if let Ok(mut routing_settings) = state.db.get_routing_settings() {
            if routing_settings.mode != settings.routing_mode {
                routing_settings.mode = settings.routing_mode;
                if let Err(e) = state.db.save_routing_settings(&routing_settings) {
                    tracing::warn!("Failed to sync routing_mode into routing_settings: {}", e);
                }
            }
        }
        sync_dns_ipv6_from_app_settings(&state.db, settings.ipv6);
        set_verbose_logging(settings.should_enable_verbose_logging());
        state.core_manager.mark_config_dirty();
        Ok(settings)
    })
    .await
}

/// Pure helper that merges a partial JSON patch into `AppSettings` and reports whether
/// any core-affecting field changed (F-02).
pub fn merge_app_settings_patch(
    current: &AppSettings,
    patch: &serde_json::Value,
) -> Result<(AppSettings, bool), String> {
    let Some(patch_map) = patch.as_object() else {
        return Err("patch_app_settings expects a JSON object".to_string());
    };
    let mut merged_val = serde_json::to_value(current).map_err(|e| e.to_string())?;
    let Some(base_map) = merged_val.as_object_mut() else {
        return Err("Failed to serialize current AppSettings as JSON object".to_string());
    };

    let mut affects_core_config = false;
    for (k, v) in patch_map {
        // NP-P1-06: Reject unknown keys so typos/unexpected payloads are never silently accepted.
        if !base_map.contains_key(k) {
            return Err(format!("Unknown AppSettings field in patch: '{k}'"));
        }
        base_map.insert(k.clone(), v.clone());
        if !matches!(
            k.as_str(),
            "theme"
                | "language"
                | "minimize_to_tray"
                | "auto_start"
                | "register_clash_scheme"
                | "auto_failover_enabled"
                | "failover_failure_threshold"
        ) {
            affects_core_config = true;
        }
    }

    let mut updated: AppSettings = serde_json::from_value(merged_val).map_err(|e| e.to_string())?;
    if updated.mixed_port == 0 {
        return Err("mixed_port must be between 1 and 65535".to_string());
    }
    if updated.clash_api_port == 0 {
        return Err("clash_api_port must be between 1 and 65535".to_string());
    }
    if updated.failover_failure_threshold == 0 {
        updated.failover_failure_threshold = 1;
    }
    // Enforce mutual exclusion when explicitly enabling TUN or System Proxy in patch
    if patch_map.get("tun_mode").and_then(|v| v.as_bool()) == Some(true)
        && patch_map.get("system_proxy").is_none()
    {
        updated.system_proxy = false;
    } else if patch_map.get("system_proxy").and_then(|v| v.as_bool()) == Some(true)
        && patch_map.get("tun_mode").is_none()
    {
        updated.tun_mode = false;
    }
    Ok((updated, affects_core_config))
}

/// Atomically merges a partial JSON patch into the latest persisted `AppSettings` (F-02),
/// preventing stale frontend snapshots from reverting `active_node_id` or concurrent edits.
#[tauri::command]
pub async fn patch_app_settings(
    state: State<'_, AppState>,
    patch: serde_json::Value,
) -> Result<AppSettings, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let current = state.db.get_app_settings().map_err(|e| e.to_string())?;
        let (updated, affects_core_config) = merge_app_settings_patch(&current, &patch)?;
        state
            .db
            .save_app_settings(&updated)
            .map_err(|e| e.to_string())?;

        if patch
            .as_object()
            .is_some_and(|m| m.contains_key("routing_mode"))
        {
            if let Ok(mut routing_settings) = state.db.get_routing_settings() {
                if routing_settings.mode != updated.routing_mode {
                    routing_settings.mode = updated.routing_mode;
                    if let Err(e) = state.db.save_routing_settings(&routing_settings) {
                        tracing::warn!("Failed to sync routing_mode into routing_settings: {}", e);
                    }
                }
            }
        }
        if patch.as_object().is_some_and(|m| m.contains_key("ipv6")) {
            sync_dns_ipv6_from_app_settings(&state.db, updated.ipv6);
        }
        set_verbose_logging(updated.should_enable_verbose_logging());
        if affects_core_config {
            state.core_manager.mark_config_dirty();
        }
        Ok(updated)
    })
    .await
}

#[tauri::command]
pub async fn test_node_latency(
    state: State<'_, AppState>,
    id: String,
    mode: Option<LatencyTestMode>,
    test_url: Option<String>,
) -> Result<Option<i64>, String> {
    let node = state
        .db
        .get_node(&id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Node not found: {id}"))?;
    let settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let dns_settings = state.db.get_dns_settings().ok();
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

    let mihomo_proxy_name = if state.core_manager.status().active_core == Some(CoreType::Mihomo) {
        state.db.list_nodes().ok().and_then(|all| {
            crate::generator::mihomo::resolve_mihomo_proxy_names(&all).remove(&node.id)
        })
    } else {
        None
    };

    let res = test_single_node_latency_with_dns_and_mihomo_name(
        &state.core_manager,
        &node,
        &settings,
        dns_settings.as_ref(),
        eff_mode,
        url,
        timeout,
        mihomo_proxy_name.as_deref(),
    )
    .await;
    let (lat, err) = match res {
        Ok(ms) => (Some(ms), None),
        Err(e) => (None, Some(e)),
    };
    state
        .core_manager
        .telemetry()
        .record_latency_probe(node.protocol, lat, err.as_deref());
    let test_type = if eff_mode == LatencyTestMode::Url {
        "url"
    } else {
        "tcp"
    };
    state
        .db
        .record_latency(&id, lat, test_type, err.as_deref())
        .map_err(|e| e.to_string())?;
    Ok(lat)
}

#[tauri::command]
pub async fn test_all_nodes_latency(
    state: State<'_, AppState>,
    mode: Option<LatencyTestMode>,
    test_url: Option<String>,
) -> Result<Vec<(String, Option<i64>)>, String> {
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
    let settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let dns_settings = state.db.get_dns_settings().ok();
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
    let settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let status = state.core_manager.status();

    // If core is running, plan/switch/restart BEFORE persisting active_node_id so a failed
    // switch never corrupts DB state; also use on-demand core download for Lite builds (D-14).
    if matches!(status.lifecycle, CoreLifecycleState::Running) {
        let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
        let planned = plan_core_request_with_auto_download(
            &state,
            None,
            status.requested_port,
            Some(settings.allow_lan),
            Some(settings.auto_port_fallback),
            Some(&id),
        )
        .await?;
        ensure_required_cores_installed(&state, &planned).await?;

        let dns_changed =
            state.core_manager.active_effective_remote_dns() != planned.effective_remote_dns;
        let ipv6_changed =
            state.core_manager.active_effective_ipv6() != planned.effective_ipv6.unwrap_or(true);
        let tun_ips_changed =
            state.core_manager.active_tun_excluded_ips() != planned.tun_excluded_ips;
        let topology_matches = !state.core_manager.is_config_dirty()
            && !dns_changed
            && !ipv6_changed
            && !tun_ips_changed
            && status.active_core == planned.core_type
            && status.upstream_core == planned.upstream_core_type
            && planned.upstream_core_type.is_none()
            && status.actual_clash_api_port.is_some();

        if topology_matches {
            if let (Some(active_core), Some(clash_port), Some(node)) = (
                status.active_core,
                status.actual_clash_api_port,
                nodes.iter().find(|n| n.id == id),
            ) {
                let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names(&nodes);
                let mut candidate_storage: Vec<String> = Vec::with_capacity(3);
                if matches!(active_core, CoreType::Mihomo) {
                    if let Some(mname) = mihomo_names.get(&node.id) {
                        candidate_storage.push(mname.clone());
                    }
                }
                candidate_storage.push(node.id.clone());
                candidate_storage.push(node.name.clone());
                let candidate_refs: Vec<&str> =
                    candidate_storage.iter().map(String::as_str).collect();

                let runtime_secret = state.core_manager.active_clash_api_secret();
                let runtime_mode = state
                    .core_manager
                    .active_routing_mode()
                    .unwrap_or(settings.routing_mode);
                let hot_res = crate::core::try_hot_switch_for_core(
                    active_core,
                    runtime_mode,
                    clash_port,
                    runtime_secret.as_deref(),
                    &candidate_refs,
                )
                .await;

                if hot_res.is_ok() {
                    // NP-P1-04: Reload latest settings before saving active_node_id so concurrent edits aren't clobbered.
                    let mut latest = state.db.get_app_settings().map_err(|e| e.to_string())?;
                    latest.active_node_id = Some(id.clone());
                    state
                        .db
                        .save_app_settings(&latest)
                        .map_err(|e| e.to_string())?;
                    state
                        .core_manager
                        .record_hot_switch(active_core, &id, planned);
                    tracing::info!(
                        "Successfully hot-switched active proxy node to {} ({:?}/{:?})",
                        node.name,
                        active_core,
                        runtime_mode
                    );
                    return Ok(());
                }
                tracing::debug!(
                    "Hot-switch not supported or failed ({:?}), falling back to core restart",
                    hot_res
                );
            }
        }

        let new_status = match state.core_manager.restart(planned).await {
            Ok(s) => s,
            Err(e) => {
                rollback_proxies_on_failure(&app, &state);
                return Err(e.to_string());
            }
        };
        // NP-P1-04: Sync OS proxy & Android VPN regardless of DB write outcome, and reload latest settings first.
        sync_sysproxy_after_start(&state, &new_status);
        if let Err(err) = sync_android_vpn_after_start(&app, &state, &new_status) {
            let _ = state.core_manager.stop().await;
            rollback_proxies_on_failure(&app, &state);
            return Err(err);
        }
        let mut latest = state.db.get_app_settings().map_err(|e| e.to_string())?;
        latest.active_node_id = Some(id.clone());
        state
            .db
            .save_app_settings(&latest)
            .map_err(|e| e.to_string())?;
        return Ok(());
    }

    let mut latest = state.db.get_app_settings().map_err(|e| e.to_string())?;
    latest.active_node_id = Some(id);
    state
        .db
        .save_app_settings(&latest)
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn resolve_running_clash_api(state: &AppState) -> Option<(u16, Option<String>)> {
    let status = state.core_manager.status();
    if !matches!(status.lifecycle, CoreLifecycleState::Running) {
        return None;
    }
    let port = status.actual_clash_api_port?;
    let secret = state.core_manager.active_clash_api_secret();
    Some((port, secret))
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

// ==================== Phase P6: System Status & Core Updater ====================

const BUNDLED_CORES_LOCK_JSON: &str = include_str!("../../../cores.lock.json");

fn build_core_updater(state: &AppState) -> CoreUpdater {
    let work_dir = state.core_manager.work_dir();
    let lock_path = work_dir
        .parent()
        .unwrap_or(work_dir)
        .join("cores.lock.json");

    if !lock_path.exists() {
        let _ = crate::storage::atomic::atomic_write_file(
            &lock_path,
            BUNDLED_CORES_LOCK_JSON.as_bytes(),
        );
    }

    CoreUpdater::new(state.core_manager.effective_updater_cores_dir(), lock_path)
        .with_bundled_dir(state.core_manager.cores_dir())
}

fn current_wintun_status(state: &AppState) -> WintunStatus {
    let bundled = state.core_manager.cores_dir();
    let override_dir = state.core_manager.effective_updater_cores_dir();
    check_wintun_status_with_dirs(
        &bundled,
        (override_dir != bundled).then_some(override_dir.as_path()),
    )
}

fn resolve_updater_proxy_url(state: &AppState, use_proxy: Option<bool>) -> Option<String> {
    let status = state.core_manager.status();
    let running_port = if matches!(status.lifecycle, CoreLifecycleState::Running) {
        status.actual_mixed_port.or(status.requested_port)
    } else {
        None
    };
    let should_proxy = use_proxy.unwrap_or(running_port.is_some());
    if should_proxy {
        running_port.map(|p| format!("http://127.0.0.1:{p}"))
    } else {
        None
    }
}

#[tauri::command]
pub async fn get_service_status() -> Result<ServiceState, String> {
    run_blocking(|| query_service_state().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn check_wintun_status(state: State<'_, AppState>) -> Result<WintunStatus, String> {
    let state = state.inner().clone();
    run_blocking(move || Ok(current_wintun_status(&state))).await
}

#[tauri::command]
pub async fn grant_tun_capabilities(state: State<'_, AppState>) -> Result<WintunStatus, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        // B-09: Target only the actually effective core binaries (override takes precedence over bundled)
        // in a single pkexec prompt, avoiding AppImage read-only bundled paths blocking override binaries.
        let cores_dir = state.core_manager.cores_dir();
        let override_dir = state.core_manager.effective_updater_cores_dir();
        let mut target_bins = Vec::new();
        for bin_name in ["sing-box", "mihomo"] {
            let ov_bin = override_dir.join(bin_name);
            let bundled_bin = cores_dir.join(bin_name);
            if ov_bin.is_file() {
                target_bins.push(ov_bin);
            } else if bundled_bin.is_file() {
                target_bins.push(bundled_bin);
            }
        }
        crate::system::grant_linux_tun_capabilities_for_binaries(&target_bins)
            .map_err(|e| e.to_string())?;
        Ok(current_wintun_status(&state))
    })
    .await
}

#[tauri::command]
pub async fn get_components_health(state: State<'_, AppState>) -> Result<ComponentsHealth, String> {
    let updater = build_core_updater(&state);
    let cores = updater.get_installed_statuses().await;
    let wintun = current_wintun_status(&state);
    Ok(summarize_components_health(
        cores,
        wintun,
        std::env::consts::OS,
        std::env::consts::ARCH,
    ))
}

#[tauri::command]
pub async fn install_wintun_driver(
    app: AppHandle,
    state: State<'_, AppState>,
    use_proxy: Option<bool>,
) -> Result<WintunStatus, String> {
    let target_dir = state.core_manager.effective_updater_cores_dir();
    let proxy_url = resolve_updater_proxy_url(&state, use_proxy);
    let prev_status = state.core_manager.status();
    let app_settings = state.db.get_app_settings().unwrap_or_default();
    let tun_running = app_settings.tun_mode
        && matches!(
            prev_status.lifecycle,
            CoreLifecycleState::Running | CoreLifecycleState::Starting
        );

    // B-10 + NP-P1-04: Stop active TUN core cleanly (propagating stop error) and restore sysproxy
    // before replacing wintun.dll so Windows does not reject overwrite with sharing violation.
    if tun_running {
        state.core_manager.stop().await.map_err(|e| {
            format!("Failed to stop running TUN core before installing Wintun: {e}")
        })?;
        stop_android_vpn_if_active(&app);
        if state.sysproxy_manager.is_active() {
            let _ = state.sysproxy_manager.restore_original();
        }
    }

    let dl_res = download_wintun_dll(&target_dir, proxy_url.as_deref())
        .await
        .map_err(|e| e.to_string());

    if tun_running {
        if let Ok(req) = plan_core_request_with_auto_download(
            &state,
            None,
            prev_status.requested_port,
            None,
            None,
            None,
        )
        .await
        {
            if let Ok(new_status) = state.core_manager.start(req).await {
                sync_sysproxy_after_start(&state, &new_status);
                let _ = sync_android_vpn_after_start(&app, &state, &new_status);
            } else {
                rollback_proxies_on_failure(&app, &state);
            }
        }
    }

    dl_res?;
    Ok(current_wintun_status(&state))
}

fn resolve_updater_proxy_channels(
    state: &AppState,
    use_proxy: Option<bool>,
) -> (Option<String>, Option<String>) {
    let status = state.core_manager.status();
    let running_proxy = if matches!(status.lifecycle, CoreLifecycleState::Running) {
        status
            .actual_mixed_port
            .or(status.requested_port)
            .map(|p| format!("http://127.0.0.1:{p}"))
    } else {
        None
    };

    match use_proxy {
        Some(false) => (None, running_proxy),
        Some(true) | None => (running_proxy, None),
    }
}

#[tauri::command]
pub async fn check_app_update(
    state: State<'_, AppState>,
    use_proxy: Option<bool>,
) -> Result<AppReleaseCheckResult, String> {
    let (primary_proxy, fallback_proxy) = resolve_updater_proxy_channels(&state, use_proxy);
    fetch_app_release_update_with_fallback(primary_proxy.as_deref(), fallback_proxy.as_deref())
        .await
        .map_err(|e| e.to_string())
}

struct UpdateInProgressGuard(Arc<AtomicBool>);

impl Drop for UpdateInProgressGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub fn cancel_app_update_download(state: State<'_, AppState>) -> Result<(), String> {
    state.app_update_cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub async fn download_and_install_app_update(
    app: AppHandle,
    state: State<'_, AppState>,
    use_proxy: Option<bool>,
) -> Result<AppUpdateInstallResult, String> {
    if state
        .app_update_in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("An application update download is already in progress".to_string());
    }
    let _in_progress_guard = UpdateInProgressGuard(state.app_update_in_progress.clone());
    state.app_update_cancel.store(false, Ordering::SeqCst);

    // On Android, `app_cache_dir()` maps to `Context.getCacheDir()` (matching FileProvider
    // `<cache-path name="novaproxy_updates" path="updates/" />` and AndroidVpnPlugin),
    // whereas `cache_dir()` maps to `getExternalCacheDir()`.
    #[cfg(target_os = "android")]
    let updates_dir = app
        .path()
        .app_cache_dir()
        .or_else(|_| app.path().cache_dir())
        .unwrap_or_else(|_| state.app_data_dir.clone())
        .join("updates");
    #[cfg(not(target_os = "android"))]
    let updates_dir = state.app_data_dir.join("updates");

    let (primary_proxy, fallback_proxy) = resolve_updater_proxy_channels(&state, use_proxy);
    let cancel_flag = state.app_update_cancel.clone();
    let progress_app = app.clone();

    let downloaded = match download_app_update_installer_with_fallback(
        &updates_dir,
        primary_proxy.as_deref(),
        fallback_proxy.as_deref(),
        cancel_flag,
        move |progress| {
            let _ = progress_app.emit("app://update-progress", &progress);
        },
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let stage = if matches!(err, crate::core::UpdaterError::Cancelled) {
                "cancelled"
            } else {
                "failed"
            };
            let _ = app.emit(
                "app://update-progress",
                AppUpdateProgress {
                    stage: stage.to_string(),
                    downloaded_bytes: 0,
                    total_bytes: None,
                    percent: None,
                    message: Some(err.to_string()),
                },
            );
            return Err(err.to_string());
        }
    };

    let installer_path = downloaded.installer_path;
    let installer_path_str = installer_path.to_string_lossy().to_string();
    let sha256 = downloaded.sha256;

    #[cfg(target_os = "windows")]
    {
        let install_dir = crate::core::resolve_current_install_dir();
        tracing::info!(
            installer = %installer_path.display(),
            install_dir = ?install_dir,
            sha256 = %sha256,
            "Verified Windows installer; stopping core and launching interactive NSIS setup"
        );

        let _ = state.core_manager.stop().await;
        if state.sysproxy_manager.is_active() {
            if let Err(err) = state.sysproxy_manager.restore_original() {
                tracing::warn!("Failed to restore system proxy before app update: {}", err);
            }
        }
        state.core_manager.logs_buffer().flush_file_writer();
        crate::release_single_instance_lock(&app);

        let launched_dir = match crate::core::launch_windows_nsis_installer(
            &installer_path,
            install_dir.as_deref(),
        ) {
            Ok(dir) => dir,
            Err(err) => {
                crate::reacquire_single_instance_lock(&app);
                let _ = app.emit(
                    "app://update-progress",
                    AppUpdateProgress {
                        stage: "failed".to_string(),
                        downloaded_bytes: 0,
                        total_bytes: None,
                        percent: None,
                        message: Some(err.to_string()),
                    },
                );
                return Err(err.to_string());
            }
        };

        let _ = app.emit(
            "app://update-progress",
            AppUpdateProgress {
                stage: "launching".to_string(),
                downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                total_bytes: downloaded.release.asset_size,
                percent: Some(100),
                message: Some("Installer launched; closing NovaProxy for upgrade".to_string()),
            },
        );

        let exit_app = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(450)).await;
            exit_app.exit(0);
        });

        Ok(AppUpdateInstallResult {
            status: "installer_launched".to_string(),
            installer_path: installer_path_str,
            sha256,
            target_install_dir: launched_dir,
            will_exit: true,
            message: "Windows installer launched with previous installation path; exiting app..."
                .to_string(),
        })
    }

    #[cfg(target_os = "android")]
    {
        let can_install = app
            .android_vpn()
            .can_request_package_installs()
            .unwrap_or(false);
        if !can_install {
            let res = match app.android_vpn().install_apk(&installer_path_str) {
                Ok(r) => r,
                Err(err) => {
                    tracing::error!(
                        installer = %installer_path.display(),
                        error = %err,
                        "Failed to open Android unknown-sources settings for APK update"
                    );
                    let _ = app.emit(
                        "app://update-progress",
                        AppUpdateProgress {
                            stage: "failed".to_string(),
                            downloaded_bytes: 0,
                            total_bytes: None,
                            percent: None,
                            message: Some(err.clone()),
                        },
                    );
                    return Err(err);
                }
            };
            let _ = app.emit(
                "app://update-progress",
                AppUpdateProgress {
                    stage: "permission_required".to_string(),
                    downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                    total_bytes: downloaded.release.asset_size,
                    percent: Some(100),
                    message: Some(res.message.clone()),
                },
            );
            return Ok(AppUpdateInstallResult {
                status: "permission_required".to_string(),
                installer_path: installer_path_str,
                sha256,
                target_install_dir: None,
                will_exit: false,
                message: res.message,
            });
        }

        tracing::info!(
            installer = %installer_path.display(),
            sha256 = %sha256,
            "Verified Android APK; stopping VPN/core and opening Android PackageInstaller"
        );
        stop_android_vpn_if_active(&app);
        let _ = state.core_manager.stop().await;
        state.core_manager.logs_buffer().flush_file_writer();

        let res = match app.android_vpn().install_apk(&installer_path_str) {
            Ok(r) => r,
            Err(err) => {
                tracing::error!(
                    installer = %installer_path.display(),
                    error = %err,
                    "Failed to launch Android PackageInstaller"
                );
                let _ = app.emit(
                    "app://update-progress",
                    AppUpdateProgress {
                        stage: "failed".to_string(),
                        downloaded_bytes: 0,
                        total_bytes: None,
                        percent: None,
                        message: Some(err.clone()),
                    },
                );
                return Err(err);
            }
        };
        let stage = if res.status == "permission_required" {
            "permission_required"
        } else {
            "launching"
        };
        let _ = app.emit(
            "app://update-progress",
            AppUpdateProgress {
                stage: stage.to_string(),
                downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                total_bytes: downloaded.release.asset_size,
                percent: Some(100),
                message: Some(res.message.clone()),
            },
        );
        Ok(AppUpdateInstallResult {
            status: if res.status == "permission_required" {
                "permission_required".to_string()
            } else {
                "installer_launched".to_string()
            },
            installer_path: installer_path_str,
            sha256,
            target_install_dir: None,
            will_exit: false,
            message: res.message,
        })
    }

    #[cfg(target_os = "macos")]
    {
        tracing::info!(
            installer = %installer_path.display(),
            sha256 = %sha256,
            "Verified macOS DMG; stopping core and opening disk image"
        );
        let _ = state.core_manager.stop().await;
        if state.sysproxy_manager.is_active() {
            let _ = state.sysproxy_manager.restore_original();
        }
        state.core_manager.logs_buffer().flush_file_writer();

        std::process::Command::new("open")
            .arg(&installer_path)
            .spawn()
            .map_err(|e| format!("Failed to mount macOS DMG installer: {e}"))?;

        let _ = app.emit(
            "app://update-progress",
            AppUpdateProgress {
                stage: "launching".to_string(),
                downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                total_bytes: downloaded.release.asset_size,
                percent: Some(100),
                message: Some("Opened verified macOS DMG installer".to_string()),
            },
        );
        Ok(AppUpdateInstallResult {
            status: "opened_externally".to_string(),
            installer_path: installer_path_str,
            sha256,
            target_install_dir: None,
            will_exit: false,
            message:
                "Mounted verified macOS DMG; drag NovaProxy to Applications to finish updating."
                    .to_string(),
        })
    }

    #[cfg(target_os = "linux")]
    {
        let lower_name = installer_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_appimage = lower_name.ends_with(".appimage");
        if is_appimage {
            crate::core::process::ensure_executable(&installer_path);
        }

        let open_target = if is_appimage {
            updates_dir.clone()
        } else {
            installer_path.clone()
        };
        let open_res = std::process::Command::new("xdg-open")
            .arg(&open_target)
            .spawn();
        if open_res.is_err() && !is_appimage {
            let _ = std::process::Command::new("xdg-open")
                .arg(&updates_dir)
                .spawn();
        }

        let _ = app.emit(
            "app://update-progress",
            AppUpdateProgress {
                stage: "launching".to_string(),
                downloaded_bytes: downloaded.release.asset_size.unwrap_or(0),
                total_bytes: downloaded.release.asset_size,
                percent: Some(100),
                message: Some(format!("Verified package ready at {installer_path_str}")),
            },
        );
        Ok(AppUpdateInstallResult {
            status: "opened_externally".to_string(),
            installer_path: installer_path_str.clone(),
            sha256,
            target_install_dir: Some(updates_dir.to_string_lossy().to_string()),
            will_exit: false,
            message: if is_appimage {
                format!("Verified AppImage saved and marked executable at {installer_path_str}")
            } else {
                format!("Opened verified Linux package at {installer_path_str}")
            },
        })
    }

    #[cfg(not(any(
        target_os = "windows",
        target_os = "android",
        target_os = "macos",
        target_os = "linux"
    )))]
    {
        Ok(AppUpdateInstallResult {
            status: "opened_externally".to_string(),
            installer_path: installer_path_str,
            sha256,
            target_install_dir: None,
            will_exit: false,
            message: "Verified installer downloaded.".to_string(),
        })
    }
}

#[tauri::command]
pub async fn get_url_scheme_status() -> Result<UrlSchemeStatus, String> {
    run_blocking(|| probe_url_scheme_status().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn set_clash_url_scheme(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<UrlSchemeStatus, String> {
    let db = state.db.clone();
    run_blocking(move || {
        let status = apply_clash_url_scheme(enabled).map_err(|e| e.to_string())?;
        let mut settings = db.get_app_settings().map_err(|e| e.to_string())?;
        settings.register_clash_scheme = enabled;
        db.save_app_settings(&settings).map_err(|e| e.to_string())?;
        Ok(status)
    })
    .await
}

#[tauri::command]
pub async fn get_core_versions(
    state: State<'_, AppState>,
) -> Result<Vec<CoreBinaryStatus>, String> {
    let updater = build_core_updater(&state);
    Ok(updater.get_installed_statuses().await)
}

#[tauri::command]
pub async fn check_core_update(
    state: State<'_, AppState>,
    core: CoreType,
    use_proxy: Option<bool>,
) -> Result<CoreUpdateCheckResult, String> {
    let updater = build_core_updater(&state);
    let proxy_url = resolve_updater_proxy_url(&state, use_proxy);
    updater
        .check_for_update(core, proxy_url.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn install_core_update(
    app: AppHandle,
    state: State<'_, AppState>,
    core: CoreType,
    use_proxy: Option<bool>,
) -> Result<CoreUpdateResult, String> {
    let updater = build_core_updater(&state);
    let proxy_url = resolve_updater_proxy_url(&state, use_proxy);

    // Download & verify official release SHA-256 via running proxy BEFORE stopping a locked binary
    let (check, candidate_path) = updater
        .download_core_candidate(core, proxy_url.as_deref())
        .await
        .map_err(|e| e.to_string())?;

    let prev_status = state.core_manager.status();
    let restart_needed = matches!(
        prev_status.lifecycle,
        CoreLifecycleState::Running | CoreLifecycleState::Starting
    ) && (prev_status.active_core == Some(core)
        || prev_status.upstream_core == Some(core));

    if restart_needed {
        stop_android_vpn_if_active(&app);
        state.core_manager.stop().await.map_err(|e| e.to_string())?;
    }

    let install_res = updater
        .finalize_candidate_update(core, check, &candidate_path, None)
        .await
        .map_err(|e| e.to_string());

    if restart_needed {
        let restarted = match plan_core_request_with_auto_download(
            &state,
            None,
            prev_status.requested_port,
            None,
            None,
            None,
        )
        .await
        {
            Ok(req) => match state.core_manager.start(req).await {
                Ok(new_status) => {
                    sync_sysproxy_after_start(&state, &new_status);
                    sync_android_vpn_after_start(&app, &state, &new_status).is_ok()
                }
                Err(_) => false,
            },
            Err(_) => false,
        };
        if !restarted {
            rollback_proxies_on_failure(&app, &state);
        }
    }

    install_res
}

// ==================== Phase P6: Database Integrity & Backup ====================

#[tauri::command]
pub async fn check_database_integrity(state: State<'_, AppState>) -> Result<bool, String> {
    let db = state.db.clone();
    run_blocking(move || db.check_integrity().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn backup_database(
    state: State<'_, AppState>,
    target_path: String,
) -> Result<(), String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let trimmed = target_path.trim();
        if trimmed.is_empty() {
            return Err("Backup target path cannot be empty".to_string());
        }
        let raw_path = std::path::Path::new(trimmed);
        if raw_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(
                "Backup path must not contain parent directory traversal ('..')".to_string(),
            );
        }

        let backups_dir = state.app_data_dir.join("backups");
        let resolved_target = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            let safe_name = raw_path
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
                .ok_or_else(|| "Invalid backup file name".to_string())?;
            backups_dir.join(safe_name)
        };

        let valid_ext = resolved_target
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| {
                matches!(e.to_ascii_lowercase().as_str(), "db" | "sqlite" | "sqlite3")
            });
        if !valid_ext {
            return Err("Backup file must use a .db, .sqlite, or .sqlite3 extension".to_string());
        }

        if let Ok(meta) = std::fs::symlink_metadata(&resolved_target) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(
                    "Refusing to overwrite symlink or directory with database backup".to_string(),
                );
            }
        }

        state
            .db
            .backup_database(&resolved_target)
            .map_err(|e| e.to_string())
    })
    .await
}

// ==================== Phase P7 & P8: Diagnostics, Telemetry & Android VPN ====================

#[tauri::command]
pub async fn get_telemetry_summary(state: State<'_, AppState>) -> Result<TelemetrySummary, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let log_dir = state
            .core_manager
            .logs_buffer()
            .log_dir()
            .unwrap_or_else(|| state.app_data_dir.join("logs"));
        Ok(state.core_manager.telemetry().summarize(Some(&log_dir)))
    })
    .await
}

#[tauri::command]
pub async fn get_log_files(state: State<'_, AppState>) -> Result<Vec<LogFileInfo>, String> {
    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));
    run_blocking(move || Ok(list_log_files(&log_dir))).await
}

#[tauri::command]
pub async fn read_log_file(
    state: State<'_, AppState>,
    file_name: String,
    tail_lines: Option<usize>,
) -> Result<String, String> {
    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));
    run_blocking(move || read_log_file_tail(&log_dir, &file_name, tail_lines.unwrap_or(400))).await
}

#[tauri::command]
pub async fn open_log_directory(state: State<'_, AppState>) -> Result<String, String> {
    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));
    run_blocking(move || {
        std::fs::create_dir_all(&log_dir).map_err(|e| e.to_string())?;
        let dir_str = log_dir.to_string_lossy().to_string();

        #[cfg(target_os = "windows")]
        {
            std::process::Command::new("explorer")
                .arg(&log_dir)
                .spawn()
                .map_err(|e| e.to_string())?;
            Ok(dir_str)
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(&log_dir)
                .spawn()
                .map_err(|e| e.to_string())?;
            Ok(dir_str)
        }
        #[cfg(target_os = "linux")]
        {
            std::process::Command::new("xdg-open")
                .arg(&log_dir)
                .spawn()
                .map_err(|e| e.to_string())?;
            Ok(dir_str)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            Err(format!(
                "Open folder is not supported on mobile (logs at: {dir_str})"
            ))
        }
    })
    .await
}

#[tauri::command]
pub async fn get_effective_runtime_config(state: State<'_, AppState>) -> Result<String, String> {
    let app_settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
    let groups = state.db.list_groups().map_err(|e| e.to_string())?;
    let dns = state.db.get_dns_settings().map_err(|e| e.to_string())?;
    let mut routing = state.db.get_routing_settings().map_err(|e| e.to_string())?;
    routing.mode = app_settings.routing_mode;
    let resolved_ips = resolve_target_node_ips(&nodes, &app_settings, &dns, None).await;

    let planned = state
        .core_manager
        .plan_start_request_with_resolved_ips(
            None,
            None,
            None,
            None,
            &nodes,
            &groups,
            &app_settings,
            &dns,
            &routing,
            None,
            &resolved_ips,
        )
        .map_err(|e| e.to_string())?;
    let raw = planned.config_json.unwrap_or_default();
    Ok(sanitize_log_message(&raw))
}

#[tauri::command]
pub fn log_frontend_event(
    state: State<'_, AppState>,
    level: LogLevel,
    component: String,
    message: String,
) -> Result<(), String> {
    let clean_component = if component.trim().is_empty() {
        "frontend".to_string()
    } else {
        format!("frontend::{}", component.trim())
    };
    state.core_manager.logs_buffer().push_detailed(
        None,
        LogStream::Frontend,
        level,
        Some(clean_component.clone()),
        None,
        message.clone(),
    );
    if matches!(level, LogLevel::Error | LogLevel::Warn) {
        state
            .core_manager
            .telemetry()
            .record_frontend_error(level, clean_component, message);
    }
    Ok(())
}

#[tauri::command]
pub fn prepare_android_vpn(app: AppHandle) -> Result<bool, String> {
    app.android_vpn().prepare_vpn()
}

#[tauri::command]
pub fn get_android_vpn_status(app: AppHandle) -> Result<AndroidVpnStatus, String> {
    app.android_vpn().get_vpn_status()
}

fn build_redacted_diagnostics_value(state: &AppState) -> Result<serde_json::Value, String> {
    let mut settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    if settings.clash_api_secret.is_some() {
        settings.clash_api_secret = Some("***REDACTED***".to_string());
    }
    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));
    let telemetry = state.core_manager.telemetry().summarize(Some(&log_dir));

    Ok(serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "app_version": env!("CARGO_PKG_VERSION"),
        "platform": detect_platform_info(),
        "os_platform": std::env::consts::OS,
        "os_arch": std::env::consts::ARCH,
        "core_status": state.core_manager.status(),
        "available_cores": state.core_manager.available_cores(),
        "sysproxy_status": SystemProxyManager::query_current().ok(),
        "node_count": state.db.list_nodes().map(|v| v.len()).unwrap_or(0),
        "subscription_count": state.db.list_subscriptions().map(|v| v.len()).unwrap_or(0),
        "rule_count": state.db.list_routing_rules().map(|v| v.len()).unwrap_or(0),
        "app_settings": settings,
        "dns_settings": state.db.get_dns_settings().ok(),
        "routing_settings": state.db.get_routing_settings().ok(),
        "telemetry": telemetry,
        "recent_logs": state.core_manager.logs(None, Some(200)),
    }))
}

#[tauri::command]
pub async fn export_diagnostics_report(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let state = state.inner().clone();
    run_blocking(move || build_redacted_diagnostics_value(&state)).await
}

#[tauri::command]
pub async fn export_diagnostic_bundle(
    state: State<'_, AppState>,
) -> Result<DiagnosticBundleResult, String> {
    use std::io::{BufRead, Seek, SeekFrom};

    // Flush asynchronous log writer before snapshotting log files
    state.core_manager.logs_buffer().flush_file_writer();

    let exports_dir = state.app_data_dir.join("exports");
    let diag_val = build_redacted_diagnostics_value(&state)?;
    let diag_json = serde_json::to_string_pretty(&diag_val).map_err(|e| e.to_string())?;

    // Resolve active node IPs asynchronously so effective_config reflects actual runtime DNS/TUN adaptation
    let (effective_cfg_opt, upstream_cfg_opt) = {
        let settings = state.db.get_app_settings().ok();
        let nodes = state.db.list_nodes().ok();
        let groups = state.db.list_groups().ok();
        let dns = state.db.get_dns_settings().ok();
        let routing = state.db.get_routing_settings().ok();
        if let (Some(settings), Some(nodes), Some(groups), Some(dns), Some(mut routing)) =
            (settings, nodes, groups, dns, routing)
        {
            routing.mode = settings.routing_mode;
            let resolved_ips = resolve_target_node_ips(&nodes, &settings, &dns, None).await;
            match state.core_manager.plan_start_request_with_resolved_ips(
                None,
                None,
                None,
                None,
                &nodes,
                &groups,
                &settings,
                &dns,
                &routing,
                None,
                &resolved_ips,
            ) {
                Ok(planned) => (
                    planned.config_json.map(|c| sanitize_log_message(&c)),
                    planned
                        .upstream_config_json
                        .map(|c| sanitize_log_message(&c)),
                ),
                Err(_) => (None, None),
            }
        } else {
            (None, None)
        }
    };

    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));

    tokio::task::spawn_blocking(move || -> Result<DiagnosticBundleResult, String> {
        const MAX_EXPORT_BYTES_PER_LOG: u64 = 8 * 1024 * 1024;

        std::fs::create_dir_all(&exports_dir).map_err(|e| e.to_string())?;
        let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let uniq = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let filename = format!("novaproxy-diag-{stamp}-{uniq}.zip");
        let zip_path = exports_dir.join(&filename);
        let tmp_path = exports_dir.join(format!("{filename}.tmp.{uniq}"));

        {
            let file = std::fs::File::create(&tmp_path).map_err(|e| e.to_string())?;
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);

            zip.start_file("diagnostics.json", opts)
                .map_err(|e| e.to_string())?;
            zip.write_all(diag_json.as_bytes())
                .map_err(|e| e.to_string())?;

            if let Some(cfg) = effective_cfg_opt {
                if zip.start_file("effective_config.txt", opts).is_ok() {
                    let _ = zip.write_all(cfg.as_bytes());
                }
            }
            if let Some(up_cfg) = upstream_cfg_opt {
                if zip.start_file("effective_upstream_config.txt", opts).is_ok() {
                    let _ = zip.write_all(up_cfg.as_bytes());
                }
            }

            // Stream each log file line-by-line (capped to trailing 8 MiB per file) to avoid OOM
            for lf in list_log_files(&log_dir) {
                let src = log_dir.join(&lf.name);
                let Ok(mut f) = std::fs::File::open(&src) else {
                    continue;
                };
                let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                let truncated = file_len > MAX_EXPORT_BYTES_PER_LOG;
                if truncated {
                    let _ = f.seek(SeekFrom::Start(file_len - MAX_EXPORT_BYTES_PER_LOG));
                }
                let archive_name = format!("logs/{}", lf.name);
                if zip.start_file(&archive_name, opts).is_err() {
                    continue;
                }
                let mut reader = std::io::BufReader::with_capacity(64 * 1024, f);
                let mut line_buf = Vec::with_capacity(4096);
                if truncated {
                    // Discard partial first line after seek
                    let _ = reader.read_until(b'\n', &mut line_buf);
                    let _ = zip.write_all(
                        format!(
                            "[diagnostic export truncated: showing trailing {} bytes of {} bytes]\n",
                            MAX_EXPORT_BYTES_PER_LOG, file_len
                        )
                        .as_bytes(),
                    );
                }
                loop {
                    line_buf.clear();
                    match reader.read_until(b'\n', &mut line_buf) {
                        Ok(0) => break,
                        Ok(_) => {
                            let line_str = String::from_utf8_lossy(&line_buf);
                            let clean = sanitize_log_message(&line_str);
                            if zip.write_all(clean.as_bytes()).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }

            zip.finish().map_err(|e| e.to_string())?;
        }

        if zip_path.exists() {
            let _ = std::fs::remove_file(&zip_path);
        }
        std::fs::rename(&tmp_path, &zip_path).map_err(|e| e.to_string())?;
        let size_bytes = std::fs::metadata(&zip_path).map(|m| m.len()).unwrap_or(0);

        tracing::info!(
            target: "novaproxy::diagnostics",
            "Exported redacted diagnostic bundle to {} ({} bytes)",
            zip_path.display(),
            size_bytes
        );

        Ok(DiagnosticBundleResult {
            path: zip_path.to_string_lossy().to_string(),
            filename,
            size_bytes,
        })
    })
    .await
    .map_err(|e| format!("Diagnostic bundle export task failed: {e}"))?
}

#[cfg(test)]
mod wave1_tests {
    use super::*;

    #[test]
    fn test_select_android_vpn_dns_cn_priority_and_ipv4_only() {
        let dns = DnsSettings {
            remote_dns: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
            domestic_dns: vec![
                "https://[2400:3200::1]/dns-query".to_string(),
                "https://223.5.5.5/dns-query".to_string(),
            ],
            ..Default::default()
        };

        // CN active remote DoH with domain name must NOT fall back to overseas raw IP 8.8.8.8
        let active_cn_domain = vec!["https://dns.alidns.com/dns-query".to_string()];
        let picked_cn = select_android_vpn_dns(Some(&active_cn_domain), Some(&dns), false);
        assert_eq!(picked_cn, "223.5.5.5");

        // CN active remote DoH with IPv4 extracts IP directly
        let active_cn_ip = vec!["https://1.12.12.12/dns-query".to_string()];
        let picked_cn_ip = select_android_vpn_dns(Some(&active_cn_ip), Some(&dns), false);
        assert_eq!(picked_cn_ip, "1.12.12.12");

        // Overseas IPv4-only ignores IPv6 remote DNS
        let active_overseas_v6 = vec!["https://[2606:4700:4700::1111]/dns-query".to_string()];
        let picked_v4 = select_android_vpn_dns(Some(&active_overseas_v6), Some(&dns), false);
        assert_eq!(picked_v4, "8.8.8.8");
    }

    #[test]
    fn test_merge_app_settings_patch_preserves_active_node_and_dirty_flag() {
        let base = AppSettings {
            active_node_id: Some("node-latest".to_string()),
            mixed_port: 7890,
            ..Default::default()
        };

        // UI-only patch preserves active_node_id and does NOT dirty core config
        let (ui_patched, dirty_ui) = merge_app_settings_patch(
            &base,
            &serde_json::json!({ "theme": "light", "language": "en-US" }),
        )
        .expect("UI patch");
        assert_eq!(ui_patched.active_node_id.as_deref(), Some("node-latest"));
        assert_eq!(ui_patched.theme, "light");
        assert_eq!(ui_patched.language, "en-US");
        assert!(!dirty_ui);

        // Core-affecting patch marks config dirty while still preserving active_node_id
        let (port_patched, dirty_port) =
            merge_app_settings_patch(&ui_patched, &serde_json::json!({ "mixed_port": 17890 }))
                .expect("port patch");
        assert_eq!(port_patched.active_node_id.as_deref(), Some("node-latest"));
        assert_eq!(port_patched.mixed_port, 17890);
        assert_eq!(port_patched.language, "en-US");
        assert!(dirty_port);

        // Non-object patch is rejected
        assert!(merge_app_settings_patch(&base, &serde_json::json!([1, 2, 3])).is_err());
    }

    #[test]
    fn test_find_target_node_strict_and_name_match() {
        let make_node = |id: &str, name: &str| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::Trojan(crate::model::TrojanConfig {
                password: "pw".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let nodes = vec![make_node("id-jp", "JP-Node"), make_node("id-us", "US-Node")];
        let settings = AppSettings {
            active_node_id: Some("missing-id".to_string()),
            ..Default::default()
        };
        // Explicit missing ID must return None (do NOT silently fall back to nodes[0])
        assert!(find_target_node(&nodes, &settings, None).is_none());
        // Name match works when ID differs
        assert_eq!(
            find_target_node(&nodes, &settings, Some("US-Node")).map(|n| n.id.as_str()),
            Some("id-us")
        );
        // Empty selection falls back to first node
        let empty_settings = AppSettings::default();
        assert_eq!(
            find_target_node(&nodes, &empty_settings, None).map(|n| n.id.as_str()),
            Some("id-jp")
        );
    }
}
