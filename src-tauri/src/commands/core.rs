use crate::core::{CoreLifecycleState, CoreStartRequest, CoreStatusInfo};
use crate::model::{AppSettings, CoreType, DnsSettings, ProxyNode};
use crate::monitor::{
    close_clash_connection, fetch_clash_connections, fetch_clash_traffic,
    test_nodes_batch_with_dns, test_single_node_latency_with_context, CoreLogEntry,
    LatencyTestMode, DEFAULT_LATENCY_TEST_URL, DEFAULT_TCP_TIMEOUT_MS, DEFAULT_URL_TIMEOUT_MS,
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
    let initial_node_name = db.list_nodes().ok().and_then(|nodes| {
        let settings = db.get_app_settings().ok()?;
        find_target_node(&nodes, &settings, status.runtime_active_node_id.as_deref())
            .map(|n| n.name.clone())
    });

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
            if let Ok(nodes) = db.list_nodes() {
                if let Ok(settings) = db.get_app_settings() {
                    let resolved =
                        find_target_node(&nodes, &settings, cur.runtime_active_node_id.as_deref())
                            .map(|n| n.name.clone());
                    if resolved.is_some() {
                        last_node = resolved;
                    }
                }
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
fn sync_android_tile_node_name(app: &AppHandle, state: &AppState, node_id: &str) {
    let node_name = state
        .db
        .list_nodes()
        .ok()
        .and_then(|nodes| nodes.into_iter().find(|n| n.id == node_id).map(|n| n.name));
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

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::update::{build_core_updater, resolve_updater_proxy_url};
use super::{run_blocking, AppState};

pub(super) fn find_target_node<'a>(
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

pub(super) async fn resolve_target_node_ips(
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
            let port = status
                .local_sysproxy_port
                .or(status.actual_mixed_port)
                .unwrap_or(settings.mixed_port);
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

pub(crate) fn clear_stale_active_node_in_db(
    db: &crate::storage::Database,
    deleted_node_id: Option<&str>,
) {
    // Snapshot existing node IDs BEFORE acquiring `modify_app_settings_atomic` because
    // `Database` wraps `rusqlite::Connection` in a non-reentrant `parking_lot::Mutex`;
    // querying `db.get_node(...)` inside the closure would deadlock the calling thread.
    let existing_ids: Option<std::collections::HashSet<String>> = if deleted_node_id.is_none() {
        db.list_nodes()
            .ok()
            .map(|nodes| nodes.into_iter().map(|n| n.id).collect())
    } else {
        None
    };

    let _ = db.modify_app_settings_atomic(false, false, |settings| {
        let should_clear = match (deleted_node_id, settings.active_node_id.as_deref()) {
            (Some(target), Some(active)) => target == active,
            (None, Some(active)) => existing_ids
                .as_ref()
                .is_some_and(|ids| !ids.contains(active)),
            _ => false,
        };
        if should_clear {
            settings.active_node_id = None;
            return Ok((true, ()));
        }
        Ok((false, ()))
    });
}

pub(super) fn clear_stale_active_node(state: &AppState, deleted_node_id: Option<&str>) {
    clear_stale_active_node_in_db(&state.db, deleted_node_id);
}

fn stored_active_node_is_valid(nodes: &[ProxyNode], stored: Option<&str>) -> bool {
    stored
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .is_some_and(|id| nodes.iter().any(|n| n.id == id || n.name.trim() == id))
}

/// Chooses the `active_node_id` to persist after an auto-planned start.
/// A still-valid stored selection is kept. Otherwise the node the core actually
/// started with is stored so the UI cannot drift onto a different fallback.
pub(super) fn resolve_persisted_active_node_id(
    nodes: &[ProxyNode],
    stored: Option<&str>,
    runtime_active_node_id: Option<&str>,
) -> Option<String> {
    if stored_active_node_is_valid(nodes, stored) {
        return stored.map(|id| id.trim().to_string());
    }
    if let Some(runtime_id) = runtime_active_node_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        if let Some(node) = nodes.iter().find(|n| n.id == runtime_id) {
            return Some(node.id.clone());
        }
    }
    pick_fallback_node(nodes, None, None).map(|n| n.id.clone())
}

/// Clears a stored `active_node_id` that matches neither a node id nor a node name.
/// Name matches stay selected, unlike `clear_stale_active_node(None)` which only looks up by id.
fn clear_unresolvable_active_node(state: &AppState) {
    let Ok(nodes) = state.db.list_nodes() else {
        return;
    };
    let _ = state
        .db
        .modify_app_settings_atomic(false, false, |settings| {
            let has_stored = settings
                .active_node_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|id| !id.is_empty());
            if has_stored
                && !stored_active_node_is_valid(&nodes, settings.active_node_id.as_deref())
            {
                settings.active_node_id = None;
                return Ok((true, ()));
            }
            Ok((false, ()))
        });
}

/// Keeps SQLite `active_node_id` aligned with the node that actually started when the
/// stored selection was unset or stale.
fn persist_started_active_node(state: &AppState, runtime_active_node_id: Option<&str>) {
    let Ok(nodes) = state.db.list_nodes() else {
        return;
    };
    let _ = state
        .db
        .modify_app_settings_atomic(false, false, |settings| {
            if stored_active_node_is_valid(&nodes, settings.active_node_id.as_deref()) {
                return Ok((false, ()));
            }
            if let Some(chosen) = resolve_persisted_active_node_id(
                &nodes,
                settings.active_node_id.as_deref(),
                runtime_active_node_id,
            ) {
                settings.active_node_id = Some(chosen);
                return Ok((true, ()));
            }
            Ok((false, ()))
        });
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
        let active_node_name = state.db.list_nodes().ok().and_then(|nodes| {
            find_target_node(&nodes, &settings, status.runtime_active_node_id.as_deref())
                .map(|n| n.name.clone())
        });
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

/// On desktop platforms (Windows/Linux/macOS), if a lean install lacks an optional secondary core
/// (`xray` or `mihomo`) required by the selected node/protocol, automatically downloads and
/// SHA-256 verifies it on demand before launching the core.
/// Android is strictly W^X (nativeLibraryDir only) so this is a no-op there.
async fn ensure_required_cores_installed(
    state: &AppState,
    req: &CoreStartRequest,
) -> Result<(), String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (state, req);
        Ok(())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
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

pub(super) async fn plan_core_request_with_auto_download(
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
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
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
        // A stored id that no longer exists would fail closed in plan_start. Clear it so
        // connect can fall back the same way an unset selection does.
        clear_unresolvable_active_node(&state);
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
        persist_started_active_node(&state, status.runtime_active_node_id.as_deref());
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
    let _ = state.traffic_stats.flush_and_reset();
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
    let mut req = request.unwrap_or_default();
    let auto_planned = req.config_json.is_none();
    let prev_status = state.core_manager.status();
    let mut preserved_failover: Option<(String, String, Option<String>)> = None;
    if auto_planned {
        clear_unresolvable_active_node(&state);
        // NP-B-06: While auto-failover is active and the user hasn't manually changed their
        // preferred node, preserve the healthy runtime fallback node across core restarts
        // instead of silently snapping back onto the known-unhealthy preferred node.
        let active_override: Option<String> = if prev_status.is_failover_active {
            match (
                prev_status.preferred_node_id.as_deref(),
                prev_status.runtime_active_node_id.as_deref(),
                state.db.get_app_settings().ok(),
            ) {
                (Some(pref), Some(runtime_id), Some(cur_settings))
                    if cur_settings.active_node_id.as_deref() == Some(pref)
                        && matches!(state.db.get_node(runtime_id), Ok(Some(_))) =>
                {
                    preserved_failover = Some((
                        pref.to_string(),
                        runtime_id.to_string(),
                        prev_status.failover_reason.clone(),
                    ));
                    Some(runtime_id.to_string())
                }
                _ => None,
            }
        } else {
            None
        };
        req = plan_core_request_with_auto_download(
            &state,
            req.core_type,
            req.mixed_port,
            req.allow_lan,
            req.auto_port_fallback,
            active_override.as_deref(),
        )
        .await?;
        if let Some((pref_id, runtime_id, reason)) = preserved_failover.take() {
            req.preferred_node_id = Some(pref_id);
            req.runtime_active_node_id = Some(runtime_id);
            req.is_failover_active = true;
            req.failover_reason = reason;
        }
    }
    ensure_required_cores_installed(&state, &req).await?;
    // Only stop the Android VPN once planning and required core availability have succeeded
    // so a planning/download failure never leaves the device bypassing the active VPN.
    let _ = state.traffic_stats.flush_and_reset();
    stop_android_vpn_if_active(&app);
    let status = match state.core_manager.restart(req).await {
        Ok(s) => s,
        Err(e) => {
            rollback_proxies_on_failure(&app, &state);
            return Err(e.to_string());
        }
    };
    if auto_planned {
        persist_started_active_node(&state, status.runtime_active_node_id.as_deref());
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

#[tauri::command]
pub async fn test_node_latency(
    state: State<'_, AppState>,
    id: String,
    mode: Option<LatencyTestMode>,
    test_url: Option<String>,
) -> Result<Option<i64>, String> {
    let db_read = state.db.clone();
    let id_for_read = id.clone();
    let (node, all_nodes, settings, dns_settings) = run_blocking(move || {
        let all_nodes = db_read.list_nodes().map_err(|e| e.to_string())?;
        let node = all_nodes
            .iter()
            .find(|n| n.id == id_for_read)
            .cloned()
            .ok_or_else(|| format!("Node not found: {id_for_read}"))?;
        let settings = db_read.get_app_settings().map_err(|e| e.to_string())?;
        let dns_settings = db_read.get_dns_settings().ok();
        Ok((node, all_nodes, settings, dns_settings))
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

    let mihomo_proxy_name = if state.core_manager.status().active_core == Some(CoreType::Mihomo) {
        let routing = state.db.get_routing_settings().unwrap_or_default();
        crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(&all_nodes, &routing)
            .remove(&node.id)
    } else {
        None
    };

    let res = test_single_node_latency_with_context(
        &state.core_manager,
        &node,
        &all_nodes,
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
    let test_type =
        if eff_mode == LatencyTestMode::Url || crate::monitor::latency::is_udp_only_node(&node) {
            "url"
        } else {
            "tcp"
        };
    let db_write = state.db.clone();
    let id_for_write = id.clone();
    let err_for_write = err.clone();
    run_blocking(move || {
        db_write
            .record_latency(&id_for_write, lat, test_type, err_for_write.as_deref())
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .await?;
    Ok(lat)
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
    let _hot_switch_guard = state.core_manager.lock_hot_switch().await;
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
                let routing = state.db.get_routing_settings().unwrap_or_default();
                let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                    &nodes, &routing,
                );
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
                    sync_android_tile_node_name(&app, &state, &id);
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
    latest.active_node_id = Some(id.clone());
    state
        .db
        .save_app_settings(&latest)
        .map_err(|e| e.to_string())?;
    sync_android_tile_node_name(&app, &state, &id);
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
