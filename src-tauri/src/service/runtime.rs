use super::{run_blocking, AppState};
use crate::{core::CoreUpdater, model};
use std::path::PathBuf;
pub const APP_DATA_DIR_NAME: &str = "NovaProxy";
pub fn resolve_default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(APP_DATA_DIR_NAME)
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

pub fn resolve_cores_dir_from_candidates(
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
    #[cfg(target_os = "linux")]
    candidates.extend([
        "/usr/lib/novaproxy/resources/cores".into(),
        "/usr/local/lib/novaproxy/resources/cores".into(),
    ]);
    candidates.push(manifest_dir.join("resources").join("cores"));

    if let Some(found) = candidates.iter().find(|p| dir_has_core_binary(p)) {
        return found.clone();
    }
    if let Some(found) = candidates.iter().find(|p| p.is_dir()) {
        return found.clone();
    }
    manifest_dir.join("resources").join("cores")
}

use crate::core::{CoreLifecycleState, CoreStartRequest, CoreStatusInfo};
use crate::model::{AppSettings, CoreType, DnsSettings, ProxyNode};
use crate::monitor::{
    test_single_node_latency_with_context, LatencyTestMode, DEFAULT_LATENCY_TEST_URL,
    DEFAULT_TCP_TIMEOUT_MS, DEFAULT_URL_TIMEOUT_MS,
};
use std::time::Duration;
const BUNDLED_CORES_LOCK_JSON: &str = include_str!("../../../cores.lock.json");

pub fn build_core_updater(state: &AppState) -> CoreUpdater {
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

pub fn build_updater_proxy_url(
    status: &crate::core::CoreStatusInfo,
    app_settings: Option<&crate::model::AppSettings>,
) -> Option<String> {
    if !matches!(status.lifecycle, CoreLifecycleState::Running) {
        return None;
    }
    if let Some(local_port) = status.local_sysproxy_port {
        return Some(format!("http://127.0.0.1:{local_port}"));
    }
    let port = status.actual_mixed_port.or(status.requested_port)?;
    let mut url = url::Url::parse(&format!("http://127.0.0.1:{port}")).ok()?;
    if let Some(settings) = app_settings {
        if settings.allow_lan
            && !settings.allow_lan_username.trim().is_empty()
            && !settings.allow_lan_password.is_empty()
        {
            let _ = url.set_username(settings.allow_lan_username.trim());
            let _ = url.set_password(Some(&settings.allow_lan_password));
        }
    }
    Some(url.to_string())
}

pub(crate) fn resolve_running_updater_proxy_url(state: &AppState) -> Option<String> {
    let status = state.core_manager.status();
    let app_settings = state.db.get_app_settings().ok();
    build_updater_proxy_url(&status, app_settings.as_ref())
}

pub fn resolve_updater_proxy_url(state: &AppState, use_proxy: Option<bool>) -> Option<String> {
    let running_proxy = resolve_running_updater_proxy_url(state);
    if use_proxy.unwrap_or(running_proxy.is_some()) {
        running_proxy
    } else {
        None
    }
}

pub fn find_target_node<'a>(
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

pub async fn resolve_target_node_ips(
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

pub fn clear_stale_active_node(state: &AppState, deleted_node_id: Option<&str>) {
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
pub fn resolve_persisted_active_node_id(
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

pub async fn plan_core_request_with_auto_download(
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

pub async fn core_start(
    platform: &impl Platform,
    state: &AppState,
    request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    let mut req = request.unwrap_or_default();
    let auto_planned = req.config_json.is_none();
    if auto_planned {
        // A stored id that no longer exists would fail closed in plan_start. Clear it so
        // connect can fall back the same way an unset selection does.
        clear_unresolvable_active_node(state);
        req = plan_core_request_with_auto_download(
            state,
            req.core_type,
            req.mixed_port,
            req.allow_lan,
            req.auto_port_fallback,
            None,
        )
        .await?;
    }
    ensure_required_cores_installed(state, &req).await?;
    let status = match state.core_manager.start(req).await {
        Ok(s) => s,
        Err(e) => {
            platform.rollback(state);
            return Err(e.to_string());
        }
    };
    if auto_planned {
        persist_started_active_node(state, status.runtime_active_node_id.as_deref());
    }
    sync_sysproxy_after_start(state, &status);
    if let Err(err) = platform.sync_vpn(state, &status) {
        let _ = state.core_manager.stop().await;
        platform.rollback(state);
        return Err(err);
    }
    Ok(status)
}

pub async fn core_stop(
    platform: &impl Platform,
    state: &AppState,
) -> Result<CoreStatusInfo, String> {
    // NP-P1-03: Stop core FIRST, then tear down Android VPN & desktop sysproxy so a failed core
    // stop never leaves traffic blackholed without an active VPN tunnel.
    let status = state.core_manager.stop().await.map_err(|e| e.to_string())?;
    let _ = state.traffic_stats.flush_and_reset();
    platform.stop_vpn();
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

pub async fn core_restart(
    platform: &impl Platform,
    state: &AppState,
    request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    let mut req = request.unwrap_or_default();
    let auto_planned = req.config_json.is_none();
    let prev_status = state.core_manager.status();
    let mut preserved_failover: Option<(String, String, Option<String>)> = None;
    if auto_planned {
        clear_unresolvable_active_node(state);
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
            state,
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
    ensure_required_cores_installed(state, &req).await?;
    // Only stop the Android VPN once planning and required core availability have succeeded
    // so a planning/download failure never leaves the device bypassing the active VPN.
    let _ = state.traffic_stats.flush_and_reset();
    platform.stop_vpn();
    let status = match state.core_manager.restart(req).await {
        Ok(s) => s,
        Err(e) => {
            platform.rollback(state);
            return Err(e.to_string());
        }
    };
    if auto_planned {
        persist_started_active_node(state, status.runtime_active_node_id.as_deref());
    }
    sync_sysproxy_after_start(state, &status);
    if let Err(err) = platform.sync_vpn(state, &status) {
        let _ = state.core_manager.stop().await;
        platform.rollback(state);
        return Err(err);
    }
    Ok(status)
}

pub async fn test_node_latency(
    state: &AppState,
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

pub async fn hot_switch_or_restart_node(
    platform: &impl Platform,
    state: &AppState,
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
            state,
            None,
            status.requested_port,
            Some(settings.allow_lan),
            Some(settings.auto_port_fallback),
            Some(&id),
        )
        .await?;
        ensure_required_cores_installed(state, &planned).await?;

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
                    platform.tile(state, &id);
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
                platform.rollback(state);
                return Err(e.to_string());
            }
        };
        // NP-P1-04: Sync OS proxy & Android VPN regardless of DB write outcome, and reload latest settings first.
        sync_sysproxy_after_start(state, &new_status);
        if let Err(err) = platform.sync_vpn(state, &new_status) {
            let _ = state.core_manager.stop().await;
            platform.rollback(state);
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
    platform.tile(state, &id);
    Ok(())
}

pub fn resolve_running_clash_api(state: &AppState) -> Option<(u16, Option<String>)> {
    let status = state.core_manager.status();
    if !matches!(status.lifecycle, CoreLifecycleState::Running) {
        return None;
    }
    let port = status.actual_clash_api_port?;
    let secret = state.core_manager.active_clash_api_secret();
    Some((port, secret))
}

pub trait Platform: Sync {
    fn stop_vpn(&self) {}
    fn sync_vpn(&self, _state: &AppState, _status: &CoreStatusInfo) -> Result<(), String> {
        Ok(())
    }
    fn tile(&self, _state: &AppState, _id: &str) {}
    fn rollback(&self, state: &AppState) {
        self.stop_vpn();
        if state.sysproxy_manager.is_active() {
            let _ = state.sysproxy_manager.restore_original();
        }
    }
}
impl Platform for () {}
