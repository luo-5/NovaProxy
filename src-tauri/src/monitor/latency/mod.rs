//! Latency testing engines: bounded concurrent TCP ping and real proxy URL delay probing.
//! Supports Clash API `/proxies/{tag}/delay` against the running core as well as ephemeral
//! temporary core probing (sing-box / mihomo / xray) so QUIC/UDP protocols (Hysteria2,
//! TUIC, WireGuard) and Xray-exclusive transports measure real end-to-end tunnel latency.

use crate::core::process::{build_core_run_command, is_port_available, JobObject};
use crate::core::{CoreLifecycleState, CoreManager};
use crate::generator::dns::{
    adapt_dns_for_node_region, detect_node_region, resolve_effective_dns_for_node,
    resolve_latency_probe_url, NodeRegion,
};
use crate::generator::generate_core_config_with_resolved_ips;
use crate::model::{AppSettings, CoreType, DnsSettings, ProxyNode, RoutingMode, RoutingSettings};
use crate::storage::atomic::{atomic_write_private_file, set_owner_only_dir_perms};
use crate::storage::Database;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(test)]
use ts_rs::TS;

mod batch;
mod ephemeral;

mod probe;
#[cfg(test)]
mod tests;

pub use batch::{test_nodes_batch, test_nodes_batch_with_dns};
pub(crate) use ephemeral::spawn_single_node_ephemeral_socks;
pub use probe::{
    is_udp_only_node, probe_clash_api_delay, probe_url_via_socks_proxy,
    probe_url_via_socks_proxy_warmed, tcp_ping,
};

#[cfg(test)]
use ephemeral::is_loopback_tcp_listening;
use ephemeral::{
    build_ephemeral_probe_settings, prepare_ephemeral_singbox_probe_config,
    spawn_ephemeral_probe_core, ProbePortLease,
};
use probe::{
    build_clash_delay_candidates, clash_api_supports_probe_url, shared_clash_delay_client,
};

/// Subscribe before reading the snapshot so edits during startup also cancel the run.
#[derive(Clone)]
pub(crate) struct ProbeWatch {
    core: tokio::sync::watch::Receiver<()>,
    nodes: tokio::sync::watch::Receiver<()>,
    subscriptions: tokio::sync::watch::Receiver<()>,
    settings: tokio::sync::watch::Receiver<()>,
}

impl ProbeWatch {
    pub(crate) fn new(db: &Database, manager: &CoreManager) -> Self {
        Self {
            core: manager.status_changes(),
            nodes: db.node_edits(),
            subscriptions: db.subscription_changes(),
            settings: db.settings_changes(),
        }
    }

    pub(crate) fn invalid(&self) -> bool {
        [&self.core, &self.nodes, &self.subscriptions, &self.settings]
            .iter()
            .any(|rx| rx.has_changed().unwrap_or(true))
    }

    // The probe owns a temporary core. Signal cancellation and allow its
    // normal shutdown path to finish instead of dropping the running future.
    #[cfg(any(feature = "gui", feature = "cli", test))]
    pub(crate) async fn guard_exit<T>(
        mut self,
        cancel: &crate::monitor::ExitCheckCancelToken,
        operation: impl std::future::Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        const STALE: &str = "体检期间节点、线路或设置已更改，请重新体检";
        if self.invalid() {
            cancel.cancel();
            return Err(STALE.into());
        }
        tokio::pin!(operation);
        tokio::select! {
            biased;
            _ = self.changed() => {
                cancel.cancel();
                let _ = operation.await;
                Err(STALE.into())
            }
            result = &mut operation => if self.invalid() { Err(STALE.into()) } else { result },
        }
    }

    pub(crate) async fn changed(&mut self) {
        tokio::select! {
            _ = self.core.changed() => {},
            _ = self.nodes.changed() => {},
            _ = self.subscriptions.changed() => {},
            _ = self.settings.changed() => {},
        }
    }
}

/// An active relay is represented by a synthetic outbound in the primary core.
/// Never resolve it through the original name, which can belong to another node.
pub(crate) fn active_probe_tag(
    manager: &CoreManager,
    status: &crate::core::CoreStatusInfo,
    node: &ProxyNode,
) -> Option<String> {
    if status.runtime_active_node_id.as_deref() != Some(&node.id) {
        return None;
    }
    match status.active_core {
        Some(CoreType::Mihomo) => manager.active_mihomo_tag(&node.id),
        Some(CoreType::SingBox) if status.upstream_core.is_some() => {
            Some(crate::generator::relay_id(&node.id))
        }
        Some(CoreType::SingBox) => Some(node.id.clone()),
        _ => None,
    }
}

pub const DEFAULT_LATENCY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_TCP_TIMEOUT_MS: u64 = 3000;
pub const DEFAULT_URL_TIMEOUT_MS: u64 = 6000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum LatencyTestMode {
    #[default]
    Tcp,
    Url,
}
/// Resolves a node's server host to up to 4 IPs with a short timeout for region detection.
pub(crate) async fn resolve_node_ips_for_probe(node: &ProxyNode) -> Vec<IpAddr> {
    let host = node
        .server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    let port = if node.port > 0 { node.port } else { 443 };
    let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_millis(600),
        tokio::net::lookup_host((host, port)),
    )
    .await
    else {
        return Vec::new();
    };
    addrs.map(|addr| addr.ip()).take(4).collect()
}
/// Probes a single node in either TCP or real proxy URL mode.
pub async fn test_single_node_latency(
    core_manager: &CoreManager,
    node: &ProxyNode,
    settings: &AppSettings,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
) -> Result<i64, String> {
    test_single_node_latency_with_dns(
        core_manager,
        node,
        settings,
        None,
        mode,
        test_url,
        timeout_duration,
    )
    .await
}

/// Probes a single node with user DNS preferences and node-region auto-adaptation.
pub async fn test_single_node_latency_with_dns(
    core_manager: &CoreManager,
    node: &ProxyNode,
    settings: &AppSettings,
    base_dns: Option<&DnsSettings>,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
) -> Result<i64, String> {
    test_single_node_latency_with_dns_and_mihomo_name(
        core_manager,
        node,
        settings,
        base_dns,
        mode,
        test_url,
        timeout_duration,
        None,
    )
    .await
}

/// Probes a single node with an optional disambiguated Mihomo proxy name so duplicate node names
/// do not probe the wrong live Mihomo outbound (NP-P1-06).
/// Collects all transitive `dialer_proxy` dependency nodes for `targets` from `all_nodes`
/// using consistent trimmed ID/name matching, and returns `(valid_closure, broken_target_ids)`
/// without ever silently clearing a dangling or cyclic `dialer_proxy` to direct.
fn collect_dialer_closure_fail_closed(
    targets: &[ProxyNode],
    all_nodes: &[ProxyNode],
) -> (Vec<ProxyNode>, Vec<(String, String)>) {
    let find_hop = |raw: &str| -> Option<&ProxyNode> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        all_nodes
            .iter()
            .find(|cand| cand.id == trimmed || cand.name.trim() == trimmed)
    };

    let mut valid_closure: Vec<ProxyNode> = Vec::with_capacity(targets.len());
    let mut included_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut broken_targets: Vec<(String, String)> = Vec::new();

    for target in targets {
        let mut chain_nodes: Vec<&ProxyNode> = vec![target];
        let mut visited: std::collections::HashSet<&str> = std::collections::HashSet::new();
        visited.insert(target.id.as_str());
        let mut cur = target;
        let mut broken_reason: Option<String> = None;

        while let Some(raw_dialer) = cur
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if raw_dialer.eq_ignore_ascii_case("direct") {
                break;
            }
            let Some(next) = find_hop(raw_dialer) else {
                broken_reason = Some(format!(
                    "dialer_proxy '{}' not found (refusing direct probe)",
                    raw_dialer
                ));
                break;
            };
            if !visited.insert(next.id.as_str()) {
                broken_reason = Some(format!(
                    "cyclic dialer_proxy chain involving '{}' (refusing direct probe)",
                    next.name
                ));
                break;
            }
            chain_nodes.push(next);
            cur = next;
        }

        if let Some(reason) = broken_reason {
            broken_targets.push((target.id.clone(), reason));
            continue;
        }
        for n in chain_nodes {
            if included_ids.insert(n.id.clone()) {
                let mut cloned = n.clone();
                if let Some(ref dp) = cloned.dialer_proxy {
                    let trimmed = dp.trim().to_string();
                    cloned.dialer_proxy = (!trimmed.is_empty()).then_some(trimmed);
                }
                valid_closure.push(cloned);
            }
        }
    }

    (valid_closure, broken_targets)
}

#[allow(clippy::too_many_arguments)]
pub async fn test_single_node_latency_with_dns_and_mihomo_name(
    core_manager: &CoreManager,
    node: &ProxyNode,
    settings: &AppSettings,
    base_dns: Option<&DnsSettings>,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
    mihomo_proxy_name: Option<&str>,
) -> Result<i64, String> {
    test_single_node_latency_with_context(
        core_manager,
        node,
        std::slice::from_ref(node),
        settings,
        base_dns,
        mode,
        test_url,
        timeout_duration,
        mihomo_proxy_name,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn test_single_node_latency_with_context(
    core_manager: &CoreManager,
    node: &ProxyNode,
    all_nodes: &[ProxyNode],
    settings: &AppSettings,
    base_dns: Option<&DnsSettings>,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
    mihomo_proxy_name: Option<&str>,
) -> Result<i64, String> {
    // F-05: UDP-only protocols (WireGuard/Hy2/TUIC/MASQUE/QUIC) cannot respond to TCP SYN pings;
    // automatically promote them to real URL proxy probes.
    if mode == LatencyTestMode::Tcp && !is_udp_only_node(node) {
        return tcp_ping(&node.server, node.port, timeout_duration).await;
    }

    let resolved_ips = resolve_node_ips_for_probe(node).await;
    let fallback_dns = DnsSettings::default();
    let dns_ref = base_dns.unwrap_or(&fallback_dns);
    let (mut effective_dns, region, _) =
        resolve_effective_dns_for_node(dns_ref, Some(node), &resolved_ips);
    effective_dns.fake_ip = false;
    let effective_url = resolve_latency_probe_url(region, test_url, DEFAULT_LATENCY_TEST_URL);

    // 1. If a primary core with Clash API is running and matches the node's effective DNS region,
    //    probe via Clash API first (F-05: verify !is_config_dirty and actual_clash_api_port).
    let status = core_manager.status();
    if !core_manager.is_config_dirty() && matches!(status.lifecycle, CoreLifecycleState::Running) {
        let dns_compatible = core_manager
            .active_effective_remote_dns()
            .map(|active| active == effective_dns.remote_dns)
            .unwrap_or(true);
        if dns_compatible {
            if let (Some(active_core), Some(clash_port)) =
                (status.active_core, status.actual_clash_api_port)
            {
                if clash_api_supports_probe_url(active_core, effective_url) {
                    let runtime_secret = core_manager.active_clash_api_secret();
                    let candidates = match active_probe_tag(core_manager, &status, node) {
                        Some(tag) => vec![tag],
                        None => build_clash_delay_candidates(active_core, node, mihomo_proxy_name),
                    };
                    let candidate_refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
                    match probe_clash_api_delay(
                        clash_port,
                        runtime_secret.as_deref(),
                        &candidate_refs,
                        effective_url,
                        timeout_duration,
                    )
                    .await
                    {
                        Ok(delay) => return Ok(delay),
                        // If the node IS registered in the live core and timed out (non-404),
                        // return immediately instead of doubling timeout by spawning an ephemeral core.
                        Err(e) if !e.contains("404") => return Err(e),
                        Err(_) => {}
                    }
                }
            }
        }
    }

    // 2. Fall back to an isolated ephemeral core instance so UDP/QUIC/XHTTP/offline nodes test accurately.
    let (probe_nodes, broken) =
        collect_dialer_closure_fail_closed(std::slice::from_ref(node), all_nodes);
    if let Some((_, reason)) = broken.into_iter().next() {
        return Err(reason);
    }

    let available = core_manager.available_cores();
    let sel = core_manager
        .capabilities()
        .select_core_for_node(
            node,
            node.preferred_core.or(settings.preferred_core),
            &available,
        )
        .map_err(|e| e.to_string())?;

    let (mixed_port, api_port, port_lease) = ProbePortLease::acquire_pair()?;
    let (probe_settings, _probe_dns, probe_routing) =
        build_ephemeral_probe_settings(settings, Some(&effective_dns), mixed_port, api_port);

    let mut cfg = generate_core_config_with_resolved_ips(
        sel.core,
        &probe_nodes,
        &[],
        &probe_settings,
        &effective_dns,
        &probe_routing,
        Some(&node.id),
        &resolved_ips,
    )
    .map_err(|e| e.to_string())?;
    if sel.core == CoreType::SingBox {
        cfg = prepare_ephemeral_singbox_probe_config(cfg, false);
    }

    let proc = spawn_ephemeral_probe_core(
        core_manager,
        sel.core,
        &cfg,
        mixed_port,
        api_port,
        port_lease,
        None,
    )
    .await?;

    // Unify single-node offline probes with running/batch Clash API `/proxies/{tag}/delay`
    // semantics so cold QUIC/TLS/REALITY handshakes do not inflate steady-state latency 2.5-3x.
    let raw_res = if clash_api_supports_probe_url(sel.core, effective_url) {
        let ephemeral_mihomo_name = if sel.core == CoreType::Mihomo {
            crate::generator::mihomo::resolve_mihomo_proxy_names(&probe_nodes).remove(&node.id)
        } else {
            None
        };
        let candidates =
            build_clash_delay_candidates(sel.core, node, ephemeral_mihomo_name.as_deref());
        let candidate_refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
        match probe_clash_api_delay(
            proc.clash_api_port,
            None,
            &candidate_refs,
            effective_url,
            timeout_duration,
        )
        .await
        {
            Ok(ms) => Ok(ms),
            Err(e) if e.contains("404") => {
                probe_url_via_socks_proxy_warmed(proc.mixed_port, effective_url, timeout_duration)
                    .await
            }
            Err(e) => Err(e),
        }
    } else {
        probe_url_via_socks_proxy_warmed(proc.mixed_port, effective_url, timeout_duration).await
    };

    let res = raw_res.map_err(|err| proc.error_with_detail(err));

    proc.shutdown().await;
    res
}

/// Owned handle to a single-node ephemeral SOCKS5 proxy spawned for on-demand diagnostics
/// (e.g., node exit IP & service reachability checks). Automatically stops the process and
/// deletes its temporary directory on `shutdown()` or `Drop`.
pub(crate) struct EphemeralSocksProxy {
    proc: ephemeral::EphemeralCoreProcess,
}

impl EphemeralSocksProxy {
    pub(crate) fn mixed_port(&self) -> u16 {
        self.proc.mixed_port
    }

    pub(crate) async fn shutdown(self) {
        self.proc.shutdown().await;
    }
}
