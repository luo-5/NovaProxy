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
use tokio::sync::Semaphore;
#[cfg(test)]
use ts_rs::TS;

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

/// Measures raw TCP handshake latency to `host:port`.
pub async fn tcp_ping(host: &str, port: u16, timeout_duration: Duration) -> Result<i64, String> {
    let start = Instant::now();
    let formatted_host = crate::parser::uri_common::format_host_for_uri(host);
    let addr = format!("{formatted_host}:{port}");
    let connect_fut = tokio::net::TcpStream::connect(&addr);
    match tokio::time::timeout(timeout_duration, connect_fut).await {
        Ok(Ok(_)) => Ok(start.elapsed().as_millis() as i64),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("TCP connect timeout".to_string()),
    }
}

fn shared_clash_delay_client() -> Result<reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(existing) = CLIENT.get() {
        return Ok(existing.clone());
    }
    let built = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    Ok(CLIENT.get_or_init(|| built).clone())
}

/// Reuses `reqwest::Client` instances keyed by local SOCKS5 port (bounded to 32 ports so
/// ephemeral probe ports never grow unbounded) with `pool_max_idle_per_host(0)` so recycled
/// ephemeral ports never reuse stale TCP sockets across temporary core instances.
fn shared_socks_probe_client(socks_port: u16) -> Result<reqwest::Client, String> {
    const MAX_CACHED_SOCKS_CLIENTS: usize = 32;
    static SOCKS_CLIENTS: std::sync::OnceLock<parking_lot::Mutex<HashMap<u16, reqwest::Client>>> =
        std::sync::OnceLock::new();
    let cache = SOCKS_CLIENTS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    {
        let guard = cache.lock();
        if let Some(existing) = guard.get(&socks_port) {
            return Ok(existing.clone());
        }
    }
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
        .map_err(|e| e.to_string())?;
    let built = reqwest::Client::builder()
        .proxy(proxy)
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let mut guard = cache.lock();
    if guard.len() >= MAX_CACHED_SOCKS_CLIENTS && !guard.contains_key(&socks_port) {
        guard.clear();
    }
    Ok(guard.entry(socks_port).or_insert(built).clone())
}

/// Queries a running Clash API controller for real proxy delay (`/proxies/{name}/delay`).
pub async fn probe_clash_api_delay(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    candidate_names: &[&str],
    test_url: &str,
    timeout_duration: Duration,
) -> Result<i64, String> {
    let client_timeout = timeout_duration.saturating_add(Duration::from_millis(1200));
    let client = shared_clash_delay_client()?;

    let timeout_ms = timeout_duration.as_millis().max(500);
    let encoded_url = urlencoding::encode(test_url);
    let mut last_err = String::from("No matching proxy tag found in Clash API");

    for candidate in candidate_names {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        let encoded_name = urlencoding::encode(trimmed);
        let endpoint = format!(
            "http://127.0.0.1:{}/proxies/{}/delay?timeout={}&url={}",
            clash_api_port, encoded_name, timeout_ms, encoded_url
        );

        let mut req = client.get(&endpoint).timeout(client_timeout);
        if let Some(secret) = clash_api_secret.filter(|s| !s.is_empty()) {
            req = req.bearer_auth(secret);
        }

        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    if let Some(delay) = json.get("delay").and_then(|v| v.as_i64()) {
                        return Ok(delay.max(1));
                    }
                    if let Some(msg) = json.get("message").and_then(|v| v.as_str()) {
                        last_err = msg.to_string();
                    }
                }
            }
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                let err_msg = format!("Clash API delay {} ({}): {}", trimmed, status, body.trim());
                if status != reqwest::StatusCode::NOT_FOUND {
                    // Proxy exists in the running core (or controller rejected the request);
                    // stop immediately rather than waiting full timeout on remaining aliases.
                    return Err(err_msg);
                }
                if last_err == "No matching proxy tag found in Clash API"
                    || last_err.contains("404 Not Found")
                {
                    last_err = err_msg;
                }
            }
            Err(e) => {
                return Err(e.to_string());
            }
        }
    }

    Err(last_err)
}

/// `sing-box` Clash API `GET /proxies/{tag}/delay` discards `http://` URLs and silently
/// falls back to `https://www.gstatic.com/generate_204`. Only use Clash API delay on
/// `sing-box` when `test_url` is `https://`.
fn clash_api_supports_probe_url(core: CoreType, test_url: &str) -> bool {
    match core {
        CoreType::SingBox => test_url.trim().to_ascii_lowercase().starts_with("https://"),
        CoreType::Mihomo => true,
        CoreType::Xray => false,
    }
}

/// Builds deduplicated Clash API proxy tag candidates ordered appropriately for `core`.
/// - `Mihomo` prioritizes the disambiguated YAML name before raw node name / ID / relay tag.
/// - `SingBox` (and other non-Mihomo cores) prioritizes `node.id` before name / relay tag so
///   probes never waste a 404 round-trip on an unused Mihomo alias.
fn build_clash_delay_candidates(
    core: CoreType,
    node: &ProxyNode,
    mihomo_proxy_name: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    };

    let relay_tag = format!("relay-{}", node.id);
    if core == CoreType::Mihomo {
        if let Some(mname) = mihomo_proxy_name {
            push_unique(mname);
        }
        push_unique(&node.name);
        push_unique(&node.id);
        push_unique(&relay_tag);
    } else {
        push_unique(&node.id);
        push_unique(&node.name);
        push_unique(&relay_tag);
    }
    out
}

/// Hardens ephemeral sing-box probe configs:
/// - Disables `cache_file` so temporary probe dirs never write/lock a 4 MB `cache.db`.
/// - Optionally routes `dns-remote` through `auto` during batch probes so a dead first node
///   cannot cascade DNS timeouts across the whole batch.
fn prepare_ephemeral_singbox_probe_config(cfg: String, route_dns_via_auto: bool) -> String {
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&cfg) else {
        return cfg;
    };
    if let Some(exp) = v.get_mut("experimental").and_then(|e| e.as_object_mut()) {
        if let Some(cache) = exp.get_mut("cache_file").and_then(|c| c.as_object_mut()) {
            cache.insert("enabled".to_string(), serde_json::json!(false));
        } else {
            exp.insert(
                "cache_file".to_string(),
                serde_json::json!({ "enabled": false }),
            );
        }
    }
    if route_dns_via_auto {
        if let Some(srvs) = v.pointer_mut("/dns/servers").and_then(|s| s.as_array_mut()) {
            for srv in srvs {
                if srv.get("detour").and_then(|d| d.as_str()) == Some("proxy") {
                    srv["detour"] = serde_json::json!("auto");
                }
            }
        }
    } else if let Some(outbounds) = v.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
        // Single-node ephemeral probes must not spawn a background `auto` urltest group that
        // races with the explicit Clash API `/proxies/{tag}/delay` request on mobile links.
        outbounds.retain(|ob| ob.get("tag").and_then(|t| t.as_str()) != Some("auto"));
        for ob in outbounds.iter_mut() {
            if ob.get("tag").and_then(|t| t.as_str()) == Some("proxy") {
                if let Some(members) = ob.get_mut("outbounds").and_then(|m| m.as_array_mut()) {
                    members.retain(|m| m.as_str() != Some("auto"));
                }
            }
        }
    }
    serde_json::to_string_pretty(&v).unwrap_or(cfg)
}

/// Measures full end-to-end HTTP delay through a local SOCKS5/mixed proxy port.
pub async fn probe_url_via_socks_proxy(
    socks_port: u16,
    test_url: &str,
    timeout_duration: Duration,
) -> Result<i64, String> {
    let client = shared_socks_probe_client(socks_port)?;

    let start = Instant::now();
    let resp = client
        .get(test_url)
        .timeout(timeout_duration)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    if status.is_success() || status.is_redirection() {
        Ok(start.elapsed().as_millis().max(1) as i64)
    } else {
        Err(format!("Proxy URL test returned HTTP {}", status))
    }
}

/// Performs a two-step warmed HTTP delay probe over a dedicated local SOCKS5 client so
/// cold outer tunnel handshakes (TLS/REALITY/QUIC/H3 auth) do not inflate steady-state RTT.
/// Used for Xray-exclusive protocols and rare Clash API 404 fallbacks.
pub async fn probe_url_via_socks_proxy_warmed(
    socks_port: u16,
    test_url: &str,
    timeout_duration: Duration,
) -> Result<i64, String> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
        .map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .pool_max_idle_per_host(1)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;

    // Step 1: warm up the proxy tunnel; fail fast on dead nodes without doubling timeout.
    let start1 = Instant::now();
    let resp1 = client
        .get(test_url)
        .timeout(timeout_duration)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status1 = resp1.status();
    if !status1.is_success() && !status1.is_redirection() {
        return Err(format!("Proxy URL test returned HTTP {}", status1));
    }
    let cold_ms = start1.elapsed().as_millis().max(1) as i64;
    if resp1.content_length().unwrap_or(0) <= 4096 {
        let _ = resp1.bytes().await;
    }

    // Step 2: measure steady-state RTT reusing the warmed keep-alive tunnel.
    let start2 = Instant::now();
    match client.get(test_url).timeout(timeout_duration).send().await {
        Ok(resp2) if resp2.status().is_success() || resp2.status().is_redirection() => {
            Ok(start2.elapsed().as_millis().max(1) as i64)
        }
        _ => Ok(cold_ms),
    }
}

/// Returns true for protocols that operate strictly over UDP/QUIC where TCP SYN ping always fails.
pub fn is_udp_only_node(node: &ProxyNode) -> bool {
    match &node.settings {
        crate::model::ProtocolConfig::WireGuard(_)
        | crate::model::ProtocolConfig::AmneziaWg(_)
        | crate::model::ProtocolConfig::Hysteria(_)
        | crate::model::ProtocolConfig::Hysteria2(_)
        | crate::model::ProtocolConfig::Tuic(_)
        | crate::model::ProtocolConfig::Masque(_) => true,
        crate::model::ProtocolConfig::TrustTunnel(tt) => tt.quic,
        crate::model::ProtocolConfig::Naive(nv) => nv.quic,
        _ => false,
    }
}

/// Process-wide atomic allocator for ephemeral probe ports so concurrent latency probes
/// never collide on the same loopback port (F-04).
struct ProbePortLease {
    ports: Vec<u16>,
}

fn active_probe_ports() -> &'static parking_lot::Mutex<std::collections::HashSet<u16>> {
    static ACTIVE_PORTS: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<u16>>> =
        std::sync::OnceLock::new();
    ACTIVE_PORTS.get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()))
}

impl ProbePortLease {
    fn acquire_pair() -> Result<(u16, u16, Self), String> {
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicU16, Ordering};

        static CURSOR: AtomicU16 = AtomicU16::new(31200);

        let mut guard = active_probe_ports().lock();

        let pick_one = |g: &mut HashSet<u16>| -> Option<u16> {
            for _ in 0..4000 {
                let candidate = CURSOR.fetch_add(1, Ordering::Relaxed);
                let port = 31200 + (candidate.wrapping_sub(31200) % 24000);
                if !g.contains(&port) && is_port_available(port, false) {
                    g.insert(port);
                    return Some(port);
                }
            }
            None
        };

        let p1 = pick_one(&mut guard).ok_or_else(|| "No free ephemeral mixed port".to_string())?;
        let Some(p2) = pick_one(&mut guard) else {
            guard.remove(&p1);
            return Err("No free ephemeral API port".to_string());
        };
        Ok((
            p1,
            p2,
            Self {
                ports: vec![p1, p2],
            },
        ))
    }
}

impl Drop for ProbePortLease {
    fn drop(&mut self) {
        let mut g = active_probe_ports().lock();
        for p in &self.ports {
            g.remove(p);
        }
    }
}

fn remove_dir_with_retry(path: &std::path::Path) {
    for attempt in 0..4 {
        match std::fs::remove_dir_all(path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt < 3 => {
                std::thread::sleep(Duration::from_millis(30 * (attempt + 1) as u64));
            }
            Err(_) => return,
        }
    }
}

struct EphemeralCoreProcess {
    child: tokio::process::Child,
    _job: JobObject,
    _port_lease: ProbePortLease,
    temp_dir: PathBuf,
    mixed_port: u16,
    clash_api_port: u16,
    recent_stderr: Arc<parking_lot::Mutex<String>>,
    cleaned_up: bool,
}

impl EphemeralCoreProcess {
    async fn shutdown(mut self) {
        let _ = self.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
        self._job.terminate();
        let dir = self.temp_dir.clone();
        let _ = tokio::task::spawn_blocking(move || remove_dir_with_retry(&dir)).await;
        self.cleaned_up = true;
    }
}

impl Drop for EphemeralCoreProcess {
    fn drop(&mut self) {
        if !self.cleaned_up {
            let _ = self.child.start_kill();
            self._job.terminate();
            let dir = self.temp_dir.clone();
            let _ = std::thread::Builder::new()
                .name("novaproxy-probe-cleanup".to_string())
                .spawn(move || remove_dir_with_retry(&dir));
            self.cleaned_up = true;
        }
    }
}

async fn is_loopback_tcp_listening(port: u16) -> bool {
    tokio::time::timeout(
        Duration::from_millis(80),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map(|res| res.is_ok())
    .unwrap_or(false)
}

fn abort_ephemeral_if_cancelled(
    cancel: Option<&crate::monitor::ExitCheckCancelToken>,
) -> Result<(), String> {
    if cancel.is_some_and(|token| token.is_cancelled()) {
        Err("Cancelled".to_string())
    } else {
        Ok(())
    }
}

async fn spawn_ephemeral_probe_core(
    core_manager: &CoreManager,
    core: CoreType,
    config_content: &str,
    mixed_port: u16,
    clash_api_port: u16,
    port_lease: ProbePortLease,
    cancel: Option<&crate::monitor::ExitCheckCancelToken>,
) -> Result<EphemeralCoreProcess, String> {
    abort_ephemeral_if_cancelled(cancel)?;
    let tag = uuid::Uuid::new_v4().to_string();
    let temp_dir = core_manager.work_dir().join(format!("probe-{tag}"));
    std::fs::create_dir_all(&temp_dir).map_err(|e| e.to_string())?;
    // The probe config embeds the node's credentials: keep the directory owner-only.
    set_owner_only_dir_perms(&temp_dir);

    let ext = if core == CoreType::Mihomo {
        "yaml"
    } else {
        "json"
    };
    let cfg_path = temp_dir.join(format!("probe.{ext}"));
    atomic_write_private_file(&cfg_path, config_content.as_bytes()).map_err(|e| {
        remove_dir_with_retry(&temp_dir);
        e.to_string()
    })?;

    let bin_path = core_manager.binary_path(core);
    if !bin_path.exists() {
        remove_dir_with_retry(&temp_dir);
        return Err(format!("Core binary not found: {}", bin_path.display()));
    }

    let job = JobObject::new().map_err(|e| {
        remove_dir_with_retry(&temp_dir);
        e.to_string()
    })?;
    let mut cmd = build_core_run_command(core, &bin_path, &cfg_path, &temp_dir);
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| {
        remove_dir_with_retry(&temp_dir);
        format!("Failed to spawn ephemeral {core}: {e}")
    })?;

    if let Some(pid) = child.id() {
        let _ = job.assign_pid(pid);
    }

    // Wait briefly until mixed_port (and clash_api_port for non-Xray cores) starts listening
    let mut ready = false;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3600);
    let mut retry = Duration::from_millis(30);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(exit)) = child.try_wait() {
            let mut err_buf = Vec::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = tokio::io::AsyncReadExt::read_to_end(&mut se, &mut err_buf).await;
            }
            job.terminate();
            remove_dir_with_retry(&temp_dir);
            let stderr_txt = String::from_utf8_lossy(&err_buf);
            return Err(format!(
                "Ephemeral {core} exited prematurely ({exit}): {}",
                stderr_txt.trim()
            ));
        }
        // Use non-binding connect probes so polling never steals a port mid-bind from the child core.
        let mixed_ready = is_loopback_tcp_listening(mixed_port).await;
        if mixed_ready {
            if core == CoreType::Xray {
                ready = true;
                break;
            }
            if let Ok(client) = shared_clash_delay_client() {
                let version_url = format!("http://127.0.0.1:{clash_api_port}/version");
                if let Ok(resp) = client
                    .get(&version_url)
                    .timeout(Duration::from_millis(150))
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        ready = true;
                        break;
                    }
                }
            }
        }
        let pause = tokio::time::sleep_until((tokio::time::Instant::now() + retry).min(deadline));
        retry = (retry * 2).min(Duration::from_millis(240));
        if let Some(token) = cancel {
            tokio::select! {
                biased;
                _ = token.cancelled() => {
                    let _ = child.kill().await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    job.terminate();
                    remove_dir_with_retry(&temp_dir);
                    return Err("Cancelled".to_string());
                }
                _ = pause => {}
            }
        } else {
            pause.await;
        }
    }

    if !ready {
        let _ = child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        job.terminate();
        remove_dir_with_retry(&temp_dir);
        return Err(format!(
            "Ephemeral {core} failed to bind readiness ports (mixed={mixed_port}, api={clash_api_port})"
        ));
    }

    let recent_stderr = Arc::new(parking_lot::Mutex::new(String::new()));

    // Drain stdout/stderr pipes asynchronously so child output buffers can never deadlock
    if let Some(mut so) = child.stdout.take() {
        let log_buf = recent_stderr.clone();
        tokio::spawn(async move {
            let mut sink = [0u8; 4096];
            while let Ok(n) = tokio::io::AsyncReadExt::read(&mut so, &mut sink).await {
                if n == 0 {
                    break;
                }
                let mut g = log_buf.lock();
                if g.len() < 4096 {
                    g.push_str(&String::from_utf8_lossy(&sink[..n]));
                }
            }
        });
    }
    if let Some(mut se) = child.stderr.take() {
        let log_buf = recent_stderr.clone();
        tokio::spawn(async move {
            let mut sink = [0u8; 4096];
            while let Ok(n) = tokio::io::AsyncReadExt::read(&mut se, &mut sink).await {
                if n == 0 {
                    break;
                }
                let mut g = log_buf.lock();
                if g.len() < 4096 {
                    g.push_str(&String::from_utf8_lossy(&sink[..n]));
                }
            }
        });
    }

    Ok(EphemeralCoreProcess {
        child,
        _job: job,
        _port_lease: port_lease,
        temp_dir,
        mixed_port,
        clash_api_port,
        recent_stderr,
        cleaned_up: false,
    })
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

fn build_ephemeral_probe_settings(
    base: &AppSettings,
    base_dns: Option<&DnsSettings>,
    mixed_port: u16,
    clash_api_port: u16,
) -> (AppSettings, DnsSettings, RoutingSettings) {
    let mut settings = base.clone();
    settings.mixed_port = mixed_port;
    settings.socks_port = None;
    settings.http_port = None;
    settings.clash_api_port = clash_api_port;
    settings.clash_api_secret = None;
    settings.allow_lan = false;
    settings.tun_mode = false;
    settings.system_proxy = false;

    let mut dns = base_dns.cloned().unwrap_or_default();
    dns.fake_ip = false;
    let routing = RoutingSettings {
        mode: RoutingMode::Global,
        ..Default::default()
    };
    (settings, dns, routing)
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
                    let candidates =
                        build_clash_delay_candidates(active_core, node, mihomo_proxy_name);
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

    let res = raw_res.map_err(|err| {
        let stderr_tail = proc.recent_stderr.lock().trim().to_string();
        if stderr_tail.is_empty() {
            err
        } else {
            format!("{err} | stderr: {stderr_tail}")
        }
    });

    proc.shutdown().await;
    res
}

/// Owned handle to a single-node ephemeral SOCKS5 proxy spawned for on-demand diagnostics
/// (e.g., node exit IP & service reachability checks). Automatically stops the process and
/// deletes its temporary directory on `shutdown()` or `Drop`.
pub(crate) struct EphemeralSocksProxy {
    proc: EphemeralCoreProcess,
}

impl EphemeralSocksProxy {
    pub(crate) fn mixed_port(&self) -> u16 {
        self.proc.mixed_port
    }

    pub(crate) async fn shutdown(self) {
        self.proc.shutdown().await;
    }
}

/// Spawns an isolated single-node proxy core exposing an unauthenticated local SOCKS5 port.
pub(crate) async fn spawn_single_node_ephemeral_socks(
    core_manager: &CoreManager,
    node: &ProxyNode,
    all_nodes: &[ProxyNode],
    settings: &AppSettings,
    base_dns: Option<&DnsSettings>,
    cancel: Option<&crate::monitor::ExitCheckCancelToken>,
) -> Result<EphemeralSocksProxy, String> {
    abort_ephemeral_if_cancelled(cancel)?;
    let resolved_ips = resolve_node_ips_for_probe(node).await;
    let fallback_dns = DnsSettings::default();
    let dns_ref = base_dns.unwrap_or(&fallback_dns);
    let (mut effective_dns, _region, _) =
        resolve_effective_dns_for_node(dns_ref, Some(node), &resolved_ips);
    effective_dns.fake_ip = false;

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
        cancel,
    )
    .await?;

    Ok(EphemeralSocksProxy { proc })
}

#[allow(clippy::too_many_arguments)]
async fn batch_probe_with_clash_api(
    engine: CoreType,
    nodes: &[ProxyNode],
    mihomo_names: &HashMap<String, String>,
    clash_port: u16,
    secret: Option<&str>,
    test_url: &str,
    timeout_duration: Duration,
    concurrency: usize,
) -> HashMap<String, Result<i64, String>> {
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut handles = Vec::with_capacity(nodes.len());

    for node in nodes {
        let permit_sem = sem.clone();
        let id = node.id.clone();
        let candidates = build_clash_delay_candidates(
            engine,
            node,
            mihomo_names.get(&node.id).map(String::as_str),
        );
        let secret_owned = secret.map(|s| s.to_string());
        let url_owned = test_url.to_string();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await;
            let candidate_refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
            let res = probe_clash_api_delay(
                clash_port,
                secret_owned.as_deref(),
                &candidate_refs,
                &url_owned,
                timeout_duration,
            )
            .await;
            (id, res)
        }));
    }

    let mut out = HashMap::with_capacity(handles.len());
    for h in handles {
        if let Ok((id, res)) = h.await {
            out.insert(id, res);
        }
    }
    out
}

/// Tests all provided nodes concurrently and persists results to `Database`.
pub async fn test_nodes_batch(
    db: &Database,
    core_manager: &CoreManager,
    nodes: Vec<ProxyNode>,
    settings: &AppSettings,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
) -> Vec<(String, Option<i64>)> {
    test_nodes_batch_with_dns(
        db,
        core_manager,
        nodes,
        settings,
        None,
        mode,
        test_url,
        timeout_duration,
    )
    .await
}

/// Tests all provided nodes concurrently using user DNS settings and region-aware probe adaptation.
#[allow(clippy::too_many_arguments)]
pub async fn test_nodes_batch_with_dns(
    db: &Database,
    core_manager: &CoreManager,
    nodes: Vec<ProxyNode>,
    settings: &AppSettings,
    base_dns: Option<&DnsSettings>,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
) -> Vec<(String, Option<i64>)> {
    if nodes.is_empty() {
        return Vec::new();
    }

    let fallback_dns = DnsSettings::default();
    let effective_base_dns = base_dns.unwrap_or(&fallback_dns);

    let mut result_map: HashMap<String, (Option<i64>, Option<String>)> =
        HashMap::with_capacity(nodes.len());

    let mut url_probe_nodes: Vec<ProxyNode> = Vec::new();
    if mode == LatencyTestMode::Tcp {
        let sem = Arc::new(Semaphore::new(32));
        let mut handles = Vec::with_capacity(nodes.len());
        for node in &nodes {
            if is_udp_only_node(node) {
                // F-05: UDP-only nodes cannot be TCP-pinged; route them to URL proxy probing
                url_probe_nodes.push(node.clone());
                continue;
            }
            let permit_sem = sem.clone();
            let id = node.id.clone();
            let server = node.server.clone();
            let port = node.port;
            handles.push(tokio::spawn(async move {
                let _permit = permit_sem.acquire_owned().await;
                let res = tcp_ping(&server, port, timeout_duration).await;
                (id, res)
            }));
        }
        for h in handles {
            if let Ok((id, res)) = h.await {
                let (lat, err) = match res {
                    Ok(ms) => (Some(ms), None),
                    Err(e) => (None, Some(e)),
                };
                result_map.insert(id, (lat, err));
            }
        }
    } else {
        url_probe_nodes = nodes.clone();
    }

    if !url_probe_nodes.is_empty() {
        let available = core_manager.available_cores();
        let live_mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names(&nodes);
        let mut singbox_nodes = Vec::new();
        let mut mihomo_nodes = Vec::new();
        let mut direct_single_probe_nodes = Vec::new();

        for node in &url_probe_nodes {
            match core_manager
                .capabilities()
                .select_core_for_node(
                    node,
                    node.preferred_core.or(settings.preferred_core),
                    &available,
                )
                .map(|s| s.core)
            {
                Ok(CoreType::SingBox) => singbox_nodes.push(node.clone()),
                Ok(CoreType::Mihomo) => mihomo_nodes.push(node.clone()),
                Ok(CoreType::Xray) => direct_single_probe_nodes.push(node.clone()),
                Err(e) => {
                    result_map.insert(node.id.clone(), (None, Some(e.to_string())));
                }
            }
        }

        let mut node_resolved_ips: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let mut node_regions: HashMap<String, NodeRegion> = HashMap::new();
        if !singbox_nodes.is_empty() || !mihomo_nodes.is_empty() {
            let mut resolve_handles = Vec::new();
            for node in singbox_nodes.iter().chain(mihomo_nodes.iter()) {
                let n = node.clone();
                resolve_handles.push(tokio::spawn(async move {
                    let ips = resolve_node_ips_for_probe(&n).await;
                    let region = detect_node_region(&n.server, &ips);
                    (n.id, ips, region)
                }));
            }
            for h in resolve_handles {
                if let Ok((id, ips, region)) = h.await {
                    node_resolved_ips.insert(id.clone(), ips);
                    node_regions.insert(id, region);
                }
            }
        }

        let (mut cn_probe_dns, _) =
            adapt_dns_for_node_region(effective_base_dns, NodeRegion::ChinaMainland);
        cn_probe_dns.fake_ip = false;
        let (mut overseas_probe_dns, _) =
            adapt_dns_for_node_region(effective_base_dns, NodeRegion::Overseas);
        overseas_probe_dns.fake_ip = false;
        let cn_probe_url = resolve_latency_probe_url(
            NodeRegion::ChinaMainland,
            test_url,
            DEFAULT_LATENCY_TEST_URL,
        )
        .to_string();

        // Batch-probe bucket using one ephemeral instance per (engine, region) so mixed CN/overseas
        // nodes each use reachable DNS & probe endpoints without spawning per-node processes.
        for (engine, bucket) in [
            (CoreType::SingBox, singbox_nodes),
            (CoreType::Mihomo, mihomo_nodes),
        ] {
            if bucket.is_empty() {
                continue;
            }
            let running = core_manager.status();
            let active_remote_dns = core_manager.active_effective_remote_dns();
            if !core_manager.is_config_dirty()
                && matches!(running.lifecycle, CoreLifecycleState::Running)
                && running.active_core == Some(engine)
            {
                if let Some(clash_port) = running.actual_clash_api_port {
                    let runtime_secret = core_manager.active_clash_api_secret();
                    let mut live_cn = Vec::new();
                    let mut live_other = Vec::new();
                    for n in &bucket {
                        let reg = node_regions
                            .get(&n.id)
                            .copied()
                            .unwrap_or(NodeRegion::Unknown);
                        let needed_dns = if reg == NodeRegion::ChinaMainland {
                            &cn_probe_dns.remote_dns
                        } else {
                            &overseas_probe_dns.remote_dns
                        };
                        let compatible = active_remote_dns
                            .as_ref()
                            .map(|a| a == needed_dns)
                            .unwrap_or(true);
                        if compatible {
                            if reg == NodeRegion::ChinaMainland {
                                live_cn.push(n.clone());
                            } else {
                                live_other.push(n.clone());
                            }
                        }
                    }

                    for (group_nodes, group_url) in
                        [(live_cn, cn_probe_url.as_str()), (live_other, test_url)]
                    {
                        if group_nodes.is_empty()
                            || !clash_api_supports_probe_url(engine, group_url)
                        {
                            continue;
                        }
                        let live_results = batch_probe_with_clash_api(
                            engine,
                            &group_nodes,
                            &live_mihomo_names,
                            clash_port,
                            runtime_secret.as_deref(),
                            group_url,
                            timeout_duration,
                            12,
                        )
                        .await;
                        for (id, res) in live_results {
                            match res {
                                Ok(ms) => {
                                    result_map.insert(id, (Some(ms), None));
                                }
                                Err(e) if !e.contains("404") => {
                                    result_map.insert(id, (None, Some(e)));
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
            }

            let remaining: Vec<ProxyNode> = bucket
                .into_iter()
                .filter(|n| !result_map.contains_key(&n.id))
                .collect();
            if remaining.is_empty() {
                continue;
            }

            let (cn_rem, other_rem): (Vec<ProxyNode>, Vec<ProxyNode>) = remaining
                .iter()
                .cloned()
                .partition(|n| node_regions.get(&n.id).copied() == Some(NodeRegion::ChinaMainland));

            for (sub_targets, sub_dns, sub_url) in [
                (cn_rem, &cn_probe_dns, cn_probe_url.as_str()),
                (other_rem, &overseas_probe_dns, test_url),
            ] {
                if sub_targets.is_empty() {
                    continue;
                }
                if !clash_api_supports_probe_url(engine, sub_url) {
                    direct_single_probe_nodes.extend(sub_targets);
                    continue;
                }
                // F-05 / M-16: Preserve cross-region relay chains using unified trimmed matching
                // and fail-closed on broken/cyclic dialer_proxy chains (never clear to direct).
                let (sub_nodes, broken_targets) =
                    collect_dialer_closure_fail_closed(&sub_targets, &nodes);
                let broken_ids: std::collections::HashSet<String> =
                    broken_targets.iter().map(|(id, _)| id.clone()).collect();
                for (broken_id, reason) in broken_targets {
                    result_map.insert(broken_id, (None, Some(reason)));
                }
                let sub_targets: Vec<ProxyNode> = sub_targets
                    .into_iter()
                    .filter(|n| !broken_ids.contains(&n.id))
                    .collect();
                if sub_targets.is_empty() || sub_nodes.is_empty() {
                    continue;
                }

                let sub_mihomo_names =
                    crate::generator::mihomo::resolve_mihomo_proxy_names(&sub_nodes);
                let mut sub_ips = Vec::new();
                for n in &sub_nodes {
                    if let Some(ips) = node_resolved_ips.get(&n.id) {
                        sub_ips.extend(ips.iter().copied());
                    }
                }

                match ProbePortLease::acquire_pair() {
                    Ok((mixed_port, api_port, port_lease)) => {
                        let (probe_settings, _probe_dns, probe_routing) =
                            build_ephemeral_probe_settings(
                                settings,
                                Some(sub_dns),
                                mixed_port,
                                api_port,
                            );
                        match generate_core_config_with_resolved_ips(
                            engine,
                            &sub_nodes,
                            &[],
                            &probe_settings,
                            sub_dns,
                            &probe_routing,
                            sub_nodes.first().map(|n| n.id.as_str()),
                            &sub_ips,
                        ) {
                            Ok(mut cfg) => {
                                // F-05: In sing-box batch probes, avoid routing dns-remote solely
                                // through `proxy` (first node); use `auto` so a dead first node
                                // cannot cascade DNS timeouts to every WireGuard node in the batch.
                                if engine == CoreType::SingBox {
                                    cfg = prepare_ephemeral_singbox_probe_config(cfg, true);
                                }
                                match spawn_ephemeral_probe_core(
                                    core_manager,
                                    engine,
                                    &cfg,
                                    mixed_port,
                                    api_port,
                                    port_lease,
                                    None,
                                )
                                .await
                                {
                                    Ok(proc) => {
                                        let probes = batch_probe_with_clash_api(
                                            engine,
                                            &sub_targets,
                                            &sub_mihomo_names,
                                            proc.clash_api_port,
                                            None,
                                            sub_url,
                                            timeout_duration,
                                            12,
                                        )
                                        .await;
                                        proc.shutdown().await;
                                        for (id, res) in probes {
                                            let (lat, err) = match res {
                                                Ok(ms) => (Some(ms), None),
                                                Err(e) => (None, Some(e)),
                                            };
                                            result_map.insert(id, (lat, err));
                                        }
                                    }
                                    Err(e) => {
                                        for node in sub_targets {
                                            result_map.insert(node.id, (None, Some(e.clone())));
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                for node in sub_targets {
                                    result_map.insert(node.id, (None, Some(e.to_string())));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        for node in sub_targets {
                            result_map.insert(node.id, (None, Some(e.clone())));
                        }
                    }
                }
            }
        }

        // Xray-exclusive nodes (XHTTP / mKCP) and `sing-box` custom `http://` probes:
        // bounded ephemeral warmed SOCKS probes
        if !direct_single_probe_nodes.is_empty() {
            let sem = Arc::new(Semaphore::new(4));
            let all_nodes_arc = Arc::new(nodes.clone());
            let mut handles = Vec::with_capacity(direct_single_probe_nodes.len());
            for node in direct_single_probe_nodes {
                let permit_sem = sem.clone();
                let cm = core_manager.clone();
                let s = settings.clone();
                let dns_clone = effective_base_dns.clone();
                let url = test_url.to_string();
                let all_ref = all_nodes_arc.clone();
                handles.push(tokio::spawn(async move {
                    let _permit = permit_sem.acquire_owned().await;
                    let res = test_single_node_latency_with_context(
                        &cm,
                        &node,
                        &all_ref,
                        &s,
                        Some(&dns_clone),
                        LatencyTestMode::Url,
                        &url,
                        timeout_duration,
                        None,
                    )
                    .await;
                    (node.id, res)
                }));
            }
            for h in handles {
                if let Ok((id, res)) = h.await {
                    let (lat, err) = match res {
                        Ok(ms) => (Some(ms), None),
                        Err(e) => (None, Some(e)),
                    };
                    result_map.insert(id, (lat, err));
                }
            }
        }
    }

    let test_type = match mode {
        LatencyTestMode::Tcp => "tcp",
        LatencyTestMode::Url => "url",
    };

    let mut ordered_results = Vec::with_capacity(nodes.len());
    let mut db_batch = Vec::with_capacity(nodes.len());
    for node in nodes {
        let (lat, err) = result_map
            .remove(&node.id)
            .unwrap_or((None, Some("Test did not complete".to_string())));
        core_manager
            .telemetry()
            .record_latency_probe(node.protocol, lat, err.as_deref());
        let effective_type = if mode == LatencyTestMode::Tcp && is_udp_only_node(&node) {
            "url".to_string()
        } else {
            test_type.to_string()
        };
        db_batch.push((node.id.clone(), lat, effective_type, err));
        ordered_results.push((node.id, lat));
    }
    let db_clone = db.clone();
    let cm_clone = core_manager.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if let Err(err) = db_clone.record_latencies_batch(&db_batch) {
            tracing::warn!(
                target: "novaproxy::latency",
                count = db_batch.len(),
                error = %err,
                "Failed to persist batch latency results to SQLite"
            );
        }
        cm_clone.telemetry().persist_snapshot();
    })
    .await;
    ordered_results
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProtocolConfig, ProtocolType, Socks5Config};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket};

    // Hold the ephemeral port without listening so a concurrent probe cannot claim it.
    fn reserved_socket() -> (TcpSocket, u16) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let port = socket.local_addr().unwrap().port();
        (socket, port)
    }

    #[tokio::test]
    async fn test_tcp_ping_loopback_success_and_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let _accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let ok_ms = tcp_ping("127.0.0.1", open_port, Duration::from_secs(2))
            .await
            .expect("loopback tcp ping should succeed");
        assert!(ok_ms >= 0);

        let (_reservation, free_port) = reserved_socket();
        let err = tcp_ping("127.0.0.1", free_port, Duration::from_millis(500)).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn test_url_latency_via_ephemeral_singbox_and_local_socks5_http204() {
        let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("cores");
        if !cores_dir.join(CoreType::SingBox.binary_name()).exists() {
            return;
        }

        // 1. Minimal local HTTP/1.1 204 endpoint
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = http_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });

        // 2. Minimal no-auth SOCKS5 server forwarding ONLY to 127.0.0.1:{http_port}
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_socks_port = socks_listener.local_addr().unwrap().port();
        let socks_task = tokio::spawn(async move {
            while let Ok((mut client, _)) = socks_listener.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                        return;
                    }
                    let mut methods = vec![0u8; greeting[1] as usize];
                    if client.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x00]).await;

                    let mut req_hdr = [0u8; 4];
                    if client.read_exact(&mut req_hdr).await.is_err() || req_hdr[1] != 0x01 {
                        return;
                    }
                    let target_host = match req_hdr[3] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            if client.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if client.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut dom = vec![0u8; len[0] as usize];
                            if client.read_exact(&mut dom).await.is_err() {
                                return;
                            }
                            String::from_utf8_lossy(&dom).to_string()
                        }
                        _ => return,
                    };
                    let mut port_buf = [0u8; 2];
                    if client.read_exact(&mut port_buf).await.is_err() {
                        return;
                    }
                    let target_port = u16::from_be_bytes(port_buf);
                    if target_host != "127.0.0.1" || target_port != http_port {
                        let _ = client
                            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return;
                    }

                    if let Ok(mut upstream) =
                        tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await
                    {
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });

        let work_dir = std::env::temp_dir().join("novaproxy_test_url_latency");
        let mgr = CoreManager::new(cores_dir, work_dir);
        let node = ProxyNode {
            id: "socks-loopback".to_string(),
            name: "Loopback SOCKS5".to_string(),
            server: "127.0.0.1".to_string(),
            port: mock_socks_port,
            protocol: ProtocolType::Socks5,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Socks5(Socks5Config {
                username: None,
                password: None,
                udp: false,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: Some(CoreType::SingBox),
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let test_url = format!("http://127.0.0.1:{http_port}/generate_204");
        let delay = test_single_node_latency(
            &mgr,
            &node,
            &AppSettings::default(),
            LatencyTestMode::Url,
            &test_url,
            Duration::from_secs(4),
        )
        .await
        .expect("real URL latency probe through ephemeral sing-box should succeed");
        assert!(delay >= 1);

        http_task.abort();
        socks_task.abort();
    }

    #[test]
    fn test_collect_dialer_closure_fail_closed_for_valid_missing_and_cyclic_chains() {
        let make_socks = |id: &str, name: &str, dialer: Option<&str>| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: "127.0.0.1".to_string(),
            port: 1080,
            protocol: ProtocolType::Socks5,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Socks5(Socks5Config {
                username: None,
                password: None,
                udp: false,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: dialer.map(str::to_string),
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let hop1 = make_socks("h1", "Hop-1", None);
        let hop2 = make_socks("h2", "Hop-2", Some("Hop-1"));
        let (closure, broken_valid) =
            collect_dialer_closure_fail_closed(std::slice::from_ref(&hop2), &[hop1, hop2.clone()]);
        assert!(broken_valid.is_empty(), "valid 2-hop chain must resolve");
        assert_eq!(closure.len(), 2);
        assert_eq!(closure[0].id, "h2");
        assert_eq!(closure[1].id, "h1");

        let broken = make_socks("b1", "Broken", Some("non-existent-hop"));
        let (broken_closure, broken_errs) = collect_dialer_closure_fail_closed(
            std::slice::from_ref(&broken),
            std::slice::from_ref(&broken),
        );
        assert!(broken_closure.is_empty());
        assert_eq!(
            broken_errs.len(),
            1,
            "missing dialer_proxy must fail closed instead of probing direct"
        );

        let cyc_a = make_socks("ca", "CycA", Some("cb"));
        let cyc_b = make_socks("cb", "CycB", Some("ca"));
        let (cyc_closure, cyc_errs) = collect_dialer_closure_fail_closed(
            std::slice::from_ref(&cyc_a),
            &[cyc_a.clone(), cyc_b],
        );
        assert!(cyc_closure.is_empty());
        assert_eq!(cyc_errs.len(), 1, "cyclic dialer_proxy must fail closed");
    }

    #[test]
    fn test_build_clash_delay_candidates_per_core() {
        let node = ProxyNode {
            id: "node-uuid-1".to_string(),
            name: "JP Reality".to_string(),
            server: "example.com".to_string(),
            port: 443,
            protocol: ProtocolType::Socks5,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Socks5(Socks5Config {
                username: None,
                password: None,
                udp: false,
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

        let sb = build_clash_delay_candidates(CoreType::SingBox, &node, Some("JP Reality (2)"));
        assert_eq!(sb, vec!["node-uuid-1", "JP Reality", "relay-node-uuid-1"]);

        let mh = build_clash_delay_candidates(CoreType::Mihomo, &node, Some("JP Reality (2)"));
        assert_eq!(
            mh,
            vec![
                "JP Reality (2)",
                "JP Reality",
                "node-uuid-1",
                "relay-node-uuid-1"
            ]
        );

        let mh_dedup = build_clash_delay_candidates(CoreType::Mihomo, &node, Some("JP Reality"));
        assert_eq!(
            mh_dedup,
            vec!["JP Reality", "node-uuid-1", "relay-node-uuid-1"]
        );
    }

    #[test]
    fn test_udp_only_nodes_promote_out_of_tcp_mode() {
        use crate::model::{
            Hysteria2Config, MasqueConfig, NaiveConfig, TrustTunnelConfig, TuicConfig, VlessConfig,
            WireGuardConfig,
        };

        let wrap = |protocol: ProtocolType, settings: ProtocolConfig| ProxyNode {
            id: "u1".to_string(),
            name: "Node".to_string(),
            server: "example.com".to_string(),
            port: 443,
            protocol,
            tls: None,
            transport: None,
            settings,
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        assert!(is_udp_only_node(&wrap(
            ProtocolType::Hysteria2,
            ProtocolConfig::Hysteria2(Hysteria2Config {
                password: "pw".to_string(),
                up_mbps: None,
                down_mbps: None,
                obfs_type: None,
                obfs_password: None,
                ports: None,
                hop_interval: None,
                disable_mtu_discovery: None,
            }),
        )));
        assert!(is_udp_only_node(&wrap(
            ProtocolType::Tuic,
            ProtocolConfig::Tuic(TuicConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                password: "pw".to_string(),
                congestion_control: None,
                udp_relay_mode: None,
                zero_rtt_handshake: None,
                heartbeat: None,
            }),
        )));
        assert!(is_udp_only_node(&wrap(
            ProtocolType::WireGuard,
            ProtocolConfig::WireGuard(WireGuardConfig {
                private_key: "priv".to_string(),
                public_key: "pub".to_string(),
                preshared_key: None,
                local_address: vec!["10.0.0.2/32".to_string()],
                reserved: None,
                mtu: None,
                workers: None,
                persistent_keepalive: None,
            }),
        )));
        assert!(is_udp_only_node(&wrap(
            ProtocolType::Masque,
            ProtocolConfig::Masque(MasqueConfig {
                private_key: "priv".to_string(),
                public_key: "pub".to_string(),
                local_address: vec!["10.0.0.2/32".to_string()],
                mtu: None,
                congestion_control: None,
            }),
        )));
        assert!(is_udp_only_node(&wrap(
            ProtocolType::TrustTunnel,
            ProtocolConfig::TrustTunnel(TrustTunnelConfig {
                username: "u".to_string(),
                password: "p".to_string(),
                quic: true,
                health_check: None,
            }),
        )));
        assert!(!is_udp_only_node(&wrap(
            ProtocolType::TrustTunnel,
            ProtocolConfig::TrustTunnel(TrustTunnelConfig {
                username: "u".to_string(),
                password: "p".to_string(),
                quic: false,
                health_check: None,
            }),
        )));
        assert!(is_udp_only_node(&wrap(
            ProtocolType::Naive,
            ProtocolConfig::Naive(NaiveConfig {
                username: "u".to_string(),
                password: "p".to_string(),
                extra_headers: std::collections::BTreeMap::new(),
                insecure_concurrency: None,
                quic: true,
            }),
        )));
        assert!(!is_udp_only_node(&wrap(
            ProtocolType::Naive,
            ProtocolConfig::Naive(NaiveConfig {
                username: "u".to_string(),
                password: "p".to_string(),
                extra_headers: std::collections::BTreeMap::new(),
                insecure_concurrency: None,
                quic: false,
            }),
        )));
        assert!(!is_udp_only_node(&wrap(
            ProtocolType::Vless,
            ProtocolConfig::Vless(VlessConfig {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: None,
                encryption: "none".to_string(),
                packet_encoding: None,
            }),
        )));
    }

    #[test]
    fn test_prepare_ephemeral_singbox_probe_config_disables_cache_and_optional_auto_dns() {
        let raw = serde_json::json!({
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:9090" },
                "cache_file": { "enabled": true, "store_fakeip": true }
            },
            "dns": {
                "servers": [
                    { "tag": "dns-remote", "detour": "proxy" },
                    { "tag": "dns-local", "detour": "direct" }
                ]
            }
        })
        .to_string();

        let single_cfg: serde_json::Value =
            serde_json::from_str(&prepare_ephemeral_singbox_probe_config(raw.clone(), false))
                .unwrap();
        assert_eq!(single_cfg["experimental"]["cache_file"]["enabled"], false);
        assert_eq!(single_cfg["dns"]["servers"][0]["detour"], "proxy");

        let batch_cfg: serde_json::Value =
            serde_json::from_str(&prepare_ephemeral_singbox_probe_config(raw, true)).unwrap();
        assert_eq!(batch_cfg["experimental"]["cache_file"]["enabled"], false);
        assert_eq!(batch_cfg["dns"]["servers"][0]["detour"], "auto");
        assert_eq!(batch_cfg["dns"]["servers"][1]["detour"], "direct");
    }

    #[tokio::test]
    async fn test_probe_url_via_socks_proxy_warmed_excludes_cold_handshake() {
        // Keep-alive HTTP/1.1 204 endpoint
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = http_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if sock
                                    .write_all(
                                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                                    )
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // Mock SOCKS5 server injecting a 350ms cold tunnel handshake delay
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let socks_task = tokio::spawn(async move {
            while let Ok((mut client, _)) = socks_listener.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                        return;
                    }
                    let mut methods = vec![0u8; greeting[1] as usize];
                    if client.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x00]).await;

                    let mut req_hdr = [0u8; 4];
                    if client.read_exact(&mut req_hdr).await.is_err() || req_hdr[1] != 0x01 {
                        return;
                    }
                    match req_hdr[3] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            if client.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if client.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut dom = vec![0u8; len[0] as usize];
                            if client.read_exact(&mut dom).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    }
                    let mut port_buf = [0u8; 2];
                    if client.read_exact(&mut port_buf).await.is_err() {
                        return;
                    }

                    tokio::time::sleep(Duration::from_millis(350)).await;

                    if let Ok(mut upstream) =
                        tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await
                    {
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });

        let test_url = format!("http://127.0.0.1:{http_port}/generate_204");
        let cold_ms = probe_url_via_socks_proxy(socks_port, &test_url, Duration::from_secs(3))
            .await
            .expect("cold socks probe should succeed");
        let warmed_ms =
            probe_url_via_socks_proxy_warmed(socks_port, &test_url, Duration::from_secs(3))
                .await
                .expect("warmed socks probe should succeed");

        assert!(
            cold_ms >= 300,
            "cold probe should include 350ms handshake delay, got {cold_ms}ms"
        );
        assert!(
            warmed_ms < 200,
            "warmed probe should exclude cold handshake delay, got {warmed_ms}ms"
        );

        http_task.abort();
        socks_task.abort();
    }

    #[tokio::test]
    async fn test_ephemeral_singbox_single_and_batch_unified_clash_api_delay() {
        let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("cores");
        if !cores_dir.join(CoreType::SingBox.binary_name()).exists() {
            return;
        }

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = http_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });

        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_socks_port = socks_listener.local_addr().unwrap().port();
        let socks_task = tokio::spawn(async move {
            while let Ok((mut client, _)) = socks_listener.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                        return;
                    }
                    let mut methods = vec![0u8; greeting[1] as usize];
                    if client.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x00]).await;

                    let mut req_hdr = [0u8; 4];
                    if client.read_exact(&mut req_hdr).await.is_err() || req_hdr[1] != 0x01 {
                        return;
                    }
                    match req_hdr[3] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            if client.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if client.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut dom = vec![0u8; len[0] as usize];
                            if client.read_exact(&mut dom).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    }
                    let mut port_buf = [0u8; 2];
                    if client.read_exact(&mut port_buf).await.is_err() {
                        return;
                    }
                    if let Ok(mut upstream) =
                        tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await
                    {
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });

        let work_dir = std::env::temp_dir().join(format!(
            "novaproxy_test_unified_delay_{}",
            uuid::Uuid::new_v4()
        ));
        let mgr = CoreManager::new(cores_dir, work_dir.clone());
        let db = Database::open_in_memory().expect("in-memory DB");
        let node = ProxyNode {
            id: "unified-socks-1".to_string(),
            name: "Unified Loopback SOCKS5".to_string(),
            server: "127.0.0.1".to_string(),
            port: mock_socks_port,
            protocol: ProtocolType::Socks5,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Socks5(Socks5Config {
                username: None,
                password: None,
                udp: false,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: Some(CoreType::SingBox),
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        db.upsert_node(&node).expect("seed node");

        let test_url = format!("http://127.0.0.1:{http_port}/generate_204");
        let single_ms = test_single_node_latency(
            &mgr,
            &node,
            &AppSettings::default(),
            LatencyTestMode::Url,
            &test_url,
            Duration::from_secs(4),
        )
        .await
        .expect("offline single-node Clash API delay probe should succeed");

        let batch = test_nodes_batch_with_dns(
            &db,
            &mgr,
            vec![node.clone()],
            &AppSettings::default(),
            None,
            LatencyTestMode::Url,
            &test_url,
            Duration::from_secs(4),
        )
        .await;
        let batch_ms = batch[0]
            .1
            .expect("offline batch Clash API delay probe should succeed");

        assert!((1..1000).contains(&single_ms), "single_ms={single_ms}");
        assert!((1..1000).contains(&batch_ms), "batch_ms={batch_ms}");

        let leftover_probes = std::fs::read_dir(&work_dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_string_lossy().starts_with("probe-"))
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(
            leftover_probes, 0,
            "ephemeral probe dirs must be cleaned up"
        );

        let _ = std::fs::remove_dir_all(&work_dir);
        http_task.abort();
        socks_task.abort();
    }

    #[test]
    fn test_clash_api_supports_probe_url_matrix() {
        assert!(clash_api_supports_probe_url(
            CoreType::SingBox,
            "https://www.gstatic.com/generate_204"
        ));
        assert!(clash_api_supports_probe_url(
            CoreType::SingBox,
            "https://connect.rom.miui.com/generate_204"
        ));
        assert!(!clash_api_supports_probe_url(
            CoreType::SingBox,
            "http://www.gstatic.com/generate_204"
        ));
        assert!(!clash_api_supports_probe_url(
            CoreType::SingBox,
            "http://127.0.0.1:8080/generate_204"
        ));
        assert!(clash_api_supports_probe_url(
            CoreType::Mihomo,
            "http://www.gstatic.com/generate_204"
        ));
        assert!(clash_api_supports_probe_url(
            CoreType::Mihomo,
            "https://www.gstatic.com/generate_204"
        ));
        assert!(!clash_api_supports_probe_url(
            CoreType::Xray,
            "https://www.gstatic.com/generate_204"
        ));
        assert!(!clash_api_supports_probe_url(
            CoreType::Xray,
            "http://www.gstatic.com/generate_204"
        ));
    }

    #[tokio::test]
    async fn test_single_and_batch_clash_api_probe_parity_against_mock_controller() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_requests = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let seen_bg = seen_requests.clone();

        let server_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let seen_conn = seen_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or_default().to_string();
                    seen_conn.lock().push(first_line.clone());

                    let (status, body) = if first_line
                        .starts_with("GET /proxies/node-us-hy2/delay?")
                        || first_line.starts_with("GET /proxies/US%20Hy2%20%282%29/delay?")
                    {
                        ("200 OK", r#"{"delay":248}"#)
                    } else {
                        ("404 Not Found", r#"{"message":"proxy not found"}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let node = ProxyNode {
            id: "node-us-hy2".to_string(),
            name: "US Hy2".to_string(),
            server: "example.com".to_string(),
            port: 443,
            protocol: ProtocolType::Socks5,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Socks5(Socks5Config {
                username: None,
                password: None,
                udp: false,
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

        let mut mihomo_names = HashMap::new();
        mihomo_names.insert(node.id.clone(), "US Hy2 (2)".to_string());

        // 1. SingBox single + batch parity
        seen_requests.lock().clear();
        let sb_cands = build_clash_delay_candidates(CoreType::SingBox, &node, Some("US Hy2 (2)"));
        let sb_refs: Vec<&str> = sb_cands.iter().map(String::as_str).collect();
        let sb_single = probe_clash_api_delay(
            port,
            None,
            &sb_refs,
            DEFAULT_LATENCY_TEST_URL,
            Duration::from_secs(2),
        )
        .await
        .expect("sing-box single clash api delay");
        let sb_batch = batch_probe_with_clash_api(
            CoreType::SingBox,
            std::slice::from_ref(&node),
            &mihomo_names,
            port,
            None,
            DEFAULT_LATENCY_TEST_URL,
            Duration::from_secs(2),
            4,
        )
        .await
        .remove(&node.id)
        .unwrap()
        .expect("sing-box batch clash api delay");
        assert_eq!(sb_single, 248);
        assert_eq!(sb_batch, 248);
        {
            let reqs = seen_requests.lock();
            assert_eq!(
                reqs.len(),
                2,
                "sing-box single & batch must hit node.id directly with zero wasted 404s: {reqs:?}"
            );
            for r in reqs.iter() {
                assert!(r.starts_with("GET /proxies/node-us-hy2/delay?"), "{r}");
                assert!(
                    r.contains("url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"),
                    "{r}"
                );
            }
        }

        // 2. Mihomo single + batch parity
        seen_requests.lock().clear();
        let mh_cands = build_clash_delay_candidates(CoreType::Mihomo, &node, Some("US Hy2 (2)"));
        let mh_refs: Vec<&str> = mh_cands.iter().map(String::as_str).collect();
        let mh_single = probe_clash_api_delay(
            port,
            None,
            &mh_refs,
            DEFAULT_LATENCY_TEST_URL,
            Duration::from_secs(2),
        )
        .await
        .expect("mihomo single clash api delay");
        let mh_batch = batch_probe_with_clash_api(
            CoreType::Mihomo,
            std::slice::from_ref(&node),
            &mihomo_names,
            port,
            None,
            DEFAULT_LATENCY_TEST_URL,
            Duration::from_secs(2),
            4,
        )
        .await
        .remove(&node.id)
        .unwrap()
        .expect("mihomo batch clash api delay");
        assert_eq!(mh_single, 248);
        assert_eq!(mh_batch, 248);
        {
            let reqs = seen_requests.lock();
            assert_eq!(
                reqs.len(),
                2,
                "mihomo single & batch must hit disambiguated YAML name directly with zero wasted 404s: {reqs:?}"
            );
            for r in reqs.iter() {
                assert!(
                    r.starts_with("GET /proxies/US%20Hy2%20%282%29/delay?"),
                    "{r}"
                );
            }
        }

        server_task.abort();
    }

    #[test]
    fn test_prepare_ephemeral_singbox_probe_config_strips_auto_for_single_probe() {
        let base_cfg = serde_json::json!({
            "experimental": {
                "cache_file": { "enabled": true, "store_fakeip": true }
            },
            "dns": {
                "servers": [
                    { "tag": "dns-direct", "type": "https", "server": "223.5.5.5" },
                    { "tag": "dns-remote", "type": "https", "server": "8.8.8.8", "detour": "proxy" }
                ]
            },
            "outbounds": [
                { "type": "selector", "tag": "proxy", "outbounds": ["auto", "node-1", "direct"], "default": "node-1" },
                { "type": "urltest", "tag": "auto", "outbounds": ["node-1"] },
                { "type": "vless", "tag": "node-1" },
                { "type": "direct", "tag": "direct" }
            ]
        })
        .to_string();

        // Single-node probe: removes `auto` outbound and selector reference, keeps dns-remote on `proxy`
        let single_out: serde_json::Value = serde_json::from_str(
            &prepare_ephemeral_singbox_probe_config(base_cfg.clone(), false),
        )
        .unwrap();
        assert_eq!(
            single_out.pointer("/experimental/cache_file/enabled"),
            Some(&serde_json::json!(false))
        );
        let single_obs = single_out["outbounds"].as_array().unwrap();
        assert!(single_obs
            .iter()
            .all(|o| o.get("tag").and_then(|t| t.as_str()) != Some("auto")));
        let proxy_members = single_obs
            .iter()
            .find(|o| o.get("tag").and_then(|t| t.as_str()) == Some("proxy"))
            .unwrap()["outbounds"]
            .as_array()
            .unwrap();
        assert!(proxy_members.iter().all(|m| m.as_str() != Some("auto")));
        assert_eq!(
            single_out["dns"]["servers"][1]["detour"],
            serde_json::json!("proxy")
        );

        // Batch probe: keeps `auto` outbound and redirects dns-remote detour to `auto`
        let batch_out: serde_json::Value =
            serde_json::from_str(&prepare_ephemeral_singbox_probe_config(base_cfg, true)).unwrap();
        let batch_obs = batch_out["outbounds"].as_array().unwrap();
        assert!(batch_obs
            .iter()
            .any(|o| o.get("tag").and_then(|t| t.as_str()) == Some("auto")));
        assert_eq!(
            batch_out["dns"]["servers"][1]["detour"],
            serde_json::json!("auto")
        );
    }

    #[tokio::test]
    async fn test_is_loopback_tcp_listening_does_not_bind_free_port() {
        let (socket, free_port) = reserved_socket();
        assert!(
            !is_loopback_tcp_listening(free_port).await,
            "free port must report not listening"
        );
        let listener = socket.listen(8).expect("reserved port must remain usable");
        assert!(
            is_loopback_tcp_listening(free_port).await,
            "bound listener must report listening"
        );
        drop(listener);
    }
}
