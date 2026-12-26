//! Temporary proxy process ownership, port leases, startup deadlines and cleanup.

use super::*;

/// Hardens ephemeral sing-box probe configs:
/// - Disables `cache_file` so temporary probe dirs never write/lock a 4 MB `cache.db`.
/// - Optionally routes `dns-remote` through `auto` during batch probes so a dead first node
///   cannot cascade DNS timeouts across the whole batch.
pub(super) fn prepare_ephemeral_singbox_probe_config(
    cfg: String,
    route_dns_via_auto: bool,
) -> String {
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

/// Process-wide atomic allocator for ephemeral probe ports so concurrent latency probes
/// never collide on the same loopback port (F-04).
pub(super) struct ProbePortLease {
    ports: Vec<u16>,
}

fn active_probe_ports() -> &'static parking_lot::Mutex<std::collections::HashSet<u16>> {
    static ACTIVE_PORTS: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<u16>>> =
        std::sync::OnceLock::new();
    ACTIVE_PORTS.get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()))
}

impl ProbePortLease {
    pub(super) fn acquire_pair() -> Result<(u16, u16, Self), String> {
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

pub(super) struct EphemeralCoreProcess {
    child: tokio::process::Child,
    _job: JobObject,
    _port_lease: ProbePortLease,
    temp_dir: PathBuf,
    pub(super) mixed_port: u16,
    pub(super) clash_api_port: u16,
    pub(super) recent_stderr: Arc<parking_lot::Mutex<String>>,
    cleaned_up: bool,
}

impl EphemeralCoreProcess {
    pub(super) async fn shutdown(mut self) {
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

pub(super) async fn is_loopback_tcp_listening(port: u16) -> bool {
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

pub(super) async fn spawn_ephemeral_probe_core(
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

pub(super) fn build_ephemeral_probe_settings(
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
