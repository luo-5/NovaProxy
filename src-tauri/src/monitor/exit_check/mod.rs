//! On-demand node exit health check (exit IP / geo / ASN, mainstream AI & streaming
//! reachability, and optional capped 3 MiB download throughput probe).
//!
//! Security & privacy invariants:
//! - Strictly manual, opt-in (never runs in the background).
//! - All remote probes use HTTPS only with bounded body reads (`<= 64 KiB` metadata,
//!   `<= 3 MiB` optional throughput).
//! - Exit IP / location results are NEVER persisted to SQLite or application log files.
//! - Never attempts to bypass CAPTCHAs or anti-bot challenges.

use crate::core::{CoreLifecycleState, CoreManager, CoreStatusInfo};
use crate::model::{AppSettings, DnsSettings, ProxyNode, RoutingMode};
use crate::monitor::latency::spawn_single_node_ephemeral_socks;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
#[cfg(test)]
use ts_rs::TS;

mod classify;
#[cfg(test)]
mod tests;
mod throughput;

use classify::{classify_service_response, parse_ipapi_json, parse_ipwhois_json, ParsedExitIp};
use throughput::run_capped_throughput_probe;
#[cfg(feature = "cli")]
pub(crate) use throughput::speed;

/// Per-run cooperative cancellation token that immediately wakes waiting `tokio::select!` branches.
#[derive(Debug, Default)]
pub struct ExitCheckCancelToken {
    cancelled: AtomicBool,
    notify: Notify,
}

impl ExitCheckCancelToken {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        let notified = self.notify.notified();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

/// Manages active exit-check run tokens so a new run cancels any previous run cleanly.
#[derive(Debug, Clone, Default)]
pub struct ExitCheckCancelStore {
    current: Arc<parking_lot::Mutex<Option<Arc<ExitCheckCancelToken>>>>,
}

impl ExitCheckCancelStore {
    pub fn start_new(&self) -> Arc<ExitCheckCancelToken> {
        let next = ExitCheckCancelToken::new();
        let prev = self.current.lock().replace(next.clone());
        if let Some(old) = prev {
            old.cancel();
        }
        next
    }

    pub fn cancel_current(&self) {
        if let Some(cur) = self.current.lock().as_ref() {
            cur.cancel();
        }
    }
}

const MAX_META_BODY_BYTES: usize = 64 * 1024;
const MAX_SPEEDTEST_BYTES: u64 = 3 * 1024 * 1024;
const IP_TIMEOUT: Duration = Duration::from_secs(8);
const SERVICE_TIMEOUT: Duration = Duration::from_secs(6);
const SPEEDTEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum ServiceCheckStatus {
    Reachable,
    RegionRestricted,
    Blocked,
    Timeout,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct ServiceReachabilityItem {
    pub id: String,
    pub label: String,
    pub status: ServiceCheckStatus,
    pub http_status: Option<u16>,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub latency_ms: Option<u64>,
    pub region: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct ThroughputCheckResult {
    #[cfg_attr(test, ts(type = "number"))]
    pub bytes_downloaded: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub duration_ms: u64,
    pub mbps: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct NodeExitCheckReport {
    pub node_id: String,
    pub node_name: String,
    #[cfg_attr(test, ts(type = "number"))]
    pub checked_at: i64,
    #[cfg_attr(test, ts(type = "number"))]
    pub duration_ms: u64,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub ip_error: Option<String>,
    pub services: Vec<ServiceReachabilityItem>,
    pub throughput: Option<ThroughputCheckResult>,
}

fn build_proxied_client(proxy_url: &str) -> Result<reqwest::Client, String> {
    let proxy = reqwest::Proxy::all(proxy_url).map_err(|_| "本地代理地址无效")?;
    reqwest::Client::builder()
        .proxy(proxy)
        .https_only(true)
        .user_agent("NovaProxy-ExitCheck/1.0")
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .map_err(|e| e.to_string())
}

async fn read_bounded_text(
    mut resp: reqwest::Response,
    max_bytes: usize,
    cancel: &ExitCheckCancelToken,
) -> Result<String, String> {
    let mut buf = Vec::with_capacity(max_bytes.min(8192));
    loop {
        if cancel.is_cancelled() {
            return Err("Cancelled".to_string());
        }
        let next = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("Cancelled".to_string()),
            c = resp.chunk() => c.map_err(|e| if e.is_timeout() { "Timeout" } else { "响应正文不完整" })?,
        };
        let Some(chunk) = next else {
            break;
        };
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}
async fn probe_exit_ip(
    client: &reqwest::Client,
    cancel: &ExitCheckCancelToken,
) -> Result<ParsedExitIp, String> {
    if cancel.is_cancelled() {
        return Err("Cancelled".to_string());
    }
    let primary = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("Cancelled".to_string()),
        res = tokio::time::timeout(IP_TIMEOUT, client.get("https://ipwho.is/").timeout(IP_TIMEOUT).send()) => res,
    };
    if let Ok(Ok(resp)) = primary {
        if resp.status().is_success() {
            if let Ok(body) = read_bounded_text(resp, MAX_META_BODY_BYTES, cancel).await {
                if let Ok(parsed) = parse_ipwhois_json(&body) {
                    return Ok(parsed);
                }
            }
        }
    }
    if cancel.is_cancelled() {
        return Err("Cancelled".to_string());
    }
    let fallback = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("Cancelled".to_string()),
        res = tokio::time::timeout(IP_TIMEOUT, client.get("https://ipapi.co/json/").timeout(IP_TIMEOUT).send()) => res,
    };
    match fallback {
        Ok(Ok(resp)) if resp.status().is_success() => {
            let body = read_bounded_text(resp, MAX_META_BODY_BYTES, cancel).await?;
            parse_ipapi_json(&body)
        }
        Ok(Ok(resp)) => Err(format!("HTTP {}", resp.status().as_u16())),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("Timeout".to_string()),
    }
}

async fn probe_single_service(
    client: &reqwest::Client,
    cancel: &ExitCheckCancelToken,
    id: &'static str,
    label: &'static str,
    url: &str,
) -> ServiceReachabilityItem {
    if cancel.is_cancelled() {
        return ServiceReachabilityItem {
            id: id.to_string(),
            label: label.to_string(),
            status: ServiceCheckStatus::Error,
            http_status: None,
            latency_ms: None,
            region: None,
            note: Some("Cancelled".to_string()),
        };
    }
    let started = Instant::now();
    let sent = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return ServiceReachabilityItem {
                id: id.to_string(),
                label: label.to_string(),
                status: ServiceCheckStatus::Error,
                http_status: None,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                region: None,
                note: Some("Cancelled".to_string()),
            };
        }
        res = tokio::time::timeout(SERVICE_TIMEOUT, client.get(url).timeout(SERVICE_TIMEOUT).send()) => res,
    };
    match sent {
        Ok(Ok(resp)) => {
            let code = resp.status().as_u16();
            let ms = started.elapsed().as_millis() as u64;
            let body = if id == "youtube" {
                String::new()
            } else {
                match read_bounded_text(resp, MAX_META_BODY_BYTES, cancel).await {
                    Ok(text) => text,
                    Err(err) => {
                        return ServiceReachabilityItem {
                            id: id.to_string(),
                            label: label.to_string(),
                            status: if err == "Timeout" {
                                ServiceCheckStatus::Timeout
                            } else {
                                ServiceCheckStatus::Error
                            },
                            http_status: Some(code),
                            latency_ms: None,
                            region: None,
                            note: Some(err),
                        };
                    }
                }
            };
            let (status, region, note) = classify_service_response(id, code, &body);
            ServiceReachabilityItem {
                id: id.to_string(),
                label: label.to_string(),
                status,
                http_status: Some(code),
                latency_ms: Some(ms),
                region,
                note,
            }
        }
        Ok(Err(e)) => ServiceReachabilityItem {
            id: id.to_string(),
            label: label.to_string(),
            status: if e.is_timeout() {
                ServiceCheckStatus::Timeout
            } else {
                ServiceCheckStatus::Error
            },
            http_status: None,
            latency_ms: None,
            region: None,
            note: Some("服务请求失败".to_owned()),
        },
        Err(_) => ServiceReachabilityItem {
            id: id.to_string(),
            label: label.to_string(),
            status: ServiceCheckStatus::Timeout,
            http_status: None,
            latency_ms: None,
            region: None,
            note: Some("Timeout".to_string()),
        },
    }
}
/// Determines whether the live running core's `mixed-in` inbound can be reused directly for
/// probing `target_node_id`.
///
/// Only `RoutingMode::Global` guarantees that every probe domain (ipwho.is, chatgpt.com,
/// claude.ai, netflix.com, speed.cloudflare.com) actually traverses `target_node_id` without
/// being diverted to `DIRECT` (Direct mode / CN rules) or another scene/custom outbound.
pub(crate) fn should_reuse_running_core_for_exit_check(
    status: &CoreStatusInfo,
    is_config_dirty: bool,
    active_routing_mode: Option<RoutingMode>,
    target_node_id: &str,
) -> bool {
    matches!(status.lifecycle, CoreLifecycleState::Running)
        && !is_config_dirty
        && active_routing_mode == Some(RoutingMode::Global)
        && status.runtime_active_node_id.as_deref() == Some(target_node_id)
        && (status.local_sysproxy_port.is_some() || status.actual_mixed_port.is_some())
}

async fn guard_exit_probe<T>(
    cancel: &ExitCheckCancelToken,
    mut status_changes: tokio::sync::watch::Receiver<()>,
    reuse_running: bool,
    probe: impl std::future::Future<Output = T>,
) -> Result<T, String> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err("Cancelled".to_string()),
        _ = status_changes.changed(), if reuse_running => Err("体检期间线路已更改，请重新体检".to_string()),
        result = probe => Ok(result),
    }
}

/// Runs an on-demand exit health check for `node` through either the active running core
/// (only when currently running in Global mode on `node`) or an isolated ephemeral single-node core.
pub async fn check_node_exit_health_impl(
    core_manager: &CoreManager,
    node: &ProxyNode,
    all_nodes: &[ProxyNode],
    settings: &AppSettings,
    base_dns: Option<&DnsSettings>,
    include_speed_test: bool,
    cancel: Arc<ExitCheckCancelToken>,
) -> Result<NodeExitCheckReport, String> {
    if cancel.is_cancelled() {
        return Err("Cancelled".to_string());
    }
    let started = Instant::now();
    let changes = core_manager.status_changes();
    let (status, listener) = core_manager.status_with_listener();
    let reuse_running = should_reuse_running_core_for_exit_check(
        &status,
        core_manager.is_config_dirty(),
        core_manager.active_routing_mode(),
        &node.id,
    );

    let mut ephemeral = None;
    let proxy_url = if reuse_running {
        crate::service::runtime::build_updater_proxy_url(&status, listener.as_ref())
            .ok_or_else(|| "当前内核未提供可用的本地代理端口".to_owned())?
    } else {
        let spawned = spawn_single_node_ephemeral_socks(
            core_manager,
            node,
            all_nodes,
            settings,
            base_dns,
            Some(cancel.as_ref()),
        )
        .await?;
        if cancel.is_cancelled() {
            spawned.shutdown().await;
            return Err("Cancelled".to_string());
        }
        let url = format!("socks5h://127.0.0.1:{}", spawned.mixed_port());
        ephemeral = Some(spawned);
        url
    };

    let client = match build_proxied_client(&proxy_url) {
        Ok(c) => c,
        Err(e) => {
            if let Some(ep) = ephemeral {
                ep.shutdown().await;
            }
            return Err(e);
        }
    };

    let probes = async {
        let results = tokio::join!(
            probe_exit_ip(&client, &cancel),
            probe_single_service(
                &client,
                &cancel,
                "gemini",
                "Gemini",
                "https://gemini.google.com/"
            ),
            probe_single_service(
                &client,
                &cancel,
                "openai",
                "OpenAI / ChatGPT",
                "https://chatgpt.com/cdn-cgi/trace"
            ),
            probe_single_service(
                &client,
                &cancel,
                "claude",
                "Claude",
                "https://claude.ai/cdn-cgi/trace"
            ),
            probe_single_service(
                &client,
                &cancel,
                "youtube",
                "YouTube",
                "https://www.youtube.com/generate_204"
            ),
            probe_single_service(
                &client,
                &cancel,
                "netflix",
                "Netflix",
                "https://www.netflix.com/title/81280792"
            ),
        );

        let throughput = if include_speed_test && !cancel.is_cancelled() {
            Some(
                run_capped_throughput_probe(
                    &client,
                    "https://speed.cloudflare.com/__down?bytes=3145728",
                    MAX_SPEEDTEST_BYTES,
                    SPEEDTEST_TIMEOUT,
                    &cancel,
                )
                .await,
            )
        } else {
            None
        };

        (results, throughput)
    };
    let result = guard_exit_probe(&cancel, changes, reuse_running, probes).await;
    if let Some(ep) = ephemeral {
        ep.shutdown().await;
    }
    if cancel.is_cancelled() {
        return Err("Cancelled".into());
    }
    let ((ip_res, gemini, openai, claude, youtube, netflix), throughput) = result?;
    let (exit_ip, country, country_code, city, asn, org, ip_error) = match ip_res {
        Ok(p) => (p.ip, p.country, p.country_code, p.city, p.asn, p.org, None),
        Err(e) => (None, None, None, None, None, None, Some(e)),
    };

    Ok(NodeExitCheckReport {
        node_id: node.id.clone(),
        node_name: node.name.clone(),
        checked_at: Utc::now().timestamp(),
        duration_ms: started.elapsed().as_millis() as u64,
        exit_ip,
        country,
        country_code,
        city,
        asn,
        org,
        ip_error,
        services: vec![gemini, openai, claude, youtube, netflix],
        throughput,
    })
}
