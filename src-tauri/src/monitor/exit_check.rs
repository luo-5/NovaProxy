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
    let proxy = reqwest::Proxy::all(proxy_url).map_err(|e| format!("Invalid proxy URL: {e}"))?;
    reqwest::Client::builder()
        .proxy(proxy)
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
            c = resp.chunk() => c.map_err(|e| e.to_string())?,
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

#[derive(Debug, Default)]
struct ParsedExitIp {
    ip: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    asn: Option<String>,
    org: Option<String>,
}

fn parse_ipwhois_json(raw: &str) -> Result<ParsedExitIp, String> {
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| format!("Bad JSON: {e}"))?;
    if v.get("success").and_then(|b| b.as_bool()) == Some(false) {
        let msg = v
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("lookup rejected");
        return Err(msg.to_string());
    }
    let ip = v.get("ip").and_then(|s| s.as_str()).map(str::to_string);
    if ip.is_none() {
        return Err("Missing 'ip' field".to_string());
    }
    let conn = v.get("connection");
    let asn = conn
        .and_then(|c| c.get("asn"))
        .and_then(|a| a.as_u64())
        .map(|n| format!("AS{n}"));
    let org = conn
        .and_then(|c| c.get("org").or_else(|| c.get("isp")))
        .and_then(|s| s.as_str())
        .map(str::to_string);
    Ok(ParsedExitIp {
        ip,
        country: v
            .get("country")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        country_code: v
            .get("country_code")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        city: v.get("city").and_then(|s| s.as_str()).map(str::to_string),
        asn,
        org,
    })
}

fn parse_ipapi_json(raw: &str) -> Result<ParsedExitIp, String> {
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| format!("Bad JSON: {e}"))?;
    let ip = v.get("ip").and_then(|s| s.as_str()).map(str::to_string);
    if ip.is_none() {
        return Err("Missing 'ip' field".to_string());
    }
    Ok(ParsedExitIp {
        ip,
        country: v
            .get("country_name")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        country_code: v
            .get("country_code")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        city: v.get("city").and_then(|s| s.as_str()).map(str::to_string),
        asn: v.get("asn").and_then(|s| s.as_str()).map(str::to_string),
        org: v.get("org").and_then(|s| s.as_str()).map(str::to_string),
    })
}

fn extract_trace_loc(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(val) = line.strip_prefix("loc=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed.len() <= 8 {
                return Some(trimmed.to_ascii_uppercase());
            }
        }
    }
    None
}

fn classify_service_response(
    id: &str,
    status_code: u16,
    body: &str,
) -> (ServiceCheckStatus, Option<String>, Option<String>) {
    let loc = extract_trace_loc(body);
    let restricted_locs = ["CN", "HK", "RU", "BY", "IR", "KP", "SY", "CU"];
    match id {
        "youtube" => {
            if status_code == 204 || (200..400).contains(&status_code) {
                (ServiceCheckStatus::Reachable, loc, None)
            } else {
                (
                    ServiceCheckStatus::Blocked,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
        "netflix" => {
            if status_code == 200 {
                (ServiceCheckStatus::Reachable, loc, None)
            } else if status_code == 404 {
                (
                    ServiceCheckStatus::RegionRestricted,
                    loc,
                    Some("Originals only / restricted".to_string()),
                )
            } else if status_code == 403 {
                (
                    ServiceCheckStatus::Blocked,
                    loc,
                    Some("HTTP 403".to_string()),
                )
            } else {
                (
                    ServiceCheckStatus::Error,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
        "openai" | "claude" => {
            if (200..300).contains(&status_code) {
                if let Some(ref code) = loc {
                    if restricted_locs.contains(&code.as_str()) {
                        return (
                            ServiceCheckStatus::RegionRestricted,
                            loc,
                            Some("Unsupported region".to_string()),
                        );
                    }
                }
                (ServiceCheckStatus::Reachable, loc, None)
            } else if status_code == 403 || status_code == 451 {
                (
                    ServiceCheckStatus::Blocked,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            } else {
                (
                    ServiceCheckStatus::Error,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
        "gemini" => {
            let lower = body.to_ascii_lowercase();
            if status_code == 403 || status_code == 451 {
                (
                    ServiceCheckStatus::Blocked,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            } else if lower.contains("isn't currently supported in your country")
                || lower.contains("not available in your country")
            {
                (
                    ServiceCheckStatus::RegionRestricted,
                    loc,
                    Some("Unsupported region".to_string()),
                )
            } else if (200..400).contains(&status_code) {
                (ServiceCheckStatus::Reachable, loc, None)
            } else {
                (
                    ServiceCheckStatus::Error,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
        _ => {
            if (200..400).contains(&status_code) {
                (ServiceCheckStatus::Reachable, loc, None)
            } else {
                (
                    ServiceCheckStatus::Error,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
    }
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
        res = tokio::time::timeout(IP_TIMEOUT, client.get("https://ipwho.is/").send()) => res,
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
        res = tokio::time::timeout(IP_TIMEOUT, client.get("https://ipapi.co/json/").send()) => res,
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
    url: &'static str,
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
        res = tokio::time::timeout(SERVICE_TIMEOUT, client.get(url).send()) => res,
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
                    Err(err) if err == "Cancelled" => {
                        return ServiceReachabilityItem {
                            id: id.to_string(),
                            label: label.to_string(),
                            status: ServiceCheckStatus::Error,
                            http_status: Some(code),
                            latency_ms: Some(ms),
                            region: None,
                            note: Some("Cancelled".to_string()),
                        };
                    }
                    Err(_) => String::new(),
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
            status: ServiceCheckStatus::Error,
            http_status: None,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            region: None,
            note: Some(e.to_string()),
        },
        Err(_) => ServiceReachabilityItem {
            id: id.to_string(),
            label: label.to_string(),
            status: ServiceCheckStatus::Timeout,
            http_status: None,
            latency_ms: Some(SERVICE_TIMEOUT.as_millis() as u64),
            region: None,
            note: Some("Timeout".to_string()),
        },
    }
}

#[cfg(feature = "cli")]
pub(crate) async fn speed(
    s: &crate::service::AppState,
    node: &ProxyNode,
    nodes: &[ProxyNode],
    url: &reqwest::Url,
    bytes: u64,
    timeout: u64,
) -> Result<ThroughputCheckResult, String> {
    let settings = s.db.get_app_settings().map_err(|_| "settings")?;
    let dns = s.db.get_dns_settings().map_err(|_| "dns")?;
    let core = spawn_single_node_ephemeral_socks(
        &s.core_manager,
        node,
        nodes,
        &settings,
        Some(&dns),
        None,
    )
    .await?;
    let result = async {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{}", core.mixed_port()))
            .map_err(|_| "proxy")?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "client")?;
        Ok(run_capped_throughput_probe(
            &client,
            url.as_str(),
            bytes,
            Duration::from_secs(timeout),
            &ExitCheckCancelToken::default(),
        )
        .await)
    }
    .await;
    core.shutdown().await;
    result
}

async fn run_capped_throughput_probe(
    client: &reqwest::Client,
    url: &str,
    max_bytes: u64,
    total_timeout: Duration,
    cancel: &ExitCheckCancelToken,
) -> ThroughputCheckResult {
    let started = Instant::now();
    let res = tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(Err("Cancelled".to_string())),
        out = tokio::time::timeout(total_timeout, async {
            let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status().as_u16()));
            }
            let mut total: u64 = 0;
            loop {
                if cancel.is_cancelled() {
                    return Err("Cancelled".to_string());
                }
                let next = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err("Cancelled".to_string()),
                    c = resp.chunk() => c.map_err(|e| e.to_string())?,
                };
                let Some(chunk) = next else {
                    break;
                };
                let remain = max_bytes.saturating_sub(total);
                total = total.saturating_add((chunk.len() as u64).min(remain));
                if total >= max_bytes {
                    break;
                }
            }
            Ok::<u64, String>(total)
        }) => out,
    };

    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
    match res {
        Ok(Ok(bytes)) => {
            let secs = elapsed_ms as f64 / 1000.0;
            let mbps = ((bytes as f64) * 8.0) / (secs * 1_000_000.0);
            ThroughputCheckResult {
                bytes_downloaded: bytes,
                duration_ms: elapsed_ms,
                mbps: Some((mbps * 100.0).round() / 100.0),
                error: None,
            }
        }
        Ok(Err(err)) => ThroughputCheckResult {
            bytes_downloaded: 0,
            duration_ms: elapsed_ms,
            mbps: None,
            error: Some(err),
        },
        Err(_) => ThroughputCheckResult {
            bytes_downloaded: 0,
            duration_ms: elapsed_ms,
            mbps: None,
            error: Some("Timeout".to_string()),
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
    let status = core_manager.status();
    let reuse_running = should_reuse_running_core_for_exit_check(
        &status,
        core_manager.is_config_dirty(),
        core_manager.active_routing_mode(),
        &node.id,
    );

    let mut ephemeral = None;
    let proxy_url = if reuse_running {
        if let Some(lp) = status.local_sysproxy_port {
            format!("socks5h://127.0.0.1:{lp}")
        } else {
            let port = status.actual_mixed_port.unwrap_or(settings.mixed_port);
            if settings.allow_lan
                && !settings.allow_lan_username.trim().is_empty()
                && !settings.allow_lan_password.is_empty()
            {
                let u = urlencoding::encode(settings.allow_lan_username.trim());
                let p = urlencoding::encode(&settings.allow_lan_password);
                format!("socks5h://{u}:{p}@127.0.0.1:{port}")
            } else {
                format!("socks5h://127.0.0.1:{port}")
            }
        }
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

    let (ip_res, gemini, openai, claude, youtube, netflix) = tokio::join!(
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

    if let Some(ep) = ephemeral {
        ep.shutdown().await;
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_ip_and_service_classifiers() {
        let ipw = parse_ipwhois_json(
            r#"{"success":true,"ip":"198.51.100.42","country":"Japan","country_code":"JP","city":"Tokyo","connection":{"asn":13335,"org":"ExampleNet"}}"#,
        )
        .unwrap();
        assert_eq!(ipw.ip.as_deref(), Some("198.51.100.42"));
        assert_eq!(ipw.country_code.as_deref(), Some("JP"));
        assert_eq!(ipw.asn.as_deref(), Some("AS13335"));

        let ipa = parse_ipapi_json(
            r#"{"ip":"203.0.113.5","country_name":"United States","country_code":"US","city":"LA","asn":"AS15169","org":"Example"}"#,
        )
        .unwrap();
        assert_eq!(ipa.country_code.as_deref(), Some("US"));
        assert_eq!(ipa.asn.as_deref(), Some("AS15169"));

        assert_eq!(
            classify_service_response("openai", 200, "loc=US\n").0,
            ServiceCheckStatus::Reachable
        );
        assert_eq!(
            classify_service_response("openai", 200, "loc=HK\n").0,
            ServiceCheckStatus::RegionRestricted
        );
        assert_eq!(
            classify_service_response("netflix", 404, "").0,
            ServiceCheckStatus::RegionRestricted
        );
        assert_eq!(
            classify_service_response("netflix", 403, "").0,
            ServiceCheckStatus::Blocked
        );
        assert_eq!(
            classify_service_response("youtube", 204, "").0,
            ServiceCheckStatus::Reachable
        );
    }

    #[tokio::test]
    async fn test_read_bounded_text_and_throughput_cancel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req).await;
                let payload = vec![b'A'; 128 * 1024];
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
            }
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!("http://{addr}/big"))
            .send()
            .await
            .unwrap();
        let bounded = read_bounded_text(resp, MAX_META_BODY_BYTES, &ExitCheckCancelToken::new())
            .await
            .unwrap();
        assert_eq!(bounded.len(), MAX_META_BODY_BYTES);

        let cancel = ExitCheckCancelToken::new();
        cancel.cancel();
        let res = run_capped_throughput_probe(
            &client,
            &format!("http://{addr}/big"),
            MAX_SPEEDTEST_BYTES,
            Duration::from_secs(2),
            &cancel,
        )
        .await;
        assert!(res.error.is_some());
        server.abort();
    }

    #[tokio::test]
    async fn test_exit_check_cancel_aborts_stalled_probe_immediately() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                // Intentionally hold connection open with no response bytes.
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let cancel = ExitCheckCancelToken::new();
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_bg.cancel();
        });

        let started = Instant::now();
        let res = run_capped_throughput_probe(
            &client,
            &format!("http://{addr}/stalled"),
            MAX_SPEEDTEST_BYTES,
            Duration::from_secs(8),
            &cancel,
        )
        .await;
        let elapsed = started.elapsed();
        assert_eq!(res.error.as_deref(), Some("Cancelled"));
        assert!(
            elapsed < Duration::from_millis(500),
            "expected instant cancel, took {elapsed:?}"
        );
        server.abort();
    }

    #[test]
    fn test_should_reuse_running_core_only_in_global_mode() {
        let mut status = CoreStatusInfo {
            lifecycle: CoreLifecycleState::Running,
            runtime_active_node_id: Some("node-1".to_string()),
            actual_mixed_port: Some(7890),
            ..Default::default()
        };
        assert!(should_reuse_running_core_for_exit_check(
            &status,
            false,
            Some(RoutingMode::Global),
            "node-1"
        ));
        // Direct and Rule modes must NOT reuse the running core's mixed-in (could divert to DIRECT or scene nodes).
        assert!(!should_reuse_running_core_for_exit_check(
            &status,
            false,
            Some(RoutingMode::Rule),
            "node-1"
        ));
        assert!(!should_reuse_running_core_for_exit_check(
            &status,
            false,
            Some(RoutingMode::Direct),
            "node-1"
        ));
        assert!(!should_reuse_running_core_for_exit_check(
            &status,
            true,
            Some(RoutingMode::Global),
            "node-1"
        ));
        assert!(!should_reuse_running_core_for_exit_check(
            &status,
            false,
            Some(RoutingMode::Global),
            "node-2"
        ));
        status.lifecycle = CoreLifecycleState::Stopped;
        assert!(!should_reuse_running_core_for_exit_check(
            &status,
            false,
            Some(RoutingMode::Global),
            "node-1"
        ));
    }
}
