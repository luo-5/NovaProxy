//! Size- and time-limited throughput measurements.

use super::*;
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

pub(super) async fn run_capped_throughput_probe(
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
