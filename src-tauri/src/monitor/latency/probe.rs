//! TCP, Clash API and SOCKS measurement primitives with shared clients.

use super::*;

/// Measures raw TCP handshake latency to `host:port`.
pub async fn tcp_ping(host: &str, port: u16, timeout_duration: Duration) -> Result<i64, String> {
    let start = Instant::now();
    let formatted_host = crate::parser::uri_common::format_host_for_uri(host);
    let addr = format!("{formatted_host}:{port}");
    let connect_fut = tokio::net::TcpStream::connect(&addr);
    match tokio::time::timeout(timeout_duration, connect_fut).await {
        Ok(Ok(_)) => Ok(start.elapsed().as_millis().max(1) as i64),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("TCP connect timeout".to_string()),
    }
}

pub(super) fn shared_clash_delay_client() -> Result<reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(existing) = CLIENT.get() {
        return Ok(existing.clone());
    }
    let built = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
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

        let mut response = req.send().await.map_err(|e| e.without_url().to_string())?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            last_err = format!("Clash API delay ({status})");
            continue;
        }
        if !status.is_success() {
            return Err(format!("Clash API delay ({status})"));
        }
        // A delay response is a small JSON object. Avoid embedding the node
        // identifier, target URL or an arbitrary response body in errors.
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| e.without_url().to_string())?
        {
            if body.len().saturating_add(chunk.len()) > 16 * 1024 {
                return Err("Clash API delay response exceeded 16 KiB".into());
            }
            body.extend_from_slice(&chunk);
        }
        let json: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| "Invalid Clash API delay response")?;
        // A 200 response may still carry an error sentinel. Do not try a
        // different alias after a measurement failed on a registered tag.
        if ["message", "error"].iter().any(|field| {
            json[*field]
                .as_str()
                .is_some_and(|text| !text.trim().is_empty())
        }) {
            return Err("内核未能完成延迟测量".into());
        }
        return json["delay"]
            .as_i64()
            .filter(|&delay| delay > 0)
            .ok_or_else(|| "内核没有返回有效延迟".into());
    }

    Err(last_err)
}

/// `sing-box` Clash API `GET /proxies/{tag}/delay` discards `http://` URLs and silently
/// falls back to `https://www.gstatic.com/generate_204`. Only use Clash API delay on
/// `sing-box` when `test_url` is `https://`.
pub(super) fn clash_api_supports_probe_url(core: CoreType, test_url: &str) -> bool {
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
pub(super) fn build_clash_delay_candidates(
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
        .map_err(|e| e.without_url().to_string())?;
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
    let resp1 = client
        .get(test_url)
        .timeout(timeout_duration)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    let status1 = resp1.status();
    if !status1.is_success() && !status1.is_redirection() {
        return Err(format!("Proxy URL test returned HTTP {}", status1));
    }
    if resp1.content_length().is_some_and(|len| len <= 4096) {
        resp1
            .bytes()
            .await
            .map_err(|e| e.without_url().to_string())?;
    }

    // Step 2: measure steady-state RTT reusing the warmed keep-alive tunnel.
    let start2 = Instant::now();
    match client.get(test_url).timeout(timeout_duration).send().await {
        Ok(resp2) if resp2.status().is_success() || resp2.status().is_redirection() => {
            Ok(start2.elapsed().as_millis().max(1) as i64)
        }
        Ok(resp) => Err(format!("测速请求返回 HTTP {}", resp.status())),
        Err(error) => Err(error.without_url().to_string()),
    }
}

/// Returns true for protocols that operate strictly over UDP/QUIC where TCP SYN ping always fails.
pub fn is_udp_only_node(node: &ProxyNode) -> bool {
    if matches!(
        node.transport_kind(),
        crate::model::TransportKind::Mkcp | crate::model::TransportKind::Quic
    ) {
        return true;
    }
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
