use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HostDnsGuardAction {
    Direct,
    RouteViaProxy(u16),
    Reject(String),
}

pub(super) fn evaluate_resolved_subscription_ips(
    host: &str,
    resolved: &[std::net::IpAddr],
    local_proxy_port: Option<u16>,
) -> HostDnsGuardAction {
    for &ip in resolved {
        if is_private_or_local_ip(ip) && !is_fake_ip_addr(ip) {
            return HostDnsGuardAction::Reject(format!(
                "Subscription host '{}' resolved to private/loopback address '{}' (blocked by SSRF guard)",
                host, ip
            ));
        }
    }
    if let Some(&fake_ip) = resolved.iter().find(|&&ip| is_fake_ip_addr(ip)) {
        if let Some(port) = local_proxy_port {
            return HostDnsGuardAction::RouteViaProxy(port);
        }
        return HostDnsGuardAction::Reject(format!(
            "Subscription host '{}' resolved to Fake-IP address '{}' while local proxy is unavailable (blocked by SSRF guard)",
            host, fake_ip
        ));
    }
    HostDnsGuardAction::Direct
}

/// Returns `true` if `ip` belongs to the Fake-IP range (`198.18.0.0/15` or `fc00::/18`).
pub fn is_fake_ip_addr(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0xfe) == 18
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_fake_ip_addr(std::net::IpAddr::V4(mapped));
            }
            (v6.segments()[0] & 0xffc0) == 0xfc00
        }
    }
}

/// Returns `true` if `ip` belongs to a loopback, private, link-local, CGNAT, ULA, multicast, or unspecified range.
pub fn is_private_or_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
                || a == 0
                || (a == 192 && b == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_local_ip(std::net::IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Redacts path credentials, query parameters, fragments and userinfo from a URL before including it in logs or error messages.
pub fn redact_url_query(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(mut u) if matches!(u.scheme(), "https" | "http") => {
            if u.path() != "/" {
                u.set_path("/[REDACTED]");
            }
            if !u.username().is_empty() {
                let _ = u.set_username("***");
            }
            if u.password().is_some() {
                let _ = u.set_password(Some("***"));
            }
            if u.query().is_some() {
                u.set_query(Some("[REDACTED]"));
            }
            u.set_fragment(None);
            u.to_string()
        }
        _ => "<invalid-url>".to_string(),
    }
}

/// Validates that `raw` is an `https://` URL (blocking plaintext `http://` by default) and,
/// unless `allow_private` is true, blocks loopback, RFC1918 private, link-local/cloud metadata,
/// and internal hostnames (NP-P0-06, WP-08).
pub fn validate_public_http_url(raw: &str, allow_private: bool) -> Result<reqwest::Url, String> {
    validate_public_http_url_with_options(raw, allow_private, false)
}

/// Validates a subscription URL against HTTPS-by-default rules (`allow_insecure_http`) while
/// always enforcing SSRF, loopback, private-IP, link-local, and metadata host blocking (WP-08).
pub fn validate_subscription_url_with_options(
    raw: &str,
    allow_insecure_http: bool,
) -> Result<reqwest::Url, String> {
    validate_public_http_url_with_options(raw, false, allow_insecure_http)
}

/// Full URL validator allowing callers (e.g., opted-in HTTP subscriptions or local mock-server
/// tests) to control `allow_private` and `allow_insecure_http` independently.
pub fn validate_public_http_url_with_options(
    raw: &str,
    allow_private: bool,
    allow_insecure_http: bool,
) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(
                "Plaintext http:// URLs are blocked by default; use https:// or explicitly allow insecure HTTP."
                    .to_string(),
            )
        }
        other => {
            return Err(format!(
                "Unsupported URL scheme '{other}' (only https, or explicitly allowed http, is permitted)"
            ))
        }
    }
    let Some(host_str) = parsed.host_str() else {
        return Err("URL is missing a host".to_string());
    };
    if allow_private {
        return Ok(parsed);
    }

    let host_lower = host_str
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "metadata.google.internal"
    {
        return Err(format!(
            "Refusing to access local/internal host '{host_lower}'"
        ));
    }

    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        if is_private_or_local_ip(ip) {
            return Err(format!(
                "Refusing to access private/loopback/metadata IP '{ip}'"
            ));
        }
    }
    Ok(parsed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ResolvedHopTarget {
    DirectPinned {
        domain: String,
        addrs: Vec<std::net::SocketAddr>,
    },
    DirectLiteral,
    ViaProxy(u16),
}

pub(super) async fn resolve_and_guard_subscription_hop(
    url: &reqwest::Url,
    allow_private_hosts: bool,
    allow_insecure_http: bool,
    force_proxy: bool,
    local_proxy_port: Option<u16>,
) -> ParseResult<ResolvedHopTarget> {
    validate_public_http_url_with_options(url.as_str(), allow_private_hosts, allow_insecure_http)
        .map_err(ParseError::Network)?;

    if force_proxy {
        let Some(port) = local_proxy_port else {
            return Err(ParseError::Network(
                "订阅设置为通过代理更新，请先启动代理".to_string(),
            ));
        };
        return Ok(ResolvedHopTarget::ViaProxy(port));
    }

    if allow_private_hosts {
        return Ok(ResolvedHopTarget::DirectLiteral);
    }

    match url.host() {
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => Ok(ResolvedHopTarget::DirectLiteral),
        Some(url::Host::Domain(domain)) => {
            let port = url.port_or_known_default().unwrap_or(443);
            let addrs_iter = tokio::net::lookup_host((domain, port)).await.map_err(|e| {
                ParseError::Network(format!(
                    "Failed to resolve subscription host '{}' (SSRF guard fail-closed): {}",
                    domain, e
                ))
            })?;
            let mut addrs: Vec<std::net::SocketAddr> = Vec::new();
            for addr in addrs_iter {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            if addrs.is_empty() {
                return Err(ParseError::Network(format!(
                    "Subscription host '{}' resolved to no addresses (SSRF guard fail-closed)",
                    domain
                )));
            }
            let resolved_ips: Vec<std::net::IpAddr> = addrs.iter().map(|a| a.ip()).collect();
            match evaluate_resolved_subscription_ips(domain, &resolved_ips, local_proxy_port) {
                HostDnsGuardAction::Direct => Ok(ResolvedHopTarget::DirectPinned {
                    domain: domain.to_string(),
                    addrs,
                }),
                HostDnsGuardAction::RouteViaProxy(port) => {
                    tracing::info!(
                        target: "novaproxy::subscription",
                        host = %domain,
                        proxy_port = port,
                        "Subscription host resolved to Fake-IP under TUN; routing refresh via local proxy"
                    );
                    Ok(ResolvedHopTarget::ViaProxy(port))
                }
                HostDnsGuardAction::Reject(msg) => Err(ParseError::Network(msg)),
            }
        }
        None => Err(ParseError::Network("URL is missing a host".to_string())),
    }
}

pub(super) fn resolve_redirect_target(
    current: &reqwest::Url,
    location: &str,
    allow_private_hosts: bool,
    allow_insecure_http: bool,
) -> Result<reqwest::Url, String> {
    let next = current
        .join(location.trim())
        .map_err(|e| format!("Invalid redirect Location URL: {e}"))?;
    validate_public_http_url_with_options(next.as_str(), allow_private_hosts, allow_insecure_http)?;
    Ok(next)
}

fn build_hop_http_client(
    target: &ResolvedHopTarget,
    local_proxy: Option<&reqwest::Url>,
    timeout_secs: u64,
    user_agent: &str,
) -> ParseResult<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Ok(val) = reqwest::header::HeaderValue::from_str(user_agent) {
        headers.insert(USER_AGENT, val);
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(3)))
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(headers);

    match target {
        ResolvedHopTarget::ViaProxy(port) => {
            let proxy_url = local_proxy
                .filter(|url| url.port_or_known_default() == Some(*port))
                .ok_or_else(|| ParseError::Network("本地代理状态已改变，请重试".into()))?;
            let proxy = reqwest::Proxy::all(proxy_url.as_str())
                .map_err(|_| ParseError::Network("本地代理配置无效".into()))?;
            builder = builder.proxy(proxy);
        }
        ResolvedHopTarget::DirectLiteral => {
            builder = builder.no_proxy();
        }
        ResolvedHopTarget::DirectPinned { domain, addrs } => {
            builder = builder.no_proxy().resolve_to_addrs(domain, addrs);
        }
    }

    builder
        .build()
        .map_err(|e| ParseError::Network(e.to_string()))
}

fn is_redirect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Downloads a subscription URL with custom User-Agent, timeout, retry, SSRF/redirect guards,
/// bounded response size (10 MiB), and optional local proxy, returning the parsed report
/// and extracted `SubscriptionUserInfo`.
pub async fn fetch_and_parse_subscription(
    sub: &Subscription,
    local_proxy_port: Option<u16>,
    timeout_secs: u64,
    max_retries: usize,
) -> ParseResult<(SubscriptionParseReport, SubscriptionUserInfo)> {
    let proxy = local_proxy_port.map(|p| format!("http://127.0.0.1:{p}"));
    fetch_with_runtime_proxy(sub, proxy.as_deref(), timeout_secs, max_retries).await
}

/// The running core can expose an authenticated HTTP or SOCKS-only listener.
/// Keep the entire URL for every proxy hop without logging its credentials.
pub(crate) async fn fetch_with_runtime_proxy(
    sub: &Subscription,
    local_proxy: Option<&str>,
    timeout_secs: u64,
    max_retries: usize,
) -> ParseResult<(SubscriptionParseReport, SubscriptionUserInfo)> {
    #[cfg(test)]
    let allow_private = std::env::var("NOVAPROXY_ALLOW_PRIVATE_SUBSCRIPTIONS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    #[cfg(not(test))]
    let allow_private = false;
    fetch_impl(sub, local_proxy, timeout_secs, max_retries, allow_private).await
}

/// Configurable subscription fetcher allowing unit tests to permit local loopback mock servers.
/// Enforces `sub.allow_insecure_http` for both the initial request and every redirect hop so
/// HTTPS subscriptions cannot be downgraded to plaintext HTTP.
pub async fn fetch_and_parse_subscription_with_options(
    sub: &Subscription,
    local_proxy_port: Option<u16>,
    timeout_secs: u64,
    max_retries: usize,
    allow_private_hosts: bool,
) -> ParseResult<(SubscriptionParseReport, SubscriptionUserInfo)> {
    let proxy = local_proxy_port.map(|p| format!("http://127.0.0.1:{p}"));
    fetch_impl(
        sub,
        proxy.as_deref(),
        timeout_secs,
        max_retries,
        allow_private_hosts,
    )
    .await
}

async fn fetch_impl(
    sub: &Subscription,
    local_proxy: Option<&str>,
    timeout_secs: u64,
    max_retries: usize,
    allow_private_hosts: bool,
) -> ParseResult<(SubscriptionParseReport, SubscriptionUserInfo)> {
    const MAX_SUBSCRIPTION_BYTES: usize = 10 * 1024 * 1024;
    const MAX_SUBSCRIPTION_NODES: usize = 10_000;
    const MAX_SUBSCRIPTION_REDIRECTS: usize = 5;

    let local_proxy = local_proxy
        .map(reqwest::Url::parse)
        .transpose()
        .map_err(|_| ParseError::Network("本地代理配置无效".into()))?;
    let local_proxy_port = local_proxy
        .as_ref()
        .and_then(reqwest::Url::port_or_known_default);
    let validated_url = validate_public_http_url_with_options(
        &sub.url,
        allow_private_hosts,
        sub.allow_insecure_http,
    )
    .map_err(ParseError::Network)?;
    let safe_url_display = redact_url_query(validated_url.as_str());

    let ua = sub
        .user_agent
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(concat!(
            "clash.meta/v1.19.35 NovaProxy/",
            env!("CARGO_PKG_VERSION")
        ));

    let attempts = max_retries.max(1);
    let mut last_err = None;

    for attempt in 1..=attempts {
        let mut current_url = validated_url.clone();
        let mut hop_count = 0usize;
        let final_resp = loop {
            let hop_target = resolve_and_guard_subscription_hop(
                &current_url,
                allow_private_hosts,
                sub.allow_insecure_http,
                sub.use_proxy,
                local_proxy_port,
            )
            .await?;

            let client =
                build_hop_http_client(&hop_target, local_proxy.as_ref(), timeout_secs, ua)?;

            match client.get(current_url.clone()).send().await {
                Ok(resp) if is_redirect_status(resp.status()) => {
                    if hop_count >= MAX_SUBSCRIPTION_REDIRECTS {
                        return Err(ParseError::Network(format!(
                            "Too many redirects (max {MAX_SUBSCRIPTION_REDIRECTS})"
                        )));
                    }
                    let Some(location_hdr) = resp.headers().get(reqwest::header::LOCATION) else {
                        return Err(ParseError::Network(format!(
                            "Redirect response {} from {} is missing Location header",
                            resp.status(),
                            redact_url_query(current_url.as_str())
                        )));
                    };
                    let location_str = location_hdr.to_str().map_err(|_| {
                        ParseError::Network(
                            "Redirect Location header contains invalid UTF-8".to_string(),
                        )
                    })?;
                    let next_url = resolve_redirect_target(
                        &current_url,
                        location_str,
                        allow_private_hosts,
                        sub.allow_insecure_http,
                    )
                    .map_err(ParseError::Network)?;
                    current_url = next_url;
                    hop_count += 1;
                }
                Ok(resp) => break Ok(resp),
                Err(e) => break Err(e),
            }
        };

        match final_resp {
            Ok(mut resp) => {
                if !resp.status().is_success() {
                    last_err = Some(ParseError::Network(format!(
                        "HTTP status {} from {}",
                        resp.status(),
                        safe_url_display
                    )));
                } else {
                    if let Some(cl) = resp.content_length() {
                        if cl > MAX_SUBSCRIPTION_BYTES as u64 {
                            return Err(ParseError::Network(format!(
                                "Subscription response exceeds maximum size of {} MiB",
                                MAX_SUBSCRIPTION_BYTES / (1024 * 1024)
                            )));
                        }
                    }

                    let headers = resp.headers().clone();
                    let mut user_info = headers
                        .get("subscription-userinfo")
                        .and_then(|v| v.to_str().ok())
                        .map(parse_subscription_userinfo)
                        .unwrap_or_default();

                    if let Some(interval_hours) = headers
                        .get("profile-update-interval")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u32>().ok())
                    {
                        user_info.update_interval_mins = Some(interval_hours.saturating_mul(60));
                    }

                    if let Some(web_url) = headers
                        .get("profile-web-page-url")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim().to_string())
                        .filter(|s| {
                            !s.is_empty()
                                && reqwest::Url::parse(s)
                                    .is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
                        })
                    {
                        user_info.home_url = Some(web_url);
                    }

                    let mut raw_bytes = zeroize::Zeroizing::new(Vec::new());
                    while let Some(chunk) = resp
                        .chunk()
                        .await
                        .map_err(|e| ParseError::Network(e.without_url().to_string()))?
                    {
                        if raw_bytes.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
                            return Err(ParseError::Network(format!(
                                "Subscription response exceeds maximum size of {} MiB",
                                MAX_SUBSCRIPTION_BYTES / (1024 * 1024)
                            )));
                        }
                        raw_bytes.extend_from_slice(&chunk);
                    }
                    let body = String::from_utf8_lossy(&raw_bytes);
                    let mut report = parse_subscription_content(&body)?;
                    if report.nodes.len() > MAX_SUBSCRIPTION_NODES {
                        report.nodes.truncate(MAX_SUBSCRIPTION_NODES);
                    }
                    return Ok((report, user_info));
                }
            }
            Err(e) => {
                last_err = Some(ParseError::Network(format!(
                    "Request to {} failed: {}",
                    safe_url_display,
                    e.without_url()
                )));
            }
        }

        if attempt < attempts {
            tokio::time::sleep(Duration::from_millis(300 * attempt as u64)).await;
        }
    }

    Err(last_err.unwrap_or_else(|| ParseError::Network("unknown network failure".to_string())))
}

/// Applies `SubscriptionUserInfo` and timestamp onto a `Subscription` model
pub fn apply_userinfo_to_subscription(sub: &mut Subscription, info: &SubscriptionUserInfo) {
    sub.updated_at = Some(Utc::now().timestamp());
    if info.upload.is_some() {
        sub.upload = info.upload;
    }
    if info.download.is_some() {
        sub.download = info.download;
    }
    if info.total.is_some() {
        sub.total = info.total;
    }
    if info.expire.is_some() {
        sub.expire = info.expire;
    }
    if sub.update_interval_mins.is_none() && info.update_interval_mins.is_some() {
        sub.update_interval_mins = info.update_interval_mins;
    }
    if sub.home_url.is_none() && info.home_url.is_some() {
        sub.home_url = info.home_url.clone();
    }
}
