use super::*;

fn redact_url_for_error(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            if parsed.query().is_some() {
                parsed.set_query(None);
            }
            if parsed.fragment().is_some() {
                parsed.set_fragment(None);
            }
            if !parsed.username().is_empty() {
                let _ = parsed.set_username("");
            }
            if parsed.password().is_some() {
                let _ = parsed.set_password(None);
            }
            parsed.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

pub(super) fn validate_ruleset_download_url(
    raw: &str,
    allow_http_loopback: bool,
) -> Result<url::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "Ruleset download URL is empty or contains invalid whitespace/control characters"
                .to_string(),
        );
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|e| format!("Invalid ruleset download URL: {e}"))?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("Ruleset download URL is missing host".to_string());
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_http_loopback => {
            let is_loopback = parsed.host_str().is_some_and(|host| {
                let bare = host.trim_start_matches('[').trim_end_matches(']');
                bare.eq_ignore_ascii_case("localhost")
                    || bare
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if !is_loopback {
                return Err("Ruleset download URL must use HTTPS".to_string());
            }
        }
        scheme => {
            return Err(format!(
                "Ruleset download URL must use HTTPS (got '{scheme}')"
            ));
        }
    }

    // Production downloads reuse the subscription SSRF host checks. Test loopback mocks skip
    // private-host rejection so local HTTP fixtures remain usable.
    if !allow_http_loopback {
        crate::parser::validate_public_http_url_with_options(parsed.as_str(), false, false)
            .map_err(|e| format!("Ruleset download URL blocked by SSRF guard: {e}"))?;
    }
    Ok(parsed)
}

async fn resolve_and_pin_ruleset_host(
    url: &url::Url,
    allow_http_loopback: bool,
) -> Result<Option<(String, Vec<std::net::SocketAddr>)>, String> {
    if allow_http_loopback {
        return Ok(None);
    }
    match url.host() {
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => Ok(None),
        Some(url::Host::Domain(domain)) => {
            let port = url.port_or_known_default().unwrap_or(443);
            let addrs_iter = tokio::net::lookup_host((domain, port)).await.map_err(|e| {
                format!("Failed to resolve ruleset host '{domain}' (SSRF guard fail-closed): {e}")
            })?;
            let mut addrs: Vec<std::net::SocketAddr> = Vec::new();
            for addr in addrs_iter {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            if addrs.is_empty() {
                return Err(format!(
                    "Ruleset host '{domain}' resolved to no addresses (SSRF guard fail-closed)"
                ));
            }
            for addr in &addrs {
                let ip = addr.ip();
                if crate::parser::is_private_or_local_ip(ip)
                    || crate::parser::subscription::is_fake_ip_addr(ip)
                {
                    return Err(format!(
                        "Ruleset host '{domain}' resolved to private/loopback/Fake-IP address '{ip}' (blocked by SSRF guard)"
                    ));
                }
            }
            Ok(Some((domain.to_string(), addrs)))
        }
        None => Err("Ruleset download URL is missing host".to_string()),
    }
}

fn build_ruleset_http_client_for_hop(
    proxy: Option<&str>,
    pinned: Option<&(String, Vec<std::net::SocketAddr>)>,
    startup: bool,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("NovaProxy-Rulesets/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(if startup {
            Duration::from_millis(650)
        } else {
            RULESET_CONNECT_TIMEOUT
        })
        .read_timeout(RULESET_READ_TIMEOUT)
        .timeout(RULESET_TOTAL_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some(proxy) = proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(|_| "Invalid proxy")?);
    }
    if let Some((domain, addrs)) = pinned {
        builder = builder.resolve_to_addrs(domain, addrs);
    }
    builder
        .build()
        .map_err(|e| format!("Failed to build ruleset HTTP client: {e}"))
}

fn is_redirect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

pub(crate) async fn download_ruleset_bytes_with_limit(
    proxy: Option<&str>,
    key: &str,
    url: &str,
    max_bytes: u64,
    allow_http_loopback: bool,
) -> Result<Vec<u8>, String> {
    download(proxy, key, url, max_bytes, allow_http_loopback, false).await
}

pub(super) async fn download(
    proxy: Option<&str>,
    key: &str,
    url: &str,
    max_bytes: u64,
    allow_http_loopback: bool,
    startup: bool,
) -> Result<Vec<u8>, String> {
    if max_bytes > MAX_RULESET_DOWNLOAD_BYTES {
        return Err(format!(
            "Ruleset '{key}' size limit ({max_bytes} bytes) exceeds maximum allowed ceiling ({MAX_RULESET_DOWNLOAD_BYTES} bytes)"
        ));
    }
    let mut current_url = validate_ruleset_download_url(url, allow_http_loopback)?;
    let mut hop_count = 0usize;

    let mut resp = loop {
        // Only the exact built-in, digest-locked source can rely on the proxy's
        // DNS. User mirrors and every redirect still undergo local address checks.
        let pinned = if proxy.is_some() && hop_count == 0 && pinned_url(key) == Some(url) {
            None
        } else {
            resolve_and_pin_ruleset_host(&current_url, allow_http_loopback).await?
        };
        let client = build_ruleset_http_client_for_hop(proxy, pinned.as_ref(), startup)?;
        match client.get(current_url.clone()).send().await {
            Ok(resp) if is_redirect_status(resp.status()) => {
                if hop_count >= MAX_RULESET_REDIRECTS {
                    return Err(format!(
                        "Ruleset '{key}' exceeded maximum redirects ({MAX_RULESET_REDIRECTS})"
                    ));
                }
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .ok_or_else(|| {
                        format!(
                            "Ruleset '{key}' redirect {} from {} is missing Location header",
                            resp.status(),
                            redact_url_for_error(current_url.as_str())
                        )
                    })?
                    .to_str()
                    .map_err(|_| {
                        format!("Ruleset '{key}' redirect Location header contains invalid UTF-8")
                    })?;
                let next_raw = current_url
                    .join(location.trim())
                    .map_err(|e| format!("Invalid ruleset redirect Location URL: {e}"))?;
                current_url =
                    validate_ruleset_download_url(next_raw.as_str(), allow_http_loopback)?;
                hop_count += 1;
            }
            Ok(resp) => break resp,
            Err(err) => {
                return Err(format!(
                    "Failed to download ruleset '{key}' from {}: {err}",
                    redact_url_for_error(current_url.as_str())
                ));
            }
        }
    };

    if !resp.status().is_success() {
        return Err(format!(
            "Ruleset '{key}' download failed with HTTP status {} from {}",
            resp.status(),
            redact_url_for_error(current_url.as_str())
        ));
    }

    if let Some(cl) = resp.content_length() {
        if cl > max_bytes {
            return Err(format!(
                "Ruleset '{key}' response Content-Length ({cl} bytes) exceeds locked size ({max_bytes} bytes)"
            ));
        }
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed while reading ruleset '{key}' response: {e}"))?
    {
        if (bytes.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Err(format!(
                "Ruleset '{key}' response exceeded locked size ({max_bytes} bytes)"
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    Ok(bytes)
}

async fn download_ruleset_bytes_for_entry(
    key: &str,
    entry: &RulesetEntry,
    url: &str,
    allow_http_loopback: bool,
) -> Result<Vec<u8>, String> {
    if entry.size > MAX_RULESET_DOWNLOAD_BYTES {
        return Err(format!(
            "Ruleset '{key}' locked size ({} bytes) exceeds maximum allowed ceiling ({MAX_RULESET_DOWNLOAD_BYTES} bytes)",
            entry.size
        ));
    }
    download_ruleset_bytes_with_limit(None, key, url, entry.size, allow_http_loopback).await
}

pub(super) async fn ensure_verified_ruleset_with_lock(
    cache_dir: &Path,
    key: &str,
    override_url: Option<&str>,
    lock: &RulesetLock,
    allow_http_loopback: bool,
) -> Result<PathBuf, String> {
    let entry = lock
        .rulesets
        .get(key)
        .ok_or_else(|| format!("Unknown ruleset key '{key}' in rulesets.lock.json"))?;

    if let Some(cached) =
        resolve_verified_ruleset_cache_path_for_entry(cache_dir, key, entry, CacheAccess::Maintain)
    {
        return Ok(cached);
    }

    let is_custom_mirror = override_url.is_some_and(|u| u != entry.url.as_str());
    let target_url = override_url.unwrap_or(entry.url.as_str());
    let safe_url = redact_url_for_error(target_url);

    let bytes = download_ruleset_bytes_for_entry(key, entry, target_url, allow_http_loopback)
        .await
        .map_err(|err| {
            if is_custom_mirror {
                format!(
                    "Custom mirror ruleset '{key}' from {safe_url} failed download (fail-closed): {err}"
                )
            } else {
                err
            }
        })?;

    save_verified_ruleset_for_entry(cache_dir, key, entry, &bytes).map_err(|err| {
        if is_custom_mirror {
            format!(
                "Custom mirror ruleset '{key}' from {safe_url} failed SHA-256 verification against rulesets.lock.json (fail-closed): {err}"
            )
        } else {
            err
        }
    })
}

/// Ensures the default locked ruleset `key` is present in `cache_dir` and verified against
/// `rulesets.lock.json`. Checks the verified local cache first; on miss or hash mismatch,
/// downloads from `override_url` (for custom mirrors) or the commit-pinned lockfile URL,
/// verifies size and SHA-256 via [`save_verified_ruleset`], and fails closed on mismatch.
pub async fn ensure_verified_ruleset(
    cache_dir: &Path,
    key: &str,
    override_url: Option<&str>,
) -> Result<PathBuf, String> {
    ensure_verified_ruleset_with_lock(cache_dir, key, override_url, cached_lock()?, false).await
}
