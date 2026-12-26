use super::*;

/// Generates the `dns` section for Xray-core configuration (zero external geosite.dat dependency)
pub fn generate_xray_dns(dns: &DnsSettings) -> Value {
    generate_xray_dns_for_routing(dns, &RoutingSettings::default())
}

pub fn generate_xray_dns_for_routing(dns: &DnsSettings, routing: &RoutingSettings) -> Value {
    let mut servers: Vec<Value> = Vec::new();
    let format_xray_dns_addr = |raw: &str| -> String {
        let trimmed = raw.trim();
        // Xray accepts `https+local://` / `https://` / plain IP directly
        if trimmed.starts_with("https://")
            || trimmed.starts_with("tls://")
            || trimmed.starts_with("quic://")
            || trimmed.parse::<std::net::IpAddr>().is_ok()
        {
            trimmed.to_string()
        } else {
            extract_server_host(trimmed)
        }
    };

    if routing.mode == RoutingMode::Direct {
        for dom in &dns.domestic_dns {
            let addr = format_xray_dns_addr(dom);
            if !addr.is_empty() {
                servers.push(Value::String(addr));
            }
        }
    } else {
        for remote in &dns.remote_dns {
            let addr = format_xray_dns_addr(remote);
            if !addr.is_empty() {
                servers.push(Value::String(addr));
            }
        }
        if routing.mode == RoutingMode::Rule && routing.cn_direct {
            let domestic = dns
                .domestic_dns
                .first()
                .map(|s| format_xray_dns_addr(s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "223.5.5.5".to_string());
            servers.push(json!({
                "address": domestic,
                "domains": ["domain:cn"]
            }));
        }
    }

    if servers.is_empty() {
        servers.push(Value::String("8.8.8.8".to_string()));
    }

    let query_strategy = if dns.disable_ipv6 { "UseIPv4" } else { "UseIP" };

    json!({
        "queryStrategy": query_strategy,
        "servers": servers
    })
}

pub fn extract_server_host(uri_or_host: &str) -> String {
    let trimmed = uri_or_host.trim();
    if trimmed.contains("://") {
        if let Ok(parsed) = url::Url::parse(trimmed) {
            if let Some(host) = parsed.host_str() {
                return host.trim_matches(['[', ']']).to_string();
            }
        }
    }
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return sa.ip().to_string();
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return trimmed.to_string();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) {
            return host.to_string();
        }
    }
    trimmed.to_string()
}
