use super::*;

/// Generates the `dns` section for Xray-core configuration (zero external geosite.dat dependency)
pub fn generate_xray_dns(dns: &DnsSettings) -> Value {
    generate_xray_dns_for_routing(dns, &RoutingSettings::default())
}

// Xray reads UDP ports from the object form. Other transports use a URI,
// including any local resolver suffix, custom path and explicit port.
fn xray_dns_server(raw: &str, cn_policy: bool) -> Option<Value> {
    let raw = raw.trim();
    let (address, port) = match raw.split_once("://") {
        Some((scheme, rest)) if !scheme.eq_ignore_ascii_case("udp") => {
            (format!("{}://{rest}", scheme.to_ascii_lowercase()), None)
        }
        _ => {
            let endpoint = parse_dns_endpoint(raw);
            (endpoint.host, endpoint.port)
        }
    };
    if address.is_empty() {
        return None;
    }
    if port.is_none() && !cn_policy {
        return Some(Value::String(address));
    }
    let mut server = json!({"address": address});
    if let Some(port) = port {
        server["port"] = json!(port);
    }
    if cn_policy {
        server["domains"] = json!(["domain:cn"]);
    }
    Some(server)
}

pub fn generate_xray_dns_for_routing(dns: &DnsSettings, routing: &RoutingSettings) -> Value {
    let resolvers = if routing.mode == RoutingMode::Direct {
        &dns.domestic_dns
    } else {
        &dns.remote_dns
    };
    let mut servers: Vec<_> = resolvers
        .iter()
        .filter_map(|s| xray_dns_server(s, false))
        .collect();
    if routing.mode == RoutingMode::Rule && routing.cn_direct {
        servers.push(
            dns.domestic_dns
                .iter()
                .find_map(|s| xray_dns_server(s, true))
                .unwrap_or_else(|| json!({"address":"223.5.5.5","domains":["domain:cn"]})),
        );
    }

    if servers.is_empty() {
        servers.push(Value::String("8.8.8.8".to_string()));
    }

    let query_strategy = if dns.disable_ipv6 || dns.strategy == DnsStrategy::Ipv4Only {
        "UseIPv4"
    } else if dns.strategy == DnsStrategy::Ipv6Only {
        "UseIPv6"
    } else {
        "UseIP"
    };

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
