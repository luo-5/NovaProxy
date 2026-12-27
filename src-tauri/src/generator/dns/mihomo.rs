use super::*;

/// Generates the `dns` section for Mihomo (Clash.Meta) YAML using default Rule routing assumptions.
pub fn generate_mihomo_dns_yaml(dns: &DnsSettings) -> String {
    generate_mihomo_dns_yaml_with_options(dns, &RoutingSettings::default(), false)
}

/// Generates the `dns` section for Mihomo (Clash.Meta) YAML aligned with active routing settings.
pub fn generate_mihomo_dns_yaml_for_routing(
    dns: &DnsSettings,
    routing: &RoutingSettings,
) -> String {
    generate_mihomo_dns_yaml_with_options(dns, routing, false)
}

/// Generates the `dns` section for Mihomo (Clash.Meta) YAML with TUN mode protection.
pub fn generate_mihomo_dns_yaml_with_options(
    dns: &DnsSettings,
    routing: &RoutingSettings,
    tun_mode: bool,
) -> String {
    let mut out = String::new();
    // TUN mode hijacks port 53 into Mihomo's internal DNS; force DNS enabled when TUN is active
    let effective_enabled = dns.enabled || tun_mode;
    let ipv4_only = dns.disable_ipv6 || dns.strategy == DnsStrategy::Ipv4Only;
    out.push_str("dns:\n");
    out.push_str(&format!("  enable: {}\n", effective_enabled));
    out.push_str(&format!("  ipv6: {}\n", !ipv4_only));
    if dns.fake_ip && routing.mode != RoutingMode::Direct {
        out.push_str("  enhanced-mode: fake-ip\n");
        let safe_fake_ip_range = dns
            .fake_ip_range
            .trim()
            .replace(['\r', '\n', '"', '\\'], "");
        out.push_str(&format!("  fake-ip-range: \"{}\"\n", safe_fake_ip_range));
        out.push_str("  fake-ip-filter:\n");
        out.push_str("    - '*.lan'\n");
        out.push_str("    - '*.local'\n");
        out.push_str("    - 'localhost.ptlogin2.qq.com'\n");
        out.push_str("    - 'time.*.com'\n");
        out.push_str("    - 'ntp.*.com'\n");
        out.push_str("    - 'stun.*.*'\n");
    } else {
        out.push_str("  enhanced-mode: redir-host\n");
    }

    // `default-nameserver` in Mihomo MUST contain only plain IP literals (quoted to prevent IPv6 YAML errors)
    let mut default_ns_ips: Vec<String> = dns
        .fallback_dns
        .iter()
        .filter_map(|ns| {
            let trimmed = ns.trim();
            let ep = parse_dns_endpoint(trimmed);
            let ip = ep.host.parse::<std::net::IpAddr>().ok()?;
            if ipv4_only && ip.is_ipv6() {
                return None;
            }
            if let Some(p) = ep.port {
                if ip.is_ipv6() {
                    Some(format!("[{ip}]:{p}"))
                } else {
                    Some(format!("{ip}:{p}"))
                }
            } else {
                Some(ip.to_string())
            }
        })
        .collect();
    if default_ns_ips.is_empty() {
        default_ns_ips.push("223.5.5.5".to_string());
    }
    out.push_str("  default-nameserver:\n");
    for ns in &default_ns_ips {
        out.push_str(&format!("    - '{}'\n", ns.replace('\'', "''")));
    }

    out.push_str("  nameserver:\n");
    if routing.mode == RoutingMode::Direct {
        for ns in &dns.domestic_dns {
            let trimmed = ns.trim();
            if !trimmed.is_empty() {
                out.push_str(&format!("    - '{}'\n", trimmed.replace('\'', "''")));
            }
        }
    } else {
        for ns in &dns.remote_dns {
            let trimmed = ns.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Route overseas resolvers explicitly via `#PROXY` so GFW cannot block/poison them
            let entry = if !is_domestic_dns_entry(trimmed) && !trimmed.contains('#') {
                format!("{trimmed}#PROXY")
            } else {
                trimmed.to_string()
            };
            out.push_str(&format!("    - '{}'\n", entry.replace('\'', "''")));
        }
    }

    // Only emit domestic DNS bypass policies in Rule mode when `cn_direct` is enabled
    // (never leak `.cn` queries directly in Global mode).
    if routing.mode == RoutingMode::Rule && routing.cn_direct {
        out.push_str("  nameserver-policy:\n");
        let domestic = dns
            .domestic_dns
            .first()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("https://223.5.5.5/dns-query");
        out.push_str(&format!("    '+.cn': '{}'\n", domestic.replace('\'', "''")));
        out.push_str(&format!(
            "    'rule-set:cn-domain': '{}'\n",
            domestic.replace('\'', "''")
        ));
    }

    out
}
