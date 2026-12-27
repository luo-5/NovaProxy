use super::*;

/// Generates the `dns` section for sing-box 1.14 configuration using default Rule routing assumptions.
pub fn generate_singbox_dns(dns: &DnsSettings) -> Value {
    generate_singbox_dns_for_routing(dns, &RoutingSettings::default())
}

/// Generates the `dns` section for sing-box 1.14 aligned with active routing settings.
pub fn generate_singbox_dns_for_routing(dns: &DnsSettings, routing: &RoutingSettings) -> Value {
    let ipv4_only = dns.disable_ipv6 || dns.strategy == DnsStrategy::Ipv4Only;
    let mut servers = Vec::new();
    let is_direct_mode = routing.mode == RoutingMode::Direct;
    let has_cn_ruleset = routing.mode == RoutingMode::Rule && routing.cn_direct;

    // 1. Domestic direct DNS (also resolves domestic DoH domains via plain IP bootstrap)
    let domestic_server = dns
        .domestic_dns
        .first()
        .cloned()
        .unwrap_or_else(|| "https://223.5.5.5/dns-query".to_string());
    let mut direct_dns_obj = compile_singbox_dns_server("dns-direct", &domestic_server, None);
    if let Some(srv) = direct_dns_obj.get("server").and_then(Value::as_str) {
        if srv.parse::<std::net::IpAddr>().is_err() {
            direct_dns_obj["domain_resolver"] = json!("dns-bootstrap");
            let (ip, port) = dns
                .fallback_dns
                .iter()
                .filter_map(|entry| {
                    let endpoint = parse_dns_endpoint(entry);
                    let ip = endpoint.host.parse::<IpAddr>().ok()?;
                    if ipv4_only && ip.is_ipv6() {
                        return None;
                    }
                    Some((ip, endpoint.port.filter(|_| endpoint.dns_type == "udp")))
                })
                .min_by_key(|(ip, _)| !is_cn_ip(*ip))
                .unwrap_or((IpAddr::from([223, 5, 5, 5]), None));
            let mut bootstrap = json!({
                "type": "udp",
                "tag": "dns-bootstrap",
                "server": ip
            });
            if let Some(port) = port {
                bootstrap["server_port"] = json!(port);
            }
            servers.push(bootstrap);
        }
    }
    servers.push(direct_dns_obj);

    // 2. Remote encrypted DNS: route overseas resolvers through proxy to avoid GFW poisoning,
    // but keep domestic encrypted DoH direct so CN nodes never stall DNS inside an unready tunnel.
    let remote_server = dns
        .remote_dns
        .first()
        .cloned()
        .unwrap_or_else(|| "https://8.8.8.8/dns-query".to_string());
    let remote_is_domestic = is_domestic_dns_entry(&remote_server);
    let remote_detour =
        if is_direct_mode || (remote_is_domestic && has_encrypted_scheme(&remote_server)) {
            None
        } else {
            Some("proxy")
        };
    let mut remote_dns_obj =
        compile_singbox_dns_server("dns-remote", &remote_server, remote_detour);
    if let Some(srv) = remote_dns_obj.get("server").and_then(Value::as_str) {
        if srv.parse::<std::net::IpAddr>().is_err() {
            if remote_detour.is_some() {
                // Overseas domain-based DoH/DoT must resolve its hostname through the proxy
                // rather than domestic `dns-direct` to prevent GFW DNS poisoning.
                servers.push(json!({
                    "type": "udp",
                    "tag": "dns-remote-bootstrap",
                    "server": "8.8.8.8",
                    "detour": "proxy"
                }));
                remote_dns_obj["domain_resolver"] = json!("dns-remote-bootstrap");
            } else {
                remote_dns_obj["domain_resolver"] = json!("dns-direct");
            }
        }
    }
    servers.push(remote_dns_obj);

    // 3. Fake-IP DNS server if enabled (disabled in Direct mode)
    let use_fake_ip = dns.fake_ip && !is_direct_mode;
    if use_fake_ip {
        let mut fakeip_obj = json!({
            "type": "fakeip",
            "tag": "dns-fakeip",
            "inet4_range": dns.fake_ip_range
        });
        if !ipv4_only {
            fakeip_obj["inet6_range"] = json!("fc00::/18");
        }
        servers.push(fakeip_obj);
    }

    let mut rules = Vec::new();
    // When IPv4-only egress is active, immediately answer AAAA queries with empty NOERROR so
    // dual-stack apps connect over IPv4 without hitting `remote error: no IPv4 address available`.
    if ipv4_only && !is_direct_mode {
        rules.push(json!({
            "query_type": ["AAAA"],
            "action": "predefined",
            "rcode": "NOERROR"
        }));
    }
    // Bypass Fake-IP for LAN / mDNS / local login & NTP/STUN probes
    if use_fake_ip {
        rules.push(json!({
            "domain_suffix": ["lan", "local", "localhost", "home.arpa", "msftconnecttest.com", "msftncsi.com"],
            "server": "dns-direct"
        }));
        rules.push(json!({
            "domain": ["localhost.ptlogin2.qq.com"],
            "server": "dns-direct"
        }));
    }

    // Direct CN domains to domestic DNS BEFORE fake-ip rule so domestic domains get real direct IPs
    if has_cn_ruleset {
        rules.push(json!({
            "rule_set": ["geosite-cn"],
            "server": "dns-direct"
        }));
    }

    // Inbound dns hijacking & fakeip query matching
    if use_fake_ip {
        let query_types = if ipv4_only {
            json!(["A"])
        } else {
            json!(["A", "AAAA"])
        };
        rules.push(json!({
            "query_type": query_types,
            "server": "dns-fakeip"
        }));
    }

    let final_dns = if is_direct_mode {
        "dns-direct"
    } else {
        "dns-remote"
    };

    json!({
        "servers": servers,
        "rules": rules,
        "final": final_dns,
        "strategy": dns.strategy.as_singbox_str()
    })
}

fn compile_singbox_dns_server(tag: &str, raw: &str, detour: Option<&str>) -> Value {
    let ep = parse_dns_endpoint(raw);
    let mut obj = json!({
        "type": ep.dns_type,
        "tag": tag,
        "server": ep.host
    });
    if let Some(port) = ep.port {
        obj["server_port"] = json!(port);
    }
    if let Some(path) = ep.path {
        obj["path"] = json!(path);
    }
    // sing-box 1.12+ forbids `"detour": "direct"` on DNS servers (empty direct outbound)
    if let Some(d) = detour.filter(|d| !d.is_empty() && *d != "direct") {
        obj["detour"] = json!(d);
    }
    obj
}
