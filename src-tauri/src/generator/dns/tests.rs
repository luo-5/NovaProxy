use super::*;

#[test]
fn test_dns_generators() {
    let dns = DnsSettings::default();

    let sb_dns = generate_singbox_dns(&dns);
    assert!(sb_dns.get("servers").is_some());
    assert_eq!(sb_dns["final"], "dns-remote");

    let mihomo_dns = generate_mihomo_dns_yaml(&dns);
    assert!(mihomo_dns.contains("enhanced-mode: fake-ip"));
    assert!(mihomo_dns.contains("nameserver:"));

    let xray_dns = generate_xray_dns(&dns);
    assert!(xray_dns.get("servers").is_some());
}

#[test]
fn test_auto_adapt_dns_for_cn_and_overseas_nodes() {
    let default_dns = DnsSettings::default();
    assert!(default_dns.auto_adapt_node_dns);

    let cn_region = detect_node_region("8.163.94.138", &[]);
    assert_eq!(cn_region, NodeRegion::ChinaMainland);
    let (cn_dns, changed) = adapt_dns_for_node_region(&default_dns, cn_region);
    assert!(changed);
    assert_eq!(cn_dns.remote_dns[0], "https://223.5.5.5/dns-query");
    assert_eq!(cn_dns.fallback_dns[0], "223.5.5.5");

    let overseas_region = detect_node_region("103.226.153.1", &[]);
    assert_eq!(overseas_region, NodeRegion::Overseas);
    let preset_cn_dns = DnsSettings {
        remote_dns: vec![
            "https://223.5.5.5/dns-query".to_string(),
            "https://1.12.12.12/dns-query".to_string(),
        ],
        ..Default::default()
    };
    let (restored_dns, restored) = adapt_dns_for_node_region(&preset_cn_dns, overseas_region);
    assert!(restored);
    assert_eq!(restored_dns.remote_dns[0], "https://8.8.8.8/dns-query");

    let mixed_cn_first = DnsSettings {
        remote_dns: vec![
            "https://223.5.5.5/dns-query".to_string(),
            "https://8.8.8.8/dns-query".to_string(),
        ],
        ..Default::default()
    };
    let (restored_mixed, mixed_changed) =
        adapt_dns_for_node_region(&mixed_cn_first, overseas_region);
    assert!(mixed_changed);
    assert_eq!(restored_mixed.remote_dns[0], "https://8.8.8.8/dns-query");

    let custom_overseas = DnsSettings {
        remote_dns: vec!["https://dns.quad9.net/dns-query".to_string()],
        ..Default::default()
    };
    let (kept_dns, kept_changed) = adapt_dns_for_node_region(&custom_overseas, overseas_region);
    assert!(!kept_changed);
    assert_eq!(kept_dns.remote_dns[0], "https://dns.quad9.net/dns-query");

    let resolved_cn = detect_node_region(
        "gz.example.com",
        &["8.163.94.138".parse::<IpAddr>().unwrap()],
    );
    assert_eq!(resolved_cn, NodeRegion::ChinaMainland);
    assert_eq!(
        detect_node_region("example.invalid", &[]),
        NodeRegion::Unknown
    );

    let disabled = DnsSettings {
        auto_adapt_node_dns: false,
        ..Default::default()
    };
    let (unchanged, did_change) = adapt_dns_for_node_region(&disabled, cn_region);
    assert!(!did_change);
    assert_eq!(unchanged.remote_dns[0], "https://8.8.8.8/dns-query");

    assert_eq!(
        resolve_latency_probe_url(
            NodeRegion::ChinaMainland,
            "http://www.gstatic.com/generate_204",
            "http://www.gstatic.com/generate_204"
        ),
        DEFAULT_CN_LATENCY_TEST_URL
    );
    assert_eq!(
        resolve_latency_probe_url(
            NodeRegion::ChinaMainland,
            "https://www.gstatic.com/generate_204",
            "http://www.gstatic.com/generate_204"
        ),
        DEFAULT_CN_LATENCY_TEST_URL
    );
    assert_eq!(
        resolve_latency_probe_url(
            NodeRegion::Overseas,
            "http://www.gstatic.com/generate_204",
            "http://www.gstatic.com/generate_204"
        ),
        "http://www.gstatic.com/generate_204"
    );
    assert_eq!(
        resolve_latency_probe_url(
            NodeRegion::Overseas,
            "https://www.gstatic.com/generate_204",
            "http://www.gstatic.com/generate_204"
        ),
        "https://www.gstatic.com/generate_204"
    );
}

#[test]
fn test_collect_tun_route_excludes_and_wg_ipv4_only() {
    use crate::model::node::{ProtocolType, WireGuardConfig};

    let wg_node = ProxyNode {
        id: "wg-cn".to_string(),
        name: "GZ WG".to_string(),
        server: "8.163.94.138".to_string(),
        port: 41820,
        protocol: ProtocolType::WireGuard,
        tls: None,
        transport: None,
        settings: ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: "priv".to_string(),
            public_key: "pub".to_string(),
            preshared_key: None,
            local_address: vec!["10.66.66.2/32".to_string()],
            reserved: None,
            mtu: Some(1380),
            workers: None,
            persistent_keepalive: None,
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };
    assert!(node_lacks_ipv6(&wg_node));

    let dns = DnsSettings::default();
    let excludes = collect_tun_route_exclude_addresses(&[wg_node], Some("wg-cn"), &[], &dns);
    assert!(excludes.contains(&"8.163.94.138/32".to_string()));
    assert!(excludes.contains(&"223.5.5.5/32".to_string()));
    assert!(!excludes.contains(&"8.8.8.8/32".to_string()));
    assert!(!excludes.contains(&"1.1.1.1/32".to_string()));

    let cn_sb_dns = generate_singbox_dns_for_routing(
        &adapt_dns_for_node_region(&dns, NodeRegion::ChinaMainland).0,
        &RoutingSettings::default(),
    );
    let cn_remote = cn_sb_dns["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "dns-remote")
        .unwrap();
    assert_eq!(cn_remote["server"], "223.5.5.5");
    assert!(cn_remote.get("detour").is_none());

    let os_sb_dns = generate_singbox_dns_for_routing(&dns, &RoutingSettings::default());
    let os_remote = os_sb_dns["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "dns-remote")
        .unwrap();
    assert_eq!(os_remote["server"], "8.8.8.8");
    assert_eq!(os_remote["detour"], "proxy");
}
