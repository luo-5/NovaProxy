use super::*;
use crate::model::{ProtocolConfig, ShadowsocksRConfig, SnellConfig, TransportConfig, VlessConfig};

fn make_vless_node(transport: Option<TransportConfig>) -> ProxyNode {
    ProxyNode {
        id: "n1".to_string(),
        name: "VLESS Node".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        protocol: ProtocolType::Vless,
        tls: None,
        transport,
        settings: ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: None,
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    }
}

#[test]
fn test_protocol_matrix_routing() {
    let reg = CoreCapabilitiesRegistry::new();
    let all_cores = vec![CoreType::SingBox, CoreType::Mihomo, CoreType::Xray];

    // 1. Standard VLESS over TCP (no REALITY) -> sing-box
    let vless_tcp = make_vless_node(None);
    let sel = reg
        .select_core_for_node(&vless_tcp, None, &all_cores)
        .unwrap();
    assert_eq!(sel.core, CoreType::SingBox);
    assert_eq!(sel.reason, SelectionReason::DefaultForProtocol);

    // 1b. Standard VLESS + REALITY over TCP -> runs natively on single-core sing-box to avoid
    // dual-core relay overhead; explicit `preferred_core = Xray` still selects Xray when needed.
    let mut vless_reality = make_vless_node(None);
    vless_reality.tls = Some(crate::model::TlsConfig {
        enabled: true,
        server_name: Some("www.microsoft.com".to_string()),
        reality: Some(crate::model::RealityConfig {
            public_key: "dummy-pubkey".to_string(),
            short_id: "01234567".to_string(),
            spider_x: None,
            support_x25519mlkem768: None,
        }),
        ..Default::default()
    });
    let sel_reality = reg
        .select_core_for_node(&vless_reality, None, &all_cores)
        .unwrap();
    assert_eq!(sel_reality.core, CoreType::SingBox);
    assert_eq!(sel_reality.reason, SelectionReason::DefaultForProtocol);
    let sel_reality_explicit_xray = reg
        .select_core_for_node(&vless_reality, Some(CoreType::Xray), &all_cores)
        .unwrap();
    assert_eq!(sel_reality_explicit_xray.core, CoreType::Xray);
    assert_eq!(
        sel_reality_explicit_xray.reason,
        SelectionReason::UserPreferred
    );

    // 2. VLESS over XHTTP -> Xray (specific transport rule overrides general VLESS rule)
    let vless_xhttp = make_vless_node(Some(TransportConfig::Xhttp {
        host: None,
        path: "/xhttp".to_string(),
        mode: Some("auto".to_string()),
        extra: None,
    }));
    let sel_xhttp = reg
        .select_core_for_node(&vless_xhttp, None, &all_cores)
        .unwrap();
    assert_eq!(sel_xhttp.core, CoreType::Xray);
    assert_eq!(sel_xhttp.matched_rule_id, "vless-xhttp-transport");
    assert!(sel_xhttp.supported_cores.contains(&CoreType::Mihomo));

    // 3. VLESS over mKCP -> Xray
    let vless_mkcp = make_vless_node(Some(TransportConfig::Mkcp {
        seed: None,
        header_type: None,
        mtu: None,
        tti: None,
        uplink_capacity: None,
        downlink_capacity: None,
        congestion: false,
    }));
    let sel_mkcp = reg
        .select_core_for_node(&vless_mkcp, None, &all_cores)
        .unwrap();
    assert_eq!(sel_mkcp.core, CoreType::Xray);

    // 4. SSR -> mihomo
    let mut ssr_node = make_vless_node(None);
    ssr_node.protocol = ProtocolType::ShadowsocksR;
    ssr_node.settings = ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
        method: "aes-256-cfb".to_string(),
        password: "dummy".to_string(),
        protocol: "origin".to_string(),
        protocol_param: None,
        obfs: "plain".to_string(),
        obfs_param: None,
    });
    let sel_ssr = reg
        .select_core_for_node(&ssr_node, None, &all_cores)
        .unwrap();
    assert_eq!(sel_ssr.core, CoreType::Mihomo);

    // 5. Snell -> mihomo
    let mut snell_node = make_vless_node(None);
    snell_node.protocol = ProtocolType::Snell;
    snell_node.settings = ProtocolConfig::Snell(SnellConfig {
        psk: "dummy".to_string(),
        version: 4,
        obfs_mode: None,
        obfs_host: None,
    });
    let sel_snell = reg
        .select_core_for_node(&snell_node, None, &all_cores)
        .unwrap();
    assert_eq!(sel_snell.core, CoreType::Mihomo);
}

#[test]
fn test_preferred_core_and_fallbacks() {
    let reg = CoreCapabilitiesRegistry::new();
    let all_cores = vec![CoreType::SingBox, CoreType::Mihomo, CoreType::Xray];

    let vless_tcp = make_vless_node(None);
    // User prefers mihomo, and VLESS TCP supports mihomo -> chooses mihomo
    let sel = reg
        .select_core_for_node(&vless_tcp, Some(CoreType::Mihomo), &all_cores)
        .unwrap();
    assert_eq!(sel.core, CoreType::Mihomo);
    assert_eq!(sel.reason, SelectionReason::UserPreferred);

    // VLESS XHTTP when user prefers sing-box -> falls back to Xray because sing-box doesn't support XHTTP
    let vless_xhttp = make_vless_node(Some(TransportConfig::Xhttp {
        host: None,
        path: "/xhttp".to_string(),
        mode: None,
        extra: None,
    }));
    let sel_fallback = reg
        .select_core_for_node(&vless_xhttp, Some(CoreType::SingBox), &all_cores)
        .unwrap();
    assert_eq!(sel_fallback.core, CoreType::Xray);
    assert_eq!(
        sel_fallback.reason,
        SelectionReason::FallbackFromUnsupportedPreferred {
            requested: CoreType::SingBox
        }
    );

    // When primary core (sing-box) is not in available_cores, falls back to mihomo
    let only_mihomo = vec![CoreType::Mihomo];
    let sel_avail = reg
        .select_core_for_node(&vless_tcp, None, &only_mihomo)
        .unwrap();
    assert_eq!(sel_avail.core, CoreType::Mihomo);
    assert_eq!(
        sel_avail.reason,
        SelectionReason::FallbackToAvailableCore {
            primary_unavailable: CoreType::SingBox
        }
    );
}

#[test]
fn test_new_protocol_rules() {
    let table = CoreCapabilities::default_table();
    assert_eq!(table.version, "2026.12.24");
    let cases = [
        (ProtocolType::AmneziaWg, CoreType::Mihomo),
        (ProtocolType::TrustTunnel, CoreType::Mihomo),
        (ProtocolType::Masque, CoreType::Mihomo),
        (ProtocolType::Sudoku, CoreType::Mihomo),
        (ProtocolType::Tailscale, CoreType::SingBox),
        (ProtocolType::Tor, CoreType::SingBox),
    ];
    for (proto, core) in cases {
        let rule = table.find_rule(proto, TransportKind::Tcp).unwrap();
        assert_eq!(rule.default_core, core);
        assert_eq!(rule.supported_cores, vec![core]);
    }
    let mkcp = table
        .find_rule(ProtocolType::Vmess, TransportKind::Mkcp)
        .unwrap();
    assert_eq!(mkcp.supported_cores, vec![CoreType::Xray]);
    let hy2 = table
        .find_rule(ProtocolType::Hysteria2, TransportKind::Tcp)
        .unwrap();
    assert!(hy2.supported_cores.contains(&CoreType::Xray));
}

/// Build script for the Android trimmed `libsingbox.so`; embedded instead of duplicated so the
/// capability notes can never drift from the tags actually compiled into the shipped core.
const TRIMMED_CORES_SCRIPT: &str = include_str!("../../../../scripts/build-trimmed-cores.sh");

fn make_protocol_node(id: &str, protocol: ProtocolType, settings: ProtocolConfig) -> ProxyNode {
    ProxyNode {
        id: id.to_string(),
        name: format!("{id}-node"),
        server: "cap-check.example.invalid".to_string(),
        port: 443,
        protocol,
        tls: None,
        transport: None,
        settings,
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    }
}

fn singbox_outbound_with_tag(config: &str, tag: &str) -> serde_json::Value {
    let parsed: serde_json::Value = serde_json::from_str(config).expect("sing-box config json");
    parsed["outbounds"]
        .as_array()
        .expect("outbounds array")
        .iter()
        .find(|ob| ob.get("tag").and_then(|t| t.as_str()) == Some(tag))
        .cloned()
        .unwrap_or_else(|| panic!("missing outbound {tag}"))
}

fn note_for(table: &CoreCapabilities, protocol: ProtocolType) -> &str {
    table
        .find_rule(protocol, TransportKind::Tcp)
        .expect("capability rule")
        .notes
        .as_deref()
        .expect("rule has notes")
}

#[test]
fn test_naive_tailscale_tor_notes_match_generator_and_platform_truth() {
    use crate::generator::mihomo::generate_mihomo_config;
    use crate::generator::singbox::generate_singbox_config;
    use crate::model::routing::{DnsSettings, RoutingSettings};
    use crate::model::settings::AppSettings;
    use crate::model::{NaiveConfig, TailscaleConfig, TorConfig};

    let table = CoreCapabilities::default_table();
    let settings = AppSettings::default();
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    // Android trimmed build fact: Cronet/Naive, Tailscale and embedded Tor are not compiled in.
    let tags_line = TRIMMED_CORES_SCRIPT
        .lines()
        .find(|line| line.starts_with("SINGBOX_TAGS_TRIMMED="))
        .expect("SINGBOX_TAGS_TRIMMED assignment in build-trimmed-cores.sh");
    let tags: Vec<&str> = tags_line
        .split('=')
        .nth(1)
        .expect("tag list value")
        .trim()
        .trim_matches('"')
        .split(',')
        .collect();
    for stripped in ["with_naive_outbound", "with_tailscale", "with_embedded_tor"] {
        assert!(
            !tags.contains(&stripped),
            "Android trimmed sing-box must not be built with {stripped}"
        );
    }

    // 1. NaiveProxy: generators emit an HTTP CONNECT fallback, never the NaiveProxy protocol.
    let naive = make_protocol_node(
        "naive",
        ProtocolType::Naive,
        ProtocolConfig::Naive(NaiveConfig {
            username: "user".to_string(),
            password: "pass".to_string(),
            extra_headers: Default::default(),
            insecure_concurrency: None,
            quic: false,
        }),
    );
    let sb_naive = generate_singbox_config(
        std::slice::from_ref(&naive),
        &[],
        &settings,
        &dns,
        &routing,
        Some("naive"),
    )
    .expect("sing-box naive config");
    assert_eq!(
        singbox_outbound_with_tag(&sb_naive, "naive")["type"],
        serde_json::json!("http")
    );
    let mh_naive = generate_mihomo_config(
        std::slice::from_ref(&naive),
        &[],
        &settings,
        &dns,
        &routing,
        Some("naive"),
    )
    .expect("mihomo naive config");
    assert!(mh_naive.contains("type: http"));
    assert!(!mh_naive.contains("type: naive"));
    let naive_note = note_for(&table, ProtocolType::Naive);
    assert!(naive_note.contains("DEGRADED"));
    assert!(naive_note.contains("type: http"));
    assert!(naive_note.contains("strips Cronet/Naive"));

    // 2. Tailscale: real endpoint on official desktop sing-box; stripped on Android; not mihomo.
    let tailscale = make_protocol_node(
        "tailscale",
        ProtocolType::Tailscale,
        ProtocolConfig::Tailscale(TailscaleConfig {
            auth_key: Some("tskey-auth".to_string()),
            control_url: None,
            ephemeral: true,
            exit_node: None,
            accept_routes: false,
        }),
    );
    let sb_tailscale = generate_singbox_config(
        std::slice::from_ref(&tailscale),
        &[],
        &settings,
        &dns,
        &routing,
        Some("tailscale"),
    )
    .expect("sing-box tailscale config");
    let sb_tailscale: serde_json::Value =
        serde_json::from_str(&sb_tailscale).expect("sing-box tailscale json");
    let has_tailscale_endpoint = sb_tailscale["endpoints"]
        .as_array()
        .expect("endpoints array")
        .iter()
        .any(|ep| ep.get("type").and_then(|t| t.as_str()) == Some("tailscale"));
    assert!(
        has_tailscale_endpoint,
        "an active Tailscale node must be emitted as a real sing-box endpoint"
    );
    assert!(generate_mihomo_config(
        std::slice::from_ref(&tailscale),
        &[],
        &settings,
        &dns,
        &routing,
        Some("tailscale"),
    )
    .is_err());
    let tailscale_rule = table
        .find_rule(ProtocolType::Tailscale, TransportKind::Tcp)
        .expect("tailscale rule");
    assert_eq!(tailscale_rule.supported_cores, vec![CoreType::SingBox]);
    let tailscale_note = tailscale_rule.notes.as_deref().expect("tailscale notes");
    assert!(tailscale_note.contains("with_tailscale"));
    assert!(tailscale_note.contains("strips Tailscale"));
    assert!(tailscale_note.contains("Android"));

    // 3. Tor: external `tor` executable required (never embedded), unavailable on Android.
    let tor = make_protocol_node(
        "tor",
        ProtocolType::Tor,
        ProtocolConfig::Tor(TorConfig {
            executable_path: Some("/usr/bin/tor".to_string()),
            extra_args: vec!["--quiet".to_string()],
            torrc: Default::default(),
        }),
    );
    let sb_tor = generate_singbox_config(
        std::slice::from_ref(&tor),
        &[],
        &settings,
        &dns,
        &routing,
        Some("tor"),
    )
    .expect("sing-box tor config");
    let tor_outbound = singbox_outbound_with_tag(&sb_tor, "tor");
    assert_eq!(tor_outbound["type"], serde_json::json!("tor"));
    assert!(tor_outbound.get("executable_path").is_none());
    assert!(tor_outbound.get("extra_args").is_none());
    assert!(tor_outbound.get("embedded_tor").is_none());
    let tor_note = note_for(&table, ProtocolType::Tor);
    assert!(tor_note.contains("external"));
    assert!(tor_note.contains("NOT built with with_embedded_tor"));
    assert!(tor_note.contains("unavailable on Android"));
}

#[test]
fn test_hot_reload_capabilities() {
    let reg = CoreCapabilitiesRegistry::new();
    let custom_json = r#"{
        "version": "2026.12.0-custom",
        "rules": [
            {
                "id": "vless-custom",
                "protocol": "vless",
                "transports": [],
                "default_core": "xray",
                "supported_cores": ["xray", "sing-box"]
            }
        ]
    }"#;
    let ver = reg.reload_from_json(custom_json).unwrap();
    assert_eq!(ver, "2026.12.0-custom");

    let vless = make_vless_node(None);
    let sel = reg.select_core_for_node(&vless, None, &[]).unwrap();
    assert_eq!(sel.core, CoreType::Xray);
}

#[test]
fn test_shadowsocks_with_sip003_plugin_excludes_xray() {
    let reg = CoreCapabilitiesRegistry::new();
    let all_cores = vec![CoreType::SingBox, CoreType::Mihomo, CoreType::Xray];
    let mut ss_node = make_vless_node(None);
    ss_node.protocol = ProtocolType::Shadowsocks;
    ss_node.settings = ProtocolConfig::Shadowsocks(crate::model::ShadowsocksConfig {
        method: "aes-256-gcm".to_string(),
        password: "secret".to_string(),
        plugin: Some("obfs-local".to_string()),
        plugin_opts: Some("obfs=http;obfs-host=example.com".to_string()),
        uot: None,
    });
    let sel = reg
        .select_core_for_node(&ss_node, Some(CoreType::Xray), &all_cores)
        .unwrap();
    assert_eq!(sel.core, CoreType::SingBox);
    assert!(!sel.supported_cores.contains(&CoreType::Xray));
    assert!(matches!(
        sel.reason,
        SelectionReason::FallbackFromUnsupportedPreferred {
            requested: CoreType::Xray
        }
    ));
}

#[test]
fn a_missing_compatible_preference_is_not_a_transport_mismatch() {
    let caps = CoreCapabilities::default_table();
    let mut node = make_vless_node(None);
    node.preferred_core = Some(CoreType::Xray);
    let result = caps
        .select_core_for_node(&node, None, &[CoreType::Mihomo])
        .unwrap();
    assert_eq!(result.core, CoreType::Mihomo);
    assert_eq!(
        result.reason,
        SelectionReason::FallbackToAvailableCore {
            primary_unavailable: CoreType::Xray
        }
    );
}
