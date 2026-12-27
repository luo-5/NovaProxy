use super::*;
use crate::model::node::{ShadowsocksConfig, ShadowsocksRConfig};

#[test]
fn ordinary_yaml_scalars_are_borrowed() {
    assert!(matches!(
        escape_yaml("节点🌏"),
        std::borrow::Cow::Borrowed(_)
    ));
    assert_eq!(escape_yaml("a\\\"\n\r\t\0b"), "a\\\\\\\"\\n\\r\\tb");
}

#[test]
fn test_mihomo_config_generation() {
    let node_ss = ProxyNode {
        id: "node-ss".to_string(),
        name: "SS Node".to_string(),
        server: "example.invalid".to_string(),
        port: 8388,
        protocol: crate::model::node::ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "2022-blake3-aes-128-gcm".to_string(),
            password: "password123".to_string(),
            plugin: None,
            plugin_opts: None,
            uot: Some(true),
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

    let node_ssr = ProxyNode {
        id: "node-ssr".to_string(),
        name: "SSR Node".to_string(),
        server: "example.invalid".to_string(),
        port: 8389,
        protocol: crate::model::node::ProtocolType::ShadowsocksR,
        tls: None,
        transport: None,
        settings: ProtocolConfig::ShadowsocksR(ShadowsocksRConfig {
            method: "aes-256-cfb".to_string(),
            password: "password123".to_string(),
            protocol: "auth_aes128_md5".to_string(),
            protocol_param: None,
            obfs: "tls1.2_ticket_auth".to_string(),
            obfs_param: None,
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 1,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let settings = AppSettings::default();
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    let cfg = generate_mihomo_config(
        &[node_ss, node_ssr],
        &[],
        &settings,
        &dns,
        &routing,
        Some("node-ss"),
    )
    .unwrap();

    assert!(cfg.contains("mixed-port: 7890"));
    assert!(cfg.contains("name: \"SS Node\""));
    assert!(cfg.contains("name: \"SSR Node\""));
    assert!(cfg.contains("name: PROXY"));
    assert!(cfg.contains("profile:\n  store-selected: false\n  store-fake-ip: true\n"));
}

#[test]
fn test_mihomo_auto_group_isolates_domestic_and_ipv4_only_rejects_ipv6() {
    let us_node = ProxyNode {
        id: "us-1".to_string(),
        name: "US-Node-01".to_string(),
        server: "103.226.153.1".to_string(),
        port: 443,
        protocol: crate::model::node::ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "aes-256-gcm".to_string(),
            password: "password123".to_string(),
            plugin: None,
            plugin_opts: None,
            uot: None,
        }),
        subscription_id: Some("sub-1".to_string()),
        group_id: None,
        latency: Some(120),
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 1,
        multiplex: None,
        ipv4_only_egress: None,
    };
    let cn_node = ProxyNode {
        id: "cn-1".to_string(),
        name: "GZ-CN-01".to_string(),
        server: "8.163.94.138".to_string(),
        port: 8388,
        protocol: crate::model::node::ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "aes-256-gcm".to_string(),
            password: "password123".to_string(),
            plugin: None,
            plugin_opts: None,
            uot: None,
        }),
        subscription_id: None,
        group_id: None,
        latency: Some(15),
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let settings = AppSettings {
        ipv6: false,
        ..Default::default()
    };
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    let cfg = generate_mihomo_config(
        &[cn_node, us_node],
        &[],
        &settings,
        &dns,
        &routing,
        Some("us-1"),
    )
    .unwrap();

    assert!(cfg.contains("unified-delay: true"));
    assert!(cfg.contains("url: https://www.gstatic.com/generate_204"));
    assert!(cfg.contains("profile:\n  store-selected: false"));
    assert!(cfg.contains("tolerance: 100"));
    assert!(cfg.contains("IP-CIDR6,::/0,REJECT,no-resolve"));

    let auto_section = cfg
        .split("  - name: AUTO\n")
        .nth(1)
        .and_then(|s| s.split("  - name: FALLBACK\n").next())
        .expect("AUTO proxy group section");
    assert!(auto_section.contains("US-Node-01"));
    assert!(!auto_section.contains("GZ-CN-01"));
}

#[test]
fn test_mihomo_allow_lan_mandatory_auth_and_loopback_controller() {
    let dns = DnsSettings::default();
    let routing = RoutingSettings::default();

    let off_cfg =
        generate_mihomo_config(&[], &[], &AppSettings::default(), &dns, &routing, None).unwrap();
    assert!(off_cfg.contains("allow-lan: false\n"));
    assert!(!off_cfg.contains("authentication:\n"));
    assert!(off_cfg.contains("external-controller: 127.0.0.1:"));

    let missing_creds = AppSettings {
        allow_lan: true,
        ..Default::default()
    };
    assert!(generate_mihomo_config(&[], &[], &missing_creds, &dns, &routing, None).is_err());

    let on_settings = AppSettings {
        allow_lan: true,
        allow_lan_username: "lanuser".to_string(),
        allow_lan_password: "p\"w\\secret".to_string(),
        ..Default::default()
    };
    let on_cfg = generate_mihomo_config(&[], &[], &on_settings, &dns, &routing, None).unwrap();
    assert!(on_cfg.contains("allow-lan: true\n"));
    assert!(on_cfg.contains("bind-address: \"*\"\n"));
    assert!(on_cfg.contains("authentication:\n"));
    assert!(on_cfg.contains("skip-auth-prefixes:\n  - \"127.0.0.1/8\"\n  - \"::1/128\"\n"));
    assert!(on_cfg.contains("external-controller: 127.0.0.1:"));
    let parsed: serde_yaml::Value = serde_yaml::from_str(&on_cfg).expect("valid mihomo YAML");
    assert_eq!(
        parsed["authentication"][0].as_str(),
        Some("lanuser:p\"w\\secret")
    );
    assert!(parsed.get("geox-url").is_none());
    for (provider, key) in [
        ("ads-domain", "clash-reject-txt"),
        ("cn-domain", "clash-direct-txt"),
        ("cn-ip", "clash-cncidr-txt"),
    ] {
        assert_eq!(
            parsed["rule-providers"][provider]["url"].as_str().unwrap(),
            crate::core::rulesets::pinned_url(key).unwrap()
        );
    }
    assert!(!on_cfg.contains("@release/"));
}

#[test]
fn test_mihomo_sanitizes_yaml_header_and_rule_injection() {
    let mut headers = std::collections::BTreeMap::new();
    headers.insert("X-Safe-Header".to_string(), "ok".to_string());
    headers.insert(
        "Evil:\n  external-controller: 0.0.0.0:9090\n  X".to_string(),
        "bad".to_string(),
    );

    let node = ProxyNode {
        id: "inj-1".to_string(),
        name: "InjectTest".to_string(),
        protocol: crate::model::ProtocolType::Vless,
        server: "example.com".to_string(),
        port: 443,
        tls: None,
        transport: Some(crate::model::TransportConfig::Ws {
            path: "/ws".to_string(),
            host: None,
            headers,
            max_early_data: None,
            early_data_header_name: None,
        }),
        settings: ProtocolConfig::Vless(crate::model::VlessConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: Some("xtls-rprx-vision\n  - name: evil-flow".to_string()),
            encryption: "none".to_string(),
            packet_encoding: Some("xudp\n  - name: evil-pe".to_string()),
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

    let mut routing = RoutingSettings {
        ruleset_mirror_base: Some(
            "https://mirror.example.invalid/rules\n  evil-key: injected".to_string(),
        ),
        ..Default::default()
    };
    routing.custom_rules.push(crate::model::RuleItem {
        id: "r1".to_string(),
        enabled: true,
        rule_type: crate::model::RuleType::DomainSuffix,
        pattern: "example.com,DIRECT\n  - MATCH,REJECT".to_string(),
        action: crate::model::RuleAction::Proxy,
        description: None,
        sort_order: 0,
    });

    let dns = DnsSettings {
        fake_ip_range: "198.18.0.1/16\n  enable: false".to_string(),
        ..Default::default()
    };

    let cfg = generate_mihomo_config(
        &[node],
        &[],
        &AppSettings::default(),
        &dns,
        &routing,
        Some("inj-1"),
    )
    .unwrap();

    assert!(
        !cfg.contains("external-controller: 0.0.0.0:9090"),
        "malicious header key must not inject top-level YAML"
    );
    assert!(
        cfg.contains("\"X-Safe-Header\""),
        "valid header key should remain safely quoted"
    );
    assert!(
        !cfg.contains("example.com,DIRECT"),
        "rule value with newline/comma injection must be dropped"
    );
    assert!(
        !cfg.contains("\n  - name: evil-flow") && !cfg.contains("\n  - name: evil-pe"),
        "newline payloads in flow/packet_encoding must be escaped inside YAML quotes"
    );
    assert!(
        !cfg.contains("evil-key: injected"),
        "malicious ruleset_mirror_base with newline must be rejected"
    );
    let parsed: serde_yaml::Value =
        serde_yaml::from_str(&cfg).expect("generated Mihomo YAML must parse cleanly");
    assert!(parsed.is_mapping());
}

#[test]
fn test_mihomo_sanitizes_ss_plugin_opts_key_injection() {
    let make_ss_node = |id: &str, name: &str, plugin_opts: &str| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        server: "example.invalid".to_string(),
        port: 8388,
        protocol: crate::model::node::ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "aes-256-gcm".to_string(),
            password: "password123".to_string(),
            plugin: Some("obfs-local".to_string()),
            plugin_opts: Some(plugin_opts.to_string()),
            uot: None,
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

    let mixed = make_ss_node(
        "ss-mixed",
        "SS-Mixed-Injection",
        "obfs=http;obfs-host=cdn.example.com;evil:\n  external-controller: 0.0.0.0:9090\n  x=1",
    );
    let all_bad = make_ss_node(
        "ss-all-bad",
        "SS-All-Bad-Opts",
        "evil:\n  secret: pwned\n  y=1;bad key=2",
    );

    let cfg = generate_mihomo_config(
        &[mixed, all_bad],
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        Some("ss-mixed"),
    )
    .unwrap();

    assert!(
        !cfg.contains("external-controller: 0.0.0.0:9090"),
        "malicious ss plugin-opts key must not inject top-level YAML"
    );
    assert!(
        !cfg.contains("secret: pwned"),
        "malicious ss plugin-opts key must not inject secret"
    );
    assert!(
        cfg.contains("      mode: \"http\""),
        "safe obfs mode opt should be preserved"
    );
    assert!(
        cfg.contains("      host: \"cdn.example.com\""),
        "safe obfs host opt should be preserved"
    );

    let all_bad_section = cfg
        .split("  - name: \"SS-All-Bad-Opts\"\n")
        .nth(1)
        .and_then(|s| s.split("proxy-groups:").next())
        .expect("all-bad node section");
    assert!(
        !all_bad_section.contains("plugin-opts:"),
        "empty plugin-opts block must not be emitted when all keys are rejected"
    );

    let parsed: serde_yaml::Value =
        serde_yaml::from_str(&cfg).expect("generated Mihomo YAML must parse cleanly");
    assert!(parsed.is_mapping());
}

#[test]
fn test_mihomo_quotes_custom_group_test_url() {
    let node = ProxyNode {
        id: "grp-node-1".to_string(),
        name: "GroupNode".to_string(),
        server: "103.226.153.1".to_string(),
        port: 443,
        protocol: crate::model::node::ProtocolType::Shadowsocks,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method: "aes-256-gcm".to_string(),
            password: "password123".to_string(),
            plugin: None,
            plugin_opts: None,
            uot: None,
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

    let group = NodeGroup {
        id: "custom-urltest".to_string(),
        name: "CustomUrlTest".to_string(),
        group_type: GroupType::UrlTest,
        node_ids: vec!["grp-node-1".to_string()],
        test_url: Some("https://www.gstatic.com/generate_204\n  evil-key: injected".to_string()),
        interval_secs: Some(120),
        sort_order: 0,
        ..Default::default()
    };

    let cfg = generate_mihomo_config(
        &[node],
        &[group],
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        Some("grp-node-1"),
    )
    .unwrap();

    assert!(
        !cfg.contains("\n  evil-key: injected"),
        "custom group test_url must not inject YAML lines"
    );
    assert!(
        cfg.contains("    url: \"https://www.gstatic.com/generate_204\\n  evil-key: injected\""),
        "custom group test_url must be quoted and escaped"
    );
    let parsed: serde_yaml::Value =
        serde_yaml::from_str(&cfg).expect("generated Mihomo YAML must parse cleanly");
    assert!(parsed.is_mapping());
}

#[test]
fn test_mihomo_config_with_verified_rulesets_omits_geox_url_and_uses_local_files() {
    let mut verified = BTreeMap::new();
    verified.insert(
        "clash-reject-txt".to_string(),
        PathBuf::from("/var/lib/novaproxy/rulesets/clash-reject-txt.txt"),
    );
    verified.insert(
        "clash-direct-txt".to_string(),
        PathBuf::from("/var/lib/novaproxy/rulesets/clash-direct-txt.txt"),
    );
    verified.insert(
        "clash-cncidr-txt".to_string(),
        PathBuf::from("/var/lib/novaproxy/rulesets/clash-cncidr-txt.txt"),
    );

    let cfg = generate_mihomo_config_with_verified_rulesets(
        &[],
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        None,
        &[],
        Some(&verified),
    )
    .expect("mihomo config with verified rulesets");
    assert!(cfg.contains("external-controller: 127.0.0.1:"));
    assert!(cfg.contains("geo-auto-update: false\n"));
    assert!(!cfg.contains("geox-url:"));
    let parsed: serde_yaml::Value = serde_yaml::from_str(&cfg).expect("valid mihomo YAML");
    for (provider, key) in [
        ("ads-domain", "clash-reject-txt"),
        ("cn-domain", "clash-direct-txt"),
        ("cn-ip", "clash-cncidr-txt"),
    ] {
        let entry = &parsed["rule-providers"][provider];
        assert_eq!(entry["type"].as_str(), Some("file"));
        assert!(entry["url"].is_null());
        assert_eq!(
            entry["path"].as_str(),
            Some(verified[key].to_string_lossy().as_ref())
        );
    }

    // Missing verified key must fail closed
    let empty = BTreeMap::new();
    assert!(generate_mihomo_config_with_verified_rulesets(
        &[],
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        None,
        &[],
        Some(&empty),
    )
    .is_err());
}

#[test]
fn test_mihomo_scene_groups_reserve_names_and_route_direct_block_via_group() {
    let mut scenes = crate::model::routing::default_scene_groups();
    scenes[0].target_mode = crate::model::routing::SceneTargetMode::Direct;
    scenes[1].target_mode = crate::model::routing::SceneTargetMode::Block;
    let routing = RoutingSettings {
        scene_routing_enabled: true,
        scene_groups: scenes,
        ..Default::default()
    };
    // Node named identically to a scene ID must be disambiguated so scene-ai group is never shadowed.
    let node = ProxyNode {
        id: "node-1".to_string(),
        name: "scene-ai".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        protocol: crate::model::ProtocolType::Trojan,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Trojan(crate::model::TrojanConfig {
            password: "secret".to_string(),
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
    let cfg = generate_mihomo_config(
        &[node],
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &routing,
        Some("node-1"),
    )
    .unwrap();
    let parsed: serde_yaml::Value = serde_yaml::from_str(&cfg).unwrap();
    let proxies = parsed["proxies"].as_sequence().unwrap();
    assert_eq!(proxies[0]["name"].as_str(), Some("scene-ai (2)"));
    let groups = parsed["proxy-groups"].as_sequence().unwrap();
    let ai_group = groups
        .iter()
        .find(|g| g["name"].as_str() == Some("scene-ai"))
        .expect("scene-ai select group must exist");
    assert_eq!(
        ai_group["proxies"].as_sequence().unwrap()[0].as_str(),
        Some("DIRECT")
    );
    let stream_group = groups
        .iter()
        .find(|g| g["name"].as_str() == Some("scene-streaming"))
        .expect("scene-streaming select group must exist");
    assert_eq!(
        stream_group["proxies"].as_sequence().unwrap()[0].as_str(),
        Some("REJECT")
    );
    // Rules for initial Direct/Block scenes still route through their select group so hot-switch works
    assert!(cfg.contains("DOMAIN-SUFFIX,openai.com,scene-ai"));
    assert!(cfg.contains("DOMAIN-SUFFIX,netflix.com,scene-streaming"));
}

#[test]
fn mihomo_scalars_survive_yaml_controls_and_unicode_line_breaks() {
    let special = "中文 : # \\ \"\n\t\r\x1b\x1f\x7f\u{85}\u{90}\u{2028}\u{2029}end";
    let mut node = crate::parser::parse_share_link("trojan://sample@example.org:443#test").unwrap();
    node.name = special.into();
    if let ProtocolConfig::Trojan(config) = &mut node.settings {
        config.password = special.into();
    }
    node.transport = Some(TransportConfig::Ws {
        host: None,
        path: special.into(),
        headers: Default::default(),
        max_early_data: None,
        early_data_header_name: None,
    });
    let yaml = generate_mihomo_config(
        std::slice::from_ref(&node),
        &[],
        &AppSettings::default(),
        &DnsSettings::default(),
        &RoutingSettings::default(),
        Some(&node.id),
    )
    .unwrap();
    let config: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    let proxy = &config["proxies"][0];
    assert_eq!(proxy["name"], special);
    assert_eq!(proxy["password"], special);
    assert_eq!(proxy["ws-opts"]["path"], special);
    assert_eq!(config["proxy-groups"][0]["proxies"][0], special);
}

#[test]
fn bare_node_id_and_explicit_policy_tag_remain_distinct_after_import() {
    use crate::model::{RuleAction, RuleItem, RuleType};

    let node = crate::parser::parse_share_link("socks5://192.0.2.1:1080#Office").unwrap();
    let group = NodeGroup {
        id: node.id.clone(),
        name: "Office".into(),
        is_user_defined: true,
        node_ids: vec![node.id.clone()],
        ..Default::default()
    };
    let policy = crate::service::groups::tag(&group.id);
    let rule = |domain: &str, target: &str| RuleItem {
        id: domain.into(),
        enabled: true,
        rule_type: RuleType::Domain,
        pattern: domain.into(),
        action: RuleAction::Tag(target.into()),
        description: None,
        sort_order: 0,
    };
    let routing = RoutingSettings {
        custom_rules: vec![
            rule("node.example", &node.id),
            rule("group.example", &policy),
        ],
        ..Default::default()
    };
    let yaml = generate_mihomo_config(
        std::slice::from_ref(&node),
        &[group],
        &AppSettings::default(),
        &DnsSettings::default(),
        &routing,
        Some(&node.id),
    )
    .unwrap();
    let config: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    let rules = config["rules"].as_sequence().unwrap();
    assert!(rules.contains(&serde_yaml::Value::String(
        "DOMAIN,node.example,Office".into()
    )));
    assert!(rules.contains(&serde_yaml::Value::String(format!(
        "DOMAIN,group.example,{policy}"
    ))));
}

#[test]
fn named_hops_validate_the_same_duplicate_as_the_emitted_proxy() {
    let mut nodes: Vec<_> = ["active", "hop", "hop"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| {
            crate::parser::parse_share_link(&format!("trojan://sample@n{i}.example.org:443#{name}"))
                .unwrap()
        })
        .collect();
    let render = |nodes: &[ProxyNode]| {
        generate_mihomo_config(
            nodes,
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &RoutingSettings::default(),
            Some(&nodes[0].id),
        )
    };

    nodes[0].dialer_proxy = Some("hop".into());
    nodes[1].dialer_proxy = Some("active".into());
    // First hop cycles through the active node. Validating the second
    // duplicate instead silently omits the detour at emission.
    assert!(render(&nodes).is_err());

    nodes[0].dialer_proxy = Some("hop (2)".into());
    let config: serde_yaml::Value = serde_yaml::from_str(&render(&nodes).unwrap()).unwrap();
    assert_eq!(config["proxies"][0]["dialer-proxy"], "hop (2)");
    assert_eq!(config["proxies"][2]["name"], "hop (2)");

    nodes[0].dialer_proxy = Some(nodes[2].id.clone());
    assert!(render(&nodes).is_ok());
}

#[test]
fn generated_names_skip_explicit_suffixes_and_reserved_tags_in_slice_order() {
    let nodes: Vec<_> = ["AUTO", "AUTO (3)", "AUTO", "AUTO", "AUTO (3)"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| {
            let mut n =
                crate::parser::parse_share_link(&format!("trojan://sample@n{i}.example.org:443"))
                    .unwrap();
            n.name = name.into();
            n
        })
        .collect();
    let names = resolve_mihomo_proxy_names(&nodes);
    assert_eq!(
        nodes
            .iter()
            .map(|n| names[&n.id].as_str())
            .collect::<Vec<_>>(),
        [
            "AUTO (2)",
            "AUTO (3)",
            "AUTO (4)",
            "AUTO (5)",
            "AUTO (3) (2)"
        ]
    );
}

#[test]
fn generated_routes_never_require_native_geox_databases() {
    for mode in [RoutingMode::Global, RoutingMode::Direct, RoutingMode::Rule] {
        let routing = RoutingSettings {
            mode,
            ..Default::default()
        };
        let cfg = generate_mihomo_config(
            &[],
            &[],
            &AppSettings::default(),
            &DnsSettings::default(),
            &routing,
            None,
        )
        .unwrap();
        assert!(!cfg.contains("geox-url:"), "{mode:?}");
        assert!(cfg.contains("geo-auto-update: false"));
        assert_eq!(cfg.contains("rule-providers:"), mode == RoutingMode::Rule);
        assert_eq!(
            cfg.contains("rule-set:cn-domain"),
            mode == RoutingMode::Rule
        );
    }
}
