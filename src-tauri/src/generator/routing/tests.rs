use super::*;

#[test]
fn test_routing_generators() {
    let mut routing = RoutingSettings::default();
    routing.custom_rules.push(RuleItem {
        id: "1".to_string(),
        enabled: true,
        rule_type: RuleType::DomainSuffix,
        pattern: "google.com".to_string(),
        action: RuleAction::Proxy,
        description: None,
        sort_order: 0,
    });

    let sb = generate_singbox_route(&routing, "proxy");
    assert!(sb.get("rules").is_some());
    assert_eq!(sb["final"], "proxy");
    assert_eq!(
        sb["default_http_client"],
        json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG)
    );
    assert_eq!(
        sb["auto_detect_interface"],
        json!(!cfg!(target_os = "android"))
    );
    let sb_str = sb.to_string();
    assert!(!sb_str.contains("download_detour"));
    assert!(!sb_str.contains("\"detour\":\"direct\""));

    let mihomo = generate_mihomo_rules_yaml(&routing, "PROXY");
    assert!(mihomo.contains("DOMAIN-SUFFIX,google.com,PROXY"));
    assert!(mihomo.contains("MATCH,PROXY"));

    let xray = generate_xray_routing(&routing, "proxy-out");
    assert!(xray.get("rules").is_some());

    // Verify Global and Direct modes produce distinct final outbounds without CN direct bypass
    let global_routing = RoutingSettings {
        mode: RoutingMode::Global,
        ..Default::default()
    };
    let sb_global = generate_singbox_route(&global_routing, "proxy");
    assert_eq!(sb_global["final"], "proxy");
    assert!(sb_global.get("rule_set").is_none());
    assert!(sb_global.get("default_http_client").is_none());

    let direct_routing = RoutingSettings {
        mode: RoutingMode::Direct,
        ..Default::default()
    };
    let sb_direct = generate_singbox_route(&direct_routing, "proxy");
    assert_eq!(sb_direct["final"], "direct");
    assert!(sb_direct.get("rule_set").is_none());
    assert!(sb_direct.get("default_http_client").is_none());
}

#[test]
fn test_tun_bypass_processes_include_app_and_core_binaries() {
    let procs = tun_bypass_processes();
    #[cfg(target_os = "windows")]
    {
        assert!(procs.contains(&"NovaProxy.exe"));
        assert!(procs.contains(&"novaproxy.exe"));
        assert!(procs.contains(&"sing-box.exe"));
    }
    #[cfg(not(target_os = "windows"))]
    {
        assert!(procs.contains(&"NovaProxy"));
        assert!(procs.contains(&"novaproxy"));
        assert!(procs.contains(&"sing-box"));
    }

    let sb_tun = generate_singbox_route_with_options(&RoutingSettings::default(), "proxy", true);
    let bypass_rule = sb_tun["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r.get("process_name").is_some())
        .expect("TUN route should contain process bypass rule");
    assert_eq!(bypass_rule["inbound"], json!(["tun-in"]));
    assert_eq!(bypass_rule["outbound"], "direct");
}

#[test]
fn test_normalize_ruleset_mirror_base_validation_and_yaml_quoting() {
    assert_eq!(
        normalize_ruleset_mirror_base(Some("  HTTPS://Panel.Example.Invalid/rulesets///  "))
            .as_deref(),
        Some("https://panel.example.invalid/rulesets")
    );
    assert_eq!(
        normalize_ruleset_mirror_base(Some("http://192.168.1.2:8080/rules/")).as_deref(),
        Some("http://192.168.1.2:8080/rules")
    );
    // Reject newline/whitespace/query/fragment/unsupported schemes
    assert_eq!(
        normalize_ruleset_mirror_base(Some("https://example.invalid/r\n  evil: true")),
        None
    );
    assert_eq!(
        normalize_ruleset_mirror_base(Some("https://example.invalid/r with space")),
        None
    );
    assert_eq!(
        normalize_ruleset_mirror_base(Some("https://example.invalid/r?token=1")),
        None
    );
    assert_eq!(
        normalize_ruleset_mirror_base(Some("ftp://example.invalid/rules")),
        None
    );

    let routing = RoutingSettings {
        ruleset_mirror_base: Some("HTTPS://Mirror.Example.Invalid/rs/".to_string()),
        ..Default::default()
    };
    let sb = generate_singbox_route(&routing, "proxy");
    assert!(sb
        .to_string()
        .contains("https://mirror.example.invalid/rs/geosite-cn.srs"));
    let mh = generate_mihomo_rules_yaml(&routing, "PROXY");
    assert!(mh.contains("url: \"https://mirror.example.invalid/rs/geosite-cn.mrs\""));
    assert!(mh.contains("url: \"https://mirror.example.invalid/rs/geoip-cn.mrs\""));
}

#[test]
fn test_routing_security_guards_mihomo_injection_and_xray_port_validation() {
    let mut routing = RoutingSettings::default();
    routing.custom_rules.push(RuleItem {
        id: "bad-geosite".to_string(),
        enabled: true,
        rule_type: RuleType::GeoSite,
        pattern: "cn,DIRECT\n  - MATCH,REJECT".to_string(),
        action: RuleAction::Proxy,
        description: None,
        sort_order: 0,
    });
    routing.custom_rules.push(RuleItem {
        id: "bad-port".to_string(),
        enabled: true,
        rule_type: RuleType::Port,
        pattern: "abc,70000,0,80-70,443,8000-8080".to_string(),
        action: RuleAction::Direct,
        description: None,
        sort_order: 1,
    });
    routing.custom_rules.push(RuleItem {
        id: "bad-cidr".to_string(),
        enabled: true,
        rule_type: RuleType::IpCidr,
        pattern: "1.2.3.4/24\n  - MATCH,REJECT".to_string(),
        action: RuleAction::Block,
        description: None,
        sort_order: 2,
    });

    let mh = generate_mihomo_rules_yaml(&routing, "PROXY");
    assert!(!mh.contains("MATCH,REJECT"));
    assert!(serde_yaml::from_str::<serde_yaml::Value>(&mh).is_ok());

    let xray = generate_xray_routing(&routing, "proxy-out");
    let port_rule = xray["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r.get("port").is_some())
        .expect("valid ports should remain after filtering invalid tokens");
    assert_eq!(port_rule["port"], json!("443,8000-8080"));
}

#[test]
fn test_routing_drops_process_name_with_comma_injection() {
    let mut routing = RoutingSettings::default();
    routing.custom_rules.push(RuleItem {
        id: "proc-comma".to_string(),
        enabled: true,
        rule_type: RuleType::ProcessName,
        pattern: "foo.exe,DIRECT".to_string(),
        action: RuleAction::Proxy,
        description: None,
        sort_order: 0,
    });
    routing.custom_rules.push(RuleItem {
        id: "proc-ok".to_string(),
        enabled: true,
        rule_type: RuleType::ProcessName,
        pattern: "curl.exe".to_string(),
        action: RuleAction::Proxy,
        description: None,
        sort_order: 1,
    });

    let mh = generate_mihomo_rules_yaml(&routing, "PROXY");
    assert!(
        !mh.contains("PROCESS-NAME,foo.exe,DIRECT"),
        "comma-injected ProcessName rule must be dropped"
    );
    assert!(mh.contains("PROCESS-NAME,curl.exe,PROXY"));
}

#[test]
fn test_default_ruleset_urls_are_commit_pinned() {
    let mut routing = RoutingSettings::default();
    routing.custom_rules.push(RuleItem {
        id: "gs-google".to_string(),
        enabled: true,
        rule_type: RuleType::GeoSite,
        pattern: "google".to_string(),
        action: RuleAction::Proxy,
        description: None,
        sort_order: 0,
    });
    routing.custom_rules.push(RuleItem {
        id: "gi-us".to_string(),
        enabled: true,
        rule_type: RuleType::GeoIp,
        pattern: "us".to_string(),
        action: RuleAction::Proxy,
        description: None,
        sort_order: 1,
    });

    let sb = generate_singbox_route(&routing, "proxy").to_string();
    assert!(!sb.contains("@sing/"));
    assert!(!sb.contains("@meta/"));
    assert!(!sb.contains("@release/"));
    assert!(sb.contains(META_RULES_SING_COMMIT));

    let mh = generate_mihomo_rules_yaml(&routing, "PROXY");
    assert!(!mh.contains("@sing/"));
    assert!(!mh.contains("@meta/"));
    assert!(!mh.contains("@release/"));
    assert!(mh.contains(crate::core::rulesets::CLASH_RULES_RELEASE_COMMIT));
    assert!(mh.contains(META_RULES_META_COMMIT));
}

#[test]
fn test_generators_emit_local_verified_rulesets_without_remote_downloads() {
    let mut verified = BTreeMap::new();
    verified.insert(
        "sing-geosite-ads".to_string(),
        PathBuf::from("/var/lib/novaproxy/rulesets/sing-geosite-ads.srs"),
    );
    verified.insert(
        "sing-geosite-cn".to_string(),
        PathBuf::from("/var/lib/novaproxy/rulesets/sing-geosite-cn.srs"),
    );
    verified.insert(
        "sing-geoip-cn".to_string(),
        PathBuf::from("/var/lib/novaproxy/rulesets/sing-geoip-cn.srs"),
    );
    verified.insert(
        "clash-reject-txt".to_string(),
        PathBuf::from(r"C:\NovaProxy\rulesets\clash-reject-txt.txt"),
    );
    verified.insert(
        "clash-direct-txt".to_string(),
        PathBuf::from(r"C:\NovaProxy\rulesets\clash-direct-txt.txt"),
    );
    verified.insert(
        "clash-cncidr-txt".to_string(),
        PathBuf::from(r"C:\NovaProxy\rulesets\clash-cncidr-txt.txt"),
    );

    let routing = RoutingSettings {
        ruleset_mirror_base: Some("https://mirror.example.invalid/rs".to_string()),
        ..Default::default()
    };

    // sing-box: default locked rulesets emit type=local and omit remote http client
    let sb = generate_singbox_route_with_verified_rulesets(
        &routing,
        "proxy",
        false,
        None,
        false,
        Some(&verified),
    )
    .expect("sing-box route with verified paths");
    assert!(sb.get("default_http_client").is_none());
    let sb_sets = sb["rule_set"].as_array().expect("rule_set array");
    assert_eq!(sb_sets.len(), 3);
    for rs in sb_sets {
        assert_eq!(rs["type"], json!("local"));
        assert_eq!(rs["format"], json!("binary"));
        assert!(rs.get("url").is_none());
        assert!(rs.get("update_interval").is_none());
    }
    assert_eq!(
        sb_sets[0]["path"],
        json!("/var/lib/novaproxy/rulesets/sing-geosite-ads.srs")
    );

    // sing-box: custom geosite uses a verified local path when the map is supplied
    let mut custom_routing = RoutingSettings {
        ads_block: false,
        cn_direct: false,
        ..Default::default()
    };
    custom_routing.custom_rules.push(RuleItem {
        id: "ads-custom".to_string(),
        enabled: true,
        rule_type: RuleType::GeoSite,
        pattern: "ads".to_string(),
        action: RuleAction::Block,
        description: None,
        sort_order: 0,
    });
    custom_routing.custom_rules.push(RuleItem {
        id: "google-custom".to_string(),
        enabled: true,
        rule_type: RuleType::GeoSite,
        pattern: "google".to_string(),
        action: RuleAction::Proxy,
        description: None,
        sort_order: 1,
    });
    verified.insert(
        "geosite-google".to_string(),
        PathBuf::from("/var/lib/novaproxy/rulesets/custom-geosite-google.srs"),
    );
    let sb_mixed = generate_singbox_route_with_verified_rulesets(
        &custom_routing,
        "proxy",
        false,
        None,
        false,
        Some(&verified),
    )
    .expect("sing-box mixed route");
    assert!(sb_mixed.get("default_http_client").is_none());
    let mixed_sets = sb_mixed["rule_set"].as_array().expect("rule_set array");
    let ads_entry = mixed_sets
        .iter()
        .find(|rs| rs["tag"] == "geosite-ads")
        .unwrap();
    let google_entry = mixed_sets
        .iter()
        .find(|rs| rs["tag"] == "geosite-google")
        .unwrap();
    assert_eq!(ads_entry["type"], json!("local"));
    assert_eq!(google_entry["type"], json!("local"));
    assert_eq!(
        google_entry["path"],
        json!("/var/lib/novaproxy/rulesets/custom-geosite-google.srs")
    );

    // Missing verified key fails closed for both cores
    let partial = BTreeMap::new();
    assert!(generate_singbox_route_with_verified_rulesets(
        &routing,
        "proxy",
        false,
        None,
        false,
        Some(&partial),
    )
    .is_err());
    assert!(generate_mihomo_rules_yaml_with_verified_rulesets(
        &routing,
        "PROXY",
        false,
        None,
        None,
        false,
        Some(&partial),
    )
    .is_err());

    // mihomo: default locked providers emit type=file, escape Windows paths, and omit URLs
    let mh = generate_mihomo_rules_yaml_with_verified_rulesets(
        &routing,
        "PROXY",
        false,
        None,
        None,
        false,
        Some(&verified),
    )
    .expect("mihomo rules with verified paths");
    assert!(!mh.contains("mirror.example.invalid"));
    let parsed: serde_yaml::Value = serde_yaml::from_str(&mh).expect("valid mihomo YAML");
    for (provider, key) in [
        ("ads-domain", "clash-reject-txt"),
        ("cn-domain", "clash-direct-txt"),
        ("cn-ip", "clash-cncidr-txt"),
    ] {
        let entry = &parsed["rule-providers"][provider];
        assert_eq!(entry["type"].as_str(), Some("file"));
        assert_eq!(entry["format"].as_str(), Some("yaml"));
        assert!(entry["url"].is_null());
        assert!(entry["interval"].is_null());
        assert_eq!(
            entry["path"].as_str(),
            Some(verified[key].to_string_lossy().as_ref())
        );
    }
}

#[test]
fn test_scene_routing_default_off_and_enabled_across_cores() {
    use crate::model::routing::{
        default_scene_groups, normalize_scene_groups, SceneGroup, SceneTargetMode,
    };

    let mut routing = RoutingSettings::default();
    assert!(!routing.scene_routing_enabled);
    assert!(routing.scene_groups.is_empty());

    // Disabled state emits zero scene rules
    let sb_off = generate_singbox_route(&routing, "proxy");
    assert!(!sb_off.to_string().contains("scene-ai"));
    let mh_off = generate_mihomo_rules_yaml(&routing, "PROXY");
    assert!(!mh_off.contains("scene-ai"));
    let xr_off = generate_xray_routing(&routing, "proxy");
    assert!(!xr_off.to_string().contains("openai.com"));

    // Sanitizer strips invalid chars, leading dots, duplicates, and enforces scene- prefix
    let cleaned = normalize_scene_groups(&[SceneGroup {
        id: "AI;Evil!".to_string(),
        name: "AI\nTest".to_string(),
        enabled: true,
        preset: false,
        target_mode: SceneTargetMode::Auto,
        target_node_id: None,
        target_group_id: None,
        builtin_domains: vec![
            ".OpenAI.COM.".to_string(),
            "openai.com".to_string(),
            "bad,domain.com".to_string(),
        ],
    }]);
    assert_eq!(cleaned.len(), 1);
    assert_eq!(cleaned[0].id, "scene-aievil");
    assert_eq!(cleaned[0].name, "AITest");
    assert_eq!(cleaned[0].builtin_domains, vec!["openai.com".to_string()]);

    // Enabled state: AI -> node-us, Streaming -> Block (sing-box must use action: reject)
    let mut scenes = default_scene_groups();
    scenes[0].target_mode = SceneTargetMode::Node;
    scenes[0].target_node_id = Some("node-us".to_string());
    scenes[1].target_mode = SceneTargetMode::Block;
    routing.scene_routing_enabled = true;
    routing.scene_groups = scenes;
    routing.custom_rules.push(RuleItem {
        id: "r-scene".to_string(),
        enabled: true,
        rule_type: RuleType::DomainSuffix,
        pattern: "my-ai.example.com".to_string(),
        action: RuleAction::Tag("scene-streaming".to_string()),
        description: None,
        sort_order: 0,
    });

    let mut valid_tags = HashSet::new();
    valid_tags.insert("scene-ai".to_string());
    valid_tags.insert("scene-general".to_string());
    valid_tags.insert("node-us".to_string());
    valid_tags.insert("direct".to_string());
    valid_tags.insert("proxy".to_string());

    let sb_on = generate_singbox_route_with_targets(&routing, "proxy", false, Some(&valid_tags));
    let sb_rules = sb_on["rules"].as_array().unwrap();
    assert!(sb_rules.iter().any(|r| {
        r["domain_suffix"] == json!(["my-ai.example.com"]) && r["action"] == "reject"
    }));
    assert!(sb_rules.iter().any(|r| {
        r["outbound"] == "scene-ai"
            && r["domain_suffix"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|d| d == "openai.com"))
    }));
    assert!(sb_rules.iter().any(|r| {
        r["action"] == "reject"
            && r["domain_suffix"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|d| d == "netflix.com"))
    }));

    let mh_on =
        generate_mihomo_rules_yaml_with_targets(&routing, "PROXY", false, None, Some(&valid_tags));
    assert!(mh_on.contains("DOMAIN-SUFFIX,openai.com,scene-ai"));
    // When scene-streaming is absent from valid_tags, falls back statically to REJECT
    assert!(mh_on.contains("DOMAIN-SUFFIX,netflix.com,REJECT"));

    // When Mihomo emits all scene select groups (including initial Direct/Block scenes),
    // rules must point to the scene group ID so runtime Clash API hot-switching works.
    let mut mh_valid_tags = valid_tags.clone();
    mh_valid_tags.insert("scene-streaming".to_string());
    routing.scene_groups[2].target_mode = SceneTargetMode::Direct;
    let mh_hot = generate_mihomo_rules_yaml_with_targets(
        &routing,
        "PROXY",
        false,
        None,
        Some(&mh_valid_tags),
    );
    assert!(mh_hot.contains("DOMAIN-SUFFIX,netflix.com,scene-streaming"));
    assert!(mh_hot.contains("DOMAIN-SUFFIX,github.com,scene-general"));

    // Custom rules must honor sort_order consistently across sing-box, mihomo, and xray
    let unordered_routing = RoutingSettings {
        custom_rules: vec![
            RuleItem {
                id: "later".to_string(),
                enabled: true,
                rule_type: RuleType::Domain,
                pattern: "order-test.example.com".to_string(),
                action: RuleAction::Direct,
                description: None,
                sort_order: 20,
            },
            RuleItem {
                id: "earlier".to_string(),
                enabled: true,
                rule_type: RuleType::Domain,
                pattern: "order-test.example.com".to_string(),
                action: RuleAction::Block,
                description: None,
                sort_order: 5,
            },
        ],
        ..Default::default()
    };
    let mh_sorted = generate_mihomo_rules_yaml(&unordered_routing, "PROXY");
    let idx_reject = mh_sorted
        .find("DOMAIN,order-test.example.com,REJECT")
        .unwrap();
    let idx_direct = mh_sorted
        .find("DOMAIN,order-test.example.com,DIRECT")
        .unwrap();
    assert!(idx_reject < idx_direct);

    let sb_sorted = generate_singbox_route(&unordered_routing, "proxy");
    let sb_rules_sorted = sb_sorted["rules"].as_array().unwrap();
    let sb_pos_reject = sb_rules_sorted
        .iter()
        .position(|r| {
            r.get("domain") == Some(&json!(["order-test.example.com"]))
                && r.get("action") == Some(&json!("reject"))
        })
        .unwrap();
    let sb_pos_direct = sb_rules_sorted
        .iter()
        .position(|r| {
            r.get("domain") == Some(&json!(["order-test.example.com"]))
                && r.get("outbound") == Some(&json!("direct"))
        })
        .unwrap();
    assert!(sb_pos_reject < sb_pos_direct);

    let xr_on = generate_xray_routing_with_targets(&routing, "proxy", Some(&valid_tags));
    let xr_rules = xr_on["rules"].as_array().unwrap();
    assert!(xr_rules.iter().any(|r| {
        r["outboundTag"] == "node-us"
            && r["domain"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|d| d == "domain:openai.com"))
    }));
    assert!(xr_rules.iter().any(|r| {
        r["outboundTag"] == "block"
            && r["domain"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|d| d == "domain:netflix.com"))
    }));
}

#[test]
fn test_android_virtual_dns_dot_reject_rule() {
    assert!(android_virtual_dns_dot_reject_rule(false).is_none());
    let rule = android_virtual_dns_dot_reject_rule(true).expect("android DoT reject rule");
    assert_eq!(rule["action"], json!("reject"));
    assert_eq!(rule["port"], json!([853]));
    assert_eq!(
        rule["ip_cidr"],
        json!(["172.19.0.2/32", "fdfe:dcba:9876::2/128"])
    );
}

#[test]
fn planning_without_local_rulesets_uses_the_same_pinned_sources() {
    let routing = RoutingSettings::default();
    assert_eq!(
        generate_singbox_route_with_verified_rulesets(&routing, "proxy", false, None, false, None)
            .unwrap(),
        generate_singbox_route(&routing, "proxy")
    );
    assert_eq!(
        generate_mihomo_rules_yaml_with_verified_rulesets(
            &routing, "PROXY", false, None, None, false, None
        )
        .unwrap(),
        generate_mihomo_rules_yaml(&routing, "PROXY")
    );
}

#[test]
fn mihomo_scalars_keep_rule_text_and_local_paths() {
    let suffix = "name\u{1f}\u{85}\u{2028}end";
    let mut settings = RoutingSettings::default();
    settings.custom_rules.push(RuleItem {
        id: "rule".into(),
        enabled: true,
        rule_type: RuleType::ProcessName,
        pattern: suffix.into(),
        action: RuleAction::Direct,
        sort_order: 0,
        description: None,
    });
    let path = format!("dir\\{suffix}\nfile.yaml");
    let verified = ["clash-reject-txt", "clash-direct-txt", "clash-cncidr-txt"]
        .into_iter()
        .map(|k| (k.to_string(), PathBuf::from(&path)))
        .collect();
    let yaml = generate_mihomo_rules_yaml_with_verified_rulesets(
        &settings,
        "PROXY",
        false,
        None,
        None,
        false,
        Some(&verified),
    )
    .unwrap();
    let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    let expected = format!("PROCESS-NAME,{suffix},DIRECT");
    assert!(doc["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some(&expected)));
    assert_eq!(
        doc["rule-providers"]["cn-domain"]["path"].as_str(),
        Some(path.as_str())
    );
}

#[test]
fn mixed_case_geo_prefixes_match_canonical_rules_and_providers() {
    let mut routing = RoutingSettings::default();
    for (rule_type, pattern) in [
        (RuleType::GeoSite, "GeoSite:OpenAI"),
        (RuleType::GeoIp, "GEOIP-TeLeGrAm"),
    ] {
        routing.custom_rules.push(RuleItem {
            id: pattern.to_string(),
            enabled: true,
            rule_type,
            pattern: pattern.to_string(),
            action: RuleAction::Proxy,
            description: None,
            sort_order: 0,
        });
    }
    let singbox = generate_singbox_route(&routing, "proxy");
    let mihomo = generate_mihomo_rules_yaml(&routing, "PROXY");
    routing.custom_rules[0].pattern = "openai".into();
    routing.custom_rules[1].pattern = "telegram".into();
    assert_eq!(singbox, generate_singbox_route(&routing, "proxy"));
    assert_eq!(mihomo, generate_mihomo_rules_yaml(&routing, "PROXY"));
}

#[test]
fn global_mode_honors_private_direct_across_all_three_cores() {
    for private_direct in [true, false] {
        let routing = RoutingSettings {
            mode: RoutingMode::Global,
            private_direct,
            ..Default::default()
        };

        let sb = generate_singbox_route(&routing, "proxy");
        let sb_rules = sb["rules"].as_array().unwrap();
        let sb_has_private = sb_rules
            .iter()
            .any(|r| r.get("ip_is_private") == Some(&json!(true)) && r["outbound"] == "direct");
        assert_eq!(sb_has_private, private_direct, "sing-box Global mode");

        let mh_rules = generate_mihomo_rules_yaml(&routing, "GLOBAL");
        assert_eq!(
            mh_rules.contains("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"),
            private_direct,
            "mihomo Global mode rules"
        );
        assert!(mh_rules.contains("MATCH,GLOBAL"));

        let mh_full = crate::generator::mihomo::generate_mihomo_config(
            &[],
            &[],
            &crate::model::AppSettings::default(),
            &crate::model::DnsSettings::default(),
            &routing,
            None,
        )
        .unwrap();
        assert!(
            mh_full.contains(if private_direct {
                "mode: rule\n"
            } else {
                "mode: global\n"
            }),
            "mihomo top-level mode must allow rule evaluation when private_direct={private_direct}"
        );
        assert!(mh_full.contains("MATCH,GLOBAL"));

        let xr = generate_xray_routing(&routing, "proxy-out");
        let xr_rules = xr["rules"].as_array().unwrap();
        let xr_has_private = xr_rules.iter().any(|r| {
            r["outboundTag"] == "direct"
                && r["ip"]
                    .as_array()
                    .is_some_and(|ips| ips.contains(&json!("192.168.0.0/16")))
        });
        assert_eq!(xr_has_private, private_direct, "xray Global mode");
    }
}
