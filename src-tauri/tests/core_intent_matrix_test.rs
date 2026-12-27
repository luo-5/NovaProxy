//! Compare the effective decisions in generated JSON and YAML, not serialized snapshots.
//! The manager unit test `cold_start_intent_and_phase` also exercises private startup
//! rewriting with an expired fetch budget. These tests never launch a core or query DNS.

#[path = "../src/test_support.rs"]
mod test_support;

use novaproxy_lib::{
    core::{
        CapabilityError, CoreCapabilitiesRegistry, CoreManager, CoreStartRequest, ManagerError,
        SelectionReason,
    },
    generator::{
        generate_core_config, generate_multi_core_relay,
        routing::{
            generate_mihomo_rules_yaml_with_verified_rulesets,
            generate_singbox_route_with_verified_rulesets,
        },
    },
    model::{
        AppSettings,
        CoreType::{self, Mihomo, SingBox, Xray},
        DnsSettings, ProxyNode, RoutingSettings, RuleAction, RuleItem, RuleType, SceneGroup,
        SceneTargetMode,
    },
    parser::parse_share_link,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};

const CORES: [CoreType; 3] = [SingBox, Mihomo, Xray];

fn hop() -> ProxyNode {
    parse_share_link("socks5://192.0.2.2:1080#hop").unwrap()
}

fn xhttp() -> ProxyNode {
    parse_share_link("vless://11111111-1111-4111-8111-111111111111@192.0.2.10:443?security=tls&type=xhttp&path=%2Fstream#exit").unwrap()
}

fn parse(core: CoreType, text: &str) -> Value {
    match core {
        Mihomo => serde_yaml::from_str(text).unwrap(),
        SingBox | Xray => serde_json::from_str(text).unwrap(),
    }
}

fn config(core: CoreType, node: &ProxyNode, app: &AppSettings, routing: &RoutingSettings) -> Value {
    let text = generate_core_config(
        core,
        std::slice::from_ref(node),
        &[],
        app,
        &DnsSettings::default(),
        routing,
        Some(&node.id),
    )
    .unwrap();
    parse(core, &text)
}

fn rows(value: &Value) -> &[Value] {
    value.as_array().expect("missing rule or outbound list")
}

fn named<'a>(list: &'a Value, key: &str, name: &str) -> &'a Value {
    rows(list)
        .iter()
        .find(|item| item[key] == name)
        .unwrap_or_else(|| panic!("missing {key} {name}"))
}

#[test]
fn ipv4_only_suppresses_aaaa_for_both_node_and_global_policy() {
    for (ipv6, node_only) in [(true, false), (false, false), (true, true)] {
        let restricted = !ipv6 || node_only;
        let mut node = hop();
        node.ipv4_only_egress = Some(node_only);
        let settings = AppSettings {
            ipv6,
            ..Default::default()
        };
        let generate = |core| config(core, &node, &settings, &RoutingSettings::default());

        let sb = generate(SingBox);
        let dns = &sb["dns"];
        assert_eq!(dns["strategy"] == "ipv4_only", restricted);
        let fake = named(&dns["servers"], "tag", "dns-fakeip");
        assert_eq!(fake.get("inet6_range").is_none(), restricted);
        let fake_rule = named(&dns["rules"], "server", "dns-fakeip");
        assert_eq!(
            rows(&fake_rule["query_type"]).contains(&json!("AAAA")),
            !restricted
        );
        if restricted {
            let first = &dns["rules"][0];
            assert_eq!(first["query_type"], json!(["AAAA"]));
            assert_eq!(first["action"], "predefined");
            assert_eq!(first["rcode"], "NOERROR");
        }
        let mh = generate(Mihomo);
        assert_eq!(mh["ipv6"], !restricted);
        assert_eq!(mh["dns"]["ipv6"], !restricted);
        assert_eq!(
            rows(&mh["rules"]).contains(&json!("IP-CIDR6,::/0,REJECT,no-resolve")),
            restricted
        );
        // Standalone Xray has a resolver policy, not a fake-IP responder.
        assert_eq!(
            generate(Xray)["dns"]["queryStrategy"],
            if restricted { "UseIPv4" } else { "UseIP" }
        );
    }
}

#[test]
fn private_bypass_and_china_direct_are_independent_switches() {
    let node = hop();
    for (private_direct, cn_direct) in [(true, true), (true, false), (false, true)] {
        let routing = RoutingSettings {
            private_direct,
            cn_direct,
            ads_block: false,
            ..Default::default()
        };
        let generate = |core| config(core, &node, &AppSettings::default(), &routing);
        let sb = generate(SingBox);
        let sb_rules = rows(&sb["route"]["rules"]);
        assert_eq!(
            sb_rules
                .iter()
                .any(|r| r["ip_is_private"] == true && r["outbound"] == "direct"),
            private_direct
        );
        assert_eq!(
            sb_rules
                .iter()
                .any(|r| r["rule_set"] == json!(["geosite-cn", "geoip-cn"])
                    && r["outbound"] == "direct"),
            cn_direct
        );
        let mh = generate(Mihomo);
        let rules = rows(&mh["rules"]);
        for rule in [
            "RULE-SET,cn-domain,DIRECT",
            "RULE-SET,cn-ip,DIRECT,no-resolve",
        ] {
            assert_eq!(rules.contains(&json!(rule)), cn_direct);
        }
        let xr = generate(Xray);
        let xr_rules = rows(&xr["routing"]["rules"]);
        for cidr in ["192.168.0.0/16", "fc00::/7"] {
            assert_eq!(
                rules.contains(&json!(format!("IP-CIDR,{cidr},DIRECT,no-resolve"))),
                private_direct
            );
            assert_eq!(
                xr_rules.iter().any(|r| r["outboundTag"] == "direct"
                    && r["ip"]
                        .as_array()
                        .is_some_and(|ips| ips.contains(&json!(cidr)))),
                private_direct
            );
        }
        // Xray deliberately uses built-in domains, not a claim of GeoIP coverage.
        assert_eq!(
            xr_rules.iter().any(|r| r["outboundTag"] == "direct"
                && r["domain"]
                    .as_array()
                    .is_some_and(|ds| ds.contains(&json!("domain:cn")))),
            cn_direct
        );
    }
}

#[test]
fn custom_block_precedes_overlapping_direct_scene() {
    let node = hop();
    let routing = RoutingSettings {
        scene_routing_enabled: true,
        scene_groups: vec![SceneGroup {
            id: "scene-work".into(),
            name: "work".into(),
            enabled: true,
            preset: false,
            target_mode: SceneTargetMode::Direct,
            target_group_id: None,
            target_node_id: None,
            builtin_domains: vec!["corp.example".into()],
        }],
        custom_rules: vec![RuleItem {
            id: "deny".into(),
            enabled: true,
            rule_type: RuleType::DomainSuffix,
            pattern: "corp.example".into(),
            action: RuleAction::Block,
            description: None,
            sort_order: 0,
        }],
        ..Default::default()
    };
    let generate = |core| config(core, &node, &AppSettings::default(), &routing);
    let sb = generate(SingBox);
    let matches: Vec<_> = rows(&sb["route"]["rules"])
        .iter()
        .filter(|r| r["domain_suffix"] == json!(["corp.example"]))
        .collect();
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0]["action"], "reject");
    assert_eq!(matches[1]["outbound"], "scene-work");
    assert_eq!(
        named(&sb["outbounds"], "tag", "scene-work")["default"],
        "direct"
    );

    let mh = generate(Mihomo);
    let matches: Vec<_> = rows(&mh["rules"])
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|r| r.strip_prefix("DOMAIN-SUFFIX,corp.example,"))
        .collect();
    assert_eq!(matches, ["REJECT", "scene-work"]);
    assert_eq!(
        named(&mh["proxy-groups"], "name", "scene-work")["proxies"][0],
        "DIRECT"
    );

    let xr = generate(Xray);
    let matches: Vec<_> = rows(&xr["routing"]["rules"])
        .iter()
        .filter(|r| r["domain"] == json!(["domain:corp.example"]))
        .map(|r| r["outboundTag"].as_str().unwrap())
        .collect();
    assert_eq!(matches, ["block", "direct"]);
}

#[test]
fn xhttp_relay_consumes_the_dialer_chain_exactly_once_on_xray() {
    let mut node = xhttp();
    let via = hop();
    node.dialer_proxy = Some(via.name.clone());
    for primary in [SingBox, Mihomo] {
        let relay = |nodes: &[ProxyNode]| {
            generate_multi_core_relay(
                primary,
                Xray,
                &node,
                nodes,
                &[],
                &AppSettings::default(),
                &DnsSettings::default(),
                &RoutingSettings::default(),
                18889,
            )
        };
        assert!(
            relay(std::slice::from_ref(&node)).is_err(),
            "missing dialer must not go direct"
        );
        let plan = relay(&[node.clone(), via.clone()]).unwrap();
        let up = parse(Xray, &plan.upstream_config);
        assert_eq!(up["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(up["inbounds"][0]["protocol"], "socks");
        assert_eq!(up["inbounds"][0]["port"], plan.relay_port);
        let stream = &named(&up["outbounds"], "tag", &node.id)["streamSettings"];
        assert_eq!(stream["network"], "xhttp");
        assert_eq!(stream["xhttpSettings"]["path"], "/stream");
        assert_eq!(stream["sockopt"]["dialerProxy"], via.id);
        assert_eq!(named(&up["outbounds"], "tag", &via.id)["protocol"], "socks");

        let cfg = parse(primary, &plan.primary_config);
        let (key, id, port, detour) = if primary == SingBox {
            ("outbounds", "tag", "server_port", "detour")
        } else {
            ("proxies", "name", "port", "dialer-proxy")
        };
        let local = named(&cfg[key], id, &plan.primary_active_tag);
        assert_eq!(local["server"], up["inbounds"][0]["listen"]);
        assert_eq!(local[port], plan.relay_port);
        assert!(local.get(detour).is_none());
    }
}

#[test]
fn cached_cn_routes_use_only_provided_files_and_reject_partial_maps() {
    // Renderers take paths *after* digest verification. A missing path must never
    // silently re-enable a remote provider. Cold startup has a separate policy.
    let routing = RoutingSettings {
        ads_block: false,
        ..Default::default()
    };
    let mut files = BTreeMap::from([
        ("sing-geosite-cn".to_string(), PathBuf::from("domain.srs")),
        ("sing-geoip-cn".to_string(), PathBuf::from("ip.srs")),
        ("clash-direct-txt".to_string(), PathBuf::from("domain.txt")),
        ("clash-cncidr-txt".to_string(), PathBuf::from("ip.txt")),
    ]);
    let sb = |paths: &BTreeMap<String, PathBuf>| {
        generate_singbox_route_with_verified_rulesets(
            &routing,
            "proxy",
            false,
            None,
            false,
            Some(paths),
        )
    };
    let mh = |paths: &BTreeMap<String, PathBuf>| {
        generate_mihomo_rules_yaml_with_verified_rulesets(
            &routing,
            "PROXY",
            false,
            None,
            None,
            false,
            Some(paths),
        )
    };
    let route = sb(&files).unwrap();
    for (tag, path) in [("geosite-cn", "domain.srs"), ("geoip-cn", "ip.srs")] {
        let source = named(&route["rule_set"], "tag", tag);
        assert_eq!(source["type"], "local");
        assert_eq!(source["path"], path);
        assert!(source.get("url").is_none());
    }
    let yaml = parse(Mihomo, &mh(&files).unwrap());
    for (tag, path) in [("cn-domain", "domain.txt"), ("cn-ip", "ip.txt")] {
        let source = &yaml["rule-providers"][tag];
        assert_eq!(source["type"], "file");
        assert_eq!(source["path"], path);
        assert!(source.get("url").is_none());
    }
    files.remove("sing-geoip-cn");
    files.remove("clash-cncidr-txt");
    assert!(sb(&files).is_err());
    assert!(mh(&files).is_err());
}

fn plan_with_installed(
    node: &ProxyNode,
    requested: Option<CoreType>,
    installed: &[CoreType],
) -> Result<CoreStartRequest, ManagerError> {
    let tmp = test_support::WorkDir::new();
    for core in installed {
        fs::write(tmp.0.join(core.binary_name()), b"presence only").unwrap();
    }
    CoreManager::new(&tmp.0, tmp.0.join("work")).plan_start_request(
        requested,
        None,
        None,
        None,
        std::slice::from_ref(node),
        &[],
        &AppSettings {
            tun_mode: false,
            ..Default::default()
        },
        &DnsSettings::default(),
        &RoutingSettings::default(),
        None,
    )
}

#[test]
fn installed_core_matrix_separates_native_relay_missing_and_rejected() {
    let registry = CoreCapabilitiesRegistry::new();
    let node = xhttp();
    for (requested, available, primary, upstream, reason) in [
        (
            Mihomo,
            &CORES[..],
            Mihomo,
            None,
            SelectionReason::UserPreferred,
        ),
        (Xray, &CORES[..], Xray, None, SelectionReason::UserPreferred),
        (
            SingBox,
            &CORES[..],
            SingBox,
            Some(Xray),
            SelectionReason::FallbackFromUnsupportedPreferred { requested: SingBox },
        ),
        (
            Xray,
            &[Mihomo][..],
            Mihomo,
            None,
            SelectionReason::FallbackToAvailableCore {
                primary_unavailable: Xray,
            },
        ),
    ] {
        let choice = registry
            .select_core_for_node(&node, Some(requested), available)
            .unwrap();
        assert_eq!(choice.supported_cores, [Xray, Mihomo]);
        assert_eq!(choice.reason, reason);
        let plan = plan_with_installed(&node, Some(requested), available).unwrap();
        assert_eq!(plan.core_type, Some(primary));
        assert_eq!(plan.upstream_core_type, upstream);
        assert_eq!(choice.core, upstream.unwrap_or(primary));
        assert_eq!(plan.selection_reason, Some(choice.reason));
    }
    // Missing Xray/Mihomo can be fixed by installing them. Pairing mKCP
    // with REALITY is rejected even with every engine installed.
    let incompatible = parse_share_link("vless://11111111-1111-4111-8111-111111111111@192.0.2.10:443?security=reality&type=kcp&pbk=synthetic&sni=example.invalid#bad").unwrap();
    for (target, installed, expected) in [
        (&node, &[SingBox][..], &[Xray, Mihomo][..]),
        (&incompatible, &CORES[..], &[][..]),
    ] {
        let selection = registry
            .select_core_for_node(target, None, installed)
            .unwrap_err();
        let plan = plan_with_installed(target, None, installed).unwrap_err();
        let ManagerError::Capability(error) = plan else {
            panic!("expected capability error, got {plan:?}")
        };
        for result in [selection, error] {
            let CapabilityError::NoAvailableCore { supported, .. } = result else {
                panic!("unexpected selection error {result:?}");
            };
            assert_eq!(supported, expected);
        }
    }
}
