use super::*;

/// Generates sing-box 1.14 route configuration block without TUN process exclusions.
pub fn generate_singbox_route(routing: &RoutingSettings, proxy_tag: &str) -> Value {
    generate_singbox_route_with_targets(routing, proxy_tag, false, None)
}

/// Generates sing-box 1.14 route configuration block with optional TUN process exclusions.
pub fn generate_singbox_route_with_options(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
) -> Value {
    generate_singbox_route_with_targets(routing, proxy_tag, tun_mode, None)
}

/// Generates sing-box 1.14 route configuration block with optional TUN bypass and valid outbound tag validation.
pub fn generate_singbox_route_with_targets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    valid_tags: Option<&HashSet<String>>,
) -> Value {
    generate_singbox_route_with_egress(routing, proxy_tag, tun_mode, valid_tags, false)
}

fn push_singbox_rule_set<E>(
    rule_sets: &mut Vec<Value>,
    has_remote_rule_set: &mut bool,
    tag: &str,
    remote_url: String,
    resolve: &RulesetSource<'_, E>,
) -> Result<(), E> {
    if let Some(verified_path) = resolve(tag)? {
        rule_sets.push(json!({
            "type": "local",
            "tag": tag,
            "format": "binary",
            "path": verified_path.to_string_lossy().as_ref()
        }));
    } else {
        *has_remote_rule_set = true;
        rule_sets.push(json!({
            "type": "remote",
            "tag": tag,
            "format": "binary",
            "url": remote_url,
            "update_interval": "24h"
        }));
    }
    Ok(())
}

/// Generates sing-box 1.14 route configuration block with optional TUN bypass, valid outbound tag
/// validation, and IPv4-only egress IPv6 rejection.
///
/// Calling without a verified ruleset map produces commit-pinned remote URLs only as an
/// intermediate plan; `CoreManager::start` verifies every locked ruleset against
/// `rulesets.lock.json` and rewrites it to `type: "local"` before writing or starting sing-box.
pub fn generate_singbox_route_with_egress(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    valid_tags: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
) -> Value {
    let Ok(rendered) = render_singbox_route(
        routing,
        proxy_tag,
        tun_mode,
        valid_tags,
        ipv4_only_egress,
        &remote_ruleset,
    );
    rendered
}

/// Builds the Android virtual-TUN-DNS DoT rejection rule so Android 9+ Opportunistic Private DNS
/// probes to `172.19.0.2:853` / `fdfe:dcba:9876::2:853` receive an immediate RST and fall back
/// to port 53 (`hijack-dns`) in <1ms.
pub(crate) fn android_virtual_dns_dot_reject_rule(is_android: bool) -> Option<Value> {
    if !is_android {
        return None;
    }
    Some(json!({
        "ip_cidr": ["172.19.0.2/32", "fdfe:dcba:9876::2/128"],
        "port": [853],
        "action": "reject"
    }))
}

/// Generates sing-box 1.14 route configuration block using verified local file paths for default
/// locked rulesets when `verified_rulesets` is `Some`. Fails closed if any required locked key
/// is absent from `verified_rulesets`.
pub fn generate_singbox_route_with_verified_rulesets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    valid_tags: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
    verified_rulesets: Option<&BTreeMap<String, PathBuf>>,
) -> Result<Value, String> {
    let Some(paths) = verified_rulesets else {
        return Ok(generate_singbox_route_with_egress(
            routing,
            proxy_tag,
            tun_mode,
            valid_tags,
            ipv4_only_egress,
        ));
    };
    render_singbox_route(
        routing,
        proxy_tag,
        tun_mode,
        valid_tags,
        ipv4_only_egress,
        &|tag| {
            let lookup_key = singbox_lock_key_for_tag(tag).unwrap_or(tag);
            let path = paths.get(lookup_key).ok_or_else(|| {
                format!("Missing verified local ruleset '{lookup_key}' required for tag '{tag}'")
            })?;
            Ok(Some(path.as_path()))
        },
    )
}

fn render_singbox_route<E>(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    valid_tags: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
    resolve: &RulesetSource<'_, E>,
) -> Result<Value, E> {
    let mut rules = Vec::new();

    // 1. Sniff and hijack DNS
    rules.push(json!({ "action": "sniff" }));
    rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
    if let Some(dot_reject) = android_virtual_dns_dot_reject_rule(cfg!(target_os = "android")) {
        rules.push(dot_reject);
    }

    if tun_mode && routing.mode != RoutingMode::Direct && !cfg!(target_os = "ios") {
        // Scope self/core bypass strictly to packets arriving from the TUN adapter so
        // explicit probes or client traffic routed via `mixed-in` still enter the proxy.
        // iOS NEPacketTunnelProvider does not expose cross-process lookup and inherently
        // excludes its own outbound sockets from the packet tunnel.
        rules.push(json!({
            "inbound": ["tun-in"],
            "process_name": tun_bypass_processes(),
            "outbound": "direct"
        }));
    }

    let mut rule_sets = Vec::new();
    let mut has_remote_rule_set = false;
    let mut registered_tags = BTreeSet::new();
    let mut extra_geosite_tags = BTreeSet::new();
    let mut extra_geoip_tags = BTreeSet::new();

    match routing.mode {
        RoutingMode::Direct => {
            rules.push(json!({ "outbound": "direct" }));
        }
        RoutingMode::Global => {
            if ipv4_only_egress {
                rules.push(json!({ "ip_version": 6, "action": "reject" }));
            }
            rules.push(json!({ "outbound": proxy_tag }));
        }
        RoutingMode::Rule => {
            // Private network direct
            if routing.private_direct {
                rules.push(json!({
                    "ip_is_private": true,
                    "outbound": "direct"
                }));
            }

            // Custom user-defined rules
            let active_scenes: Vec<&crate::model::routing::SceneGroup> =
                if routing.scene_routing_enabled {
                    routing.scene_groups.iter().filter(|g| g.enabled).collect()
                } else {
                    Vec::new()
                };
            for item in sorted_custom_rules(&routing.custom_rules) {
                if !item.enabled || item.pattern.trim().is_empty() {
                    continue;
                }
                let clean_pat = item.pattern.trim();
                match item.rule_type {
                    RuleType::GeoSite => {
                        extra_geosite_tags.insert(normalize_geosite_tag(clean_pat));
                    }
                    RuleType::GeoIp => {
                        extra_geoip_tags.insert(normalize_geoip_tag(clean_pat));
                    }
                    _ => {}
                }
                if let Some(rule_val) =
                    compile_singbox_rule_item(item, proxy_tag, valid_tags, &active_scenes)
                {
                    rules.push(rule_val);
                }
            }

            // Opt-in scene-based policy groups (placed after custom rules, before preset CN/Ads)
            for scene in &active_scenes {
                let domains: Vec<String> = scene
                    .builtin_domains
                    .iter()
                    .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect();
                if domains.is_empty() {
                    continue;
                }
                if scene.target_mode == crate::model::routing::SceneTargetMode::Block {
                    rules.push(json!({
                        "domain_suffix": domains,
                        "action": "reject"
                    }));
                } else {
                    let target = match valid_tags {
                        Some(allowed) if !allowed.contains(scene.id.as_str()) => proxy_tag,
                        _ => scene.id.as_str(),
                    };
                    rules.push(json!({
                        "domain_suffix": domains,
                        "outbound": target
                    }));
                }
            }

            // Preset: Ads block
            // NOTE: Omit `download_detour` and `"detour": "direct"` on remote rule-sets;
            // sing-box 1.14 treats an omitted HTTP client as the default outbound (`outbounds[0]` = `proxy`)
            // and logs a deprecation warning, so remote rule-sets bind to the top-level direct
            // `http_clients` entry (`SINGBOX_DIRECT_HTTP_CLIENT_TAG`, no `detour` field) via `route.default_http_client`.
            if routing.ads_block {
                rules.push(json!({
                    "rule_set": ["geosite-ads"],
                    "action": "reject"
                }));
                registered_tags.insert("geosite-ads".to_string());
                let ads_url = pinned_url("sing-geosite-ads")
                    .unwrap_or("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc/geo/geosite/category-ads-all.srs")
                    .to_string();
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    "geosite-ads",
                    ads_url,
                    resolve,
                )?;
            }

            // Preset: CN Direct (Domains + IPs)
            // Fail-closed policy (WP-06 / WP-09 docs): custom `ruleset_mirror_base` URLs are
            // still SHA-256 verified against `rulesets.lock.json` by `CoreManager::start` before
            // being rewritten to `type: "local"`; mismatches never reach the core.
            let custom_mirror =
                normalize_ruleset_mirror_base(routing.ruleset_mirror_base.as_deref());
            if routing.cn_direct {
                rules.push(json!({
                    "rule_set": ["geosite-cn", "geoip-cn"],
                    "outbound": "direct"
                }));
                let geosite_cn_url = custom_mirror
                    .as_deref()
                    .map(|base| format!("{base}/geosite-cn.srs"))
                    .unwrap_or_else(|| {
                        pinned_url("sing-geosite-cn")
                            .unwrap_or("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc/geo/geosite/cn.srs")
                            .to_string()
                    });
                let geoip_cn_url = custom_mirror
                    .as_deref()
                    .map(|base| format!("{base}/geoip-cn.srs"))
                    .unwrap_or_else(|| {
                        pinned_url("sing-geoip-cn")
                            .unwrap_or("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@ad7082396dd63ecd61c7c2c33e2372a34b3589cc/geo/geoip/cn.srs")
                            .to_string()
                    });
                registered_tags.insert("geosite-cn".to_string());
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    "geosite-cn",
                    geosite_cn_url,
                    resolve,
                )?;
                registered_tags.insert("geoip-cn".to_string());
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    "geoip-cn",
                    geoip_cn_url,
                    resolve,
                )?;
            }

            for tag in extra_geosite_tags {
                if !registered_tags.insert(tag.clone()) {
                    continue;
                }
                let url = singbox_lock_key_for_tag(&tag)
                    .and_then(pinned_url)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        let name = tag.strip_prefix("geosite-").unwrap_or(&tag);
                        format!("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_SING_COMMIT}/geo/geosite/{name}.srs")
                    });
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    &tag,
                    url,
                    resolve,
                )?;
            }
            for tag in extra_geoip_tags {
                if !registered_tags.insert(tag.clone()) {
                    continue;
                }
                let url = singbox_lock_key_for_tag(&tag)
                    .and_then(pinned_url)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        let name = tag.strip_prefix("geoip-").unwrap_or(&tag);
                        format!("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_SING_COMMIT}/geo/geoip/{name}.srs")
                    });
                push_singbox_rule_set(
                    &mut rule_sets,
                    &mut has_remote_rule_set,
                    &tag,
                    url,
                    resolve,
                )?;
            }

            // Reject remaining IPv6 traffic destined for the proxy when IPv4-only egress is active
            if ipv4_only_egress {
                rules.push(json!({ "ip_version": 6, "action": "reject" }));
            }
        }
    }

    let final_outbound = match routing.mode {
        RoutingMode::Direct => "direct".to_string(),
        RoutingMode::Global => proxy_tag.to_string(),
        RoutingMode::Rule => resolve_rule_mode_final(routing, proxy_tag, "direct", "block"),
    };

    let mut route_obj = json!({
        "default_domain_resolver": "dns-direct",
        "final": final_outbound,
        "auto_detect_interface": !cfg!(any(target_os = "android", target_os = "ios"))
    });

    route_obj["rules"] = Value::Array(rules);
    if !rule_sets.is_empty() {
        route_obj["rule_set"] = Value::Array(rule_sets);
    }
    if has_remote_rule_set {
        route_obj["default_http_client"] = json!(SINGBOX_DIRECT_HTTP_CLIENT_TAG);
    }

    Ok(route_obj)
}

fn compile_singbox_rule_item(
    item: &RuleItem,
    default_proxy_tag: &str,
    valid_tags: Option<&HashSet<String>>,
    active_scenes: &[&crate::model::routing::SceneGroup],
) -> Option<Value> {
    let clean_pat = item.pattern.trim();
    if clean_pat.is_empty() {
        return None;
    }

    let mut map = serde_json::Map::new();

    let scene_is_block = match &item.action {
        RuleAction::Tag(tag) => active_scenes
            .iter()
            .find(|s| s.id == *tag)
            .is_some_and(|s| s.target_mode == crate::model::routing::SceneTargetMode::Block),
        _ => false,
    };

    if item.action == RuleAction::Block || scene_is_block {
        map.insert("action".to_string(), json!("reject"));
    } else {
        let raw_target = item.action.target_tag(default_proxy_tag);
        let resolved_target = match (&item.action, valid_tags) {
            (RuleAction::Tag(_), Some(allowed))
                if !allowed.contains(raw_target)
                    && !matches!(raw_target, "direct" | "block" | "proxy" | "auto") =>
            {
                default_proxy_tag
            }
            _ => raw_target,
        };
        map.insert("outbound".to_string(), json!(resolved_target));
    }

    match item.rule_type {
        RuleType::Domain => {
            map.insert(
                "domain".to_string(),
                json!([clean_pat.to_ascii_lowercase()]),
            );
        }
        RuleType::DomainSuffix => {
            let pat = clean_pat.trim_start_matches('.').to_ascii_lowercase();
            map.insert("domain_suffix".to_string(), json!([pat]));
        }
        RuleType::DomainKeyword => {
            map.insert(
                "domain_keyword".to_string(),
                json!([clean_pat.to_ascii_lowercase()]),
            );
        }
        RuleType::DomainRegex => {
            map.insert("domain_regex".to_string(), json!([clean_pat]));
        }
        RuleType::IpCidr => {
            let cidr = normalize_ip_cidr(clean_pat)?;
            map.insert("ip_cidr".to_string(), json!([cidr]));
        }
        RuleType::ProcessName => {
            map.insert("process_name".to_string(), json!([clean_pat]));
        }
        RuleType::Port => {
            let mut single_ports: Vec<u16> = Vec::new();
            let mut port_ranges: Vec<String> = Vec::new();
            for part in clean_pat
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok(p) = part.parse::<u16>() {
                    if p > 0 {
                        single_ports.push(p);
                    }
                } else {
                    let normalized = part.replace('-', ":");
                    if let Some((a, b)) = normalized.split_once(':') {
                        if let (Ok(start), Ok(end)) =
                            (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                        {
                            if start > 0 && start <= end {
                                port_ranges.push(format!("{start}:{end}"));
                            }
                        }
                    }
                }
            }
            // sing-box ANDs `port` and `port_range` when both appear on the same rule,
            // making mixed rules mathematically unsatisfiable. Merge single ports as `p:p`
            // into `port_range` whenever any range is present.
            if !port_ranges.is_empty() {
                for p in single_ports {
                    port_ranges.push(format!("{p}:{p}"));
                }
                map.insert("port_range".to_string(), json!(port_ranges));
            } else if !single_ports.is_empty() {
                map.insert("port".to_string(), json!(single_ports));
            } else {
                return None;
            }
        }
        RuleType::GeoSite => {
            map.insert(
                "rule_set".to_string(),
                json!([normalize_geosite_tag(clean_pat)]),
            );
        }
        RuleType::GeoIp => {
            map.insert(
                "rule_set".to_string(),
                json!([normalize_geoip_tag(clean_pat)]),
            );
        }
    }

    Some(Value::Object(map))
}
