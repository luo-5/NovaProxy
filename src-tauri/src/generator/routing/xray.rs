use super::*;

fn resolve_xray_scene_target<'a>(
    scene: &'a crate::model::routing::SceneGroup,
    proxy_tag: &'a str,
    valid_tags: Option<&HashSet<String>>,
) -> &'a str {
    match scene.target_mode {
        crate::model::routing::SceneTargetMode::Direct => "direct",
        crate::model::routing::SceneTargetMode::Block => "block",
        crate::model::routing::SceneTargetMode::Auto => proxy_tag,
        crate::model::routing::SceneTargetMode::Node => {
            if let Some(nid) = scene.target_node_id.as_deref() {
                if valid_tags.is_none_or(|vt| vt.contains(nid)) {
                    return nid;
                }
            }
            proxy_tag
        }
    }
}

/// Generates Xray-core routing configuration block
pub fn generate_xray_routing(routing: &RoutingSettings, proxy_tag: &str) -> Value {
    generate_xray_routing_with_targets(routing, proxy_tag, None)
}

/// Generates Xray-core routing configuration block with valid outbound tag verification
/// and built-in zero-dependency `cn_direct`/`ads_block` domain rules.
pub fn generate_xray_routing_with_targets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    valid_tags: Option<&HashSet<String>>,
) -> Value {
    let mut rules = Vec::new();

    match routing.mode {
        RoutingMode::Direct => {
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "direct"
            }));
        }
        RoutingMode::Global => {
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": proxy_tag
            }));
        }
        RoutingMode::Rule => {
            // Private network direct using explicit CIDRs (does not depend on geoip.dat)
            if routing.private_direct {
                rules.push(json!({
                    "type": "field",
                    "ip": [
                        "127.0.0.0/8",
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "::1/128",
                        "fc00::/7",
                        "fe80::/10"
                    ],
                    "outboundTag": "direct"
                }));
            }

            for item in sorted_custom_rules(&routing.custom_rules) {
                let clean_pat = item.pattern.trim();
                if !item.enabled || clean_pat.is_empty() {
                    continue;
                }
                let target = match &item.action {
                    RuleAction::Proxy => proxy_tag,
                    RuleAction::Direct => "direct",
                    RuleAction::Block => "block",
                    RuleAction::Tag(t) => {
                        if routing.scene_routing_enabled {
                            if let Some(scene) = routing
                                .scene_groups
                                .iter()
                                .find(|g| g.enabled && g.id == *t)
                            {
                                resolve_xray_scene_target(scene, proxy_tag, valid_tags)
                            } else {
                                match valid_tags {
                                    Some(allowed)
                                        if !allowed.contains(t.as_str())
                                            && !matches!(t.as_str(), "direct" | "block") =>
                                    {
                                        proxy_tag
                                    }
                                    _ => t.as_str(),
                                }
                            }
                        } else {
                            match valid_tags {
                                Some(allowed)
                                    if !allowed.contains(t.as_str())
                                        && !matches!(t.as_str(), "direct" | "block") =>
                                {
                                    proxy_tag
                                }
                                _ => t.as_str(),
                            }
                        }
                    }
                };

                match item.rule_type {
                    RuleType::Domain => {
                        rules.push(json!({
                            "type": "field",
                            "domain": [format!("full:{}", clean_pat)],
                            "outboundTag": target
                        }));
                    }
                    RuleType::DomainSuffix => {
                        rules.push(json!({
                            "type": "field",
                            "domain": [format!("domain:{}", clean_pat.trim_start_matches('.'))],
                            "outboundTag": target
                        }));
                    }
                    RuleType::DomainKeyword => {
                        rules.push(json!({
                            "type": "field",
                            "domain": [format!("keyword:{}", clean_pat)],
                            "outboundTag": target
                        }));
                    }
                    RuleType::DomainRegex => {
                        rules.push(json!({
                            "type": "field",
                            "domain": [format!("regexp:{}", clean_pat)],
                            "outboundTag": target
                        }));
                    }
                    RuleType::IpCidr => {
                        if let Some(cidr) = normalize_ip_cidr(clean_pat) {
                            rules.push(json!({
                                "type": "field",
                                "ip": [cidr],
                                "outboundTag": target
                            }));
                        }
                    }
                    RuleType::Port => {
                        let cleaned: Vec<String> = clean_pat
                            .split(',')
                            .map(|s| s.trim().replace(':', "-"))
                            .filter(|normalized| {
                                if let Ok(p) = normalized.parse::<u16>() {
                                    p > 0
                                } else if let Some((a, b)) = normalized.split_once('-') {
                                    matches!(
                                        (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
                                        (Ok(s), Ok(e)) if s > 0 && s <= e
                                    )
                                } else {
                                    false
                                }
                            })
                            .collect();
                        if !cleaned.is_empty() {
                            rules.push(json!({
                                "type": "field",
                                "port": cleaned.join(","),
                                "outboundTag": target
                            }));
                        }
                    }
                    _ => {}
                }
            }

            // Built-in scene groups statically resolved for standalone Xray
            if routing.scene_routing_enabled {
                for scene in routing.scene_groups.iter().filter(|g| g.enabled) {
                    let resolved_target = resolve_xray_scene_target(scene, proxy_tag, valid_tags);
                    let domains: Vec<String> = scene
                        .builtin_domains
                        .iter()
                        .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
                        .filter(|d| !d.is_empty())
                        .map(|d| format!("domain:{d}"))
                        .collect();
                    if !domains.is_empty() {
                        rules.push(json!({
                            "type": "field",
                            "domain": domains,
                            "outboundTag": resolved_target
                        }));
                    }
                }
            }

            // Built-in zero-external-dat ads block & China Mainland direct domains for standalone Xray
            if routing.ads_block {
                rules.push(json!({
                    "type": "field",
                    "domain": [
                        "domain:doubleclick.net",
                        "domain:googlesyndication.com",
                        "domain:googleadservices.com",
                        "domain:adservice.google.com",
                        "domain:umeng.com"
                    ],
                    "outboundTag": "block"
                }));
            }
            if routing.cn_direct {
                rules.push(json!({
                    "type": "field",
                    "domain": [
                        "domain:cn",
                        "domain:qq.com",
                        "domain:weixin.qq.com",
                        "domain:wechat.com",
                        "domain:baidu.com",
                        "domain:taobao.com",
                        "domain:tmall.com",
                        "domain:alipay.com",
                        "domain:alicdn.com",
                        "domain:aliyun.com",
                        "domain:jd.com",
                        "domain:bilibili.com",
                        "domain:163.com",
                        "domain:zhihu.com",
                        "domain:douyin.com",
                        "domain:bytedance.com",
                        "domain:miui.com",
                        "domain:xiaomi.com",
                        "domain:huawei.com",
                        "domain:tencent.com",
                        "domain:weibo.com"
                    ],
                    "outboundTag": "direct"
                }));
            }

            // Default catch-all respecting `routing.default_outbound`
            let final_tag = resolve_rule_mode_final(routing, proxy_tag, "direct", "block");
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": final_tag
            }));
        }
    }

    let mut result = json!({ "domainStrategy": "IPIfNonMatch" });
    result["rules"] = Value::Array(rules);
    result
}
