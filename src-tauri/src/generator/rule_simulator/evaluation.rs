use super::*;

/// Evaluates how NovaProxy routes `input` strictly following `generator/routing.rs` priority,
/// using zero network calls. Rules relying on external binary GeoSite/GeoIP rule-sets are
/// honestly surfaced in `ruleset_caveats` instead of being guessed.
pub fn simulate_routing_rule(
    input: &RuleSimulationInput,
    routing: &RoutingSettings,
    nodes: &[ProxyNode],
    active_node_id: Option<&str>,
    ipv4_only_egress: bool,
) -> Result<RuleSimulationResult, String> {
    simulate_for_core(
        input,
        routing,
        nodes,
        &[],
        active_node_id,
        ipv4_only_egress,
        None,
    )
}

pub(crate) fn simulate_for_core(
    input: &RuleSimulationInput,
    routing: &RoutingSettings,
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    active_node_id: Option<&str>,
    ipv4_only_egress: bool,
    primary: Option<crate::model::CoreType>,
) -> Result<RuleSimulationResult, String> {
    use crate::generator::routing::xray::{XRAY_ADS, XRAY_CN, XRAY_PRIVATE};
    let xray = primary == Some(crate::model::CoreType::Xray);
    // Standalone Xray applies IPv4 preference to DNS only.
    let ipv4_only_egress = ipv4_only_egress && !xray;
    let process = input
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let query_empty = input.query.trim().is_empty();
    let (host, parsed_port, ip_opt, is_process_only) = if query_empty {
        if let Some(proc_name) = process {
            (proc_name.to_string(), None, None, true)
        } else {
            return Err("Query or process name cannot be empty".to_string());
        }
    } else {
        let (h, p, ip) = parse_query_host_and_port(&input.query)?;
        (h, p, ip, false)
    };
    let resolved_port = input.port.filter(|&p| p > 0).or(parsed_port);

    let detected_kind = if is_process_only {
        "process"
    } else {
        match ip_opt {
            Some(IpAddr::V4(_)) => "ipv4",
            Some(IpAddr::V6(_)) => "ipv6",
            None => "domain",
        }
    }
    .to_string();

    // A direct or blocked query doesn't need to search the subscription.
    let active_node_name = || resolve_node_label(nodes, active_node_id, "PROXY");
    let mut trace = Vec::new();
    let mut caveats = Vec::new();

    // 1. Direct mode short-circuit
    if routing.mode == RoutingMode::Direct {
        trace.push(RuleEvaluationStep {
            stage: "mode".to_string(),
            matched: true,
            detail: "Routing mode is Direct".to_string(),
        });
        return Ok(RuleSimulationResult {
            normalized_host: host,
            detected_kind,
            resolved_port,
            final_action: "direct".to_string(),
            resolved_target_label: "DIRECT".to_string(),
            matched_rule_source: "mode".to_string(),
            matched_rule_summary: "Global Direct Mode".to_string(),
            matched_rule_id: None,
            ruleset_caveats: caveats,
            trace,
        });
    }

    // 2. Private network bypass (honored in both Rule and Global modes)
    if routing.private_direct {
        if let Some(ip) = ip_opt {
            let is_priv = if xray {
                XRAY_PRIVATE
                    .iter()
                    .any(|cidr| matching::ip_matches_cidr(ip, cidr))
            } else {
                is_non_public_ip(ip)
            };
            trace.push(RuleEvaluationStep {
                stage: "private_direct".to_string(),
                matched: is_priv,
                detail: if is_priv {
                    format!("{ip} is private/non-public -> DIRECT")
                } else {
                    format!("{ip} is public")
                },
            });
            if is_priv {
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: "direct".to_string(),
                    resolved_target_label: "DIRECT".to_string(),
                    matched_rule_source: "private_direct".to_string(),
                    matched_rule_summary: "Private/LAN IP -> DIRECT".to_string(),
                    matched_rule_id: None,
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        }
    }

    // 3. Global mode short-circuit (for all non-private traffic)
    if routing.mode == RoutingMode::Global {
        if ipv4_only_egress && matches!(ip_opt, Some(IpAddr::V6(_))) {
            trace.push(RuleEvaluationStep {
                stage: "ipv4_only_egress".to_string(),
                matched: true,
                detail: "IPv6 rejected by IPv4-only egress node policy".to_string(),
            });
            return Ok(RuleSimulationResult {
                normalized_host: host,
                detected_kind,
                resolved_port,
                final_action: "block".to_string(),
                resolved_target_label: "REJECT".to_string(),
                matched_rule_source: "ipv4_only_egress".to_string(),
                matched_rule_summary: "ip_version == 6 -> reject".to_string(),
                matched_rule_id: None,
                ruleset_caveats: caveats,
                trace,
            });
        }
        let active_node_name = active_node_name();
        trace.push(RuleEvaluationStep {
            stage: "mode".to_string(),
            matched: true,
            detail: format!("Routing mode is Global -> {active_node_name}"),
        });
        return Ok(RuleSimulationResult {
            normalized_host: host,
            detected_kind,
            resolved_port,
            final_action: "proxy".to_string(),
            resolved_target_label: active_node_name,
            matched_rule_source: "mode".to_string(),
            matched_rule_summary: "Global Proxy Mode".to_string(),
            matched_rule_id: None,
            ruleset_caveats: caveats,
            trace,
        });
    }

    // Only validate tags if the matched action actually names a target.
    let xray_tags = || crate::generator::xray::outbound_tags(nodes);
    let xray_proxy = active_node_id.unwrap_or("proxy");
    let xray_outcome = |tag: &str| match tag {
        "direct" => ("direct".to_owned(), "DIRECT".to_owned()),
        "block" => ("block".to_owned(), "REJECT".to_owned()),
        _ => (
            "proxy".to_owned(),
            resolve_node_label(nodes, Some(tag), &active_node_name()),
        ),
    };

    // 3. Custom rules ordered by sort_order
    let mut sorted_rules: Vec<&RuleItem> = routing.custom_rules.iter().collect();
    sorted_rules.sort_by_key(|r| r.sort_order);
    for rule in sorted_rules {
        if !rule.enabled
            || (xray
                && matches!(
                    rule.rule_type,
                    RuleType::GeoSite | RuleType::GeoIp | RuleType::ProcessName
                ))
        {
            continue;
        }
        match rule_matches_locally(rule, &host, ip_opt, resolved_port, process, is_process_only) {
            Some(true) => {
                let (action, target_label, fallback_note) = if xray {
                    let tags = matches!(rule.action, RuleAction::Tag(_)).then(xray_tags);
                    let target = crate::generator::routing::xray::resolve_target(
                        &rule.action,
                        routing,
                        xray_proxy,
                        tags.as_ref(),
                    );
                    let (action, label) = xray_outcome(target);
                    (action, label, None)
                } else {
                    resolve_action_outcome(
                        &rule.action,
                        routing,
                        nodes,
                        groups,
                        primary,
                        active_node_id,
                    )
                };
                let summary = format!("{} {} -> {}", rule.rule_type.as_str(), rule.pattern, action);
                trace.push(RuleEvaluationStep {
                    stage: "custom_rule".to_string(),
                    matched: true,
                    detail: match fallback_note {
                        Some(note) => format!("{summary} ({note})"),
                        None => summary.clone(),
                    },
                });
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: action,
                    resolved_target_label: target_label,
                    matched_rule_source: "custom_rule".to_string(),
                    matched_rule_summary: summary,
                    matched_rule_id: Some(rule.id.clone()),
                    ruleset_caveats: caveats,
                    trace,
                });
            }
            Some(false) => {}
            None => {
                let msg = format!(
                    "Rule {}:{} requires compiled binary ruleset evaluation in core",
                    rule.rule_type.as_str(),
                    rule.pattern
                );
                caveats.push(msg.clone());
                trace.push(RuleEvaluationStep {
                    stage: "custom_rule_ruleset".to_string(),
                    matched: false,
                    detail: msg.clone(),
                });
                // An earlier GeoSite/GeoIP rule may still win in the real core. Stop here
                // instead of reporting a later local match as definitive.
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: "unknown".to_string(),
                    resolved_target_label: "RULESET".to_string(),
                    matched_rule_source: "custom_rule_ruleset".to_string(),
                    matched_rule_summary: msg,
                    matched_rule_id: Some(rule.id.clone()),
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        }
    }

    // 4. Opt-in scene policy groups
    if routing.scene_routing_enabled && ip_opt.is_none() && !is_process_only {
        for scene in routing.scene_groups.iter().filter(|g| g.enabled) {
            if let Some(matched_suffix) = scene
                .builtin_domains
                .iter()
                .find(|d| domain_suffix_matches(&host, d))
            {
                let (action, target_label) = if xray {
                    let tags = (scene.target_mode == SceneTargetMode::Node).then(xray_tags);
                    let target = crate::generator::routing::xray::resolve_xray_scene_target(
                        scene,
                        xray_proxy,
                        tags.as_ref(),
                    );
                    let (action, label) = xray_outcome(target);
                    (action, format!("{} -> {label}", scene.name))
                } else {
                    match scene.target_mode {
                        SceneTargetMode::Direct => {
                            ("direct".to_string(), format!("{} -> DIRECT", scene.name))
                        }
                        SceneTargetMode::Block => {
                            ("block".to_string(), format!("{} -> REJECT", scene.name))
                        }
                        SceneTargetMode::Auto => (
                            "scene".to_string(),
                            format!(
                                "{} -> {}",
                                scene.name,
                                resolve_scene_auto_label(scene.target_group_id.as_deref(), groups)
                            ),
                        ),
                        SceneTargetMode::Node => {
                            let n = resolve_node_label(
                                nodes,
                                scene.target_node_id.as_deref(),
                                &active_node_name(),
                            );
                            ("scene".to_string(), format!("{} -> {n}", scene.name))
                        }
                    }
                };
                let summary = format!("scene {} ({matched_suffix})", scene.name);
                trace.push(RuleEvaluationStep {
                    stage: "scene_group".to_string(),
                    matched: true,
                    detail: summary.clone(),
                });
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: action,
                    resolved_target_label: target_label,
                    matched_rule_source: "scene_group".to_string(),
                    matched_rule_summary: summary,
                    matched_rule_id: Some(scene.id.clone()),
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        }
    }

    // 5. Preset Ads Block & CN Direct
    if xray && ip_opt.is_none() && !is_process_only {
        for (enabled, domains, source, action, label) in [
            (routing.ads_block, XRAY_ADS, "xray_ads", "block", "REJECT"),
            (routing.cn_direct, XRAY_CN, "xray_cn", "direct", "DIRECT"),
        ] {
            if enabled
                && domains
                    .iter()
                    .filter_map(|s| s.strip_prefix("domain:"))
                    .any(|d| domain_suffix_matches(&host, d))
            {
                let summary = format!("{source} -> {label}");
                trace.push(RuleEvaluationStep {
                    stage: source.into(),
                    matched: true,
                    detail: summary.clone(),
                });
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: action.into(),
                    resolved_target_label: label.into(),
                    matched_rule_source: source.into(),
                    matched_rule_summary: summary,
                    matched_rule_id: None,
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        }
    }
    if !xray && routing.ads_block && ip_opt.is_none() && !is_process_only {
        caveats.push(
            "geosite-ads membership is evaluated at runtime using the pinned binary ruleset"
                .to_string(),
        );
    }

    if !xray && routing.cn_direct && !is_process_only {
        if let Some(ip) = ip_opt {
            let cn = is_cn_ip(ip);
            trace.push(RuleEvaluationStep {
                stage: "geoip_cn".to_string(),
                matched: cn,
                detail: if cn {
                    format!("{ip} matched offline China Mainland GeoIP -> DIRECT")
                } else {
                    format!("{ip} is outside offline China Mainland GeoIP")
                },
            });
            if cn {
                return Ok(RuleSimulationResult {
                    normalized_host: host,
                    detected_kind,
                    resolved_port,
                    final_action: "direct".to_string(),
                    resolved_target_label: "DIRECT".to_string(),
                    matched_rule_source: "geoip_cn".to_string(),
                    matched_rule_summary: "China Mainland IP (geoip-cn) -> DIRECT".to_string(),
                    matched_rule_id: None,
                    ruleset_caveats: caveats,
                    trace,
                });
            }
        } else {
            caveats.push(
                "geosite-cn membership is evaluated at runtime using the pinned binary ruleset"
                    .to_string(),
            );
        }
    }

    if ipv4_only_egress && matches!(ip_opt, Some(IpAddr::V6(_))) {
        trace.push(RuleEvaluationStep {
            stage: "ipv4_only_egress".to_string(),
            matched: true,
            detail: "Remaining IPv6 rejected by IPv4-only egress node policy".to_string(),
        });
        return Ok(RuleSimulationResult {
            normalized_host: host,
            detected_kind,
            resolved_port,
            final_action: "block".to_string(),
            resolved_target_label: "REJECT".to_string(),
            matched_rule_source: "ipv4_only_egress".to_string(),
            matched_rule_summary: "ip_version == 6 -> reject".to_string(),
            matched_rule_id: None,
            ruleset_caveats: caveats,
            trace,
        });
    }

    // 6. Default fallback outbound
    let (final_action, resolved_target_label) = match routing
        .default_outbound
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "direct" => ("direct".to_string(), "DIRECT".to_string()),
        "block" | "reject" => ("block".to_string(), "REJECT".to_string()),
        _ => ("proxy".to_string(), active_node_name()),
    };
    trace.push(RuleEvaluationStep {
        stage: "default_outbound".to_string(),
        matched: true,
        detail: format!("Fell through to default outbound -> {resolved_target_label}"),
    });
    Ok(RuleSimulationResult {
        normalized_host: host,
        detected_kind,
        resolved_port,
        final_action,
        resolved_target_label,
        matched_rule_source: "default_outbound".to_string(),
        matched_rule_summary: format!("Default outbound ({})", routing.default_outbound),
        matched_rule_id: None,
        ruleset_caveats: caveats,
        trace,
    })
}
