use super::*;
use crate::generator::mihomo::escape_yaml as escape_yaml_rule_scalar;

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules without TUN process exclusions.
pub fn generate_mihomo_rules_yaml(routing: &RoutingSettings, proxy_tag: &str) -> String {
    generate_mihomo_rules_yaml_with_targets(routing, proxy_tag, false, None, None)
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules with optional TUN process exclusions.
pub fn generate_mihomo_rules_yaml_with_options(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
) -> String {
    generate_mihomo_rules_yaml_with_targets(routing, proxy_tag, tun_mode, None, None)
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules with TUN scoping and valid target mapping.
pub fn generate_mihomo_rules_yaml_with_targets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    id_to_yaml_name: Option<&HashMap<String, String>>,
    valid_targets: Option<&HashSet<String>>,
) -> String {
    generate_mihomo_rules_yaml_with_egress(
        routing,
        proxy_tag,
        tun_mode,
        id_to_yaml_name,
        valid_targets,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn push_mihomo_provider<E>(
    out: &mut String,
    provider_name: &str,
    behavior: &str,
    format: &str,
    remote_url: &str,
    relative_path: &str,
    quote_url: bool,
    resolve: &RulesetSource<'_, E>,
) -> Result<(), E> {
    out.push_str(&format!("  {provider_name}:\n"));
    if let Some(verified_path) = resolve(provider_name)? {
        let path_str = verified_path.to_string_lossy();
        out.push_str("    type: file\n");
        out.push_str(&format!("    behavior: {behavior}\n"));
        out.push_str("    format: yaml\n");
        out.push_str(&format!(
            "    path: \"{}\"\n",
            escape_yaml_rule_scalar(&path_str)
        ));
    } else {
        out.push_str("    type: http\n");
        out.push_str(&format!("    behavior: {behavior}\n"));
        out.push_str(&format!("    format: {format}\n"));
        if quote_url {
            out.push_str(&format!(
                "    url: \"{}\"\n",
                escape_yaml_rule_scalar(remote_url)
            ));
        } else {
            out.push_str(&format!("    url: {remote_url}\n"));
        }
        out.push_str(&format!("    path: {relative_path}\n"));
        out.push_str("    interval: 86400\n");
    }
    Ok(())
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules with TUN scoping, valid target
/// mapping, and optional IPv4-only egress IPv6 rejection.
///
/// Calling without a verified ruleset map produces commit-pinned HTTP URLs only as an
/// intermediate plan; `CoreManager::start` verifies every locked ruleset against
/// `rulesets.lock.json` and rewrites it to `type: file` before writing or starting mihomo.
pub fn generate_mihomo_rules_yaml_with_egress(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    id_to_yaml_name: Option<&HashMap<String, String>>,
    valid_targets: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
) -> String {
    let Ok(rendered) = render_mihomo_rules(
        routing,
        proxy_tag,
        tun_mode,
        id_to_yaml_name,
        valid_targets,
        ipv4_only_egress,
        &remote_ruleset,
    );
    rendered
}

/// Generates Mihomo (Clash.Meta) YAML rule-providers and rules using verified local file paths
/// for default locked providers when `verified_rulesets` is `Some`. Fails closed if any required
/// locked key is absent from `verified_rulesets`.
pub fn generate_mihomo_rules_yaml_with_verified_rulesets(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    id_to_yaml_name: Option<&HashMap<String, String>>,
    valid_targets: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
    verified_rulesets: Option<&BTreeMap<String, PathBuf>>,
) -> Result<String, String> {
    let Some(paths) = verified_rulesets else {
        return Ok(generate_mihomo_rules_yaml_with_egress(
            routing,
            proxy_tag,
            tun_mode,
            id_to_yaml_name,
            valid_targets,
            ipv4_only_egress,
        ));
    };
    render_mihomo_rules(
        routing,
        proxy_tag,
        tun_mode,
        id_to_yaml_name,
        valid_targets,
        ipv4_only_egress,
        &|provider_name| {
            let lookup_key = mihomo_lock_key_for_provider(provider_name).unwrap_or(provider_name);
            let path = paths.get(lookup_key).ok_or_else(|| {
                format!(
                    "Missing verified local ruleset '{lookup_key}' required for provider '{provider_name}'"
                )
            })?;
            Ok(Some(path.as_path()))
        },
    )
}

fn append_mihomo_private_direct_rules(out: &mut String) {
    out.push_str("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,::1/128,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,fc00::/7,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,fe80::/10,DIRECT,no-resolve\n");
}

fn render_mihomo_rules<E>(
    routing: &RoutingSettings,
    proxy_tag: &str,
    tun_mode: bool,
    id_to_yaml_name: Option<&HashMap<String, String>>,
    valid_targets: Option<&HashSet<String>>,
    ipv4_only_egress: bool,
    resolve: &RulesetSource<'_, E>,
) -> Result<String, E> {
    let mut out = String::new();

    let mut extra_geosite_tags = BTreeSet::new();
    let mut extra_geoip_tags = BTreeSet::new();
    let ordered_custom_rules = sorted_custom_rules(&routing.custom_rules);
    if routing.mode == RoutingMode::Rule {
        for item in &ordered_custom_rules {
            let clean_pat = item.pattern.trim();
            if !item.enabled || clean_pat.is_empty() {
                continue;
            }
            match item.rule_type {
                RuleType::GeoSite => {
                    extra_geosite_tags.insert(normalize_geosite_tag(clean_pat));
                }
                RuleType::GeoIp => {
                    extra_geoip_tags.insert(normalize_geoip_tag(clean_pat));
                }
                _ => {}
            }
        }
    }

    // 1. rule-providers (when in Rule mode)
    if routing.mode == RoutingMode::Rule
        && (routing.ads_block
            || routing.cn_direct
            || !extra_geosite_tags.is_empty()
            || !extra_geoip_tags.is_empty())
    {
        out.push_str("rule-providers:\n");
        let mut emitted_providers = BTreeSet::new();
        if routing.ads_block {
            emitted_providers.insert("ads-domain".to_string());
            let ads_url = pinned_url("clash-reject-txt").unwrap_or(
                "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/reject.txt",
            );
            push_mihomo_provider(
                &mut out,
                "ads-domain",
                "domain",
                "yaml",
                ads_url,
                "./ruleset/ads-domain.yaml",
                false,
                resolve,
            )?;
        }
        if routing.cn_direct {
            // Fail-closed policy (WP-06 / WP-09 docs): custom `ruleset_mirror_base` URLs are
            // still SHA-256 verified against `rulesets.lock.json` by `CoreManager::start` before
            // being rewritten to `type: file`; mismatches (including unpinned `.mrs`) never reach the core.
            let custom_mirror =
                normalize_ruleset_mirror_base(routing.ruleset_mirror_base.as_deref());
            emitted_providers.insert("cn-domain".to_string());
            if let Some(ref base) = custom_mirror {
                let mirror_url = format!("{base}/geosite-cn.mrs");
                push_mihomo_provider(
                    &mut out,
                    "cn-domain",
                    "domain",
                    "mrs",
                    &mirror_url,
                    "./ruleset/cn-domain.mrs",
                    true,
                    resolve,
                )?;
            } else {
                let cn_domain_url = pinned_url("clash-direct-txt").unwrap_or(
                    "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/direct.txt",
                );
                push_mihomo_provider(
                    &mut out,
                    "cn-domain",
                    "domain",
                    "yaml",
                    cn_domain_url,
                    "./ruleset/cn-domain.yaml",
                    false,
                    resolve,
                )?;
            }
            emitted_providers.insert("cn-ip".to_string());
            if let Some(ref base) = custom_mirror {
                let mirror_url = format!("{base}/geoip-cn.mrs");
                push_mihomo_provider(
                    &mut out,
                    "cn-ip",
                    "ipcidr",
                    "mrs",
                    &mirror_url,
                    "./ruleset/cn-ip.mrs",
                    true,
                    resolve,
                )?;
            } else {
                let cn_ip_url = pinned_url("clash-cncidr-txt").unwrap_or(
                    "https://testingcf.jsdelivr.net/gh/Loyalsoldier/clash-rules@30fbf8585645132258e97196428d88d73ec7d87e/cncidr.txt",
                );
                push_mihomo_provider(
                    &mut out,
                    "cn-ip",
                    "ipcidr",
                    "yaml",
                    cn_ip_url,
                    "./ruleset/cn-ip.yaml",
                    false,
                    resolve,
                )?;
            }
        }
        for tag in &extra_geosite_tags {
            let valid_tag = !tag.is_empty()
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if !valid_tag || !emitted_providers.insert(tag.clone()) {
                continue;
            }
            let name = tag.strip_prefix("geosite-").unwrap_or(tag);
            let file_name = if tag == "geosite-ads" {
                "category-ads-all"
            } else {
                name
            };
            let url = format!(
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_META_COMMIT}/geo/geosite/{file_name}.yaml"
            );
            let rel_path = format!("./ruleset/{tag}.yaml");
            push_mihomo_provider(
                &mut out, tag, "domain", "yaml", &url, &rel_path, false, resolve,
            )?;
        }
        for tag in &extra_geoip_tags {
            let valid_tag = !tag.is_empty()
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if !valid_tag || !emitted_providers.insert(tag.clone()) {
                continue;
            }
            let name = tag.strip_prefix("geoip-").unwrap_or(tag);
            let url = format!(
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@{META_RULES_META_COMMIT}/geo/geoip/{name}.yaml"
            );
            let rel_path = format!("./ruleset/{tag}.yaml");
            push_mihomo_provider(
                &mut out, tag, "ipcidr", "yaml", &url, &rel_path, false, resolve,
            )?;
        }
    }

    // 2. rules
    out.push_str("rules:\n");
    if tun_mode && routing.mode != RoutingMode::Direct {
        // Scope self/core process bypass strictly to TUN inbound so explicit mixed-in
        // latency probes and proxied subscription refreshes still traverse the proxy.
        for proc_name in tun_bypass_processes() {
            out.push_str(&format!(
                "  - \"AND,((IN-TYPE,TUN),(PROCESS-NAME,{})),DIRECT\"\n",
                escape_yaml_rule_scalar(proc_name)
            ));
        }
    }
    match routing.mode {
        RoutingMode::Direct => {
            out.push_str("  - MATCH,DIRECT\n");
        }
        RoutingMode::Global => {
            if routing.private_direct {
                append_mihomo_private_direct_rules(&mut out);
            }
            if ipv4_only_egress {
                out.push_str("  - IP-CIDR6,::/0,REJECT,no-resolve\n");
            }
            out.push_str(&format!("  - MATCH,{}\n", proxy_tag));
        }
        RoutingMode::Rule => {
            if routing.private_direct {
                append_mihomo_private_direct_rules(&mut out);
            }

            for item in &ordered_custom_rules {
                let clean_pat = item.pattern.trim();
                if !item.enabled || clean_pat.is_empty() {
                    continue;
                }
                let target: &str = match &item.action {
                    RuleAction::Proxy => proxy_tag,
                    RuleAction::Direct => "DIRECT",
                    RuleAction::Block => "REJECT",
                    RuleAction::Tag(t) => {
                        let mapped = id_to_yaml_name
                            .and_then(|m| m.get(t.as_str()).map(String::as_str))
                            .unwrap_or(t);
                        if let Some(allowed) = valid_targets {
                            if allowed.contains(mapped)
                                || matches!(
                                    mapped,
                                    "DIRECT" | "REJECT" | "PROXY" | "AUTO" | "FALLBACK"
                                )
                            {
                                mapped
                            } else {
                                proxy_tag
                            }
                        } else {
                            mapped
                        }
                    }
                };
                let target = if target.contains([',', '\r', '\n']) {
                    proxy_tag
                } else {
                    target
                };

                let clean_pat_single = clean_pat.replace(['\r', '\n'], "");
                let clean_pat = clean_pat_single.trim();
                if clean_pat.is_empty() {
                    continue;
                }
                let line = match item.rule_type {
                    RuleType::Domain => {
                        if clean_pat.contains(',') {
                            continue;
                        }
                        format!(
                            "  - \"DOMAIN,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::DomainSuffix => {
                        if clean_pat.contains(',') {
                            continue;
                        }
                        format!(
                            "  - \"DOMAIN-SUFFIX,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat.trim_start_matches('.')),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::DomainKeyword => {
                        if clean_pat.contains(',') {
                            continue;
                        }
                        format!(
                            "  - \"DOMAIN-KEYWORD,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::DomainRegex => {
                        // Quote YAML rule so regex quantifiers like `{1,3}` never break YAML parsing
                        format!(
                            "  - \"DOMAIN-REGEX,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::IpCidr => {
                        let Some(cidr) = normalize_ip_cidr(clean_pat) else {
                            continue;
                        };
                        let rule_kw = if cidr.contains(':') {
                            "IP-CIDR6"
                        } else {
                            "IP-CIDR"
                        };
                        format!(
                            "  - \"{rule_kw},{cidr},{},no-resolve\"\n",
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::ProcessName => {
                        if clean_pat.contains(',') {
                            continue;
                        }
                        format!(
                            "  - \"PROCESS-NAME,{},{}\"\n",
                            escape_yaml_rule_scalar(clean_pat),
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::Port => {
                        let mut lines = String::new();
                        for part in clean_pat
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let normalized = part.replace(':', "-");
                            let valid = if let Ok(p) = normalized.parse::<u16>() {
                                p > 0
                            } else if let Some((a, b)) = normalized.split_once('-') {
                                matches!(
                                    (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
                                    (Ok(s), Ok(e)) if s > 0 && s <= e
                                )
                            } else {
                                false
                            };
                            if valid {
                                lines.push_str(&format!(
                                    "  - \"DST-PORT,{},{}\"\n",
                                    normalized,
                                    escape_yaml_rule_scalar(target)
                                ));
                            }
                        }
                        lines
                    }
                    RuleType::GeoSite => {
                        let tag = normalize_geosite_tag(clean_pat);
                        if !tag
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        {
                            continue;
                        }
                        format!(
                            "  - \"RULE-SET,{tag},{}\"\n",
                            escape_yaml_rule_scalar(target)
                        )
                    }
                    RuleType::GeoIp => {
                        let tag = normalize_geoip_tag(clean_pat);
                        if !tag
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        {
                            continue;
                        }
                        format!(
                            "  - \"RULE-SET,{tag},{},no-resolve\"\n",
                            escape_yaml_rule_scalar(target)
                        )
                    }
                };
                out.push_str(&line);
            }

            if routing.scene_routing_enabled {
                for scene in routing.scene_groups.iter().filter(|g| g.enabled) {
                    // Always route through the Mihomo `select` scene group whenever it exists in
                    // `proxy-groups` (including initial Direct/Block scenes) so runtime Clash API
                    // hot-switching between Direct/Block/Auto/Node takes effect immediately.
                    let target = if valid_targets.is_some_and(|vt| !vt.contains(scene.id.as_str()))
                    {
                        match scene.target_mode {
                            crate::model::routing::SceneTargetMode::Direct => "DIRECT",
                            crate::model::routing::SceneTargetMode::Block => "REJECT",
                            crate::model::routing::SceneTargetMode::Auto
                            | crate::model::routing::SceneTargetMode::Node => proxy_tag,
                        }
                    } else {
                        scene.id.as_str()
                    };
                    for d in &scene.builtin_domains {
                        let cleaned = d
                            .trim()
                            .trim_start_matches('.')
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if cleaned.is_empty()
                            || cleaned
                                .chars()
                                .any(|c| c.is_whitespace() || c.is_control() || c == ',')
                        {
                            continue;
                        }
                        out.push_str(&format!(
                            "  - \"DOMAIN-SUFFIX,{},{}\"\n",
                            escape_yaml_rule_scalar(&cleaned),
                            escape_yaml_rule_scalar(target)
                        ));
                    }
                }
            }

            if routing.ads_block {
                out.push_str("  - RULE-SET,ads-domain,REJECT\n");
            }
            if routing.cn_direct {
                out.push_str("  - RULE-SET,cn-domain,DIRECT\n");
                out.push_str("  - RULE-SET,cn-ip,DIRECT,no-resolve\n");
            }
            if ipv4_only_egress {
                out.push_str("  - IP-CIDR6,::/0,REJECT,no-resolve\n");
            }

            let final_target = resolve_rule_mode_final(routing, proxy_tag, "DIRECT", "REJECT");
            out.push_str(&format!("  - MATCH,{}\n", final_target));
        }
    }

    Ok(out)
}
