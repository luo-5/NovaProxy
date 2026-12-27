use super::*;
fn rule_preset(s: &AppState, command: RulePreset) -> Result<Value> {
    use crate::service::routing_presets::{RoutingPreset, PRESETS};
    let (name, dry_run) = match command {
        RulePreset::Ls => {
            return Ok(Value::Array(
                PRESETS
                    .iter()
                    .map(|p| {
                        json!({
                            "name": p.name,
                            "rule": p.rule_count(),
                            "action": p.action.as_str(),
                            "note": p.note,
                        })
                    })
                    .collect(),
            ))
        }
        RulePreset::Preview { name } => (name, true),
        RulePreset::Apply { name, dry_run } => (name, dry_run),
    };
    let preset =
        RoutingPreset::find(&name).ok_or_else(|| invalid("未知规则模板，请运行 rule preset ls"))?;
    let rules = preset.merge(&s.db, dry_run)?;
    let added = if dry_run { 0 } else { rules.len() };
    if added > 0 {
        s.core_manager.mark_config_dirty();
    }
    Ok(json!({
        "name": preset.name,
        "dry_run": dry_run,
        "added": added,
        "skipped": preset.rule_count() - rules.len(),
        "rules": rules.iter().map(|r| json!({
            "type": r.rule_type.as_str(),
            "pattern": r.pattern,
            "action": r.action.as_str(),
            "sort_order": r.sort_order,
        })).collect::<Vec<_>>(),
        "requires_restart": added > 0 && running(s),
    }))
}

fn expectation_error(code: String) -> Error {
    match code.as_str() {
        "expect:invalid" => invalid("请输入有效的域名或 IP、非零端口和简短的分组名或备注"),
        "expect:full" => invalid("最多可保存 64 条路由预期"),
        "expect:missing" => invalid("找不到这条路由预期，请核对序号或完整 ID"),
        _ => failed("无法读取路由设置或保存预期"),
    }
}

fn clean_example(item: &mut RoutingExpectation) {
    for field in [&mut item.note, &mut item.expected_target_group]
        .into_iter()
        .flatten()
    {
        *field = output::clean(field);
    }
}

async fn expectations(s: &AppState, command: RuleExpect) -> Result<Value> {
    use crate::service::expectations::{self, Edit};
    let change = match command {
        RuleExpect::Ls => Edit::List,
        RuleExpect::Rm { index_or_id } => Edit::Remove(index_or_id),
        RuleExpect::Add {
            target,
            action,
            port,
            proto,
            group,
            note,
        } => Edit::Add(RoutingExpectation {
            id: String::new(),
            target,
            port,
            proto: parse(json!(proto))?,
            expected_action: parse(json!(action))?,
            expected_target_group: group,
            note,
        }),
        RuleExpect::Check { core } => {
            let mut results = expectations::check(s, true, parse(json!(core))?)
                .await
                .map_err(expectation_error)?;
            let mut matched = 0;
            let mut changed = 0;
            let mut indeterminate = 0;
            for result in &mut results {
                clean_example(&mut result.expectation);
                if let Some(group) = &mut result.actual_group {
                    *group = output::clean(group);
                }
                match result.verdict {
                    ExpectationVerdict::Matched => matched += 1,
                    ExpectationVerdict::Changed => changed += 1,
                    ExpectationVerdict::Indeterminate => indeterminate += 1,
                }
            }
            return Ok(
                json!({"offline_only":true,"total":results.len(),"matched":matched,"changed":changed,
                "indeterminate":indeterminate,"results":results}),
            );
        }
    };
    let added = matches!(change, Edit::Add(_));
    let removed = matches!(change, Edit::Remove(_));
    let mut items = expectations::edit(s, true, change)
        .await
        .map_err(expectation_error)?;
    if removed {
        return Ok(json!("路由预期已删除"));
    }
    items.iter_mut().for_each(clean_example);
    if added {
        return Ok(json!(items.last()));
    }
    Ok(json!(items))
}

pub async fn rule(s: &AppState, r: Rule) -> Result<Value> {
    let db = &s.db;
    match r {
        Rule::Expect(cmd) => expectations(s, cmd).await,
        Rule::Preset(cmd) => rule_preset(s, cmd),
        Rule::Ls => {
            let rows = db
                .list_routing_rules()?
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    json!({
                        "index": i+1,
                        "id": r.id,
                        "enabled": r.enabled,
                        "type": r.rule_type.as_str(),
                        "pattern": output::clean(&r.pattern),
                        "action": r.action.as_str(),
                        "note": r.description.as_deref().map(output::clean),
                    })
                })
                .collect();
            Ok(Value::Array(rows))
        }
        Rule::Add {
            kind,
            value,
            action,
            note,
            disabled,
        } => {
            let rule_type = RuleType::from_str_lossy(&kind.replace('-', "_"));
            if value.trim().is_empty() || value.chars().any(char::is_control) || value.contains(',')
            {
                return Err(invalid("匹配值无效"));
            }
            if rule_type == RuleType::Port && !value.parse::<u16>().is_ok_and(|v| v > 0) {
                return Err(invalid("端口无效"));
            }
            if rule_type == RuleType::IpCidr {
                let (ip, bits) = value
                    .split_once('/')
                    .ok_or_else(|| invalid("CIDR 格式错误"))?;
                if !ip.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                    bits.parse::<u8>()
                        .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
                }) {
                    return Err(invalid("CIDR 格式错误"));
                }
            }
            let item = RuleItem {
                id: uuid::Uuid::new_v4().to_string(),
                enabled: !disabled,
                rule_type,
                pattern: value,
                action: parse(json!({"type":action}))?,
                description: note,
                sort_order: db
                    .list_routing_rules()?
                    .last()
                    .map_or(0, |r| r.sort_order.saturating_add(1)),
            };
            db.upsert_routing_rule(&item)?;
            s.core_manager.mark_config_dirty();
            let mut saved = json!(item);
            saved["pattern"] = json!(output::clean(&item.pattern));
            saved["description"] = json!(item.description.as_deref().map(output::clean));
            Ok(saved)
        }
        Rule::Rm { index_or_id: q } => {
            let rules = db.list_routing_rules()?;
            let r = selector::select(&rules, &q, |r| (&r.id, ""))?;
            db.delete_routing_rule(&r.id)?;
            s.core_manager.mark_config_dirty();
            Ok(json!("规则已删除"))
        }
        Rule::Test {
            target,
            port,
            proto,
            process,
        } => {
            if port == 0 {
                return Err(invalid("端口无效"));
            }
            let input = crate::generator::rule_simulator::RuleSimulationInput {
                query: target,
                port: Some(port),
                process_name: process,
            };
            let mut v = json!(shared::simulate_routing_rule_impl(true, s, input)
                .await
                .map_err(|_| invalid("目标无效"))?);
            output::redact(&mut v);
            v["protocol"] = json!(proto);
            Ok(v)
        }
    }
}

pub async fn scene(s: &AppState, c: Scene) -> Result<Value> {
    let mut r = s.db.get_routing_settings()?;
    let before = r.clone();
    if r.scene_groups.is_empty() {
        r.scene_groups = default_scene_groups();
    }
    r.scene_groups = crate::model::routing::normalize_scene_groups(&r.scene_groups);
    match c {
        Scene::Ls => {
            let groups = s.db.list_groups()?;
            let nodes = s.db.list_nodes()?;
            Ok(json!(r.scene_groups.iter().map(|g|json!({
                "id": g.id,
                "name": output::clean(&g.name),
                "enabled": g.enabled,
                "routing": r.scene_routing_enabled,
                "target": g.target_mode,
                "group_id": g.target_group_id,
                "node_id": g.target_node_id,
                "group":groups.iter().find(|v|Some(&v.id)==g.target_group_id.as_ref()).map(|v|output::clean(&v.name)),
                "node": nodes.iter().find(|v|Some(&v.id)==g.target_node_id.as_ref()).map(|v|output::clean(&v.name)),
            })).collect::<Vec<_>>()))
        }
        Scene::Enable | Scene::Disable => {
            r.scene_routing_enabled = matches!(c, Scene::Enable);
            s.db.save_scene_changes(before, r.clone())?;
            s.core_manager.mark_config_dirty();
            Ok(json!({"enabled":r.scene_routing_enabled,"requires_restart":running(s)}))
        }
        Scene::Set {
            scene_id,
            group,
            target,
            node,
        } => {
            let id = node.map(|q| node_id(s, &q)).transpose()?;
            let group_id = if let Some(q) = group {
                Some(super::group::find(&s.db.list_groups()?, &q)?.id.clone())
            } else {
                None
            };
            let mut result = shared::switch_scene_group_target_impl(
                s,
                scene_id,
                parse(json!(target))?,
                id,
                group_id,
            )
            .await
            .map_err(|_| invalid("场景或目标无效"))?;
            result.target_label = output::clean(&result.target_label);
            Ok(json!(result))
        }
    }
}

fn field(k: &str) -> (&str, String) {
    let (group, key) = match k {
        "dns.remote" => ("dns", "remote_dns"),
        "dns.domestic" => ("dns", "domestic_dns"),
        "dns.fallback" => ("dns", "fallback_dns"),
        _ if k.starts_with("dns.") => ("dns", &k[4..]),
        "ruleset-mirror" | "routing.ruleset-mirror" | "routing.ruleset-mirror-base" => {
            ("routing", "ruleset_mirror_base")
        }
        "scene-routing" | "routing.scene-routing" | "routing.scene-routing-enabled" => {
            ("routing", "scene_routing_enabled")
        }
        "mode" | "routing.mode" => ("app", "routing_mode"),
        _ if k.starts_with("routing.") => ("routing", &k[8..]),
        "sysproxy" => ("app", "system_proxy"),
        "tun" => ("app", "tun_mode"),
        "core" => ("app", "preferred_core"),
        "verbose" => ("app", "verbose_diagnostics"),
        "failover" => ("app", "auto_failover_enabled"),
        "failover-threshold" => ("app", "failover_failure_threshold"),
        "exit-check" => ("app", "exit_check_enabled"),
        "rule-simulator" => ("app", "rule_simulator_enabled"),
        _ => ("app", k),
    };
    (group, key.replace('-', "_"))
}

pub async fn config(rt: &Runtime, c: Config) -> Result<Value> {
    let s = &rt.state;
    let db = &s.db;
    let mut data = json!({
        "app": db.get_app_settings()?,
        "dns": db.get_dns_settings()?,
        "routing": db.get_routing_settings()?,
    });
    match c {
        Config::Show => {
            output::redact(&mut data);
            Ok(data)
        }
        Config::Path => Ok(json!({
            "data": s.app_data_dir,
            "database": s.app_data_dir.join("novaproxy.db"),
            "logs": s.app_data_dir.join("logs"),
            "cores": s.core_manager.cores_dir(),
            "override": s.core_manager.effective_updater_cores_dir(),
            "socket": rt.socket,
            "key_mode": rt.mode,
            "key_path": rt.key_path,
        })),
        Config::Preview { core } => {
            let text = shared::generate_effective_runtime_config_preview(s, parse(json!(core))?)
                .await
                .safe("无法生成配置，请检查节点和核心")?;
            let is_json = text.trim_start().starts_with('{');
            let mut config: Value = if is_json {
                serde_json::from_str(&text).safe("配置无法安全显示")?
            } else {
                serde_yaml::from_str(&text).safe("配置无法安全显示")?
            };
            output::redact(&mut config);
            let preview = if is_json {
                serde_json::to_string_pretty(&config).safe("配置编码错误")?
            } else {
                serde_yaml::to_string(&config).safe("配置编码错误")?
            };
            Ok(json!(preview))
        }
        Config::Get { key } => {
            let (g, k) = field(&key);
            output::redact(&mut data);
            data[g].get(k).cloned().ok_or_else(|| invalid("未知配置键"))
        }
        Config::Set { key, value } => {
            let (g, k) = field(&key);
            let prev = data[g].get(&k).ok_or_else(|| invalid("未知配置键"))?;
            let v = match k.as_str() {
                "preferred_core" if value == "auto" => Value::Null,
                "ruleset_mirror_base" if value.is_empty() => Value::Null,
                "ruleset_mirror_base" => json!(
                    crate::generator::routing::normalize_ruleset_mirror_base(Some(&value))
                        .ok_or_else(|| invalid("镜像 URL 无效"))?
                ),
                "remote_dns" | "domestic_dns" | "fallback_dns" => {
                    let servers: Vec<&str> = value
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if servers.is_empty()
                        || servers
                            .iter()
                            .any(|s| s.chars().any(|c| c.is_control() || c.is_whitespace()))
                    {
                        return Err(invalid("至少需要一个有效的 DNS 服务器地址"));
                    }
                    json!(servers)
                }
                "default_outbound" => {
                    let trimmed = value.trim();
                    if !matches!(trimmed, "proxy" | "direct" | "block") {
                        return Err(invalid("默认出站必须为 proxy、direct 或 block"));
                    }
                    json!(trimmed)
                }
                _ if prev.is_boolean() => json!(match value.as_str() {
                    "true" | "on" | "1" => true,
                    "false" | "off" | "0" => false,
                    _ => return Err(invalid("需要布尔值")),
                }),
                _ if prev.is_string()
                    || matches!(k.as_str(), "clash_api_secret" | "preferred_core") =>
                {
                    json!(value)
                }
                _ => serde_json::from_str(&value).map_err(|_| invalid("配置值无效"))?,
            };
            if k == "scene_routing_enabled" {
                return scene(
                    s,
                    if v == true {
                        Scene::Enable
                    } else {
                        Scene::Disable
                    },
                )
                .await;
            }
            data[g][&k] = v.clone();
            match g {
                "app" => {
                    patch(s, json!({(k):v}))?;
                }
                "routing" => db.save_routing_settings(&parse(data[g].take())?)?,
                _ => db.save_dns_settings(&parse(data[g].take())?)?,
            }
            if g != "app" {
                s.core_manager.mark_config_dirty()
            }
            Ok(
                json!({"saved":true,"requires_restart":running(s)&&s.core_manager.is_config_dirty()}),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_command_preview_apply_and_json_agree() {
        let root = crate::test_support::WorkDir::new();
        let state = Runtime::for_test(&root.0).state;
        let execute = |args: &[&str]| {
            let parsed = Cli::try_parse_from(
                ["novaproxy-cli", "--json", "rule", "preset"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
            .unwrap();
            assert!(parsed.json);
            let Some(Cmd::Rule(Rule::Preset(preset))) = parsed.cmd else {
                panic!("expected rule preset command");
            };
            rule_preset(&state, preset)
        };
        let listed = execute(&["ls"]).unwrap();
        assert!(listed
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "dev"));
        let preview = execute(&["preview", "dev"]).unwrap();
        assert_eq!(execute(&["apply", "dev", "--dry-run"]).unwrap(), preview);
        assert_eq!(preview["dry_run"], true);
        assert_eq!(preview["added"], 0);
        assert!(state.db.list_routing_rules().unwrap().is_empty());
        let applied = execute(&["apply", "dev"]).unwrap();
        assert_eq!(applied["rules"], preview["rules"]);
        assert_eq!(applied["added"], applied["rules"].as_array().unwrap().len());
        assert_eq!(execute(&["apply", "dev"]).unwrap()["added"], 0);
        assert!(execute(&["apply", "unknown"]).is_err());
    }

    #[tokio::test]
    async fn rule_previews_hide_embedded_subscription_urls_without_mutating_storage() {
        let root = crate::test_support::WorkDir::new();
        let state = Runtime::for_test(&root.0).state;
        let secret = "https://example.org/private-source?token=fixture";
        let added = rule(
            &state,
            Rule::Add {
                kind: "domain".into(),
                value: "example.org".into(),
                action: "direct".into(),
                note: Some(format!("来自 {secret}")),
                disabled: false,
            },
        )
        .await
        .unwrap();
        let list = rule(&state, Rule::Ls).await.unwrap();
        for response in [added, list] {
            assert!(!response.to_string().contains("private-source"));
        }
        assert_eq!(
            state.db.list_routing_rules().unwrap()[0].description,
            Some(format!("来自 {secret}"))
        );
    }

    #[tokio::test]
    async fn config_set_rejects_empty_dns_and_supports_full_dns_and_routing_keys() {
        let root = crate::test_support::WorkDir::new();
        let rt = Runtime::for_test(&root.0);

        for bad_dns in ["", " , ", "1.1.1.1 bad", "1.1.1.1\n8.8.8.8"] {
            assert!(
                config(
                    &rt,
                    Config::Set {
                        key: "dns.remote".into(),
                        value: bad_dns.into(),
                    }
                )
                .await
                .is_err(),
                "expected invalid dns.remote '{bad_dns}' to be rejected"
            );
        }

        config(
            &rt,
            Config::Set {
                key: "dns.remote".into(),
                value: "https://1.1.1.1/dns-query, ".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            rt.state.db.get_dns_settings().unwrap().remote_dns,
            vec!["https://1.1.1.1/dns-query".to_string()]
        );
        assert_eq!(
            config(
                &rt,
                Config::Get {
                    key: "dns.remote".into()
                }
            )
            .await
            .unwrap(),
            json!(["https://1.1.1.1/***"])
        );

        for (key, val, expected) in [
            ("dns.disable-ipv6", "true", json!(true)),
            ("dns.auto-adapt-node-dns", "false", json!(false)),
            ("routing.private-direct", "false", json!(false)),
            ("routing.cn-direct", "false", json!(false)),
            ("routing.ads-block", "false", json!(false)),
            ("routing.default-outbound", "direct", json!("direct")),
        ] {
            config(
                &rt,
                Config::Set {
                    key: key.into(),
                    value: val.into(),
                },
            )
            .await
            .unwrap();
            assert_eq!(
                config(&rt, Config::Get { key: key.into() }).await.unwrap(),
                expected,
                "{key}"
            );
        }

        assert!(config(
            &rt,
            Config::Set {
                key: "routing.default-outbound".into(),
                value: "invalid".into(),
            }
        )
        .await
        .is_err());
    }
}
