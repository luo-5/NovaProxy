use super::*;
pub use crate::monitor::logs::terminal::clean;
use unicode_width::UnicodeWidthStr;

pub fn redact(v: &mut Value) {
    crate::monitor::redact_json_value(v);
    fn scrub(v: &mut Value) {
        match v {
            Value::Object(o) => {
                for (key, val) in o {
                    if matches!(
                        key.as_str(),
                        "headers"
                            | "extra_headers"
                            | "extra_args"
                            | "torrc"
                            | "user"
                            | "plugin-opts"
                            | "authentication"
                            | "users"
                            | "header"
                            | "pre_shared_key"
                            | "pre-shared-key"
                            | "plugin_opts"
                            | "protocol_param"
                            | "obfs_param"
                            | "auth_str"
                            | "user_info"
                            | "private_key_path"
                            | "path"
                            | "allow_lan_username"
                            | "username"
                            | "encryption"
                    ) && !val.is_null()
                    {
                        *val = json!("***")
                    } else {
                        scrub(val)
                    }
                }
            }
            Value::Array(a) => a.iter_mut().for_each(scrub),
            Value::String(s) if s.contains("://") => {
                if let Ok(u) = url::Url::parse(s) {
                    if let Some(host) = u.host_str() {
                        *s = format!("{}://{host}/***", u.scheme())
                    }
                }
            }
            _ => {}
        }
    }
    scrub(v)
}

pub fn text(v: &Value) -> String {
    match v {
        Value::Null => "–".to_string(),
        Value::Bool(value) => if *value { "是" } else { "否" }.into(),
        Value::String(s) => s.chars().filter(|c| !c.is_control()).collect(),
        _ => v.to_string(),
    }
}

// Only translate known protocol fields, never names, rule patterns or JSON.
fn label(v: &Value) -> String {
    match v.as_str() {
        Some("mode") => "路由模式",
        Some("proxy") => "代理",
        Some("direct") => "直连",
        Some("block" | "blocked") => "已阻止",
        Some("tag") => "指定出站",
        Some("unknown") => "未确定",
        Some("domain") => "域名",
        Some("domain_suffix") => "域名后缀",
        Some("domain_regex") => "域名正则",
        Some("domain_keyword") => "域名关键词",
        Some("port") => "端口",
        Some("process" | "process_name") => "进程",
        Some("ip_cidr") => "IP 网段",
        Some("ipv4") => "IPv4",
        Some("ipv6") => "IPv6",
        Some("selector") => "手动选择",
        Some("fallback") => "故障转移",
        Some("urltest") => "自动测速",
        Some("loadbalance") => "负载均衡",
        Some("valid") => "有效",
        Some("missing") => "未缓存",
        Some("corrupt") => "已损坏",
        Some("ipv6_disabled") => "已关闭 IPv6",
        Some("dns_ipv4_only") => "DNS 仅解析 IPv4",
        Some("node_ipv4_only" | "ipv4_only_egress") => "节点仅使用 IPv4 出站",
        Some("private_direct") => "内网直连",
        Some("custom_rule") => "自定义规则",
        Some("custom_rule_ruleset") => "自定义规则集",
        Some("scene_group") => "场景分流",
        Some("xray_ads") => "Xray 广告拦截",
        Some("xray_cn" | "geoip_cn") => "中国大陆直连",
        Some("default_outbound") => "默认出站",
        Some("ok") => "正常",
        Some("unresolved") => "找不到前置节点",
        Some("cycle") => "循环引用",
        Some("depth_limit") => "超出链路深度限制",
        Some("dns_inconsistent") => "解析结果不一致",
        Some("dns_failed") => "解析失败",
        Some("udp_unverified") => "未验证 UDP 连通性",
        Some("tcp_connected") => "TCP 连接成功",
        Some("tcp_failed") => "TCP 连接失败",
        _ => return text(v),
    }
    .into()
}

fn direct_percent(stats: &Value) -> u64 {
    if stats["proxy"] == 0 && stats["direct"] == 0 {
        return 0;
    }
    100u64.saturating_sub(stats["proxy_percent"].as_u64().unwrap_or_default())
}

fn bytes(v: &Value) -> String {
    let mut n = v.as_u64().unwrap_or(0) as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"] {
        if n < 1024.0 {
            return format!("{n:.1} {unit}");
        }
        n /= 1024.0
    }
    format!("{n:.1} PiB")
}

fn usage(used: &Value, total: &Value) -> String {
    let Some(quota) = total.as_u64().filter(|&n| n != 0) else {
        return bytes(used);
    };
    let pct =
        (u128::from(used.as_u64().unwrap_or_default()) * 100 / u128::from(quota)).min(100) as usize;
    format!(
        "{} / {} [{}{}] {pct}%",
        bytes(used),
        bytes(total),
        "█".repeat(pct / 10),
        "░".repeat(10 - pct / 10)
    )
}

fn table(rows: &[Value], color: bool) -> String {
    let Some(r) = rows.first() else {
        return "（空）".into();
    };
    if r.is_string() {
        return rows.iter().map(text).collect::<Vec<_>>().join("\n");
    }
    let columns = &[
        ("index", "#"),
        ("current", "*"),
        ("key", "规则集"),
        ("size", "字节"),
        ("cached", "缓存"),
        ("status", "状态"),
        ("mirror", "镜像"),
        ("filter", "过滤"),
        ("exclude", "排除"),
        ("now", "当前节点"),
        ("group", "策略组"),
        ("interval", "间隔"),
        ("proxy", "代理"),
        ("allow_http", "HTTP"),
        ("name", "名称"),
        ("protocol", "协议"),
        ("address", "地址"),
        ("latency", "延迟"),
        ("subscription", "订阅"),
        ("nodes", "节点"),
        ("before", "原数量"),
        ("groups", "分组"),
        ("used", "流量"),
        ("expire", "到期"),
        ("updated", "更新"),
        ("url", "链接"),
        ("error", "错误"),
        ("core", "核心"),
        ("installed", "已安装"),
        ("version", "版本"),
        ("latest", "最新"),
        ("new_version", "更新版本"),
        ("path", "路径"),
        ("cap_net_admin", "NET_ADMIN"),
        ("enabled", "启用"),
        ("type", "类型"),
        ("pattern", "匹配"),
        ("action", "动作"),
        ("note", "备注"),
        ("routing", "分流"),
        ("target", "目标"),
        ("node", "节点"),
        ("host", "主机"),
        ("port", "端口"),
        ("network", "网络"),
        ("rule", "规则"),
        ("chains", "出站"),
        ("up", "↑"),
        ("down", "↓"),
        ("age", "秒"),
    ];
    let mut fields: Vec<_> = columns
        .iter()
        .copied()
        .filter(|(k, _)| rows.iter().any(|v| v.get(k).is_some()))
        .collect();
    if r.get("host").is_some() || r.get("routing").is_some() {
        fields.insert(0, ("id", "ID"))
    }
    let mut cells = vec![fields
        .iter()
        .map(|(_, h)| h.to_string())
        .collect::<Vec<_>>()];
    for row in rows {
        cells.push(
            fields
                .iter()
                .map(|(k, _)| {
                    let v = &row[k];
                    match *k {
                        "current" => {
                            if v == true {
                                "*".into()
                            } else {
                                " ".into()
                            }
                        }
                        "latency" if v.is_null() && row.get("index").is_none() => "超时".into(),
                        "latency" => v.as_i64().map(|n| format!("{n}ms")).unwrap_or("–".into()),
                        "type" | "action" | "status" => label(v),
                        "used" => usage(v, &row["total"]),
                        "expire" | "updated" => v
                            .as_i64()
                            .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                            .map(|t| t.format("%Y-%m-%d").to_string())
                            .unwrap_or("–".into()),
                        "up" | "down" => bytes(v),
                        "id" if row.get("host").is_some() => text(v).chars().take(8).collect(),
                        _ => text(v),
                    }
                })
                .collect(),
        )
    }
    let widths: Vec<_> = (0..fields.len())
        .map(|i| cells.iter().map(|r| r[i].width()).max().unwrap_or(0))
        .collect();
    cells
        .iter()
        .enumerate()
        .map(|(j, row)| {
            row.iter()
                .enumerate()
                .map(|(i, s)| {
                    let padding = " ".repeat(widths[i] - s.width());
                    if color && j > 0 && fields[i].0 == "latency" {
                        let c = match rows[j - 1]["latency"].as_u64() {
                            Some(0..=150) => 32,
                            Some(151..=350) => 33,
                            Some(_) => 31,
                            None => 90,
                        };
                        format!("\x1b[{c}m{s}\x1b[0m{padding}")
                    } else {
                        format!("{s}{padding}")
                    }
                })
                .collect::<Vec<_>>()
                .join("  ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn status(v: &Value) -> String {
    let switch = |key: &str| match v[key].as_bool() {
        Some(true) => "开",
        Some(false) => "关",
        None => "–",
    };
    let mode = match v["mode"].as_str() {
        Some("rule") => "规则",
        Some("global") => "全局",
        Some("direct") => "直连",
        _ => "–",
    };
    let state = if v["running"] == true {
        "● 已连接"
    } else {
        "○ 已停止"
    };
    let connections = if v["running"] == true && v["connections_available"] == false {
        "连接列表不可用".to_string()
    } else {
        format!("{} 个连接", v["connections"])
    };
    let mut message = format!(
        "NovaProxy {state}  {} · {} · {}  {}  进程 {}\n\
         127.0.0.1:{}  TUN {}  系统代理 {}  后台 {}  故障转移 {}\n\
         ↑ {}/s  ↓ {}/s  累计 ↑ {} ↓ {}  {connections}  {}s",
        text(&v["node"]),
        text(&v["core"]),
        mode,
        text(&v["protocol"]),
        text(&v["pid"]),
        v["port"],
        switch("tun"),
        switch("system_proxy"),
        switch("daemon"),
        switch("failover"),
        bytes(&v["speed"]["up"]),
        bytes(&v["speed"]["down"]),
        bytes(&v["up"]),
        bytes(&v["down"]),
        text(&v["uptime"])
    );
    append_runtime_notices(&mut message, v);
    message
}

fn append_runtime_notices(message: &mut String, v: &Value) {
    if let Some(notice) = v["selection_notice"].as_str() {
        message.push_str(&format!("\n[提示] {notice}"));
    }
    if let Some(warning) = v["ruleset_warning"].as_str() {
        message.push_str(&format!("\n[提示] {warning}"));
        if v["ruleset_requires_restart"] == true {
            message.push_str(" 请运行 novaproxy-cli restart。");
        }
    }
}

fn diagnosis_reason(code: &str) -> Option<&'static str> {
    Some(match code {
        "empty_policy" => "策略组没有可用节点，回退到默认代理",
        "empty_import" => "订阅组没有可用节点，内核将直连",
        "missing_scene_group" => "找不到场景引用的策略组，无法生成配置",
        "empty_scene_group" => "场景策略组没有可用节点，无法生成配置",
        "scene_node_auto" => "场景节点不可用，回退到自动选择",
        "inactive_target" => "指定目标未生效，回退到默认代理",
        "xray_uses_active" => "独立 Xray 不支持策略组，将使用当前节点",
        _ => return None,
    })
}

fn cache_summary(cache: &Value) -> String {
    if cache["unavailable"] == true {
        let mut message = String::from("[提示] 无法读取规则集缓存，请检查路径和权限");
        append_runtime_notices(&mut message, cache);
        return message;
    }
    let missing = cache["missing"].as_array().map_or(0, Vec::len);
    let corrupt = cache["corrupt"].as_array().map_or(0, Vec::len);
    let prefix = if corrupt > 0 { "[异常]" } else { "[通过]" };
    let mut message = format!(
        "{prefix} 锁定规则集  有效 {}  未缓存 {missing}（按需下载）  损坏 {corrupt}",
        text(&cache["valid"])
    );
    if corrupt > 0 {
        message.push_str(&format!(
            "  {}，请运行 ruleset update <规则集名>",
            cache["corrupt"]
        ));
    }
    append_runtime_notices(&mut message, cache);
    message
}

fn expectation_line(v: &Value) -> String {
    let mut detail = text(&v["target"]);
    if let Some(port) = v["port"].as_u64() {
        detail.push_str(&format!("  端口 {port}"));
    }
    if let Some(proto) = v["proto"].as_str() {
        detail.push_str(&format!("  {proto}"));
    }
    detail.push_str(&format!("  预期{}", label(&v["expected_action"])));
    for field in ["expected_target_group", "note"] {
        if let Some(value) = v[field].as_str() {
            detail.push_str(&format!("  {value}"));
        }
    }
    detail
}

fn print_expectations(v: &Value) {
    println!(
        "仅本地离线模拟，不代表实际转发。共 {} 条，符合预期 {}，发生变化 {}，无法判断 {}",
        v["total"], v["matched"], v["changed"], v["indeterminate"]
    );
    for (index, row) in v["results"].as_array().into_iter().flatten().enumerate() {
        let verdict = match row["verdict"].as_str() {
            Some("matched") => "符合预期",
            Some("changed") => "发生变化",
            _ => "无法判断",
        };
        let reason = match row["reason"].as_str() {
            Some("needs_dns") => "需要解析域名",
            Some("external_ruleset") => "需要外部规则集判定",
            Some("missing_context") => "缺少端口或进程信息",
            Some("group_changed") => "分组不符",
            Some("action_changed") => "动作不符",
            Some("matched") => "",
            _ => "缺少确定的离线结果",
        };
        let actual = if row["actual_action"].is_null() {
            String::new()
        } else {
            format!(
                "  模拟{} {}",
                label(&row["actual_action"]),
                row["actual_group"].as_str().unwrap_or("")
            )
        };
        println!(
            "{}  {verdict}  {}{actual}  {reason}",
            index + 1,
            expectation_line(&row["expectation"])
        );
    }
}

pub fn print(v: Value, json: bool, color: bool) {
    if json {
        println!("{v}");
        return;
    }
    if let Some(s) = v.as_str() {
        println!("{s}");
        return;
    }
    if v["offline_only"] == true && v["results"].is_array() {
        print_expectations(&v);
        return;
    }
    if v.get("expected_action").is_some() {
        println!("已添加  {}", expectation_line(&v));
        return;
    }
    if v.as_array()
        .and_then(|a| a.first())
        .is_some_and(|row| row.get("expected_action").is_some())
    {
        for (index, item) in v.as_array().into_iter().flatten().enumerate() {
            println!(
                "{}  {}  {}",
                index + 1,
                expectation_line(item),
                text(&item["id"])
            );
        }
        return;
    }
    if let Some(rows) = v.as_array() {
        println!("{}", table(rows, color));
        return;
    }
    if v.get("source_revision").is_some() && v.get("high_impact").is_some() {
        println!(
            "订阅预览（未保存）  新增 {}  移除 {}  更新 {}  未变 {}",
            v["added_count"], v["removed_count"], v["updated_count"], v["unchanged_count"]
        );
        if v["active_node_removed"] == true {
            println!(
                "当前线路将被移除  {}  建议替代  {}",
                text(&v["active_node_name"]),
                text(&v["replacement_node_name"])
            );
        }
        if let Some(groups) = v["affected_policy_groups"]
            .as_array()
            .filter(|g| !g.is_empty())
        {
            println!(
                "受影响的策略组  {}",
                groups.iter().map(text).collect::<Vec<_>>().join("、")
            );
        }
        if v["affected_relay_chains"] != 0 {
            println!("受影响的前置链路  {}", v["affected_relay_chains"]);
        }
        if v["added_count"] == 0 && v["updated_count"] == 0 && v["unchanged_count"] == 0 {
            println!("订阅没有可用节点，更新时会保留原有节点");
        }
        return;
    }
    if v.get("engines").is_some() && v.get("route").is_some() {
        let dns = &v["dns"];
        let route = &v["route"];
        let engines = &v["engines"];
        println!(
            "目标  {}  {} / {} / {}",
            text(&v["target"]),
            label(&v["kind"]),
            text(&v["proto"]),
            text(&v["port"])
        );
        println!(
            "地址  非公网 {}  中国大陆 {}",
            text(&v["non_public"]),
            text(&v["cn_ip"])
        );
        println!(
            "DNS   国内 {}  远程 {}  Fake-IP {}  AAAA 抑制 {}  {}",
            text(&dns["domestic"]),
            text(&dns["remote"]),
            text(&dns["fake_ip"]),
            text(&dns["aaaa_suppressed"]),
            label(&dns["reason"])
        );
        println!(
            "路由  {} → {}  规则 {} {}  场景 {}  策略组 {}  成员数 {}",
            label(&route["source"]),
            label(&route["action"]),
            text(&route["rule_index"]),
            label(&route["rule_type"]),
            text(&route["scene_index"]),
            text(&route["group_index"]),
            text(&route["group_members"])
        );
        if let Some(reason) = route["reason"].as_str().and_then(diagnosis_reason) {
            println!("说明  {reason}");
        }
        if engines["plan_available"] == false {
            println!("当前配置无法生成启动方案，以上结果仅供参考");
        }
        if route["requires_runtime_ruleset"] == true {
            println!("部分规则集须由运行中的核心判定");
        }
        println!(
            "核心  主核 {}  中继 {}  协议 {}  前置链 {}  {}",
            text(&engines["primary"]),
            text(&engines["upstream"]),
            text(&engines["protocol"]),
            text(&engines["dialers"]),
            label(&engines["chain_state"])
        );
        if engines["dirty"] == true {
            println!("当前配置尚未全部生效");
        }
        if !v["online"].is_null() {
            println!(
                "本机直连  {}  两次系统解析有交集 {}",
                label(&v["online"]["status"]),
                text(&v["online"]["consistent"])
            );
        }
        return;
    }
    if v.get("running").is_some() {
        println!("{}", status(&v));
        return;
    }
    if let Some(days) = v["days"].as_array() {
        println!(
            "今日 ↑ {}  ↓ {}  共 {}   统计期内代理 {}%  直连 {}%",
            bytes(&v["today"]["up"]),
            bytes(&v["today"]["down"]),
            bytes(&v["today"]["total"]),
            v["proxy_percent"],
            direct_percent(&v)
        );
        let max = days
            .iter()
            .filter_map(|d| d["total"].as_u64())
            .max()
            .unwrap_or(1)
            .max(1);
        for d in days {
            println!(
                "{}  {:>12}  {}",
                text(&d["date"]),
                bytes(&d["total"]),
                "█".repeat((d["total"].as_u64().unwrap_or(0) as f64 / max as f64 * 32.) as usize)
            )
        }
        return;
    }
    if let Some(obj) = v.as_object() {
        for (k, val) in obj {
            if v.get("integrity").is_some() {
                if k == "selection_notice" {
                    println!("[提示] {}", text(val));
                    continue;
                }
                if k.starts_with("ruleset_")
                    || matches!(
                        k.as_str(),
                        "instance_id" | "selection_reason" | "startup_timing"
                    )
                {
                    continue;
                }
            }
            if k == "rulesets" && v.get("integrity").is_some() {
                println!("{}", cache_summary(val));
                continue;
            }
            let check = if v.get("integrity").is_some() {
                match (k.as_str(), val.as_bool()) {
                    ("integrity" | "private", Some(false)) => "[异常] ",
                    (_, Some(false)) => "[提示] ",
                    _ => "[通过] ",
                }
            } else {
                ""
            };
            let key = match k.as_str() {
                "platform" => "平台",
                "directory" => "数据目录",
                "key" => "密钥来源",
                "integrity" => "数据库完整性",
                "cores" => "内核",
                "tun_ready" => "TUN 就绪",
                "elevated" => "已提权",
                "tun_device" => "TUN 设备",
                "daemon" => "守护进程",
                "port" => "端口",
                "port_free" => "端口可用",
                "online" => "在线检查",
                "private" => "目录权限",
                "saved" => "已保存",
                "requires_restart" => "需要重启",
                "name" => "名称",
                "nodes" => "节点数",
                "groups" => "策略组数",
                _ => k,
            };
            if let Some(cores) = val
                .as_array()
                .filter(|_| k == "cores" && v.get("integrity").is_some())
            {
                println!("{key}\n{}", table(cores, color));
            } else if val.is_object() || val.is_array() {
                println!("{check}[{key}]\n{val:#}")
            } else {
                println!("{check}{key}  {}", text(val))
            }
        }
    } else {
        println!("{v}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn usage_percentage_handles_large_and_missing_quotas() {
        let huge = json!(u64::MAX);
        assert!(usage(&huge, &huge).ends_with("100%"));
        assert!(usage(&json!(1u64 << 63), &huge).ends_with("50%"));
        assert!(usage(&huge, &json!(123)).ends_with("100%"));
        for total in [json!(0), Value::Null] {
            assert_eq!(usage(&json!(42), &total), "42.0 B");
        }
    }

    #[test]
    fn status_labels_are_localized_without_changing_json() {
        for (mode, label) in [("rule", "规则"), ("global", "全局"), ("direct", "直连")] {
            let value = json!({"mode": mode, "tun": false, "system_proxy": true, "daemon": true, "failover": false});
            let text = status(&value);
            assert!(text.contains(label));
            assert!(text.contains("系统代理 开"));
            assert!(text.contains("故障转移 关"));
            assert!(!text.contains("true") && !text.contains("false"));
        }
    }

    #[test]
    fn status_and_doctor_describe_cached_but_inactive_rules() {
        let mut value = json!({"valid":3, "running":true, "ruleset_warning":"仍使用基础分流", "ruleset_requires_restart":true});
        for line in [status(&value), cache_summary(&value)] {
            assert!(line.contains("仍使用基础分流") && line.contains("novaproxy-cli restart"));
        }
        value["ruleset_requires_restart"] = json!(false);
        value["ruleset_warning"] = Value::Null;
        assert!(!status(&value).contains("提示"));
        assert!(!cache_summary(&value).contains("restart"));
    }

    #[test]
    fn cache_summary_only_flags_corruption_or_unavailable_checks() {
        let mut summary = json!({"missing":["a"],"valid":1,"corrupt":[]});
        assert!(cache_summary(&summary).starts_with("[通过]"));
        summary["corrupt"] = json!(["broken"]);
        assert!(cache_summary(&summary).starts_with("[异常]"));
        assert!(cache_summary(&summary).contains("broken"));
        assert!(cache_summary(&json!({"unavailable":true})).starts_with("[提示]"));
        assert!(diagnosis_reason("empty_import").unwrap().contains("直连"));
        assert!(diagnosis_reason("untrusted text").is_none());
    }
    #[test]
    fn width() {
        let rows = vec![
            json!({"name":"上海","latency":12}),
            json!({"name":"A","latency":330}),
        ];
        let t = table(&rows, false);
        assert!(!t.contains('\x1b'));
        assert_eq!(
            t.lines().nth(1).unwrap().width(),
            t.lines().nth(2).unwrap().width()
        );
        assert!(table(&rows, true).contains("\x1b[32m"))
    }
    #[test]
    fn localize_only_machine_columns_and_keep_empty_traffic_at_zero() {
        let rows = [json!({"name":"direct","action":"direct","enabled":true,"status":"corrupt"})];
        let rendered = table(&rows, false);
        for word in ["direct", "直连", "是", "已损坏"] {
            assert!(rendered.contains(word));
        }
        assert_eq!(rows[0]["action"], "direct");
        assert_eq!(label(&json!("dns_inconsistent")), "解析结果不一致");
        assert_eq!(
            direct_percent(&json!({"proxy":0,"direct":0,"proxy_percent":0})),
            0
        );
        assert_eq!(
            direct_percent(&json!({"proxy":3,"direct":1,"proxy_percent":75})),
            25
        );
    }

    #[test]
    fn secrets() {
        assert!(!clean("GET https://example.org/hidden?token=hidden").contains("hidden"));
        let mut v = json!({
            "uuid": "hidden",
            "password": "hidden",
            "allow_lan_password": "hidden",
            "clash_api_secret": "hidden",
            "private_key": "hidden",
            "remote_dns": ["https://dns.example/hidden"],
        });
        redact(&mut v);
        assert!(!v.to_string().contains("hidden"))
    }
}
