use super::*;
use unicode_width::UnicodeWidthStr;

pub fn clean(v: &str) -> String {
    static URL: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s"']+"#).ok());
    let masked = crate::monitor::sanitize_log_message(v);
    let Some(url) = URL.as_ref() else {
        return "[redacted]".into();
    };
    url.replace_all(&masked, "[URL]")
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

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
        Value::String(s) => s.chars().filter(|c| !c.is_control()).collect(),
        _ => v.to_string(),
    }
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
    format!(
        "NovaProxy {state}  {} · {} · {}  {}  进程 {}\n\
         127.0.0.1:{}  TUN {}  系统代理 {}  后台 {}  故障转移 {}\n\
         ↑ {}/s  ↓ {}/s  累计 ↑ {} ↓ {}  {} 个连接  {}s",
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
        v["connections"],
        text(&v["uptime"])
    )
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
        return "[WARN] 无法读取规则集缓存，请检查路径和权限".into();
    }
    let missing = cache["missing"].as_array().map_or(0, Vec::len);
    let corrupt = cache["corrupt"].as_array().map_or(0, Vec::len);
    let prefix = if corrupt > 0 { "[FAIL]" } else { "[OK]" };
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
    message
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
    if let Some(rows) = v.as_array() {
        println!("{}", table(rows, color));
        return;
    }
    if v.get("engines").is_some() && v.get("route").is_some() {
        let dns = &v["dns"];
        let route = &v["route"];
        let engines = &v["engines"];
        println!(
            "目标  {}  {} / {} / {}",
            text(&v["target"]),
            text(&v["kind"]),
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
            text(&dns["reason"])
        );
        println!(
            "路由  {} → {}  规则 {} {}  场景 {}  策略组 {}  成员数 {}",
            text(&route["source"]),
            text(&route["action"]),
            text(&route["rule_index"]),
            text(&route["rule_type"]),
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
            text(&engines["chain_state"])
        );
        if engines["dirty"] == true {
            println!("当前配置尚未全部生效");
        }
        if !v["online"].is_null() {
            println!(
                "本机直连  {}  两次系统解析有交集 {}",
                text(&v["online"]["status"]),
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
            "今日 ↑ {}  ↓ {}  共 {}   代理 {}%  直连 {}%",
            bytes(&v["today"]["up"]),
            bytes(&v["today"]["down"]),
            bytes(&v["today"]["total"]),
            v["proxy_percent"],
            100 - v["proxy_percent"].as_u64().unwrap_or(0)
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
            if k == "rulesets" && v.get("integrity").is_some() {
                println!("{}", cache_summary(val));
                continue;
            }
            let check = if v.get("integrity").is_some() {
                match (k.as_str(), val.as_bool()) {
                    ("integrity" | "private", Some(false)) => "[FAIL] ",
                    (_, Some(false)) => "[WARN] ",
                    _ => "[OK] ",
                }
            } else {
                ""
            };
            if val.is_object() || val.is_array() {
                println!("{check}[{k}]\n{val:#}")
            } else {
                println!("{check}{k}  {}", text(val))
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
    fn cache_summary_only_flags_corruption_or_unavailable_checks() {
        let mut summary = json!({"missing":["a"],"valid":1,"corrupt":[]});
        assert!(cache_summary(&summary).starts_with("[OK]"));
        summary["corrupt"] = json!(["broken"]);
        assert!(cache_summary(&summary).starts_with("[FAIL]"));
        assert!(cache_summary(&summary).contains("broken"));
        assert!(cache_summary(&json!({"unavailable":true})).starts_with("[WARN]"));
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
