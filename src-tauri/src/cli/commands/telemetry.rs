use super::*;
pub fn traffic(s: &AppState, days: &str, clear: bool, yes: bool) -> Result<Value> {
    if clear {
        if !yes {
            return Err(invalid("需要 -y 确认"));
        }
        s.traffic_stats.clear_all().safe("清除失败")?;
        return Ok(json!("已清除"));
    }
    let summary = s
        .traffic_stats
        .query_summary(if days == "30" { 30 } else { 7 })
        .safe("无法读取统计")?;
    let mut proxy = 0u128;
    let mut direct = 0u128;
    // serde_json cannot encode u128 outside the u64 range.
    let bytes = |n: u128| n.min(u64::MAX as u128) as u64;
    let today_key = chrono::Local::now().date_naive().to_string();
    let mut today = json!({"up":0,"down":0,"total":0});
    let rows: Vec<_> = summary
        .days
        .iter()
        .map(|d| {
            let up = d.direct_up as u128 + d.proxy_up as u128;
            let down = d.proxy_down as u128 + d.direct_down as u128;
            proxy += d.proxy_up as u128 + d.proxy_down as u128;
            direct += d.direct_up as u128 + d.direct_down as u128;
            if d.date == today_key {
                today = json!({"up":bytes(up),"down":bytes(down),"total":bytes(up+down)})
            }
            json!({"date":d.date,"up":bytes(up),"down":bytes(down),"total":bytes(up+down)})
        })
        .collect();
    Ok(json!({
        "today": today,
        "proxy": bytes(proxy),
        "direct": bytes(direct),
        "proxy_percent": proxy*100/(proxy+direct).max(1),
        "days": rows,
    }))
}

pub fn logs(
    s: &AppState,
    lines: usize,
    level: Option<String>,
    file: bool,
    clear: bool,
) -> Result<Value> {
    let dir = s.app_data_dir.join("logs");
    if clear {
        s.core_manager.clear_logs();
        if file {
            for f in monitor::list_log_files(&dir) {
                let p = dir.join(f.name);
                if p.symlink_metadata()?.is_file() {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(p)?;
                }
            }
        }
        return Ok(json!("日志已清除"));
    }
    let rows: Vec<String> = if file {
        monitor::read_log_file_tail(&dir, "novaproxy.log", lines.min(5000))
            .unwrap_or_default()
            .lines()
            .filter(|l| level.as_ref().is_none_or(|q| l.to_lowercase().contains(q)))
            .map(output::clean)
            .collect()
    } else {
        s.core_manager
            .logs(None, Some(lines.min(2000)))
            .into_iter()
            .filter(|l| level.as_ref().is_none_or(|q| q == l.level.as_str()))
            .map(|l| {
                format!(
                    "{} [{}] {}",
                    l.timestamp,
                    l.level.as_str(),
                    output::clean(&l.message)
                )
            })
            .collect()
    };
    Ok(json!(rows))
}

pub async fn connections(s: &AppState, c: Conn) -> Result<Value> {
    if running(s) && !s.core_manager.status().supports_clash_api && matches!(c, Conn::Ls { .. }) {
        return Ok(json!([]));
    }
    let (port, secret) = runtime::resolve_running_clash_api(s).ok_or_else(offline)?;
    let sec = secret.as_deref();
    let mut v = monitor::try_fetch_clash_connections(port, sec)
        .await
        .ok_or_else(offline)?;
    // Mihomo encodes an idle connection list as null. An absent key or
    // failed API call must still surface as an error.
    if v.get("connections").is_some_and(Value::is_null)
        && v["uploadTotal"].is_u64()
        && v["downloadTotal"].is_u64()
    {
        v["connections"] = json!([]);
    }
    let rows = v["connections"].as_array_mut().ok_or_else(offline)?;
    match c {
        Conn::Close { id_prefix, all } => {
            let id = if all {
                None
            } else {
                let prefix = id_prefix
                    .filter(|x| !x.is_empty())
                    .ok_or_else(|| invalid("需指定前缀或 --all"))?;
                let ids: Vec<_> = rows
                    .iter()
                    .filter_map(|r| r["id"].as_str())
                    .filter(|v| v.starts_with(&prefix))
                    .collect();
                if ids.len() != 1 {
                    return Err(invalid("连接前缀无匹配或不唯一"));
                }
                Some(ids[0])
            };
            monitor::close_clash_connection(port, sec, id)
                .await
                .safe("关闭连接失败")?;
            Ok(json!("已关闭"))
        }
        Conn::Ls {
            filter,
            sort,
            limit,
        } => {
            if sort == "time" {
                rows.sort_by(|a, b| a["start"].as_str().cmp(&b["start"].as_str()))
            } else {
                let k = if sort == "down" { "download" } else { "upload" };
                rows.sort_by_key(|v| std::cmp::Reverse(v[k].as_u64()))
            }
            let filtered = rows
                .iter()
                .filter_map(|r| {
                    let m = &r["metadata"];
                    let host = m["host"]
                        .as_str()
                        .filter(|h| !h.is_empty())
                        .or(m["destinationIP"].as_str())
                        .unwrap_or("-");
                    if filter
                        .as_ref()
                        .is_some_and(|f| !host.to_lowercase().contains(&f.to_lowercase()))
                    {
                        return None;
                    }
                    let age = r["start"]
                        .as_str()
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                        .map(|t| chrono::Utc::now().timestamp() - t.timestamp());
                    Some(json!({
                        "id": r["id"],
                        "host": host,
                        "port": m["destinationPort"],
                        "network": m["network"],
                        "protocol": m["type"],
                        "rule": r["rule"],
                        "chains": r["chains"],
                        "up": r["upload"],
                        "down": r["download"],
                        "age": age,
                    }))
                })
                .take(limit)
                .collect();
            Ok(Value::Array(filtered))
        }
    }
}
