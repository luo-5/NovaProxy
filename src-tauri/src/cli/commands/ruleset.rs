use super::*;
use crate::core::rulesets::*;
use std::fs;

fn regular(path: &Path, dir: bool) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if (dir && m.is_dir()) || (!dir && m.is_file()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(invalid("规则集路径异常，拒绝符号链接或特殊文件")),
    }
}
pub async fn execute(s: &AppState, cmd: Ruleset) -> Result<Value> {
    let lock = load_ruleset_lock().safe("无法加载规则集清单")?;
    let work = s.core_manager.work_dir();
    let dir = work.join("rulesets");
    regular(work, true)?;
    regular(&dir, true)?;
    let mirror = s.db.get_routing_settings()?.ruleset_mirror_base;
    let mut proxy = None;
    let mut entries = lock.rulesets;
    match &cmd {
        Ruleset::Clear { yes: false } => return Err(invalid("需要 -y 确认")),
        Ruleset::Update {
            key,
            all,
            proxy: use_proxy,
            no_proxy,
        } => {
            if key.is_some() == *all || *use_proxy && *no_proxy {
                return Err(invalid("指定一个规则集或 --all"));
            }
            if let Some(k) = key {
                entries.retain(|key, _| key == k);
                if entries.is_empty() {
                    return Err(invalid("未知规则集"));
                }
            }
            if *use_proxy {
                proxy =
                    Some(runtime::resolve_updater_proxy_url(s, Some(true)).ok_or_else(offline)?);
            }
        }
        _ => {}
    }
    let mut rows = Vec::new();
    let mut paths = Vec::new();
    for (key, entry) in entries {
        let path = cache_path_for_entry(&dir, &key, &entry).safe("规则集路径无效")?;
        let exists = regular(&path, false)?;
        if matches!(cmd, Ruleset::Clear { .. }) {
            if exists {
                paths.push(path);
            }
            continue;
        }
        let url = match (mirror.as_deref(), key.as_str()) {
            (Some(base), "sing-geoip-cn" | "sing-geosite-cn") => {
                format!("{}/{}.srs", base.trim_end_matches('/'), &key[5..])
            }
            _ => entry.url.clone(),
        };
        let status = if matches!(cmd, Ruleset::Update { .. }) {
            let data =
                download_ruleset_bytes_with_limit(proxy.as_deref(), &key, &url, entry.size, false)
                    .await
                    .safe("规则集下载或长度校验失败")?;
            regular(work, true)?;
            regular(&dir, true)?;
            regular(&path, false)?;
            save_verified_ruleset(&dir, &key, &data).safe("规则集校验或保存失败")?;
            "valid"
        } else if !exists {
            "missing"
        } else if fs::metadata(&path)?.len() == entry.size
            && verify_ruleset_bytes(&key, &fs::read(path)?).is_ok()
        {
            "valid"
        } else {
            "corrupt"
        };
        let origin = url::Url::parse(&url)
            .ok()
            .map(|u| u.origin().ascii_serialization());
        rows.push(json!({"key":key,"size":entry.size,"cached":status!="missing","status":status,"mirror":origin}));
    }
    if matches!(cmd, Ruleset::Clear { .. }) {
        for path in &paths {
            fs::remove_file(path)?;
        }
        return Ok(json!({"removed":paths.len()}));
    }
    Ok(Value::Array(rows))
}
