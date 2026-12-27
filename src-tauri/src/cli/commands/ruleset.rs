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

fn cached_status(
    key: &str,
    entry: &RulesetEntry,
    path: &Path,
    exists: bool,
) -> Result<&'static str> {
    if !exists {
        return Ok("missing");
    }
    Ok(
        if fs::metadata(path)?.len() == entry.size
            && verify_ruleset_bytes(key, &fs::read(path)?).is_ok()
        {
            "valid"
        } else {
            "corrupt"
        },
    )
}

/// Read-only inventory. Missing entries may simply belong to an unused engine.
/// Maintenance may quarantine damaged entries. Diagnostics must leave them in place.
pub(super) fn cache_report(work: &Path) -> Result<Value> {
    let dir = work.join("rulesets");
    regular(work, true)?;
    regular(&dir, true)?;
    let lock = load_ruleset_lock().safe("无法加载规则集清单")?;
    let mut missing = Vec::new();
    let mut corrupt = Vec::new();
    let mut valid = 0;
    for (key, entry) in lock.rulesets {
        let path = cache_path_for_entry(&dir, &key, &entry).safe("规则集路径无效")?;
        match cached_status(&key, &entry, &path, regular(&path, false)?)? {
            "missing" => missing.push(key),
            "corrupt" => corrupt.push(key),
            _ => valid += 1,
        }
    }
    Ok(json!({"valid": valid, "missing": missing, "corrupt": corrupt}))
}

pub async fn execute(s: &AppState, cmd: Ruleset) -> Result<Value> {
    let lock = load_ruleset_lock().safe("无法加载规则集清单")?;
    let work = s.core_manager.work_dir();
    let dir = work.join("rulesets");
    regular(work, true)?;
    regular(&dir, true)?;
    let mirror = s.db.get_routing_settings()?.ruleset_mirror_base;
    let mut route = None;
    let mut entries = lock.rulesets;
    match &cmd {
        Ruleset::Clear { yes: false } => return Err(invalid("需要 -y 确认")),
        Ruleset::Update {
            key,
            all,
            proxy: use_proxy,
            no_proxy,
        } => {
            if key.is_some() == *all {
                return Err(invalid("指定一个规则集或 --all"));
            }
            if let Some(k) = key {
                entries.retain(|key, _| key == k);
                if entries.is_empty() {
                    return Err(invalid("未知规则集"));
                }
            }
            route = Some(update::Route::resolve(s, *use_proxy, *no_proxy)?);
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
        let status = if let Some(route) = &route {
            let data =
                download_ruleset_bytes_with_limit(route.url(), &key, &url, entry.size, false)
                    .await
                    .map_err(|_| route.download_error("规则集下载或长度校验失败"))?;
            regular(work, true)?;
            regular(&dir, true)?;
            regular(&path, false)?;
            save_verified_ruleset(&dir, &key, &data).safe("规则集校验或保存失败")?;
            "valid"
        } else {
            cached_status(&key, &entry, &path, exists)?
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_distinguishes_missing_and_same_length_corruption_without_removing_files() {
        let tmp = crate::test_support::WorkDir::new();
        let lock = load_ruleset_lock().unwrap();
        let initial = cache_report(&tmp.0).unwrap();
        assert_eq!(
            initial["missing"].as_array().unwrap().len(),
            lock.rulesets.len()
        );
        assert!(!tmp.0.join("rulesets").exists());
        let key = "sing-geosite-ads";
        let entry = &lock.rulesets[key];
        let path = cache_path_for_entry(&tmp.0.join("rulesets"), key, entry).unwrap();
        fs::create_dir(path.parent().unwrap()).unwrap();
        let data = vec![0; entry.size as usize];
        fs::write(&path, &data).unwrap();
        let report = cache_report(&tmp.0).unwrap();
        assert_eq!(report["corrupt"], json!([key]));
        assert_eq!(
            report["missing"].as_array().unwrap().len(),
            lock.rulesets.len() - 1
        );
        assert_eq!(report["valid"], 0);
        assert_eq!(fs::read(&path).unwrap(), data);
        let text = report.to_string();
        assert!(!text.contains("://") && !text.contains(&entry.sha256));
    }
}
