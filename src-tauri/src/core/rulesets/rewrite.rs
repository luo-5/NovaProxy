use super::*;

fn yaml_str(s: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(s.to_string())
}

async fn verify_and_rewrite_singbox_json(
    config_content: &str,
    cache_dir: &Path,
    lock: &RulesetLock,
    allow_http_loopback: bool,
    allow_download: bool,
) -> Result<String, String> {
    let mut root: serde_json::Value = serde_json::from_str(config_content).map_err(|e| {
        format!("Failed to parse sing-box config JSON for ruleset verification: {e}")
    })?;

    let has_rule_sets = root
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    if !has_rule_sets {
        return Ok(config_content.to_string());
    }

    let mut targets: Vec<(usize, &'static str, String, Option<String>)> = Vec::new();
    let mut custom_targets: Vec<(usize, String, String)> = Vec::new();
    if let Some(rule_sets) = root
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(serde_json::Value::as_array)
    {
        for (idx, rs) in rule_sets.iter().enumerate() {
            let Some(tag) = rs.get("tag").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if let Some(lock_key) = singbox_lock_key_for_tag(tag) {
                let is_remote =
                    rs.get("type").and_then(serde_json::Value::as_str) == Some("remote");
                let override_url = if is_remote {
                    rs.get("url")
                        .and_then(serde_json::Value::as_str)
                        .filter(|u| lock.rulesets.get(lock_key).is_none_or(|e| e.url != *u))
                        .map(str::to_string)
                } else {
                    None
                };
                targets.push((idx, lock_key, tag.to_string(), override_url));
            } else if rs.get("type").and_then(serde_json::Value::as_str) == Some("remote") {
                let url = rs
                    .get("url")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        format!("Custom remote ruleset '{tag}' is missing a download URL")
                    })?
                    .to_string();
                custom_targets.push((idx, tag.to_string(), url));
            }
        }
    }

    if targets.is_empty() && custom_targets.is_empty() {
        return Ok(config_content.to_string());
    }

    let mut verified: Vec<(usize, String, PathBuf)> =
        Vec::with_capacity(targets.len() + custom_targets.len());
    for (idx, lock_key, tag, override_url) in targets {
        let verified_path = if allow_download {
            ensure_verified_ruleset_with_lock(
                cache_dir,
                lock_key,
                override_url.as_deref(),
                lock,
                allow_http_loopback,
            )
            .await?
        } else if let Some(entry) = lock.rulesets.get(lock_key) {
            match resolve_verified_ruleset_cache_path_for_entry(
                cache_dir,
                lock_key,
                entry,
                CacheAccess::Preview,
            ) {
                Some(path) => path,
                None => continue,
            }
        } else {
            continue;
        };
        verified.push((idx, tag, verified_path));
    }
    for (idx, tag, url) in custom_targets {
        let verified_path = if allow_download {
            ensure_custom_ruleset(
                cache_dir,
                &tag,
                &url,
                expected_custom_singbox_url(&tag),
                allow_http_loopback,
            )
            .await?
        } else {
            let key = sanitize_custom_ruleset_key(&tag)?;
            match resolve_custom_ruleset_cache_path(cache_dir, &key, &url, CacheAccess::Preview) {
                Some(path) => path,
                None => continue,
            }
        };
        verified.push((idx, tag, verified_path));
    }

    if let Some(rule_sets) = root
        .get_mut("route")
        .and_then(|r| r.get_mut("rule_set"))
        .and_then(serde_json::Value::as_array_mut)
    {
        for (idx, tag, verified_path) in verified {
            if let Some(slot) = rule_sets.get_mut(idx) {
                *slot = serde_json::json!({
                    "type": "local",
                    "tag": tag,
                    "format": "binary",
                    "path": verified_path.to_string_lossy().as_ref()
                });
            }
        }
    }

    let still_has_remote = root
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|rs| rs.get("type").and_then(serde_json::Value::as_str) == Some("remote"))
        });
    if !still_has_remote {
        let direct_tag = crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG;
        if let Some(route_obj) = root
            .get_mut("route")
            .and_then(serde_json::Value::as_object_mut)
        {
            if route_obj
                .get("default_http_client")
                .and_then(serde_json::Value::as_str)
                == Some(direct_tag)
            {
                route_obj.remove("default_http_client");
            }
        }
        if let Some(root_obj) = root.as_object_mut() {
            let remove_http_clients = root_obj
                .get("http_clients")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|clients| {
                    clients.len() == 1
                        && clients[0].get("tag").and_then(serde_json::Value::as_str)
                            == Some(direct_tag)
                });
            if remove_http_clients {
                root_obj.remove("http_clients");
            }
        }
    }

    serde_json::to_string_pretty(&root)
        .map_err(|e| format!("Failed to serialize verified sing-box config JSON: {e}"))
}

async fn verify_and_rewrite_mihomo_yaml(
    config_content: &str,
    cache_dir: &Path,
    work_dir: &Path,
    lock: &RulesetLock,
    allow_http_loopback: bool,
    allow_download: bool,
) -> Result<String, String> {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(config_content)
        .map_err(|e| format!("Failed to parse Mihomo config YAML for ruleset verification: {e}"))?;
    let Some(map) = doc.as_mapping_mut() else {
        return Err("Mihomo config YAML root must be a mapping".to_string());
    };

    let mut modified = false;
    let rp_key = yaml_str("rule-providers");
    let mut locked_providers: Vec<(serde_yaml::Value, &'static str, String, Option<String>)> =
        Vec::new();
    let mut custom_providers: Vec<(serde_yaml::Value, String, String, String)> = Vec::new();
    if let Some(serde_yaml::Value::Mapping(providers)) = map.get(&rp_key) {
        for (name_val, entry_val) in providers {
            let Some(name) = name_val.as_str() else {
                continue;
            };
            let Some(lock_key) = mihomo_lock_key_for_provider(name) else {
                if name.starts_with("geosite-") || name.starts_with("geoip-") {
                    if let Some(entry_map) = entry_val.as_mapping() {
                        let is_http = entry_map
                            .get(yaml_str("type"))
                            .and_then(serde_yaml::Value::as_str)
                            == Some("http");
                        if is_http {
                            let url = entry_map
                                .get(yaml_str("url"))
                                .and_then(serde_yaml::Value::as_str)
                                .ok_or_else(|| {
                                    format!(
                                        "Custom Mihomo ruleset '{name}' is missing a download URL"
                                    )
                                })?
                                .to_string();
                            let behavior = entry_map
                                .get(yaml_str("behavior"))
                                .and_then(serde_yaml::Value::as_str)
                                .unwrap_or(if name.starts_with("geoip-") {
                                    "ipcidr"
                                } else {
                                    "domain"
                                })
                                .to_string();
                            custom_providers.push((
                                name_val.clone(),
                                name.to_string(),
                                behavior,
                                url,
                            ));
                        }
                    }
                }
                continue;
            };
            let default_behavior = if name == "cn-ip" { "ipcidr" } else { "domain" };
            let (behavior, override_url) = if let Some(entry_map) = entry_val.as_mapping() {
                let behavior = entry_map
                    .get(yaml_str("behavior"))
                    .and_then(serde_yaml::Value::as_str)
                    .unwrap_or(default_behavior)
                    .to_string();
                let is_http = entry_map
                    .get(yaml_str("type"))
                    .and_then(serde_yaml::Value::as_str)
                    == Some("http");
                let url = if is_http {
                    entry_map
                        .get(yaml_str("url"))
                        .and_then(serde_yaml::Value::as_str)
                        .filter(|u| lock.rulesets.get(lock_key).is_none_or(|e| e.url != *u))
                        .map(str::to_string)
                } else {
                    None
                };
                (behavior, url)
            } else {
                (default_behavior.to_string(), None)
            };
            locked_providers.push((name_val.clone(), lock_key, behavior, override_url));
        }
    }

    let geox_key = yaml_str("geox-url");
    let geox_targets: Option<Vec<(&'static str, &'static str, Option<String>)>> =
        map.get(&geox_key).map(|geox_val| {
            let geox_map = geox_val.as_mapping();
            MIHOMO_GEOX_FILES
                .iter()
                .map(|&(field, lock_key, dest_name)| {
                    let override_url = geox_map
                        .and_then(|m| m.get(yaml_str(field)))
                        .and_then(serde_yaml::Value::as_str)
                        .filter(|u| lock.rulesets.get(lock_key).is_none_or(|e| e.url != *u))
                        .map(str::to_string);
                    (lock_key, dest_name, override_url)
                })
                .collect()
        });

    let mut verified_providers: Vec<(serde_yaml::Value, String, PathBuf)> =
        Vec::with_capacity(locked_providers.len());
    for (name_val, lock_key, behavior, override_url) in locked_providers {
        let verified_path = if allow_download {
            ensure_verified_ruleset_with_lock(
                cache_dir,
                lock_key,
                override_url.as_deref(),
                lock,
                allow_http_loopback,
            )
            .await?
        } else if let Some(entry) = lock.rulesets.get(lock_key) {
            match resolve_verified_ruleset_cache_path_for_entry(
                cache_dir,
                lock_key,
                entry,
                CacheAccess::Preview,
            ) {
                Some(path) => path,
                None => continue,
            }
        } else {
            continue;
        };
        verified_providers.push((name_val, behavior, verified_path));
    }
    for (name_val, name, behavior, url) in custom_providers {
        let verified_path = if allow_download {
            ensure_custom_ruleset(
                cache_dir,
                &name,
                &url,
                expected_custom_mihomo_url(&name),
                allow_http_loopback,
            )
            .await?
        } else {
            let key = sanitize_custom_ruleset_key(&name)?;
            match resolve_custom_ruleset_cache_path(cache_dir, &key, &url, CacheAccess::Preview) {
                Some(path) => path,
                None => continue,
            }
        };
        verified_providers.push((name_val, behavior, verified_path));
    }

    if !verified_providers.is_empty() {
        if let Some(serde_yaml::Value::Mapping(providers)) = map.get_mut(&rp_key) {
            for (name_val, behavior, verified_path) in verified_providers {
                let mut new_entry = serde_yaml::Mapping::new();
                new_entry.insert(yaml_str("type"), yaml_str("file"));
                new_entry.insert(yaml_str("behavior"), yaml_str(&behavior));
                new_entry.insert(yaml_str("format"), yaml_str("yaml"));
                new_entry.insert(yaml_str("path"), yaml_str(&verified_path.to_string_lossy()));
                providers.insert(name_val, serde_yaml::Value::Mapping(new_entry));
            }
            modified = true;
        }
    }

    if let Some(targets) = geox_targets {
        if allow_download {
            for (lock_key, dest_name, override_url) in targets {
                ensure_staged_geox_file(
                    cache_dir,
                    work_dir,
                    lock_key,
                    dest_name,
                    override_url.as_deref(),
                    lock,
                    allow_http_loopback,
                )
                .await?;
            }
            map.remove(&geox_key);
            modified = true;
        } else {
            let mut all_staged = true;
            for (lock_key, dest_name, _) in &targets {
                let dest_path = work_dir.join(dest_name);
                let Some(entry) = lock.rulesets.get(*lock_key) else {
                    all_staged = false;
                    break;
                };
                if !dest_path.is_file() {
                    all_staged = false;
                    break;
                }
                let bytes = std::fs::read(&dest_path).unwrap_or_default();
                if verify_ruleset_bytes_for_entry(lock_key, entry, &bytes).is_err() {
                    all_staged = false;
                    break;
                }
            }
            if all_staged {
                map.remove(&geox_key);
                modified = true;
            }
        }
    }

    let geo_auto_key = yaml_str("geo-auto-update");
    if map.get(&geo_auto_key).and_then(serde_yaml::Value::as_bool) != Some(false) {
        map.insert(geo_auto_key, serde_yaml::Value::Bool(false));
        modified = true;
    }

    if !modified {
        return Ok(config_content.to_string());
    }

    serde_yaml::to_string(&doc)
        .map_err(|e| format!("Failed to serialize verified Mihomo config YAML: {e}"))
}

pub(super) async fn verify_and_rewrite_core_rulesets_with_lock(
    core: CoreType,
    config_content: &str,
    cache_dir: &Path,
    work_dir: &Path,
    lock: &RulesetLock,
    allow_http_loopback: bool,
    allow_download: bool,
) -> Result<String, String> {
    match core {
        CoreType::SingBox => {
            verify_and_rewrite_singbox_json(
                config_content,
                cache_dir,
                lock,
                allow_http_loopback,
                allow_download,
            )
            .await
        }
        CoreType::Mihomo => {
            verify_and_rewrite_mihomo_yaml(
                config_content,
                cache_dir,
                work_dir,
                lock,
                allow_http_loopback,
                allow_download,
            )
            .await
        }
        CoreType::Xray => Ok(config_content.to_string()),
    }
}

/// Verifies every locked ruleset required by `config_content` against
/// `rulesets.lock.json` (downloading missing/tampered entries client-side), downloads
/// custom GeoSite/GeoIP rulesets with SHA-256 sidecar cache checks, and rewrites
/// the config to reference verified local files (`type: "local"` for sing-box, `type: file`
/// plus staged `geoip.dat`/`geosite.dat`/`country.mmdb` and `geo-auto-update: false` for Mihomo).
pub async fn verify_and_rewrite_core_rulesets(
    core: CoreType,
    config_content: &str,
    cache_dir: &Path,
    work_dir: &Path,
) -> Result<String, String> {
    verify_and_rewrite_core_rulesets_with_lock(
        core,
        config_content,
        cache_dir,
        work_dir,
        cached_lock()?,
        false,
        true,
    )
    .await
}

/// Rewrites `config_content` using already verified local cache files only.
/// Never downloads rulesets or changes the cache; cache misses keep the original remote entries.
pub async fn rewrite_core_rulesets_from_cache(
    core: CoreType,
    config_content: &str,
    cache_dir: &Path,
    work_dir: &Path,
) -> Result<String, String> {
    verify_and_rewrite_core_rulesets_with_lock(
        core,
        config_content,
        cache_dir,
        work_dir,
        cached_lock()?,
        false,
        false,
    )
    .await
}
