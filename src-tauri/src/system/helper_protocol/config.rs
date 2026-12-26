//! Validate privileged core configurations against the authorized work directory.
#[cfg(target_os = "windows")]
use super::normalize_windows_path_for_compare;
use super::{CoreType, MAX_IPC_LINE_BYTES};
use std::path::Path;

/// Validates that an `external_controller` / `external-controller` address binds strictly to loopback.
fn validate_loopback_controller_addr(raw: &str, field_name: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if let Some((h, _)) = trimmed.rsplit_once(':') {
        h
    } else {
        trimmed
    };
    let is_loopback = host_part.eq_ignore_ascii_case("localhost")
        || host_part
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(format!(
            "Helper config '{field_name}' must bind strictly to a loopback address (got '{trimmed}')"
        ));
    }
    Ok(())
}

/// Checks whether a candidate path contains parent traversal (`..`), NUL/control characters,
/// or resolves outside `allowed_work_dir` when absolute.
fn validate_helper_config_file_path(
    raw_path: &str,
    field_name: &str,
    allowed_work_dir: Option<&Path>,
) -> Result<(), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(format!("Helper config '{field_name}' path cannot be empty"));
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(format!(
            "Helper config '{field_name}' contains invalid control characters"
        ));
    }
    // Reject parent traversal (`..`) regardless of slash style (Windows or POSIX).
    for segment in trimmed.split(['/', '\\']) {
        if segment == ".." {
            return Err(format!(
                "Helper config '{field_name}' must not contain parent directory traversal ('..')"
            ));
        }
    }

    let is_windows_drive_or_unc = trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':');
    let candidate = Path::new(trimmed);
    let is_abs = candidate.is_absolute() || is_windows_drive_or_unc || trimmed.starts_with('/');

    if is_abs && allowed_work_dir.is_none() {
        return Err(format!(
            "Helper config '{field_name}' disallows absolute filesystem paths in privileged mode"
        ));
    }

    if let Some(allowed_dir) = allowed_work_dir {
        let owned_target;
        let check_path = if is_abs {
            candidate
        } else {
            owned_target = allowed_dir.join(candidate);
            owned_target.as_path()
        };
        let canon_allowed = std::fs::canonicalize(allowed_dir)
            .map_err(|e| format!("Failed to canonicalize helper allowed work_dir: {e}"))?;
        // Resolve the deepest existing ancestor (or the file itself if it exists) without
        // following symlinks on existing target files or intermediate directories.
        let resolved_candidate = if let Ok(meta) = std::fs::symlink_metadata(check_path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Helper config '{field_name}' must not point to a symlink"
                ));
            }
            std::fs::canonicalize(check_path)
                .map_err(|e| format!("Helper config '{field_name}' path is invalid: {e}"))?
        } else {
            let mut ancestor = check_path.parent();
            let mut tail: Vec<std::ffi::OsString> = Vec::new();
            if let Some(name) = check_path.file_name() {
                tail.push(name.to_os_string());
            }
            let canon_base = loop {
                match ancestor {
                    Some(dir) if !dir.as_os_str().is_empty() => {
                        if let Ok(meta) = std::fs::symlink_metadata(dir) {
                            if meta.file_type().is_symlink() {
                                return Err(format!(
                                    "Helper config '{field_name}' ancestor must not be a symlink"
                                ));
                            }
                            break std::fs::canonicalize(dir).map_err(|e| {
                                format!("Helper config '{field_name}' ancestor invalid: {e}")
                            })?;
                        }
                        if let Some(name) = dir.file_name() {
                            tail.push(name.to_os_string());
                        }
                        ancestor = dir.parent();
                    }
                    _ => {
                        return Err(format!(
                            "Helper config '{field_name}' absolute path escapes authorized work_dir"
                        ));
                    }
                }
            };
            let mut rebuilt = canon_base;
            for part in tail.into_iter().rev() {
                rebuilt.push(part);
            }
            rebuilt
        };

        #[cfg(target_os = "windows")]
        let within_allowed = {
            let base = normalize_windows_path_for_compare(&canon_allowed);
            let target = normalize_windows_path_for_compare(&resolved_candidate);
            target == base || target.starts_with(&format!("{base}\\"))
        };
        #[cfg(not(target_os = "windows"))]
        let within_allowed = resolved_candidate.starts_with(&canon_allowed);

        if !within_allowed {
            return Err(format!(
                "Helper config '{field_name}' path '{}' escapes authorized work_dir",
                trimmed
            ));
        }
    }
    Ok(())
}

fn validate_singbox_recursive_forbidden_fields(val: &serde_json::Value) -> Result<(), String> {
    const FORBIDDEN_PATH_KEYS: &[&str] = &[
        "certificate_path",
        "key_path",
        "client_certificate_path",
        "client_key_path",
        "data_directory",
        "temp_directory",
        "executable_path",
        "extra_args",
        "acme",
    ];
    match val {
        serde_json::Value::Object(map) => {
            let is_ss_outbound = map
                .get("type")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("shadowsocks"));
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_PATH_KEYS.contains(&lower.as_str()) {
                    return Err(format!(
                        "sing-box '{k}' field is disallowed in privileged helper mode"
                    ));
                }
                if is_ss_outbound && lower == "plugin" {
                    let allowed_builtin = v.as_str().is_some_and(|raw| {
                        let t = raw.trim();
                        t.is_empty()
                            || t.eq_ignore_ascii_case("obfs-local")
                            || t.eq_ignore_ascii_case("v2ray-plugin")
                    });
                    if !allowed_builtin {
                        return Err(
                            "sing-box shadowsocks external 'plugin' binary is disallowed in privileged helper mode"
                                .to_string(),
                        );
                    }
                }
                if lower == "state_directory" {
                    let Some(s) = v.as_str() else {
                        return Err(
                            "sing-box 'state_directory' must be a simple relative directory name"
                                .to_string(),
                        );
                    };
                    let t = s.trim();
                    if t.is_empty()
                        || t.contains('/')
                        || t.contains('\\')
                        || t.contains(':')
                        || t.contains("..")
                        || t.chars().any(char::is_control)
                    {
                        return Err(
                            "sing-box 'state_directory' must be a single relative directory name in privileged helper mode"
                                .to_string(),
                        );
                    }
                }
                validate_singbox_recursive_forbidden_fields(v)?;
            }
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                validate_singbox_recursive_forbidden_fields(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validates config payload size, syntax, and fail-closed privileged filesystem boundaries
/// before the helper writes it to its private runtime dir.
pub fn validate_helper_config(core: CoreType, content: &str) -> Result<(), String> {
    validate_helper_config_for_work_dir(core, content, None)
}

/// Validates config payload with an optional authorized `work_dir` boundary for local rulesets.
pub fn validate_helper_config_for_work_dir(
    core: CoreType,
    content: &str,
    allowed_work_dir: Option<&Path>,
) -> Result<(), String> {
    if content.trim().is_empty() {
        return Err("Core configuration content cannot be empty".to_string());
    }
    if content.len() > MAX_IPC_LINE_BYTES {
        return Err(format!(
            "Core configuration exceeds maximum allowed size of {} bytes",
            MAX_IPC_LINE_BYTES
        ));
    }
    let clean = content.trim_start_matches('\u{feff}');
    match core {
        CoreType::SingBox => {
            let val: serde_json::Value = serde_json::from_str(clean)
                .map_err(|e| format!("Invalid sing-box JSON configuration: {e}"))?;
            let Some(root) = val.as_object() else {
                return Err("sing-box configuration root must be a JSON object".to_string());
            };
            if let Some(log_obj) = root.get("log").and_then(|v| v.as_object()) {
                if log_obj.contains_key("output") {
                    return Err(
                        "sing-box 'log.output' is disallowed in privileged helper mode".to_string(),
                    );
                }
            }
            if let Some(exp) = root.get("experimental").and_then(|v| v.as_object()) {
                if exp.contains_key("debug") {
                    return Err(
                        "sing-box 'experimental.debug' is disallowed in privileged helper mode"
                            .to_string(),
                    );
                }
                if let Some(cache_file) = exp.get("cache_file").and_then(|v| v.as_object()) {
                    if cache_file.contains_key("path") {
                        return Err(
                            "sing-box 'experimental.cache_file.path' is disallowed in privileged helper mode"
                                .to_string(),
                        );
                    }
                }
                if let Some(clash_api) = exp.get("clash_api").and_then(|v| v.as_object()) {
                    for forbidden in [
                        "external_ui",
                        "external_ui_download_url",
                        "external_ui_download_detour",
                    ] {
                        if clash_api.contains_key(forbidden) {
                            return Err(format!(
                                "sing-box 'experimental.clash_api.{forbidden}' is disallowed in privileged helper mode"
                            ));
                        }
                    }
                    if let Some(ctrl) = clash_api
                        .get("external_controller")
                        .and_then(|v| v.as_str())
                    {
                        validate_loopback_controller_addr(
                            ctrl,
                            "experimental.clash_api.external_controller",
                        )?;
                        if !ctrl.trim().is_empty() {
                            let has_secret = clash_api
                                .get("secret")
                                .and_then(|v| v.as_str())
                                .is_some_and(|s| !s.trim().is_empty());
                            if !has_secret {
                                return Err(
                                    "sing-box 'experimental.clash_api.secret' must be non-empty when external_controller is enabled in privileged helper mode"
                                        .to_string(),
                                );
                            }
                        }
                    }
                }
            }
            if let Some(route_obj) = root.get("route").and_then(|r| r.as_object()) {
                for legacy_geo in ["geoip", "geosite"] {
                    if route_obj
                        .get(legacy_geo)
                        .and_then(|g| g.as_object())
                        .is_some_and(|g| g.contains_key("path"))
                    {
                        return Err(format!(
                            "sing-box 'route.{legacy_geo}.path' is disallowed in privileged helper mode"
                        ));
                    }
                }
                if let Some(rule_sets) = route_obj.get("rule_set").and_then(|rs| rs.as_array()) {
                    for rs in rule_sets {
                        if let Some(path_val) = rs.get("path") {
                            let Some(path_str) = path_val.as_str() else {
                                return Err(
                                    "sing-box 'route.rule_set[].path' must be a string".to_string()
                                );
                            };
                            validate_helper_config_file_path(
                                path_str,
                                "route.rule_set[].path",
                                allowed_work_dir,
                            )?;
                        }
                    }
                }
            }
            validate_singbox_recursive_forbidden_fields(&val)?;
            Ok(())
        }
        CoreType::Mihomo => {
            let mut val: serde_yaml::Value = serde_yaml::from_str(clean)
                .map_err(|e| format!("Invalid mihomo YAML configuration: {e}"))?;
            // Expand all YAML `<<` merge anchors before inspecting keys so Go `yaml.v3` merge
            // semantics cannot smuggle disallowed top-level keys past `serde_yaml` inspection.
            val.apply_merge()
                .map_err(|e| format!("Invalid mihomo YAML merge anchor: {e}"))?;
            fn reject_residual_yaml_merge(node: &serde_yaml::Value) -> Result<(), String> {
                match node {
                    serde_yaml::Value::Mapping(m) => {
                        for (k, v) in m {
                            if k.as_str() == Some("<<") {
                                return Err(
                                    "Unresolved YAML merge key '<<' is disallowed in privileged helper mode"
                                        .to_string(),
                                );
                            }
                            reject_residual_yaml_merge(v)?;
                        }
                        Ok(())
                    }
                    serde_yaml::Value::Sequence(seq) => {
                        for item in seq {
                            reject_residual_yaml_merge(item)?;
                        }
                        Ok(())
                    }
                    _ => Ok(()),
                }
            }
            reject_residual_yaml_merge(&val)?;
            let Some(map) = val.as_mapping() else {
                return Err("mihomo configuration root must be a YAML mapping".to_string());
            };
            const DISALLOWED_MIHOMO_KEYS: &[&str] = &[
                "script",
                "external-ui",
                "external-ui-name",
                "external-ui-url",
                "external-controller-unix",
                "external-controller-pipe",
                "external-doh-server",
                "proxy-providers",
                "tls",
                "ebpf",
            ];
            let mut has_controller = false;
            let mut has_secret = false;
            for (k, v) in map {
                let Some(key_str) = k.as_str() else {
                    continue;
                };
                let key_lower = key_str.trim().to_ascii_lowercase();
                if DISALLOWED_MIHOMO_KEYS.contains(&key_lower.as_str()) {
                    return Err(format!(
                        "mihomo '{key_str}' key is disallowed in privileged helper mode"
                    ));
                }
                if key_lower == "external-controller" {
                    if let Some(ctrl) = v.as_str() {
                        validate_loopback_controller_addr(ctrl, "external-controller")?;
                        if !ctrl.trim().is_empty() {
                            has_controller = true;
                        }
                    }
                }
                if key_lower == "secret" && v.as_str().is_some_and(|s| !s.trim().is_empty()) {
                    has_secret = true;
                }
                if key_lower == "rule-providers" {
                    let Some(providers) = v.as_mapping() else {
                        return Err("mihomo 'rule-providers' must be a YAML mapping".to_string());
                    };
                    for (pname, pcfg) in providers {
                        let Some(pmap) = pcfg.as_mapping() else {
                            continue;
                        };
                        for (pk, pv) in pmap {
                            if pk
                                .as_str()
                                .is_some_and(|s| s.trim().eq_ignore_ascii_case("path"))
                            {
                                let Some(path_str) = pv.as_str() else {
                                    return Err(format!(
                                        "mihomo rule-provider '{pname:?}' path must be a string"
                                    ));
                                };
                                validate_helper_config_file_path(
                                    path_str,
                                    "rule-providers[].path",
                                    allowed_work_dir,
                                )?;
                            }
                        }
                    }
                }
            }
            if has_controller && !has_secret {
                return Err(
                    "mihomo 'secret' must be non-empty when external-controller is enabled in privileged helper mode"
                        .to_string(),
                );
            }
            Ok(())
        }
        CoreType::Xray => Err("xray is not supported by NovaProxyHelper".to_string()),
    }
}
