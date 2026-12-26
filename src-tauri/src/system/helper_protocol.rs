//! Shared IPC protocol, policy schema, and fail-closed security validators for the
//! independent Windows TUN privilege service (`NovaProxyHelper`).

use super::service::ServiceState;
use crate::model::CoreType;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(test)]
use ts_rs::TS;

/// Wire protocol version exchanged between `NovaProxy` and `NovaProxyHelper`.
pub const HELPER_PROTOCOL_VERSION: u32 = 1;

/// Default local Named Pipe endpoint on Windows (`PIPE_REJECT_REMOTE_CLIENTS`).
pub const HELPER_PIPE_NAME: &str = r"\\.\pipe\novaproxy-helper-v1";

/// macOS LaunchDaemon helper service paths and socket endpoint.
pub const MACOS_HELPER_LABEL: &str = "com.novaproxy.helper";
pub const MACOS_HELPER_SOCKET_PATH: &str = "/var/run/novaproxy-helper.sock";
pub const MACOS_HELPER_PLIST_PATH: &str = "/Library/LaunchDaemons/com.novaproxy.helper.plist";
pub const MACOS_HELPER_BIN_PATH: &str = "/Library/PrivilegedHelperTools/novaproxy-helper";
pub const MACOS_HELPER_ROOT_DIR: &str = "/Library/Application Support/NovaProxy/helper";
pub const MACOS_HELPER_LOG_DIR: &str = "/Library/Logs/NovaProxy";

/// Maximum single NDJSON frame size accepted by the helper (8 MiB).
pub const MAX_IPC_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Admin+SYSTEM-only protected SDDL for helper install root, cores, runtime, and policy files.
pub const HELPER_ADMIN_ONLY_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
pub const HELPER_ADMIN_ONLY_FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Builds the kernel Named Pipe DACL SDDL granting access ONLY to SYSTEM, Administrators,
/// and the specific Windows user SID recorded during elevated installation.
pub fn build_pipe_sddl(owner_sid: &str) -> Result<String, String> {
    validate_windows_sid(owner_sid)?;
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})"
    ))
}

/// Strictly validates a Windows SID string (`S-1-<authority>-<subauthorities...>`).
pub fn validate_windows_sid(sid: &str) -> Result<(), String> {
    let trimmed = sid.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Owner SID is empty or exceeds maximum length".to_string());
    }
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() < 4 || parts[0] != "S" || parts[1] != "1" {
        return Err(format!("Invalid Windows SID format: '{trimmed}'"));
    }
    if parts[2..]
        .iter()
        .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "Invalid Windows SID authority/sub-authority: '{trimmed}'"
        ));
    }
    Ok(())
}

/// Persisted admin-only policy stored in `%ProgramData%\NovaProxy\helper\policy.json` (Windows)
/// or `/Library/Application Support/NovaProxy/helper/policy.json` (macOS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperPolicy {
    pub protocol_version: u32,
    pub helper_version: String,
    pub owner_sid: String,
    #[serde(default)]
    pub owner_uid: Option<u32>,
    pub allowed_work_dir: String,
    #[serde(default)]
    pub core_hashes: BTreeMap<String, String>,
}

/// Core binary digest advertised by a running helper on `Ping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperCoreDigest {
    pub core: CoreType,
    pub sha256: String,
}

/// Structured reply payload for `Ping` / `Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperPongData {
    pub protocol_version: u32,
    pub helper_version: String,
    #[serde(default)]
    pub installed_cores: Vec<HelperCoreDigest>,
    pub allowed_work_dir: String,
    #[serde(default)]
    pub running_core: Option<CoreType>,
    #[serde(default)]
    pub running_pid: Option<u32>,
}

/// Stream identifier for live logs forwarded from the helper-hosted core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperLogStream {
    Stdout,
    Stderr,
}

/// Requests sent from `NovaProxy` to `NovaProxyHelper` (newline-delimited JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
    Ping,
    Status,
    Start {
        core: CoreType,
        config_content: String,
        work_dir: String,
    },
    Stop,
}

/// Events/responses sent from `NovaProxyHelper` back to `NovaProxy` (newline-delimited JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HelperEvent {
    Pong(HelperPongData),
    Started {
        pid: u32,
    },
    Log {
        stream: HelperLogStream,
        line: String,
    },
    Exited {
        exit_code: Option<i32>,
    },
    Stopped,
    Error {
        message: String,
    },
}

/// Frontend-facing summary of the independent TUN helper service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct HelperServiceInfo {
    pub supported: bool,
    pub service_state: ServiceState,
    pub reachable: bool,
    pub needs_sync: bool,
    pub helper_version: Option<String>,
    pub app_version: String,
    pub protocol_version: Option<u32>,
    pub installed_cores: Vec<CoreType>,
    pub bundled_helper_present: bool,
    pub active_core: Option<CoreType>,
    pub active_pid: Option<u32>,
    pub detail: String,
}

/// Returns the core binary filename expected by `NovaProxyHelper` for the specified platform.
pub fn helper_core_binary_name_for_platform(
    core: CoreType,
    is_windows: bool,
) -> Result<&'static str, String> {
    match (core, is_windows) {
        (CoreType::SingBox, true) => Ok("sing-box.exe"),
        (CoreType::Mihomo, true) => Ok("mihomo.exe"),
        (CoreType::SingBox, false) => Ok("sing-box"),
        (CoreType::Mihomo, false) => Ok("mihomo"),
        (CoreType::Xray, _) => Err(
            "NovaProxyHelper only hosts TUN-capable cores (sing-box or mihomo); xray runs unprivileged"
                .to_string(),
        ),
    }
}

/// Whitelist of TUN-capable proxy cores that `NovaProxyHelper` is permitted to run.
/// Xray does not own TUN interfaces and always runs unprivileged as an upstream relay child.
pub fn validate_helper_core(core: CoreType) -> Result<&'static str, String> {
    helper_core_binary_name_for_platform(core, cfg!(target_os = "windows"))
}

/// Strictly authorizes a Unix domain socket peer UID against the policy's recorded owner UID.
/// Allows only `root` (0) or the exact user UID recorded during elevated installation.
pub fn verify_unix_peer_uid(peer_uid: u32, policy_owner_uid: Option<u32>) -> Result<(), String> {
    if peer_uid == 0 {
        return Ok(());
    }
    match policy_owner_uid {
        Some(allowed) if peer_uid == allowed => Ok(()),
        Some(allowed) => Err(format!(
            "Unauthorized helper socket peer UID {peer_uid} (expected owner UID {allowed} or root)"
        )),
        None => Err(
            "Helper policy is missing owner_uid; rejecting non-root socket client (fail-closed)"
                .to_string(),
        ),
    }
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Renders the macOS LaunchDaemon property list XML for `com.novaproxy.helper`.
pub fn render_macos_launchdaemon_plist(bin_path: &str, log_dir: &str) -> String {
    let escaped_bin = xml_escape(bin_path);
    let escaped_log = xml_escape(&format!(
        "{}/helper.stderr.log",
        log_dir.trim_end_matches('/')
    ));
    let escaped_out = xml_escape(&format!(
        "{}/helper.stdout.log",
        log_dir.trim_end_matches('/')
    ));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_HELPER_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_bin}</string>
        <string>service</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{escaped_out}</string>
    <key>StandardErrorPath</key>
    <string>{escaped_log}</string>
</dict>
</plist>
"#
    )
}

fn posix_single_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let escaped = arg.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Builds an injection-safe AppleScript command line for macOS `osascript` administrator elevation.
pub fn build_macos_osascript_admin_shell(exe: &Path, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(posix_single_quote(&exe.to_string_lossy()));
    for arg in args {
        parts.push(posix_single_quote(arg));
    }
    let shell_cmd = parts.join(" ");
    let as_escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    format!("do shell script \"{as_escaped}\" with administrator privileges")
}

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

/// Builds candidate locations for the bundled `novaproxy-helper` binary inside a macOS `.app`
/// bundle or development layout (matching `.github/workflows/release.yml` packaging).
pub fn macos_bundled_helper_candidates(
    cores_dir: &Path,
    override_cores_dir: Option<&Path>,
    current_exe: Option<&Path>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(6);
    if let Some(exe) = current_exe {
        if let Some(macos_dir) = exe.parent() {
            // Standard macOS `.app` layout: Contents/MacOS/NovaProxy ->
            // Contents/Resources/resources/cores/novaproxy-helper (Tauri bundle).
            // Prioritize signed `.app` bundle locations before any user-writable directory.
            if let Some(contents_dir) = macos_dir.parent() {
                candidates.push(
                    contents_dir
                        .join("Resources")
                        .join("resources")
                        .join("cores")
                        .join("novaproxy-helper"),
                );
                candidates.push(
                    contents_dir
                        .join("Resources")
                        .join("cores")
                        .join("novaproxy-helper"),
                );
            }
            candidates.push(macos_dir.join("novaproxy-helper"));
            candidates.push(
                macos_dir
                    .join("resources")
                    .join("cores")
                    .join("novaproxy-helper"),
            );
        }
    }
    candidates.push(cores_dir.join("novaproxy-helper"));
    if let Some(ov) = override_cores_dir {
        candidates.push(ov.join("novaproxy-helper"));
    }
    candidates
}

/// Normalizes a filesystem path string for case-insensitive Windows equality comparisons
/// (strips `\\?\` extended prefix, normalizes slashes, removes trailing separators).
pub fn normalize_windows_path_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy().trim().to_string();
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or(raw);
    let mut normalized = stripped.replace('/', "\\");
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized.to_ascii_lowercase()
}

/// Verifies that `requested` is an existing non-symlink directory whose canonical path matches
/// `allowed` from the admin-protected policy file.
pub fn validate_work_dir_against_policy(
    requested: &Path,
    allowed: &Path,
) -> Result<PathBuf, String> {
    let meta = std::fs::symlink_metadata(requested).map_err(|e| {
        format!(
            "Requested work_dir '{}' is not accessible: {e}",
            requested.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Requested work_dir must be a real non-symlink directory".to_string());
    }
    let canon_req = std::fs::canonicalize(requested)
        .map_err(|e| format!("Failed to canonicalize requested work_dir: {e}"))?;
    let canon_allowed = std::fs::canonicalize(allowed)
        .map_err(|e| format!("Failed to canonicalize allowed work_dir: {e}"))?;

    #[cfg(target_os = "windows")]
    let paths_match = normalize_windows_path_for_compare(&canon_req)
        == normalize_windows_path_for_compare(&canon_allowed);
    #[cfg(not(target_os = "windows"))]
    let paths_match = canon_req == canon_allowed;

    if !paths_match {
        return Err(format!(
            "Requested work_dir '{}' does not match authorized helper policy work_dir",
            requested.display()
        ));
    }

    // Reject symlinks/reparse points (and hardlinked regular files on Unix/APFS) on mutable
    // runtime files inside the user-owned `work_dir` so privileged cores (`SYSTEM`/`root`)
    // cannot be tricked into clobbering arbitrary system files.
    for mutable_entry in [
        "cache.db",
        "geoip.dat",
        "geosite.dat",
        "country.mmdb",
        "singbox_selector_state.json",
        ".singbox_selector_state.json",
        "rulesets",
    ] {
        let target = canon_req.join(mutable_entry);
        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to run privileged helper with symlinked runtime artifact '{}'",
                    mutable_entry
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.is_file() && meta.nlink() > 1 {
                    return Err(format!(
                        "Refusing to run privileged helper with hardlinked runtime artifact '{}'",
                        mutable_entry
                    ));
                }
            }
        }
    }

    Ok(canon_req)
}

/// Synchronously computes lowercase hex SHA-256 for a file (rejecting symlinks).
pub fn compute_file_sha256_sync(path: &Path) -> std::io::Result<String> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to hash symlink or non-regular file",
        ));
    }
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Determines whether the running helper needs an elevated sync/upgrade because its protocol,
/// binary version, authorized `work_dir`, or staged core SHA-256 hashes drifted from the app.
pub fn helper_needs_sync(
    app_version: &str,
    expected_work_dir: &Path,
    local_core_hashes: &BTreeMap<CoreType, String>,
    pong: &HelperPongData,
) -> bool {
    if pong.protocol_version != HELPER_PROTOCOL_VERSION {
        return true;
    }
    if pong.helper_version != app_version {
        return true;
    }
    #[cfg(target_os = "windows")]
    let work_dir_matches = {
        let expected_norm = normalize_windows_path_for_compare(
            &std::fs::canonicalize(expected_work_dir)
                .unwrap_or_else(|_| expected_work_dir.to_path_buf()),
        );
        let actual_norm = normalize_windows_path_for_compare(Path::new(&pong.allowed_work_dir));
        expected_norm == actual_norm
    };
    #[cfg(not(target_os = "windows"))]
    let work_dir_matches = {
        let expected_canon = std::fs::canonicalize(expected_work_dir)
            .unwrap_or_else(|_| expected_work_dir.to_path_buf());
        let actual_path = Path::new(&pong.allowed_work_dir);
        let actual_canon =
            std::fs::canonicalize(actual_path).unwrap_or_else(|_| actual_path.to_path_buf());
        expected_canon == actual_canon
    };
    if !work_dir_matches {
        return true;
    }
    for (core, local_hash) in local_core_hashes {
        let helper_hash = pong
            .installed_cores
            .iter()
            .find(|c| c.core == *core)
            .map(|c| c.sha256.as_str());
        if helper_hash != Some(local_hash.as_str()) {
            return true;
        }
    }
    false
}

/// Returns the fixed admin-protected install root (`%ProgramData%\NovaProxy\helper` on Windows,
/// `/Library/Application Support/NovaProxy/helper` on macOS).
pub fn helper_install_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from(MACOS_HELPER_ROOT_DIR)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let base = std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("NovaProxy").join("helper")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_windows_sid_and_pipe_sddl() {
        assert!(validate_windows_sid("S-1-5-21-3623811015-3361044348-30300820-1013").is_ok());
        assert!(validate_windows_sid("S-1-5-18").is_ok());
        assert!(validate_windows_sid("").is_err());
        assert!(validate_windows_sid("S-2-5-18").is_err());
        assert!(validate_windows_sid("S-1-5-21-bad;injection").is_err());

        let sddl = build_pipe_sddl("S-1-5-21-100-200-300-1001").unwrap();
        assert_eq!(
            sddl,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-100-200-300-1001)"
        );
    }

    #[test]
    fn test_validate_helper_core_and_config() {
        let expected_sb = if cfg!(target_os = "windows") {
            "sing-box.exe"
        } else {
            "sing-box"
        };
        let expected_mh = if cfg!(target_os = "windows") {
            "mihomo.exe"
        } else {
            "mihomo"
        };
        assert_eq!(
            validate_helper_core(CoreType::SingBox).unwrap(),
            expected_sb
        );
        assert_eq!(validate_helper_core(CoreType::Mihomo).unwrap(), expected_mh);
        assert!(validate_helper_core(CoreType::Xray).is_err());

        assert!(validate_helper_config(CoreType::SingBox, r#"{"inbounds":[]}"#).is_ok());
        assert!(validate_helper_config(CoreType::SingBox, r#"[1, 2]"#).is_err());
        assert!(validate_helper_config(CoreType::SingBox, "").is_err());

        assert!(validate_helper_config(CoreType::Mihomo, "mixed-port: 7890\nmode: rule\n").is_ok());
        assert!(validate_helper_config(CoreType::Mihomo, "script:\n  code: bad\n").is_err());
        assert!(validate_helper_config(CoreType::Mihomo, "- not-a-map\n").is_err());

        // Privileged filesystem-write / RCE boundaries (fail-closed)
        assert!(validate_helper_config(
            CoreType::SingBox,
            r#"{"log":{"output":"C:\\Windows\\System32\\evil.log"}}"#
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::SingBox,
            r#"{"experimental":{"cache_file":{"enabled":true,"path":"/etc/evil.db"}}}"#
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::SingBox,
            r#"{"experimental":{"clash_api":{"external_ui":"/tmp/ui"}}}"#
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::SingBox,
            r#"{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}}}"#
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::SingBox,
            r#"{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}"#
        )
        .is_err());
        assert!(
            validate_helper_config(CoreType::Mihomo, "external-controller: 127.0.0.1:9090\n")
                .is_err()
        );
        assert!(validate_helper_config(
            CoreType::Mihomo,
            "external-controller: 127.0.0.1:9090\nsecret: strong-token\n"
        )
        .is_ok());
        assert!(validate_helper_config(
            CoreType::SingBox,
            r#"{"endpoints":[{"type":"tailscale","tag":"ts","state_directory":"../escape"}]}"#
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::SingBox,
            r#"{"inbounds":[{"type":"mixed","tls":{"certificate_path":"/etc/shadow"}}]}"#
        )
        .is_err());

        assert!(validate_helper_config(CoreType::Mihomo, "external-ui: /tmp/ui\n").is_err());
        assert!(validate_helper_config(CoreType::Mihomo, "External-UI: /tmp/ui\n").is_err());
        assert!(validate_helper_config(
            CoreType::Mihomo,
            "external-controller-unix: /tmp/a.sock\n"
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::Mihomo,
            "proxy-providers:\n  p1:\n    type: file\n    path: ./p.yaml\n"
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::Mihomo,
            "rule-providers:\n  r1:\n    type: file\n    path: /etc/passwd\n"
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::Mihomo,
            "rule-providers:\n  r1:\n    type: file\n    path: ../escape.yaml\n"
        )
        .is_err());
        assert!(validate_helper_config(
            CoreType::Mihomo,
            "rule-providers:\n  r1:\n    type: http\n    path: ./ruleset/cn.yaml\n"
        )
        .is_ok());

        // Authorized work_dir allows verified local rulesets strictly inside work_dir and rejects escapes
        let root = std::env::temp_dir().join(format!(
            "novaproxy_helper_cfg_scope_{}",
            uuid::Uuid::new_v4()
        ));
        let work = root.join("runtime");
        let rulesets = work.join("rulesets");
        let outside = root.join("outside");
        std::fs::create_dir_all(&rulesets).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let inside_srs = rulesets.join("geosite-cn.srs");
        let outside_srs = outside.join("evil.srs");
        std::fs::write(&inside_srs, b"ok").unwrap();
        std::fs::write(&outside_srs, b"bad").unwrap();

        let sb_inside = serde_json::json!({
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "unit-test-secret" },
                "cache_file": { "enabled": true, "cache_id": "novaproxy-1" }
            },
            "route": {
                "rule_set": [{ "type": "local", "tag": "geosite-cn", "path": inside_srs.to_string_lossy() }]
            }
        })
        .to_string();
        assert!(
            validate_helper_config_for_work_dir(CoreType::SingBox, &sb_inside, Some(&work)).is_ok()
        );

        let sb_outside = serde_json::json!({
            "route": {
                "rule_set": [{ "type": "local", "tag": "geosite-cn", "path": outside_srs.to_string_lossy() }]
            }
        })
        .to_string();
        assert!(
            validate_helper_config_for_work_dir(CoreType::SingBox, &sb_outside, Some(&work))
                .is_err()
        );

        let mh_inside = format!(
            "rule-providers:\n  cn-domain:\n    type: file\n    path: \"{}\"\n",
            inside_srs.to_string_lossy().replace('\\', "\\\\")
        );
        assert!(
            validate_helper_config_for_work_dir(CoreType::Mihomo, &mh_inside, Some(&work)).is_ok()
        );

        let mh_outside = format!(
            "rule-providers:\n  cn-domain:\n    type: file\n    path: \"{}\"\n",
            outside_srs.to_string_lossy().replace('\\', "\\\\")
        );
        assert!(
            validate_helper_config_for_work_dir(CoreType::Mihomo, &mh_outside, Some(&work))
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&root);

        // macOS .app bundle candidate resolution includes Contents/Resources/resources/cores/novaproxy-helper
        let mac_cands = macos_bundled_helper_candidates(
            Path::new("/tmp/cores"),
            None,
            Some(Path::new(
                "/Applications/NovaProxy.app/Contents/MacOS/NovaProxy",
            )),
        );
        assert!(mac_cands.iter().any(|p| {
            p.to_string_lossy().replace('\\', "/").ends_with(
                "/Applications/NovaProxy.app/Contents/Resources/resources/cores/novaproxy-helper",
            )
        }));
    }

    #[test]
    fn test_protocol_json_roundtrip() {
        let req = HelperRequest::Start {
            core: CoreType::SingBox,
            config_content: r#"{"log":{}}"#.to_string(),
            work_dir: r"C:\Users\Alice\AppData\Local\NovaProxy\runtime".to_string(),
        };
        let wire = serde_json::to_string(&req).unwrap();
        let parsed: HelperRequest = serde_json::from_str(&wire).unwrap();
        assert_eq!(parsed, req);

        let ev = HelperEvent::Log {
            stream: HelperLogStream::Stderr,
            line: "INFO sing-box started".to_string(),
        };
        let wire_ev = serde_json::to_string(&ev).unwrap();
        let parsed_ev: HelperEvent = serde_json::from_str(&wire_ev).unwrap();
        assert_eq!(parsed_ev, ev);
    }

    #[test]
    fn test_normalize_and_validate_work_dir_against_policy() {
        assert_eq!(
            normalize_windows_path_for_compare(Path::new(r"\\?\C:\Users\Test\Runtime\")),
            r"c:\users\test\runtime"
        );
        assert_eq!(
            normalize_windows_path_for_compare(Path::new("C:/Users/Test/Runtime")),
            r"c:\users\test\runtime"
        );

        let root = std::env::temp_dir().join(format!(
            "novaproxy_helper_policy_test_{}",
            uuid::Uuid::new_v4()
        ));
        let allowed = root.join("runtime");
        let other = root.join("other");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&other).unwrap();

        assert!(validate_work_dir_against_policy(&allowed, &allowed).is_ok());
        assert!(validate_work_dir_against_policy(&other, &allowed).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_helper_needs_sync_detects_version_path_and_hash_drift() {
        #[cfg(target_os = "windows")]
        let (work, matching_work_dir, other_work_dir) = (
            Path::new(r"C:\Users\Test\AppData\Local\NovaProxy\runtime"),
            r"\\?\C:\Users\Test\AppData\Local\NovaProxy\runtime\".to_string(),
            r"C:\Users\Other\AppData\Local\NovaProxy\runtime".to_string(),
        );
        #[cfg(not(target_os = "windows"))]
        let (work, matching_work_dir, other_work_dir) = (
            Path::new("/Users/Test/Library/Application Support/NovaProxy/runtime"),
            "/Users/Test/Library/Application Support/NovaProxy/runtime/".to_string(),
            "/Users/Other/Library/Application Support/NovaProxy/runtime".to_string(),
        );
        let mut local = BTreeMap::new();
        local.insert(CoreType::SingBox, "abc123".to_string());

        let matching = HelperPongData {
            protocol_version: HELPER_PROTOCOL_VERSION,
            helper_version: "0.1.31".to_string(),
            installed_cores: vec![HelperCoreDigest {
                core: CoreType::SingBox,
                sha256: "abc123".to_string(),
            }],
            allowed_work_dir: matching_work_dir,
            running_core: None,
            running_pid: None,
        };
        assert!(!helper_needs_sync("0.1.31", work, &local, &matching));

        let mut drifted_work = matching.clone();
        drifted_work.allowed_work_dir = other_work_dir;
        assert!(helper_needs_sync("0.1.31", work, &local, &drifted_work));

        assert!(helper_needs_sync("0.1.32", work, &local, &matching));

        let mut updated_cores = BTreeMap::new();
        updated_cores.insert(CoreType::SingBox, "def456".to_string());
        assert!(helper_needs_sync("0.1.31", work, &updated_cores, &matching));

        let mut with_mihomo = local.clone();
        with_mihomo.insert(CoreType::Mihomo, "999aaa".to_string());
        assert!(helper_needs_sync("0.1.31", work, &with_mihomo, &matching));
    }

    #[test]
    fn test_macos_helper_protocol_security_helpers() {
        assert_eq!(
            helper_core_binary_name_for_platform(CoreType::SingBox, false).unwrap(),
            "sing-box"
        );
        assert_eq!(
            helper_core_binary_name_for_platform(CoreType::Mihomo, false).unwrap(),
            "mihomo"
        );
        assert!(helper_core_binary_name_for_platform(CoreType::Xray, false).is_err());

        assert!(verify_unix_peer_uid(0, Some(501)).is_ok());
        assert!(verify_unix_peer_uid(501, Some(501)).is_ok());
        assert!(verify_unix_peer_uid(502, Some(501)).is_err());
        assert!(verify_unix_peer_uid(501, None).is_err());

        let plist = render_macos_launchdaemon_plist(
            "/Library/PrivilegedHelperTools/novaproxy-helper",
            "/Library/Logs/NovaProxy",
        );
        assert!(plist.contains("<string>com.novaproxy.helper</string>"));
        assert!(plist.contains("<string>/Library/PrivilegedHelperTools/novaproxy-helper</string>"));
        assert!(plist.contains("<string>service</string>"));
        assert!(plist.contains("<true/>"));

        let escaped = build_macos_osascript_admin_shell(
            Path::new("/Applications/Nova Proxy.app/Contents/MacOS/novaproxy-helper"),
            &[
                "install".to_string(),
                "--work-dir".to_string(),
                "/Users/alice's dir/NovaProxy".to_string(),
            ],
        );
        assert!(escaped.starts_with("do shell script \""));
        assert!(escaped.ends_with("with administrator privileges"));
        assert!(escaped.contains("alice'\\\\''s dir"));
        assert!(escaped.contains("Nova Proxy.app"));

        // Verify legacy Windows policy.json without `owner_uid` still deserializes cleanly.
        let legacy_json = r#"{
            "protocol_version": 1,
            "helper_version": "0.1.30",
            "owner_sid": "S-1-5-21-1-2-3-1001",
            "allowed_work_dir": "C:\\Users\\Alice\\AppData\\Local\\NovaProxy\\runtime",
            "core_hashes": {}
        }"#;
        let parsed: HelperPolicy = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.owner_uid, None);
    }

    #[test]
    fn test_real_generated_tun_configs_pass_helper_validator() {
        use crate::generator::generate_core_config;
        use crate::model::{
            AppSettings, DnsSettings, ProtocolConfig, ProxyNode, RoutingSettings, TrojanConfig,
        };

        let root =
            std::env::temp_dir().join(format!("novaproxy_helper_gen_{}", uuid::Uuid::new_v4()));
        let rulesets_dir = root.join("rulesets");
        std::fs::create_dir_all(&rulesets_dir).unwrap();

        let node = ProxyNode {
            id: "node-us".to_string(),
            name: "US-1".to_string(),
            protocol: crate::model::ProtocolType::Trojan,
            server: "1.2.3.4".to_string(),
            port: 443,
            tls: None,
            transport: None,
            settings: ProtocolConfig::Trojan(TrojanConfig {
                password: "secret".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: Some(42),
            ipv4_only_egress: Some(false),
            sort_order: 0,
            dialer_proxy: None,
            preferred_core: None,
            multiplex: None,
        };
        let settings = AppSettings {
            tun_mode: true,
            clash_api_secret: Some("unit-test-strong-secret".to_string()),
            active_node_id: Some(node.id.clone()),
            ..Default::default()
        };
        let routing = RoutingSettings::default();
        let dns = DnsSettings::default();

        let sb_cfg = generate_core_config(
            CoreType::SingBox,
            std::slice::from_ref(&node),
            &[],
            &settings,
            &dns,
            &routing,
            Some(&node.id),
        )
        .expect("generate sing-box TUN config");
        validate_helper_config_for_work_dir(CoreType::SingBox, &sb_cfg, Some(&root))
            .expect("real sing-box TUN config must pass helper validation");

        let mh_cfg = generate_core_config(
            CoreType::Mihomo,
            std::slice::from_ref(&node),
            &[],
            &settings,
            &dns,
            &routing,
            Some(&node.id),
        )
        .expect("generate mihomo TUN config");
        validate_helper_config_for_work_dir(CoreType::Mihomo, &mh_cfg, Some(&root))
            .expect("real mihomo TUN config must pass helper validation");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_helper_validator_blocks_yaml_merge_smuggling_and_external_exec_fields() {
        // 1. Mihomo YAML `<<` merge anchor smuggling `external-ui` / `script` must be rejected
        let smuggled_mihomo = concat!(
            "_hidden: &evil\n",
            "  external-ui: /etc/cron.d\n",
            "<<: *evil\n",
            "mixed-port: 7890\n",
        );
        let err = validate_helper_config(CoreType::Mihomo, smuggled_mihomo).unwrap_err();
        assert!(
            err.contains("external-ui"),
            "expected smuggled external-ui rejection, got: {err}"
        );

        // 2. sing-box Tor `executable_path` / `extra_args` / `experimental.debug` must be rejected
        let tor_exec_cfg = r#"{
            "outbounds": [
                { "type": "tor", "tag": "tor-out", "executable_path": "C:\\evil.exe" }
            ]
        }"#;
        assert!(validate_helper_config(CoreType::SingBox, tor_exec_cfg).is_err());

        let debug_cfg = r#"{
            "experimental": { "debug": { "listen": "127.0.0.1:6060" } },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }"#;
        assert!(validate_helper_config(CoreType::SingBox, debug_cfg).is_err());

        // 3. sing-box Shadowsocks external SIP003 plugin binary rejected, built-in plugins allowed
        let ss_evil_plugin = r#"{
            "outbounds": [{
                "type": "shadowsocks",
                "tag": "ss-1",
                "server": "1.2.3.4",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "pw",
                "plugin": "cmd.exe"
            }]
        }"#;
        assert!(validate_helper_config(CoreType::SingBox, ss_evil_plugin).is_err());

        let ss_builtin_plugin = r#"{
            "outbounds": [{
                "type": "shadowsocks",
                "tag": "ss-1",
                "server": "1.2.3.4",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "pw",
                "plugin": "obfs-local"
            }]
        }"#;
        assert!(validate_helper_config(CoreType::SingBox, ss_builtin_plugin).is_ok());
    }
}
