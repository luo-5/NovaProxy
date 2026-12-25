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

/// Persisted admin-only policy stored in `%ProgramData%\NovaProxy\helper\policy.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperPolicy {
    pub protocol_version: u32,
    pub helper_version: String,
    pub owner_sid: String,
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

/// Whitelist of TUN-capable proxy cores that `NovaProxyHelper` is permitted to run.
/// Xray does not own TUN interfaces and always runs unprivileged as an upstream relay child.
pub fn validate_helper_core(core: CoreType) -> Result<&'static str, String> {
    match core {
        CoreType::SingBox => Ok("sing-box.exe"),
        CoreType::Mihomo => Ok("mihomo.exe"),
        CoreType::Xray => Err(
            "NovaProxyHelper only hosts TUN-capable cores (sing-box or mihomo); xray runs unprivileged"
                .to_string(),
        ),
    }
}

/// Validates config payload size and syntax before the helper writes it to its private runtime dir.
pub fn validate_helper_config(core: CoreType, content: &str) -> Result<(), String> {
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
            if !val.is_object() {
                return Err("sing-box configuration root must be a JSON object".to_string());
            }
            Ok(())
        }
        CoreType::Mihomo => {
            let val: serde_yaml::Value = serde_yaml::from_str(clean)
                .map_err(|e| format!("Invalid mihomo YAML configuration: {e}"))?;
            let Some(map) = val.as_mapping() else {
                return Err("mihomo configuration root must be a YAML mapping".to_string());
            };
            if map.contains_key(serde_yaml::Value::String("script".to_string())) {
                return Err(
                    "mihomo 'script' key is disallowed in privileged helper mode".to_string(),
                );
            }
            Ok(())
        }
        CoreType::Xray => Err("xray is not supported by NovaProxyHelper".to_string()),
    }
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

    if normalize_windows_path_for_compare(&canon_req)
        != normalize_windows_path_for_compare(&canon_allowed)
    {
        return Err(format!(
            "Requested work_dir '{}' does not match authorized helper policy work_dir",
            requested.display()
        ));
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
    let expected_norm = normalize_windows_path_for_compare(
        &std::fs::canonicalize(expected_work_dir)
            .unwrap_or_else(|_| expected_work_dir.to_path_buf()),
    );
    let actual_norm = normalize_windows_path_for_compare(Path::new(&pong.allowed_work_dir));
    if expected_norm != actual_norm {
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

/// Returns the fixed admin-protected install root (`%ProgramData%\NovaProxy\helper`) on Windows.
pub fn helper_install_root() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("NovaProxy").join("helper")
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
        assert_eq!(
            validate_helper_core(CoreType::SingBox).unwrap(),
            "sing-box.exe"
        );
        assert_eq!(
            validate_helper_core(CoreType::Mihomo).unwrap(),
            "mihomo.exe"
        );
        assert!(validate_helper_core(CoreType::Xray).is_err());

        assert!(validate_helper_config(CoreType::SingBox, r#"{"inbounds":[]}"#).is_ok());
        assert!(validate_helper_config(CoreType::SingBox, r#"[1, 2]"#).is_err());
        assert!(validate_helper_config(CoreType::SingBox, "").is_err());

        assert!(validate_helper_config(CoreType::Mihomo, "mixed-port: 7890\nmode: rule\n").is_ok());
        assert!(validate_helper_config(CoreType::Mihomo, "script:\n  code: bad\n").is_err());
        assert!(validate_helper_config(CoreType::Mihomo, "- not-a-map\n").is_err());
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
        let work = Path::new(r"C:\Users\Test\AppData\Local\NovaProxy\runtime");
        let mut local = BTreeMap::new();
        local.insert(CoreType::SingBox, "abc123".to_string());

        let matching = HelperPongData {
            protocol_version: HELPER_PROTOCOL_VERSION,
            helper_version: "0.1.31".to_string(),
            installed_cores: vec![HelperCoreDigest {
                core: CoreType::SingBox,
                sha256: "abc123".to_string(),
            }],
            allowed_work_dir: r"\\?\C:\Users\Test\AppData\Local\NovaProxy\runtime\".to_string(),
            running_core: None,
            running_pid: None,
        };
        assert!(!helper_needs_sync("0.1.31", work, &local, &matching));

        assert!(helper_needs_sync("0.1.32", work, &local, &matching));

        let mut updated_cores = BTreeMap::new();
        updated_cores.insert(CoreType::SingBox, "def456".to_string());
        assert!(helper_needs_sync("0.1.31", work, &updated_cores, &matching));

        let mut with_mihomo = local.clone();
        with_mihomo.insert(CoreType::Mihomo, "999aaa".to_string());
        assert!(helper_needs_sync("0.1.31", work, &with_mihomo, &matching));
    }
}
