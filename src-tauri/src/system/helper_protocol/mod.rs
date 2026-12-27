//! Shared IPC protocol and installation policy for the privileged TUN service.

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
    let owner_sid = owner_sid.trim();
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
    if !(4..=18).contains(&parts.len()) || parts[0] != "S" || parts[1] != "1" {
        return Err(format!("Invalid Windows SID format: '{trimmed}'"));
    }
    // SID_IDENTIFIER_AUTHORITY occupies six bytes. Each of the up to
    // fifteen sub-authorities is a DWORD.
    if parts[2..]
        .iter()
        .any(|p| !p.bytes().all(|b| b.is_ascii_digit()))
        || !parts[2].parse::<u64>().is_ok_and(|n| n < (1u64 << 48))
        || parts[3..].iter().any(|p| p.parse::<u32>().is_err())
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

mod config;
pub use config::{validate_helper_config, validate_helper_config_for_work_dir};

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
mod tests;
