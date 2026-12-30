//! Platform process groups, command construction and engine configuration checks.

use crate::model::CoreType;
use serde_json::Value;
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use tokio::process::Command;

#[cfg(target_os = "windows")]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("Core binary not found at '{0}'")]
    BinaryNotFound(String),
    #[error("Failed to spawn core process: {0}")]
    SpawnFailed(#[from] std::io::Error),
    #[error("Configuration check failed for {core}: {details}")]
    ConfigCheckFailed { core: CoreType, details: String },
    #[error("Configuration check timed out for {0}")]
    ConfigCheckTimeout(CoreType),
    #[error("Port {0} is already in use and automatic port fallback is disabled")]
    PortInUse(u16),
    #[error("No available TCP port found starting from {0}")]
    NoAvailablePort(u16),
    #[error("Windows Job Object error: {0}")]
    JobObjectError(String),
    #[error("Invalid JSON configuration: {0}")]
    InvalidConfigJson(String),
}

/// Result of checking and optionally reassigning an inbound port
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortResolution {
    pub requested_port: u16,
    pub actual_port: u16,
    pub reassigned: bool,
    pub config_content: String,
}

mod ports;

pub use ports::*;
#[cfg(test)]
mod tests;

/// Ensures a binary file has executable permissions on Unix targets (safe no-op on read-only mounts).
pub fn ensure_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if (mode & 0o111) != 0o111 {
                let mut perms = meta.permissions();
                perms.set_mode(mode | 0o755);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Applies `CREATE_NO_WINDOW` on Windows to prevent console window popups
pub fn configure_command_no_window(cmd: &mut Command) {
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = cmd;
    }
}

/// Runs the core's built-in configuration validator (`sing-box check`, `mihomo -t`, `xray run -test`)
pub async fn check_core_config(
    core: CoreType,
    binary_path: &Path,
    config_path: &Path,
    work_dir: &Path,
) -> Result<(), ProcessError> {
    if !binary_path.exists() {
        return Err(ProcessError::BinaryNotFound(
            binary_path.display().to_string(),
        ));
    }
    ensure_executable(binary_path);

    let mut cmd = Command::new(binary_path);
    cmd.kill_on_drop(true);
    configure_command_no_window(&mut cmd);
    cmd.current_dir(work_dir);

    match core {
        CoreType::SingBox => {
            cmd.arg("check")
                .arg("-c")
                .arg(config_path)
                .arg("-D")
                .arg(work_dir)
                .arg("--disable-color");
        }
        CoreType::Mihomo => {
            cmd.arg("-t")
                .arg("-f")
                .arg(config_path)
                .arg("-d")
                .arg(work_dir);
        }
        CoreType::Xray => {
            cmd.arg("run").arg("-test").arg("-c").arg(config_path);
        }
    }

    let output = tokio::time::timeout(Duration::from_secs(30), cmd.output())
        .await
        .map_err(|_| ProcessError::ConfigCheckTimeout(core))??;

    if output.status.success() {
        Ok(())
    } else {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{}\n{}", stdout.trim(), stderr.trim())
            .trim()
            .to_string();
        Err(ProcessError::ConfigCheckFailed {
            core,
            details: if combined.is_empty() {
                format!("Exit status: {}", output.status)
            } else {
                combined
            },
        })
    }
}

/// Returns the default Go runtime memory tuning (`GOMEMLIMIT`, `GOGC`) for proxy cores.
/// Tighter soft limits on mobile prevent Android LMK / iOS 50 MiB Jetsam kills and trim
/// steady-state RSS without throttling throughput (Go GC runs proactively near soft limit).
pub fn default_go_memory_tuning(is_upstream: bool) -> (&'static str, &'static str) {
    if cfg!(target_os = "ios") {
        // iOS NEPacketTunnelProvider enforces a hard 50 MiB physical memory ceiling.
        ("28MiB", "40")
    } else if cfg!(target_os = "android") {
        if is_upstream {
            ("32MiB", "40")
        } else {
            ("48MiB", "50")
        }
    } else if is_upstream {
        ("64MiB", "50")
    } else {
        ("128MiB", "75")
    }
}

/// Injects `GOMEMLIMIT` and `GOGC` into a Go core subprocess unless explicitly overridden by the host env.
pub fn apply_go_runtime_memory_limits(cmd: &mut Command, is_upstream: bool) {
    let (mem_limit, gogc) = default_go_memory_tuning(is_upstream);
    if std::env::var_os("GOMEMLIMIT").is_none() {
        cmd.env("GOMEMLIMIT", mem_limit);
    }
    if std::env::var_os("GOGC").is_none() {
        cmd.env("GOGC", gogc);
    }
}

/// Builds the runtime `tokio::process::Command` to start the specified core
pub fn build_core_run_command(
    core: CoreType,
    binary_path: &Path,
    config_path: &Path,
    work_dir: &Path,
) -> Command {
    build_core_run_command_with_role(core, binary_path, config_path, work_dir, false)
}

/// Builds the runtime `tokio::process::Command` with role-aware Go memory tuning (`is_upstream` for chained relay cores).
pub fn build_core_run_command_with_role(
    core: CoreType,
    binary_path: &Path,
    config_path: &Path,
    work_dir: &Path,
    is_upstream: bool,
) -> Command {
    ensure_executable(binary_path);
    let mut cmd = Command::new(binary_path);
    cmd.kill_on_drop(true);
    configure_command_no_window(&mut cmd);
    apply_go_runtime_memory_limits(&mut cmd, is_upstream);
    cmd.current_dir(work_dir);
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    #[cfg(unix)]
    cmd.process_group(0);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: The post-fork closure performs only the prctl syscall with scalar
    // arguments. It acquires no locks, allocates nothing and cannot unwind.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
            Ok(())
        });
    }

    match core {
        CoreType::SingBox => {
            cmd.arg("run")
                .arg("-c")
                .arg(config_path)
                .arg("-D")
                .arg(work_dir)
                .arg("--disable-color");
        }
        CoreType::Mihomo => {
            cmd.arg("-f").arg(config_path).arg("-d").arg(work_dir);
        }
        CoreType::Xray => {
            cmd.arg("run").arg("-c").arg(config_path);
        }
    }

    cmd
}

// ==================== Windows Job Object Implementation ====================

#[cfg(target_os = "windows")]
mod win_job;
#[cfg(target_os = "windows")]
pub use win_job::JobObject;

#[cfg(unix)]
mod unix_job;
#[cfg(unix)]
pub use unix_job::JobObject;

#[cfg(all(not(target_os = "windows"), not(unix)))]
pub struct JobObject;

#[cfg(all(not(target_os = "windows"), not(unix)))]
impl JobObject {
    pub fn new() -> Result<Self, ProcessError> {
        Ok(Self)
    }

    pub fn assign_pid(&self, _pid: u32) -> Result<(), ProcessError> {
        Ok(())
    }

    pub fn remove_pid(&self, _pid: u32) {}

    pub fn terminate(&self) {}
}

/// Returns the default handwritten minimal sing-box configuration (mixed inbound + direct outbound)
pub fn default_minimal_singbox_config(mixed_port: u16) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": mixed_port
            }
        ],
        "outbounds": [
            {
                "type": "direct",
                "tag": "direct"
            }
        ]
    }))
    .unwrap_or_default()
}
