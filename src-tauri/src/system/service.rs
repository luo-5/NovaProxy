//! Cross-platform helper service status inspection

use super::sysproxy::SystemError;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use ts_rs::TS;

pub const SERVICE_NAME: &str = "NovaProxyHelper";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    NotInstalled,
    Stopped,
    Running,
    Paused,
}

/// Parses English/localized `sc.exe query` output into `ServiceState`.
pub fn parse_sc_query_output(stdout: &str, stderr: &str, exit_code: Option<i32>) -> ServiceState {
    let combined = format!("{stdout}\n{stderr}");
    let upper = combined.to_ascii_uppercase();

    if exit_code == Some(1060)
        || (exit_code != Some(0)
            && upper
                .split(|c: char| !c.is_ascii_digit())
                .any(|n| n == "1060"))
        || upper.contains("DOES NOT EXIST AS AN INSTALLED SERVICE")
        || combined.contains("指定的服务未安装")
    {
        return ServiceState::NotInstalled;
    }

    for line in upper.lines() {
        let Some((key, value)) = line.split_once([':', '：']) else {
            continue;
        };
        if !matches!(key.trim(), "STATE" | "状态" | "狀態") {
            continue;
        }
        return match value.split_whitespace().next() {
            Some("4" | "RUNNING") => ServiceState::Running,
            Some("7" | "PAUSED") => ServiceState::Paused,
            _ => ServiceState::Stopped,
        };
    }

    if exit_code == Some(0) {
        ServiceState::Stopped
    } else {
        ServiceState::NotInstalled
    }
}

/// Parses `launchctl print system/com.novaproxy.helper` output into `ServiceState`.
pub fn parse_launchctl_print_output(stdout: &str, exit_code: Option<i32>) -> ServiceState {
    launchctl_job_state(stdout, exit_code).unwrap_or(ServiceState::Stopped)
}

// The first level describes the job. Nested coalition and resource records
// can contain a different state or PID, even when the job is stopped.
fn launchctl_job_state(stdout: &str, exit_code: Option<i32>) -> Option<ServiceState> {
    if exit_code != Some(0) {
        return None;
    }
    let mut depth = 0usize;
    let mut job_depth = 0;
    let mut has_pid = false;
    for (index, line) in stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        if line.ends_with('{') {
            depth += 1;
            if index == 0 {
                job_depth = 1;
            }
            continue;
        }
        if line == "}" {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth != job_depth {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        if key.trim().eq_ignore_ascii_case("state") {
            match value.to_ascii_lowercase().as_str() {
                "running" => return Some(ServiceState::Running),
                "waiting" | "not running" | "spawn scheduled" | "stopped" | "exited" => {
                    return Some(ServiceState::Stopped)
                }
                _ => {}
            }
        } else if key.trim().eq_ignore_ascii_case("pid") {
            has_pid = value.parse::<i32>().is_ok_and(|pid| pid > 0);
        }
    }
    has_pid.then_some(ServiceState::Running)
}

/// Checks the live state of `NovaProxyHelper` across OS service managers.
pub fn query_service_state() -> Result<ServiceState, SystemError> {
    #[cfg(target_os = "windows")]
    {
        if let Some(state) = query_windows_service_state_ffi(SERVICE_NAME) {
            return Ok(state);
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let output = std::process::Command::new("sc.exe")
            .args(["query", SERVICE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        Ok(parse_sc_query_output(
            &stdout,
            &stderr,
            output.status.code(),
        ))
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(out) = std::process::Command::new("systemctl")
            .args(["is-active", "novaproxy-helper"])
            .output()
        else {
            return Ok(ServiceState::NotInstalled);
        };
        let state_str = String::from_utf8_lossy(&out.stdout)
            .trim()
            .to_ascii_lowercase();
        match state_str.as_str() {
            "active" => Ok(ServiceState::Running),
            "inactive" | "failed" => Ok(ServiceState::Stopped),
            _ => Ok(ServiceState::NotInstalled),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let plist = std::path::Path::new("/Library/LaunchDaemons/com.novaproxy.helper.plist");
        if !plist.exists() {
            return Ok(ServiceState::NotInstalled);
        }
        if let Ok(out) = std::process::Command::new("launchctl")
            .args(["print", "system/com.novaproxy.helper"])
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(state) = launchctl_job_state(&stdout, out.status.code()) {
                return Ok(state);
            }
        }
        // Fallback when `launchctl print` is restricted or omits state: check socket presence.
        if std::path::Path::new(crate::system::helper_protocol::MACOS_HELPER_SOCKET_PATH).exists() {
            Ok(ServiceState::Running)
        } else {
            Ok(ServiceState::Stopped)
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Ok(ServiceState::NotInstalled)
    }
}

#[cfg(target_os = "windows")]
fn query_windows_service_state_ffi(service_name: &str) -> Option<ServiceState> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_PAUSED: u32 = 0x0000_0007;
    const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(
            lp_machine_name: *const u16,
            lp_database_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        fn OpenServiceW(
            h_sc_manager: *mut c_void,
            lp_service_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        fn QueryServiceStatus(h_service: *mut c_void, lp_service_status: *mut ServiceStatus)
            -> i32;
        fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    struct ScHandleGuard(*mut c_void);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: non-null handle returned by OpenSCManagerW / OpenServiceW, closed once.
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    let wide_name: Vec<u16> = std::ffi::OsStr::new(service_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: wide_name is NUL-terminated UTF-16; handles are guarded and closed once;
    // ServiceStatus is zero-initialized and writable by QueryServiceStatus.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let _scm_guard = ScHandleGuard(scm);
        let svc = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            return (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST)
                .then_some(ServiceState::NotInstalled);
        }
        let _svc_guard = ScHandleGuard(svc);
        let mut status = ServiceStatus {
            dw_service_type: 0,
            dw_current_state: 0,
            dw_controls_accepted: 0,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
        };
        if QueryServiceStatus(svc, &mut status) == 0 {
            return None;
        }
        Some(match status.dw_current_state {
            SERVICE_RUNNING => ServiceState::Running,
            SERVICE_PAUSED => ServiceState::Paused,
            _ => ServiceState::Stopped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sc_query_output_variants() {
        let running_out = r#"
SERVICE_NAME: NovaProxyHelper
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)
"#;
        assert_eq!(
            parse_sc_query_output(running_out, "", Some(0)),
            ServiceState::Running
        );

        let stopped_out = "        STATE              : 1  STOPPED\n";
        assert_eq!(
            parse_sc_query_output(stopped_out, "", Some(0)),
            ServiceState::Stopped
        );

        let paused_out = "        STATE              : 7  PAUSED\n";
        assert_eq!(
            parse_sc_query_output(paused_out, "", Some(0)),
            ServiceState::Paused
        );

        let missing_out = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\nThe specified service does not exist as an installed service.";
        assert_eq!(
            parse_sc_query_output(missing_out, "", Some(1060)),
            ServiceState::NotInstalled
        );
    }

    #[test]
    fn test_parse_launchctl_print_output_variants() {
        let running = r#"
system/com.novaproxy.helper = {
    active count = 1
    state = running
    pid = 1482
}
"#;
        assert_eq!(
            parse_launchctl_print_output(running, Some(0)),
            ServiceState::Running
        );

        let running_pid_only = "    pid = 42\n";
        assert_eq!(
            parse_launchctl_print_output(running_pid_only, Some(0)),
            ServiceState::Running
        );

        let waiting = "    state = waiting\n";
        assert_eq!(
            parse_launchctl_print_output(waiting, Some(0)),
            ServiceState::Stopped
        );

        let failed = "Could not find service \"com.novaproxy.helper\" in domain for system";
        assert_eq!(
            parse_launchctl_print_output(failed, Some(113)),
            ServiceState::Stopped
        );
    }

    #[test]
    fn localized_sc_state_uses_the_code_and_not_unrelated_digits() {
        for line in [
            "状态：4  正在运行",
            "STATE :\t4",
            "STATE : 4 RUNNING\nCHECKPOINT : 0x1060",
        ] {
            assert_eq!(
                parse_sc_query_output(line, "", Some(0)),
                ServiceState::Running
            );
        }
        assert_eq!(
            parse_sc_query_output("状态 : 7  已暂停", "", Some(0)),
            ServiceState::Paused
        );
        assert_eq!(
            parse_sc_query_output("STATE : 40", "", Some(0)),
            ServiceState::Stopped
        );
    }

    #[test]
    fn launchctl_respects_job_state_over_nested_or_stale_pids() {
        for output in ["state=running", "state\t=\trunning", "pid=42"] {
            assert_eq!(
                parse_launchctl_print_output(output, Some(0)),
                ServiceState::Running
            );
        }
        for output in [
            "pid = 42\n state = not running",
            "system/com.novaproxy.helper = {\n job = {\n state = running\n }\n state = waiting\n}",
            "pid = 0",
        ] {
            assert_eq!(
                parse_launchctl_print_output(output, Some(0)),
                ServiceState::Stopped
            );
        }
    }

    #[test]
    fn test_query_service_state_live_no_panic() {
        let state = query_service_state().expect("service query should succeed or return state");
        assert!(matches!(
            state,
            ServiceState::NotInstalled
                | ServiceState::Stopped
                | ServiceState::Running
                | ServiceState::Paused
        ));
    }
}
