//! Cross-platform process privilege inspection & admin elevation relaunch:
//! - Windows: TokenElevation + ShellExecuteExW("runas")
//! - macOS: geteuid() == 0 + osascript administrator prompt
//! - Linux: geteuid() == 0 or CAP_NET_ADMIN + pkexec GUI relaunch
//! - Android: No root required (VpnService uses OS VPN consent dialog)
//! - iOS: No root required (NEPacketTunnelProvider uses OS VPN consent dialog)

use super::sysproxy::SystemError;
#[cfg(target_os = "windows")]
use std::ffi::c_void;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::ptr::{null, null_mut};

#[cfg(target_os = "windows")]
mod win32 {
    use super::*;

    pub type Handle = *mut c_void;
    pub type Dword = u32;
    pub type Bool = i32;

    pub const TOKEN_QUERY: Dword = 0x0008;
    pub const TOKEN_ELEVATION: i32 = 20;
    pub const SEE_MASK_NOCLOSEPROCESS: Dword = 0x00000040;

    #[repr(C)]
    #[derive(Default)]
    pub struct TokenElevation {
        pub token_is_elevated: Dword,
    }

    #[repr(C)]
    pub struct ShellExecuteInfoW {
        pub cb_size: Dword,
        pub f_mask: Dword,
        pub hwnd: Handle,
        pub lp_verb: *const u16,
        pub lp_file: *const u16,
        pub lp_parameters: *const u16,
        pub lp_directory: *const u16,
        pub n_show: i32,
        pub h_inst_app: Handle,
        pub lp_id_list: *mut c_void,
        pub lp_class: *const u16,
        pub hkey_class: Handle,
        pub dw_hot_key: Dword,
        pub h_icon_or_monitor: Handle,
        pub h_process: Handle,
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn OpenProcessToken(
            process_handle: Handle,
            desired_access: Dword,
            token_handle: *mut Handle,
        ) -> Bool;

        pub fn GetTokenInformation(
            token_handle: Handle,
            token_information_class: i32,
            token_information: *mut c_void,
            token_information_length: Dword,
            return_length: *mut Dword,
        ) -> Bool;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetCurrentProcess() -> Handle;
        pub fn CloseHandle(handle: Handle) -> Bool;
        pub fn GetLastError() -> Dword;
    }

    #[link(name = "shell32")]
    extern "system" {
        pub fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> Bool;
    }
}

#[cfg(target_os = "linux")]
pub fn linux_has_cap_net_admin() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(hex_val) = line.strip_prefix("CapEff:") {
            if let Ok(caps) = u64::from_str_radix(hex_val.trim(), 16) {
                // CAP_NET_ADMIN is bit 12
                return (caps & (1u64 << 12)) != 0;
            }
        }
    }
    false
}

/// Returns true when the given binary exists and carries an effective `cap_net_admin` file capability.
pub fn linux_binary_has_cap_net_admin(bin_path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        if !bin_path.is_file() {
            return false;
        }
        // security.capability xattr (VFS cap v2/v3):
        // magic_etc (le32) bit 0 is VFS_CAP_FLAGS_EFFECTIVE; permitted[0] is bytes 4..8 (CAP_NET_ADMIN = bit 12).
        if let Ok(c_path) = std::ffi::CString::new(bin_path.as_os_str().as_bytes()) {
            let name = std::ffi::CString::new("security.capability").unwrap_or_default();
            let mut buf = [0u8; 64];
            // SAFETY: pointers are valid NUL-terminated strings / a writable buffer of given size.
            let n = unsafe {
                libc::getxattr(
                    c_path.as_ptr(),
                    name.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n >= 12 {
                let magic_etc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let is_effective = (magic_etc & 0x0000_0001) != 0;
                let permitted0 = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                return is_effective && (permitted0 & (1u32 << 12) != 0);
            }
        }
        for getcap_bin in ["getcap", "/sbin/getcap", "/usr/sbin/getcap"] {
            if let Ok(o) = std::process::Command::new(getcap_bin)
                .arg(bin_path)
                .output()
            {
                if o.status.success() {
                    let out = String::from_utf8_lossy(&o.stdout);
                    return out.contains("cap_net_admin") && out.contains("=e")
                        || (out.contains("cap_net_admin") && out.contains("eip"));
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bin_path;
        false
    }
}

/// Grants file capabilities to a specific list of core binaries in a single `pkexec` prompt,
/// ensuring `/sbin:/usr/sbin` are in `PATH` because `pkexec` sanitizes `PATH` (B-09).
pub fn grant_linux_tun_capabilities_for_binaries(binaries: &[PathBuf]) -> Result<(), SystemError> {
    #[cfg(target_os = "linux")]
    {
        let existing: Vec<&PathBuf> = binaries.iter().filter(|p| p.is_file()).collect();
        if existing.is_empty() {
            return Err(SystemError::General(
                "No writable sing-box or mihomo binary found to grant CAP_NET_ADMIN".into(),
            ));
        }
        let status = std::process::Command::new("pkexec")
            .arg("sh")
            .arg("-c")
            .arg("PATH=\"/sbin:/usr/sbin:/usr/local/sbin:$PATH\"; export PATH; for f in \"$@\"; do setcap cap_net_admin,cap_net_raw,cap_net_bind_service=+eip \"$f\" || exit 1; done")
            .arg("--")
            .args(&existing)
            .status()?;
        if !status.success() {
            return Err(SystemError::General(
                "pkexec setcap failed or authorization was cancelled".into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = binaries;
        Err(SystemError::General(
            "Linux capability grant is not applicable on this OS".into(),
        ))
    }
}

/// Grants file capabilities to existing sing-box / mihomo binaries via pkexec + setcap so
/// normal desktop users can enable TUN without running the GUI as root.
pub fn grant_linux_tun_capabilities(cores_dir: &Path) -> Result<(), SystemError> {
    let bins: Vec<PathBuf> = ["sing-box", "mihomo"]
        .iter()
        .map(|n| cores_dir.join(n))
        .filter(|p| p.is_file())
        .collect();
    if bins.is_empty() {
        return Err(SystemError::General(format!(
            "No sing-box or mihomo binary found in {}",
            cores_dir.display()
        )));
    }
    grant_linux_tun_capabilities_for_binaries(&bins)
}

/// Whether the host can create TUN devices (root/admin, or on Linux file caps on core binaries).
pub fn can_use_tun_on_host(cores_dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        is_elevated()
            || linux_binary_has_cap_net_admin(&cores_dir.join("sing-box"))
            || linux_binary_has_cap_net_admin(&cores_dir.join("mihomo"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cores_dir;
        is_elevated()
    }
}

/// Checks whether the current process has OS privileges needed for TUN virtual adapters
pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        use win32::*;
        // SAFETY: The pseudo-handle is borrowed. OpenProcessToken writes to an
        // initialized out pointer, and the returned handle is closed once. The
        // repr(C) token buffer has the requested size and is distinct from ret_len.
        unsafe {
            let mut token: *mut c_void = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }

            let mut elevation = TokenElevation::default();
            let mut ret_len: u32 = 0;
            let success = GetTokenInformation(
                token,
                TOKEN_ELEVATION,
                &mut elevation as *mut _ as *mut c_void,
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            );

            CloseHandle(token);

            success != 0
                && ret_len as usize == std::mem::size_of::<TokenElevation>()
                && elevation.token_is_elevated != 0
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: geteuid reads the effective user ID with no pointer arguments or preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid reads the effective user ID with no pointer arguments or preconditions.
        (unsafe { libc::geteuid() == 0 }) || linux_has_cap_net_admin()
    }
    #[cfg(target_os = "android")]
    {
        // On Android, VpnService grants user-consented TUN access without root
        true
    }
    #[cfg(target_os = "ios")]
    {
        // On iOS, NEPacketTunnelProvider grants user-consented TUN access without root
        true
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        false
    }
}

/// Quotes a single argument according to Windows `CommandLineToArgvW` rules.
#[cfg(any(target_os = "windows", test))]
fn quote_windows_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.extend(std::iter::repeat_n('\\', backslashes));
            backslashes = 0;
            out.push(ch);
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Relaunches the current executable with Administrator / root elevation prompt
pub fn relaunch_as_admin(args: &[&str]) -> Result<(), SystemError> {
    #[cfg(target_os = "windows")]
    {
        use win32::*;

        let current_exe = std::env::current_exe()?;
        use super::sysproxy::win32::to_wide;
        use std::os::windows::ffi::OsStrExt;
        let exe_wide: Vec<_> = current_exe.as_os_str().encode_wide().chain([0]).collect();
        let verb_wide = to_wide("runas")?;

        let args_combined = args
            .iter()
            .map(|a| quote_windows_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        let params_wide = to_wide(&args_combined)?;

        // SAFETY: The executable is an OS path, and arguments reject embedded NULs.
        // Each terminated buffer lives through the synchronous ShellExecuteExW call.
        // The sized repr(C) structure owns no pointers after the call, and any
        // successful SEE_MASK_NOCLOSEPROCESS output is closed exactly once.
        unsafe {
            let mut info = ShellExecuteInfoW {
                cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
                f_mask: SEE_MASK_NOCLOSEPROCESS,
                hwnd: null_mut(),
                lp_verb: verb_wide.as_ptr(),
                lp_file: exe_wide.as_ptr(),
                lp_parameters: if args.is_empty() {
                    null()
                } else {
                    params_wide.as_ptr()
                },
                lp_directory: null(),
                n_show: 1, // SW_SHOWNORMAL
                h_inst_app: null_mut(),
                lp_id_list: null_mut(),
                lp_class: null(),
                hkey_class: null_mut(),
                dw_hot_key: 0,
                h_icon_or_monitor: null_mut(),
                h_process: null_mut(),
            };

            let ok = ShellExecuteExW(&mut info);
            if ok == 0 {
                return Err(SystemError::General(format!(
                    "ShellExecuteExW(runas) failed with code {}",
                    GetLastError()
                )));
            }

            if !info.h_process.is_null() {
                CloseHandle(info.h_process);
            }
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let exe = std::env::current_exe()?;
        let joined_args = args
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
        let shell_cmd = format!(
            "'{}' {} >/dev/null 2>&1 &",
            exe.to_string_lossy().replace('\'', "'\\''"),
            joined_args
        );
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let status = std::process::Command::new("osascript")
            .args(["-e", &script])
            .status()?;
        if !status.success() {
            return Err(SystemError::General(
                "macOS administrator authorization cancelled or failed".into(),
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let exe = std::env::current_exe()?;
        let mut cmd = std::process::Command::new("pkexec");
        cmd.arg("env");
        for var in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
        ] {
            if let Ok(val) = std::env::var(var) {
                cmd.arg(format!("{var}={val}"));
            }
        }
        cmd.arg(exe);
        cmd.args(args);
        let mut child = cmd.spawn()?;
        // Wait briefly to catch immediate pkexec cancellation/error (exit codes 126/127)
        // before telling caller to exit the current non-elevated instance (B-09).
        std::thread::sleep(std::time::Duration::from_millis(300));
        if let Ok(Some(exit)) = child.try_wait() {
            if !exit.success() {
                return Err(SystemError::General(format!(
                    "pkexec authorization cancelled or failed (exit: {:?})",
                    exit.code()
                )));
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = args;
        Err(SystemError::General(
            "Privilege relaunch is not applicable on this OS".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_elevated_does_not_panic() {
        let elevated = is_elevated();
        println!("Running with TUN/admin privileges: {}", elevated);
    }

    #[test]
    fn test_quote_windows_arg_handles_spaces_quotes_and_backslashes() {
        assert_eq!(quote_windows_arg("--elevated"), "--elevated");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(
            quote_windows_arg(r"C:\Users\John Doe\NovaProxy"),
            r#""C:\Users\John Doe\NovaProxy""#
        );
        assert_eq!(
            quote_windows_arg(r"C:\Users\John Doe\"),
            r#""C:\Users\John Doe\\""#
        );
        assert_eq!(quote_windows_arg(r#"a\"b c"#), r#""a\\\"b c""#);
    }
}
