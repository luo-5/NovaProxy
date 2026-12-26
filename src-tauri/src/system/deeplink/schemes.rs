//! URL scheme registration and ownership checks.
use super::UrlSchemeStatus;
use crate::system::sysproxy::SystemError;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "windows")]
use std::ptr::null_mut;

#[cfg(target_os = "linux")]
const LINUX_DESKTOP_FILENAME: &str = "novaproxy.desktop";

#[cfg(target_os = "linux")]
const LINUX_DESKTOP_NAME: &str = "NovaProxy";

#[cfg(target_os = "linux")]
fn linux_desktop_scheme_path() -> Option<PathBuf> {
    dirs::data_local_dir().map(|d| d.join("applications").join(LINUX_DESKTOP_FILENAME))
}

#[cfg(target_os = "linux")]
fn sync_linux_desktop_entry(include_clash: bool) -> Result<(), SystemError> {
    let Some(path) = linux_desktop_scheme_path() else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let exe = std::env::current_exe()?;
    let escaped_exe = crate::system::autostart::escape_xdg_exec_arg(&exe.to_string_lossy());
    let mimes = if include_clash {
        "x-scheme-handler/novaproxy;x-scheme-handler/clash;"
    } else {
        "x-scheme-handler/novaproxy;"
    };
    let content = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name={}\n\
         Comment=High-performance multi-core VPN client\n\
         Exec=\"{}\" %u\n\
         Terminal=false\n\
         Categories=Network;\n\
         MimeType={}\n",
        LINUX_DESKTOP_NAME, escaped_exe, mimes
    );
    std::fs::write(&path, content)?;
    let _ = std::process::Command::new("xdg-mime")
        .args([
            "default",
            LINUX_DESKTOP_FILENAME,
            "x-scheme-handler/novaproxy",
        ])
        .status();
    if include_clash {
        let _ = std::process::Command::new("xdg-mime")
            .args(["default", LINUX_DESKTOP_FILENAME, "x-scheme-handler/clash"])
            .status();
    } else if let Some(cfg_dir) = dirs::config_dir() {
        // B-08: Clean up x-scheme-handler/clash entries pointing to NovaProxy in mimeapps.list
        let mimeapps = cfg_dir.join("mimeapps.list");
        if let Ok(raw) = std::fs::read_to_string(&mimeapps) {
            let mut changed = false;
            let mut kept_lines = Vec::new();
            for line in raw.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("x-scheme-handler/clash=") {
                    let filtered: Vec<&str> = rest
                        .split(';')
                        .filter(|entry| !entry.is_empty() && *entry != LINUX_DESKTOP_FILENAME)
                        .collect();
                    if filtered.len() != rest.split(';').filter(|e| !e.is_empty()).count() {
                        changed = true;
                        if !filtered.is_empty() {
                            kept_lines
                                .push(format!("x-scheme-handler/clash={};", filtered.join(";")));
                        }
                        continue;
                    }
                }
                kept_lines.push(line.to_string());
            }
            if changed {
                let mut out = kept_lines.join("\n");
                out.push('\n');
                let _ = std::fs::write(&mimeapps, out);
            }
        }
    }
    Ok(())
}

/// Registers `novaproxy://` always and optionally registers opt-in `clash://`.
pub fn register_url_schemes_with_options(register_clash: bool) -> Result<(), SystemError> {
    #[cfg(target_os = "windows")]
    {
        let current_exe = std::env::current_exe()?;
        let cmd = format!("\"{}\" \"%1\"", current_exe.to_string_lossy());

        register_single_scheme("novaproxy", "NovaProxy Protocol", &cmd)?;
        if register_clash {
            register_single_scheme("clash", "Clash Protocol (NovaProxy)", &cmd)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        sync_linux_desktop_entry(register_clash)?;
    }
    let _ = register_clash;
    Ok(())
}

/// Registers both `novaproxy://` and `clash://` custom URL protocols for current user.
pub fn register_url_schemes() -> Result<(), SystemError> {
    register_url_schemes_with_options(true)
}

/// Enables or disables `clash://` protocol registration for NovaProxy cleanly without clobbering
/// third-party Clash clients when disabling if not owned by NovaProxy.
pub fn set_clash_url_scheme(enabled: bool) -> Result<UrlSchemeStatus, SystemError> {
    #[cfg(target_os = "windows")]
    {
        let current_exe = std::env::current_exe()?;
        let cmd = format!("\"{}\" \"%1\"", current_exe.to_string_lossy());
        if enabled {
            register_single_scheme("clash", "Clash Protocol (NovaProxy)", &cmd)?;
        } else if is_scheme_owned_by_us("clash") {
            unregister_single_scheme("clash")?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        sync_linux_desktop_entry(enabled)?;
    }
    let _ = enabled;
    get_url_scheme_status()
}

/// Inspects current custom protocol registration status.
pub fn get_url_scheme_status() -> Result<UrlSchemeStatus, SystemError> {
    #[cfg(target_os = "windows")]
    {
        Ok(UrlSchemeStatus {
            novaproxy_registered: is_scheme_owned_by_us("novaproxy"),
            clash_registered_to_us: is_scheme_owned_by_us("clash"),
        })
    }
    #[cfg(target_os = "linux")]
    {
        let content = linux_desktop_scheme_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .unwrap_or_default();
        Ok(UrlSchemeStatus {
            novaproxy_registered: content.contains("x-scheme-handler/novaproxy"),
            clash_registered_to_us: content.contains("x-scheme-handler/clash"),
        })
    }
    #[cfg(any(target_os = "macos", target_os = "android"))]
    {
        Ok(UrlSchemeStatus {
            novaproxy_registered: true,
            clash_registered_to_us: true,
        })
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )))]
    {
        Ok(UrlSchemeStatus::default())
    }
}

#[cfg(target_os = "windows")]
fn read_scheme_command(scheme: &str) -> Option<String> {
    use crate::system::sysproxy::win32::*;

    let subkey = format!(r"Software\Classes\{}\shell\open\command", scheme);
    let subkey_wide = to_wide(&subkey);
    let mut hkey: Hkey = null_mut();

    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != 0 || hkey.is_null() {
        return None;
    }

    let empty = [0u16];
    let mut val_type: Dword = 0;
    let mut data_len: Dword = 0;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            empty.as_ptr(),
            null_mut(),
            &mut val_type,
            null_mut(),
            &mut data_len,
        )
    };
    if q1 != 0 || data_len < 2 {
        unsafe {
            RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf: Vec<u16> = vec![0u16; (data_len as usize).div_ceil(2)];
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            empty.as_ptr(),
            null_mut(),
            &mut val_type,
            buf.as_mut_ptr() as *mut u8,
            &mut data_len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if q2 != 0 {
        return None;
    }

    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

#[cfg(target_os = "windows")]
fn is_scheme_owned_by_us(scheme: &str) -> bool {
    let Some(cmd) = read_scheme_command(scheme) else {
        return false;
    };
    let lower_cmd = cmd.to_ascii_lowercase();
    if let Ok(exe) = std::env::current_exe() {
        let exe_str = exe.to_string_lossy().to_ascii_lowercase();
        if lower_cmd.contains(&exe_str) {
            return true;
        }
    }
    lower_cmd.contains("novaproxy")
}

#[cfg(target_os = "windows")]
fn unregister_single_scheme(scheme: &str) -> Result<(), SystemError> {
    use crate::system::sysproxy::win32::*;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegDeleteTreeW(hKey: Hkey, lpSubKey: *const u16) -> Long;
    }
    const DELETE_ACCESS: Dword = 0x0001_0000;
    let classes_wide = to_wide(r"Software\Classes");
    let scheme_wide = to_wide(scheme);
    let mut classes_key: Hkey = null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            classes_wide.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_READ | DELETE_ACCESS,
            &mut classes_key,
        )
    };
    if status == 0 && !classes_key.is_null() {
        let del_rc = unsafe {
            let rc = RegDeleteTreeW(classes_key, scheme_wide.as_ptr());
            RegCloseKey(classes_key);
            rc
        };
        if del_rc != 0 && del_rc != 2 {
            // 2 = ERROR_FILE_NOT_FOUND
            return Err(SystemError::Registry(
                format!("RegDeleteTreeW({scheme})"),
                del_rc as u32,
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn register_single_scheme(
    scheme: &str,
    description: &str,
    open_cmd: &str,
) -> Result<(), SystemError> {
    use crate::system::sysproxy::win32::*;

    unsafe {
        let base_path = format!(r"Software\Classes\{}", scheme);
        let base_wide = to_wide(&base_path);
        let mut hkey: Hkey = null_mut();

        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            base_wide.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_READ,
            &mut hkey,
        );

        let key_to_use = if status != 0 {
            let mut created: Hkey = null_mut();
            #[link(name = "advapi32")]
            extern "system" {
                fn RegCreateKeyW(hKey: Hkey, lpSubKey: *const u16, phkResult: *mut Hkey) -> i32;
            }
            if RegCreateKeyW(HKEY_CURRENT_USER, base_wide.as_ptr(), &mut created) != 0 {
                return Ok(());
            }
            created
        } else {
            hkey
        };

        let desc_wide = to_wide(description);
        RegSetValueExW(
            key_to_use,
            null_mut(),
            0,
            REG_SZ,
            desc_wide.as_ptr() as *const u8,
            (desc_wide.len() * 2) as Dword,
        );

        let proto_wide = to_wide("URL Protocol");
        let empty_wide = to_wide("");
        RegSetValueExW(
            key_to_use,
            proto_wide.as_ptr(),
            0,
            REG_SZ,
            empty_wide.as_ptr() as *const u8,
            (empty_wide.len() * 2) as Dword,
        );

        RegCloseKey(key_to_use);

        let cmd_path = format!(r"Software\Classes\{}\shell\open\command", scheme);
        let cmd_wide = to_wide(&cmd_path);
        let mut cmd_key: Hkey = null_mut();

        #[link(name = "advapi32")]
        extern "system" {
            fn RegCreateKeyW(hKey: Hkey, lpSubKey: *const u16, phkResult: *mut Hkey) -> i32;
        }
        if RegCreateKeyW(HKEY_CURRENT_USER, cmd_wide.as_ptr(), &mut cmd_key) == 0 {
            let val_wide = to_wide(open_cmd);
            RegSetValueExW(
                cmd_key,
                null_mut(),
                0,
                REG_SZ,
                val_wide.as_ptr() as *const u8,
                (val_wide.len() * 2) as Dword,
            );
            RegCloseKey(cmd_key);
        }
    }

    Ok(())
}
