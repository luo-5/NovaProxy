//! URL scheme registration and ownership checks.
use super::UrlSchemeStatus;
#[cfg(target_os = "windows")]
use crate::system::sysproxy::win32::{RegistryKey, KEY_READ, KEY_SET_VALUE};
use crate::system::sysproxy::SystemError;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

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
        let cmd = format!(
            "\"{}\" \"%1\"",
            current_exe
                .to_str()
                .ok_or_else(|| SystemError::General("Invalid executable path".into()))?
        );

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
        let cmd = format!(
            "\"{}\" \"%1\"",
            current_exe
                .to_str()
                .ok_or_else(|| SystemError::General("Invalid executable path".into()))?
        );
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
    let subkey = format!(r"Software\Classes\{scheme}\shell\open\command");
    RegistryKey::open(&subkey, KEY_READ)
        .ok()?
        .string("")
        .ok()
        .flatten()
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
    const DELETE_ACCESS: u32 = 0x0001_0000;
    RegistryKey::open(
        r"Software\Classes",
        KEY_READ | KEY_SET_VALUE | DELETE_ACCESS,
    )?
    .delete_tree(scheme)
}

#[cfg(target_os = "windows")]
fn register_single_scheme(
    scheme: &str,
    description: &str,
    open_cmd: &str,
) -> Result<(), SystemError> {
    let path = format!(r"Software\Classes\{scheme}");
    let base = RegistryKey::create(&path)?;
    base.set_string("", description)?;
    base.set_string("URL Protocol", "")?;
    RegistryKey::create(&format!(r"{path}\shell\open\command"))?.set_string("", open_cmd)
}
