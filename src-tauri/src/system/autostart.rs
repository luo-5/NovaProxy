//! Cross-platform autostart configuration:
//! - Windows: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
//! - macOS: ~/Library/LaunchAgents/com.novaproxy.app.plist
//! - Linux: ~/.config/autostart/novaproxy.desktop
//! - Android: Managed by OS (returns false / unsupported)

#[cfg(target_os = "windows")]
use super::sysproxy::win32::{RegistryKey, KEY_READ, KEY_SET_VALUE};
use super::sysproxy::SystemError;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::path::PathBuf;
#[cfg(target_os = "windows")]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

#[cfg(target_os = "windows")]
const RUN_KEY_NAME: &str = "NovaProxy";

#[cfg(target_os = "macos")]
const MACOS_PLIST_LABEL: &str = "com.novaproxy.app";

#[cfg(target_os = "linux")]
const LINUX_AUTOSTART_FILENAME: &str = "novaproxy.desktop";

#[cfg(target_os = "linux")]
const LINUX_AUTOSTART_NAME: &str = "NovaProxy";

#[cfg(target_os = "macos")]
fn macos_plist_path() -> Result<PathBuf, SystemError> {
    let home = dirs::home_dir()
        .ok_or_else(|| SystemError::General("Cannot determine user home directory".into()))?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{MACOS_PLIST_LABEL}.plist")))
}

#[cfg(target_os = "linux")]
fn linux_desktop_entry_path() -> Result<PathBuf, SystemError> {
    let config_dir = dirs::config_dir()
        .ok_or_else(|| SystemError::General("Cannot determine XDG config directory".into()))?;
    Ok(config_dir.join("autostart").join(LINUX_AUTOSTART_FILENAME))
}

/// Checks whether autostart is currently enabled for NovaProxy
pub fn is_autostart_enabled() -> Result<bool, SystemError> {
    #[cfg(target_os = "windows")]
    {
        match RegistryKey::open(RUN_KEY, KEY_READ) {
            Ok(key) => Ok(key.string(RUN_KEY_NAME)?.is_some_and(|s| !s.is_empty())),
            Err(SystemError::Registry(_, 2)) => Ok(false),
            Err(err) => Err(err),
        }
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos_plist_path()?.exists())
    }
    #[cfg(target_os = "linux")]
    {
        let path = linux_desktop_entry_path()?;
        if !path.exists() {
            return Ok(false);
        }
        let raw = std::fs::read_to_string(&path).unwrap_or_default();
        Ok(!raw.contains("X-GNOME-Autostart-enabled=false") && !raw.contains("Hidden=true"))
    }
    #[cfg(target_os = "android")]
    {
        Ok(false)
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        Ok(false)
    }
}

/// Enables or disables autostart on user login
pub fn set_autostart(enabled: bool) -> Result<bool, SystemError> {
    #[cfg(target_os = "windows")]
    {
        if enabled {
            let exe = std::env::current_exe()?;
            let path = exe
                .to_str()
                .ok_or_else(|| SystemError::General("Invalid executable path".into()))?;
            RegistryKey::create(RUN_KEY)?
                .set_string(RUN_KEY_NAME, &format!("\"{path}\" --minimized"))?;
        } else {
            match RegistryKey::open(RUN_KEY, KEY_SET_VALUE) {
                Ok(key) => key.delete(RUN_KEY_NAME)?,
                Err(SystemError::Registry(_, 2)) => (),
                Err(err) => return Err(err),
            }
        }
        Ok(enabled)
    }
    #[cfg(target_os = "macos")]
    {
        let plist_path = macos_plist_path()?;
        if enabled {
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let current_exe = std::env::current_exe()?;
            let exe_escaped = current_exe
                .to_string_lossy()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{MACOS_PLIST_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe_escaped}</string>
    <string>--minimized</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
"#
            );
            std::fs::write(&plist_path, plist)?;
        } else if plist_path.exists() {
            std::fs::remove_file(&plist_path)?;
        }
        Ok(enabled)
    }
    #[cfg(target_os = "linux")]
    {
        let entry_path = linux_desktop_entry_path()?;
        if enabled {
            if let Some(parent) = entry_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let current_exe = std::env::current_exe()?;
            let escaped_exe = escape_xdg_exec_arg(&current_exe.to_string_lossy());
            let desktop = format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Version=1.0\n\
                 Name={}\n\
                 Comment=High-performance multi-core VPN client\n\
                 Exec=\"{}\" --minimized\n\
                 Terminal=false\n\
                 StartupNotify=false\n\
                 X-GNOME-Autostart-enabled=true\n",
                LINUX_AUTOSTART_NAME, escaped_exe
            );
            std::fs::write(&entry_path, desktop)?;
        } else if entry_path.exists() {
            std::fs::remove_file(&entry_path)?;
        }
        Ok(enabled)
    }
    #[cfg(target_os = "android")]
    {
        if enabled {
            Err(SystemError::General(
                "Autostart on Android is managed by system VPN Always-On settings".into(),
            ))
        } else {
            Ok(false)
        }
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        Ok(enabled)
    }
}

/// Escapes an executable path for a quoted XDG `.desktop` `Exec="..."` argument (NP-P2-01).
#[allow(dead_code)]
pub(crate) fn escape_xdg_exec_arg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '`' => out.push_str("\\`"),
            '%' => out.push_str("%%"),
            '\r' | '\n' => {}
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_xdg_exec_arg() {
        let escaped = escape_xdg_exec_arg("/opt/my \"app\"/$HOME/%u`id`\\bin\n");
        assert_eq!(escaped, "/opt/my \\\"app\\\"/\\$HOME/%%u\\`id\\`\\\\bin");
    }

    #[test]
    fn test_autostart_toggle() {
        let initial = is_autostart_enabled().unwrap();

        set_autostart(true).unwrap();
        assert!(is_autostart_enabled().unwrap());

        set_autostart(false).unwrap();
        assert!(!is_autostart_enabled().unwrap());

        set_autostart(initial).unwrap();
    }
}
