//! Cross-platform autostart configuration:
//! - Windows: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
//! - macOS: ~/Library/LaunchAgents/com.novaproxy.app.plist
//! - Linux: ~/.config/autostart/novaproxy.desktop
//! - Android: Managed by OS (returns false / unsupported)
//! - iOS: Managed by OS VPN On-Demand settings (returns false / unsupported)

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
        windows_enabled(RUN_KEY, RUN_KEY_NAME)
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos_plist_path()?.try_exists()?)
    }
    #[cfg(target_os = "linux")]
    {
        linux_entry_enabled(&linux_desktop_entry_path()?)
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        Ok(false)
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        Ok(false)
    }
}

/// Enables or disables autostart on user login
pub fn set_autostart(enabled: bool) -> Result<bool, SystemError> {
    #[cfg(target_os = "windows")]
    {
        set_windows_entry(RUN_KEY, RUN_KEY_NAME, enabled)
    }
    #[cfg(target_os = "macos")]
    {
        set_macos_entry(&macos_plist_path()?, enabled)
    }
    #[cfg(target_os = "linux")]
    {
        set_linux_entry(&linux_desktop_entry_path()?, enabled)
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
    #[cfg(target_os = "ios")]
    {
        if enabled {
            Err(SystemError::General(
                "Autostart on iOS is managed by system VPN On-Demand settings".into(),
            ))
        } else {
            Ok(false)
        }
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        Ok(enabled)
    }
}

#[cfg(target_os = "windows")]
fn windows_enabled(run_key: &str, name: &str) -> Result<bool, SystemError> {
    match RegistryKey::open(run_key, KEY_READ) {
        Ok(key) => Ok(key.string(name)?.is_some_and(|s| !s.is_empty())),
        Err(SystemError::Registry(_, 2)) => Ok(false),
        Err(err) => Err(err),
    }
}

#[cfg(target_os = "windows")]
fn set_windows_entry(run_key: &str, name: &str, enabled: bool) -> Result<bool, SystemError> {
    if enabled {
        let exe = std::env::current_exe()?;
        let path = exe
            .to_str()
            .ok_or_else(|| SystemError::General("Invalid executable path".into()))?;
        RegistryKey::create(run_key)?.set_string(name, &format!("\"{path}\" --minimized"))?;
    } else {
        match RegistryKey::open(run_key, KEY_SET_VALUE) {
            Ok(key) => key.delete(name)?,
            Err(SystemError::Registry(_, 2)) => (),
            Err(err) => return Err(err),
        }
    }
    Ok(enabled)
}

#[cfg(target_os = "macos")]
fn set_macos_entry(plist_path: &std::path::Path, enabled: bool) -> Result<bool, SystemError> {
    if enabled {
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
        crate::storage::atomic_write_file(plist_path, plist.as_bytes())?;
    } else {
        remove_autostart_file(plist_path)?;
    }
    Ok(enabled)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn remove_autostart_file(path: &std::path::Path) -> Result<(), SystemError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(target_os = "linux")]
fn linux_entry_enabled(path: &std::path::Path) -> Result<bool, SystemError> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let mut in_entry = false;
    let mut has_exec = false;
    for line in raw.lines().map(str::trim) {
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
        } else if in_entry {
            if let Some((key, value)) = line.split_once('=') {
                match (key.trim(), value.trim()) {
                    ("Hidden", "true") | ("X-GNOME-Autostart-enabled", "false") => {
                        return Ok(false)
                    }
                    ("Exec", cmd) => has_exec = !cmd.is_empty(),
                    _ => (),
                }
            }
        }
    }
    Ok(has_exec)
}

#[cfg(target_os = "linux")]
fn set_linux_entry(entry_path: &std::path::Path, enabled: bool) -> Result<bool, SystemError> {
    if enabled {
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
        crate::storage::atomic_write_file(entry_path, desktop.as_bytes())?;
    } else {
        remove_autostart_file(entry_path)?;
    }
    Ok(enabled)
}

/// Escapes an executable path for a quoted XDG `.desktop` `Exec="..."` argument (NP-P2-01).
#[cfg(any(target_os = "linux", test))]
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

    #[cfg(target_os = "linux")]
    #[test]
    fn test_autostart_toggle() {
        let root = crate::test_support::WorkDir::new();
        let path = root.0.join(LINUX_AUTOSTART_FILENAME);
        assert!(!linux_entry_enabled(&path).unwrap());
        set_linux_entry(&path, true).unwrap();
        assert!(linux_entry_enabled(&path).unwrap());
        std::fs::write(&path, "[Desktop Entry]\nExec=app\n# Hidden=true\n").unwrap();
        assert!(linux_entry_enabled(&path).unwrap());
        std::fs::write(&path, "[Desktop Entry]\nExec=app\nHidden = true\n").unwrap();
        assert!(!linux_entry_enabled(&path).unwrap());
        set_linux_entry(&path, false).unwrap();
        assert!(!linux_entry_enabled(&path).unwrap());
        assert!(linux_entry_enabled(&root.0).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_autostart_toggle() {
        let root = crate::test_support::WorkDir::new();
        let path = root.0.join("test.plist");
        set_macos_entry(&path, true).unwrap();
        assert!(path.is_file());
        set_macos_entry(&path, false).unwrap();
        assert!(!path.try_exists().unwrap());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_autostart_toggle() {
        // The Run key must not be changed by a test.
        let path = r"Software\NovaProxy";
        let name = format!("test-{}", uuid::Uuid::new_v4());
        set_windows_entry(path, &name, true).unwrap();
        assert!(windows_enabled(path, &name).unwrap());
        set_windows_entry(path, &name, false).unwrap();
        assert!(!windows_enabled(path, &name).unwrap());
    }

    #[cfg(target_os = "android")]
    #[test]
    fn android_login_startup_is_unavailable() {
        assert!(set_autostart(true).is_err());
        assert!(!is_autostart_enabled().unwrap());
    }
}
