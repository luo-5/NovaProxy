//! HKCU proxy settings and WinINet change notifications.
use super::{win32::*, SysProxySnapshot, SystemError, SystemProxyInner};
use std::ptr::null_mut;
use std::sync::atomic::Ordering;

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

pub(super) fn refresh() -> Result<(), SystemError> {
    let mut result = Ok(());
    for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
        // SAFETY: Both process-wide notifications accept a null internet handle
        // and no input buffer. Capture the thread's last error immediately.
        unsafe {
            if InternetSetOptionW(null_mut(), option, null_mut(), 0) == 0 {
                result = Err(SystemError::WinINet(GetLastError()));
            }
        }
    }
    result
}

pub(super) fn query() -> Result<SysProxySnapshot, SystemError> {
    let key = RegistryKey::open(INTERNET_SETTINGS, KEY_READ)?;
    Ok(SysProxySnapshot {
        enabled: key.dword("ProxyEnable")?.unwrap_or(0) != 0,
        server: key.string("ProxyServer")?,
        bypass: key.string("ProxyOverride")?,
        auto_config_url: key.string("AutoConfigURL")?,
    })
}

pub(super) fn set(
    inner: &SystemProxyInner,
    server: &str,
    bypass_str: &str,
) -> Result<(), SystemError> {
    let key = RegistryKey::open(INTERNET_SETTINGS, KEY_SET_VALUE | KEY_READ)?;
    let result = key
        .set_string("ProxyServer", server)
        .and_then(|_| key.set_string("ProxyOverride", bypass_str))
        // AutoConfigURL takes precedence over ProxyServer. Restore it with the snapshot.
        .and_then(|_| key.delete("AutoConfigURL"))
        .and_then(|_| key.set_dword("ProxyEnable", 1))
        .and_then(|_| refresh());
    if result.is_err() {
        inner.is_active.store(true, Ordering::SeqCst);
        let _ = inner.restore_original();
    }
    result
}

pub(super) fn clear() -> Result<(), SystemError> {
    RegistryKey::open(INTERNET_SETTINGS, KEY_SET_VALUE)?.set_dword("ProxyEnable", 0)?;
    refresh()
}

pub(super) fn restore(snap: &SysProxySnapshot) -> Result<(), SystemError> {
    let key = RegistryKey::open(INTERNET_SETTINGS, KEY_SET_VALUE)?;
    // Try every field so a single denied write does not prevent the other settings
    // from being restored. Propagate the first failure to keep the baseline for retry.
    let mut result = Ok(());
    for (name, value) in [
        ("ProxyServer", &snap.server),
        ("ProxyOverride", &snap.bypass),
        ("AutoConfigURL", &snap.auto_config_url),
    ] {
        result = result.and(match value {
            Some(value) => key.set_string(name, value),
            None => key.delete(name),
        });
    }
    result
        .and(key.set_dword("ProxyEnable", u32::from(snap.enabled)))
        .and(refresh())
}
