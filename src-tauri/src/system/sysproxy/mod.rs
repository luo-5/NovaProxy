//! Cross-platform System Proxy management:
//! - Windows: WinINet & HKCU Registry + baseline snapshot recovery
//! - macOS: `networksetup` Web / SecureWeb / SOCKS firewall proxy across active services
//! - Linux: GNOME `gsettings` (`org.gnome.system.proxy`) + KDE `kwriteconfig6`/`kwriteconfig5` (`kioslaverc`)
//! - Android: Managed via Android `VpnService` (`NovaProxyVpnService`)

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;
#[cfg(test)]
use ts_rs::TS;

const DEFAULT_BYPASS: &str = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*";

#[derive(Debug, Error)]
pub enum SystemError {
    #[error("Windows Registry error ({0}): {1}")]
    Registry(String, u32),
    #[error("WinINet InternetSetOptionW failed: {0}")]
    WinINet(u32),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("System integration error: {0}")]
    General(String),
}

/// Snapshot of the system proxy settings
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct SysProxySnapshot {
    pub enabled: bool,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub bypass: Option<String>,
    #[serde(default)]
    pub auto_config_url: Option<String>,
}

/// Splits `"host:port"` cleanly, supporting IPv6 bracket notation `"[::1]:7890"`.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn split_host_port(server: &str) -> (String, u16) {
    let trimmed = server.trim();
    let literal = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if literal.parse::<std::net::Ipv6Addr>().is_ok() {
        return (literal.to_string(), 7890);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, port_part)) = rest.split_once("]:") {
            let port = port_part.trim().parse::<u16>().unwrap_or(7890);
            return (host.to_string(), port);
        }
    }
    if let Some((host, port_part)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_part.trim().parse::<u16>() {
            return (host.trim().to_string(), port);
        }
    }
    (trimmed.to_string(), 7890)
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn normalize_bypass_domains(bypass: &str) -> Vec<String> {
    let tokens: Vec<&str> = bypass
        .split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("<local>"))
        .collect();
    // Only collapse a complete set of /16 ranges. A user's 172.16.* entry
    // alone must not also bypass the proxy for 172.17.* through 172.31.*.
    fn private_172_range(token: &str) -> Option<u8> {
        token.strip_prefix("172.")?.strip_suffix(".*")?.parse().ok()
    }
    let mut private_ranges = 0u16;
    for token in &tokens {
        if let Some(n @ 16..=31) = private_172_range(token) {
            private_ranges |= 1 << (n - 16);
        }
    }
    let has_172_slash12 = private_ranges == u16::MAX || tokens.contains(&"172.16.0.0/12");

    let mut out = Vec::with_capacity(tokens.len());
    for s in tokens {
        let normalized = match s {
            "127.*" => Some("127.0.0.0/8".to_string()),
            "10.*" => Some("10.0.0.0/8".to_string()),
            "192.168.*" => Some("192.168.0.0/16".to_string()),
            other => {
                if let Some(n @ 16..=31) = private_172_range(other) {
                    if has_172_slash12 {
                        (n == 16).then(|| "172.16.0.0/12".to_string())
                    } else {
                        Some(format!("172.{n}.0.0/16"))
                    }
                } else {
                    Some(other.to_string())
                }
            }
        };
        if let Some(item) = normalized {
            if !out.contains(&item) {
                out.push(item);
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(target_os = "windows")]
pub(crate) mod win32;
#[cfg(target_os = "windows")]
mod windows;

type AppliedProxyTarget = (String, Option<String>);

#[cfg(target_os = "linux")]
type Baseline = linux::Baseline;
#[cfg(target_os = "macos")]
type Baseline = macos::Baseline;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
type Baseline = SysProxySnapshot;

struct SystemProxyInner {
    operation: parking_lot::Mutex<()>,
    baseline: parking_lot::Mutex<Option<Baseline>>,
    is_active: AtomicBool,
    last_applied: parking_lot::Mutex<Option<AppliedProxyTarget>>,
}

impl SystemProxyInner {
    fn restore_original(&self) -> Result<(), SystemError> {
        // NP-P1-01: Keep baseline intact until OS restoration actually succeeds so retries are possible.
        let snap_opt = self.baseline.lock().clone();
        let Some(snap) = snap_opt else {
            if self.is_active.load(Ordering::SeqCst) {
                clear_os_proxy()?;
                *self.last_applied.lock() = None;
                self.is_active.store(false, Ordering::SeqCst);
            }
            return Ok(());
        };

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        snap.apply(None)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        restore_os_proxy_snapshot(&snap)?;

        *self.baseline.lock() = None;
        *self.last_applied.lock() = None;
        // NovaProxy no longer owns the OS proxy after restoring the user's original baseline
        // (even if the user originally had a corporate proxy enabled).
        self.is_active.store(false, Ordering::SeqCst);
        Ok(())
    }
}

impl Drop for SystemProxyInner {
    fn drop(&mut self) {
        if self.is_active.load(Ordering::SeqCst) {
            let _ = self.restore_original();
        }
    }
}

/// Global system proxy manager holding recorded baseline settings.
/// Cloning shares the same inner Arc; OS proxy cleanup runs only when the final reference drops.
#[derive(Clone)]
pub struct SystemProxyManager {
    inner: Arc<SystemProxyInner>,
}

impl Default for SystemProxyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemProxyManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SystemProxyInner {
                operation: parking_lot::Mutex::new(()),
                baseline: parking_lot::Mutex::new(None),
                is_active: AtomicBool::new(false),
                last_applied: parking_lot::Mutex::new(None),
            }),
        }
    }

    pub fn is_active(&self) -> bool {
        self.inner.is_active.load(Ordering::SeqCst)
    }

    /// Triggers OS proxy cache/notification refresh (WinINet on Windows, no-op elsewhere)
    pub fn refresh_wininet() -> Result<(), SystemError> {
        #[cfg(target_os = "windows")]
        windows::refresh()?;
        Ok(())
    }

    /// Queries the current OS system proxy configuration
    pub fn query_current() -> Result<SysProxySnapshot, SystemError> {
        #[cfg(target_os = "windows")]
        {
            windows::query()
        }
        #[cfg(target_os = "macos")]
        {
            macos::query()
        }
        #[cfg(target_os = "linux")]
        {
            linux::query()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            Ok(SysProxySnapshot::default())
        }
    }

    /// Enables system proxy targeting the specified server address (e.g. `127.0.0.1:7890`)
    pub fn set_proxy(
        &self,
        server: &str,
        custom_bypass: Option<&str>,
    ) -> Result<SysProxySnapshot, SystemError> {
        let _operation = self.inner.operation.lock();
        self.set_locked(server, custom_bypass)
    }

    fn set_locked(
        &self,
        server: &str,
        custom_bypass: Option<&str>,
    ) -> Result<SysProxySnapshot, SystemError> {
        {
            let mut baseline = self.inner.baseline.lock();
            if baseline.is_none() {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let original = Baseline::capture()?;
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let original = Self::query_current()?;
                *baseline = Some(original);
            } else {
                #[cfg(target_os = "macos")]
                if let Some(ref mut existing) = *baseline {
                    existing.extend_new_services()?;
                }
            }
        }
        let bypass_str = custom_bypass.unwrap_or(DEFAULT_BYPASS);

        #[cfg(target_os = "windows")]
        windows::set(&self.inner, server, bypass_str)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let result = self
                .inner
                .baseline
                .lock()
                .as_ref()
                .ok_or_else(|| SystemError::General("Missing system proxy baseline".into()))?
                .apply(Some((server, bypass_str)));
            if let Err(err) = result {
                // Keep ownership if rollback fails, so shutdown can retry it.
                self.inner.is_active.store(true, Ordering::SeqCst);
                let _ = self.inner.restore_original();
                return Err(err);
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = (server, bypass_str);
        }

        *self.inner.last_applied.lock() =
            Some((server.to_string(), custom_bypass.map(str::to_string)));
        self.inner.is_active.store(true, Ordering::SeqCst);
        Self::query_current()
    }

    /// Disables system proxy
    pub fn clear_proxy(&self) -> Result<SysProxySnapshot, SystemError> {
        let _operation = self.inner.operation.lock();
        clear_os_proxy()?;
        *self.inner.last_applied.lock() = None;
        self.inner.is_active.store(false, Ordering::SeqCst);
        Self::query_current()
    }

    /// Restores the original baseline proxy settings saved before NovaProxy activated.
    /// If NovaProxy never modified the system proxy during this session, returns `Ok(())`
    /// without clobbering any pre-existing external proxy configuration.
    pub fn restore_original(&self) -> Result<(), SystemError> {
        let _operation = self.inner.operation.lock();
        self.inner.restore_original()
    }

    /// Re-applies the last proxy configuration (e.g. after a Wi-Fi/ethernet switch).
    pub fn reapply_active(&self) -> Result<(), SystemError> {
        let _operation = self.inner.operation.lock();
        if !self.is_active() {
            return Ok(());
        }
        let last = self.inner.last_applied.lock().clone();
        #[cfg(target_os = "windows")]
        {
            let _ = last;
            Self::refresh_wininet()
        }
        #[cfg(not(target_os = "windows"))]
        {
            if let Some((server, bypass)) = last {
                self.set_locked(&server, bypass.as_deref())?;
            }
            Ok(())
        }
    }
}

fn clear_os_proxy() -> Result<(), SystemError> {
    #[cfg(target_os = "windows")]
    windows::clear()?;
    #[cfg(target_os = "macos")]
    {
        macos::clear()?;
    }
    #[cfg(target_os = "linux")]
    {
        linux::clear()?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn restore_os_proxy_snapshot(snap: &SysProxySnapshot) -> Result<(), SystemError> {
    #[cfg(target_os = "windows")]
    windows::restore(snap)?;
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = snap;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
