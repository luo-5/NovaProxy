//! Cross-platform System Proxy management:
//! - Windows: WinINet & HKCU Registry + baseline snapshot recovery
//! - macOS: `networksetup` Web / SecureWeb / SOCKS firewall proxy across active services
//! - Linux: GNOME `gsettings` (`org.gnome.system.proxy`) + KDE `kwriteconfig6`/`kwriteconfig5` (`kioslaverc`)
//! - Android: Managed via Android `VpnService` (`NovaProxyVpnService`)

use serde::{Deserialize, Serialize};
#[cfg(target_os = "windows")]
use std::ffi::c_void;
#[cfg(target_os = "windows")]
use std::ptr::null_mut;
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
#[cfg_attr(any(target_os = "windows", target_os = "android"), allow(dead_code))]
fn split_host_port(server: &str) -> (String, u16) {
    let trimmed = server.trim();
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

#[cfg_attr(any(target_os = "windows", target_os = "android"), allow(dead_code))]
fn normalize_bypass_domains(bypass: &str) -> Vec<String> {
    let tokens: Vec<&str> = bypass
        .split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("<local>"))
        .collect();
    let has_172_slash12 = tokens
        .iter()
        .any(|s| *s == "172.16.*" || *s == "172.16.0.0/12");

    let mut out = Vec::with_capacity(tokens.len());
    for s in tokens {
        let normalized = match s {
            "127.*" => Some("127.0.0.0/8".to_string()),
            "10.*" => Some("10.0.0.0/8".to_string()),
            "192.168.*" => Some("192.168.0.0/16".to_string()),
            other => {
                if let Some(n) = other
                    .strip_prefix("172.")
                    .and_then(|r| r.strip_suffix(".*"))
                    .and_then(|v| v.parse::<u8>().ok())
                    .filter(|n| (16..=31).contains(n))
                {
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

#[cfg(target_os = "windows")]
pub(crate) mod win32 {
    use super::*;

    pub type Hkey = *mut c_void;
    pub type Long = i32;
    pub type Dword = u32;
    pub type Bool = i32;

    pub const HKEY_CURRENT_USER: Hkey = 0x8000_0001_usize as Hkey;
    pub const KEY_READ: Dword = 0x20019;
    pub const KEY_SET_VALUE: Dword = 0x0002;
    pub const REG_SZ: Dword = 1;
    pub const REG_DWORD: Dword = 4;

    pub const INTERNET_OPTION_REFRESH: Dword = 37;
    pub const INTERNET_OPTION_SETTINGS_CHANGED: Dword = 39;

    #[link(name = "advapi32")]
    extern "system" {
        pub fn RegOpenKeyExW(
            h_key: Hkey,
            lp_sub_key: *const u16,
            ul_options: Dword,
            sam_desired: Dword,
            phk_result: *mut Hkey,
        ) -> Long;

        pub fn RegQueryValueExW(
            h_key: Hkey,
            lp_value_name: *const u16,
            lp_reserved: *mut Dword,
            lp_type: *mut Dword,
            lp_data: *mut u8,
            lpcb_data: *mut Dword,
        ) -> Long;

        pub fn RegSetValueExW(
            h_key: Hkey,
            lp_value_name: *const u16,
            reserved: Dword,
            dw_type: Dword,
            lp_data: *const u8,
            cb_data: Dword,
        ) -> Long;

        pub fn RegDeleteValueW(h_key: Hkey, lp_value_name: *const u16) -> Long;

        pub fn RegCloseKey(h_key: Hkey) -> Long;
    }

    #[link(name = "wininet")]
    extern "system" {
        pub fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: Dword,
            lp_buffer: *mut c_void,
            dw_buffer_length: Dword,
        ) -> Bool;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> Dword;
    }

    pub fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(target_os = "macos")]
mod macos_proxy {
    use super::*;
    use std::process::Command;

    pub fn list_active_services() -> Vec<String> {
        let Ok(out) = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('*') && !l.starts_with("An asterisk"))
            .map(|l| l.to_string())
            .collect()
    }

    fn parse_networksetup_kv(raw: &str) -> (bool, Option<String>, Option<u16>) {
        let mut enabled = false;
        let mut server = None;
        let mut port = None;
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                match key.as_str() {
                    "enabled" => enabled = val.eq_ignore_ascii_case("yes"),
                    "server" if !val.is_empty() => server = Some(val.to_string()),
                    "port" => {
                        if let Ok(p) = val.parse::<u16>() {
                            if p > 0 {
                                port = Some(p);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        (enabled, server, port)
    }

    fn active_default_service(services: &[String]) -> Option<String> {
        let route_out = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        if !route_out.status.success() {
            return None;
        }
        let default_iface = String::from_utf8_lossy(&route_out.stdout)
            .lines()
            .find_map(|line| {
                let t = line.trim();
                t.strip_prefix("interface:").map(|v| v.trim().to_string())
            })?;
        let ports_out = Command::new("networksetup")
            .arg("-listallhardwareports")
            .output()
            .ok()?;
        if !ports_out.status.success() {
            return None;
        }
        let mut current_port: Option<String> = None;
        for line in String::from_utf8_lossy(&ports_out.stdout).lines() {
            let t = line.trim();
            if let Some(p) = t.strip_prefix("Hardware Port:") {
                current_port = Some(p.trim().to_string());
            } else if let Some(dev) = t.strip_prefix("Device:") {
                if dev.trim() == default_iface {
                    if let Some(port_name) = current_port.take() {
                        if services.iter().any(|s| s == &port_name) {
                            return Some(port_name);
                        }
                    }
                }
            }
        }
        None
    }

    pub fn query() -> Result<SysProxySnapshot, SystemError> {
        let services = list_active_services();
        let primary = active_default_service(&services);
        let Some(svc) = primary
            .as_deref()
            .or_else(|| services.first().map(String::as_str))
        else {
            return Ok(SysProxySnapshot::default());
        };
        let web_out = Command::new("networksetup")
            .args(["-getwebproxy", svc])
            .output()?;
        let (web_en, web_srv, web_port) =
            parse_networksetup_kv(&String::from_utf8_lossy(&web_out.stdout));

        let socks_out = Command::new("networksetup")
            .args(["-getsocksfirewallproxy", svc])
            .output()?;
        let (socks_en, socks_srv, socks_port) =
            parse_networksetup_kv(&String::from_utf8_lossy(&socks_out.stdout));

        let auto_config_url = Command::new("networksetup")
            .args(["-getautoproxyurl", svc])
            .output()
            .ok()
            .and_then(|o| {
                let raw = String::from_utf8_lossy(&o.stdout);
                let mut url_val = None;
                let mut pac_enabled = false;
                for line in raw.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        match k.trim().to_ascii_lowercase().as_str() {
                            "url" => {
                                let trimmed = v.trim();
                                if !trimmed.is_empty() && trimmed != "(null)" {
                                    url_val = Some(trimmed.to_string());
                                }
                            }
                            "enabled" => pac_enabled = v.trim().eq_ignore_ascii_case("yes"),
                            _ => {}
                        }
                    }
                }
                pac_enabled.then_some(url_val).flatten()
            });

        let enabled = web_en || socks_en;
        let server = match (web_srv, web_port, socks_srv, socks_port) {
            (Some(h), Some(p), _, _) if web_en => Some(format!("{h}:{p}")),
            (_, _, Some(h), Some(p)) if socks_en => Some(format!("{h}:{p}")),
            _ => None,
        };

        let bypass_out = Command::new("networksetup")
            .args(["-getproxybypassdomains", svc])
            .output()?;
        let bypass_raw = String::from_utf8_lossy(&bypass_out.stdout);
        let bypass_domains: Vec<&str> = bypass_raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.contains("There aren't any bypass domains"))
            .collect();
        let bypass = (!bypass_domains.is_empty()).then(|| bypass_domains.join(";"));

        Ok(SysProxySnapshot {
            enabled,
            server,
            bypass,
            auto_config_url,
        })
    }

    pub fn set_bypass_domains(services: &[String], bypass_str: Option<&str>) {
        let domains = bypass_str.map(normalize_bypass_domains).unwrap_or_default();
        for svc in services {
            let mut cmd = Command::new("networksetup");
            cmd.arg("-setproxybypassdomains").arg(svc);
            if domains.is_empty() {
                cmd.arg("Empty");
            } else {
                for domain in &domains {
                    cmd.arg(domain);
                }
            }
            let _ = cmd.status();
        }
    }

    pub fn set(server: &str, bypass_str: &str) -> Result<(), SystemError> {
        let services = list_active_services();
        if services.is_empty() {
            return Err(SystemError::General(
                "No active macOS network services returned by networksetup".into(),
            ));
        }
        let (host, port) = split_host_port(server);
        let port_str = port.to_string();

        let mut applied_any = false;
        for svc in &services {
            let _ = Command::new("networksetup")
                .args(["-setautoproxystate", svc, "off"])
                .status();
            let web_ok = Command::new("networksetup")
                .args(["-setwebproxy", svc, &host, &port_str])
                .status()
                .is_ok_and(|s| s.success());
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", svc, &host, &port_str])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", svc, &host, &port_str])
                .status();
            let state_ok = Command::new("networksetup")
                .args(["-setwebproxystate", svc, "on"])
                .status()
                .is_ok_and(|s| s.success());
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", svc, "on"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", svc, "on"])
                .status();
            if web_ok && state_ok {
                applied_any = true;
            }
        }
        set_bypass_domains(&services, Some(bypass_str));
        if !applied_any {
            return Err(SystemError::General(
                "networksetup failed to apply macOS proxy settings (administrator privileges required)".into(),
            ));
        }
        Ok(())
    }

    pub fn clear() -> Result<(), SystemError> {
        for svc in &list_active_services() {
            let _ = Command::new("networksetup")
                .args(["-setwebproxystate", svc, "off"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", svc, "off"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", svc, "off"])
                .status();
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux_proxy {
    use super::*;
    use std::process::Command;

    fn gsettings_get(schema: &str, key: &str) -> Option<String> {
        let out = Command::new("gsettings")
            .args(["get", schema, key])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .trim_matches('\'')
                .to_string(),
        )
    }

    fn has_dbus_session() -> bool {
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
    }

    fn find_kwriteconfig() -> Option<&'static str> {
        ["kwriteconfig6", "kwriteconfig5"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("--version").output().is_ok())
    }

    pub fn query() -> Result<SysProxySnapshot, SystemError> {
        let mut gnome_snap = None;
        if has_dbus_session() {
            if let Some(mode) = gsettings_get("org.gnome.system.proxy", "mode") {
                let enabled = mode.eq_ignore_ascii_case("manual");
                let server = if enabled {
                    let h = gsettings_get("org.gnome.system.proxy.http", "host")
                        .or_else(|| gsettings_get("org.gnome.system.proxy.socks", "host"));
                    let p = gsettings_get("org.gnome.system.proxy.http", "port")
                        .or_else(|| gsettings_get("org.gnome.system.proxy.socks", "port"));
                    match (h, p) {
                        (Some(host), Some(port)) if !host.is_empty() && port != "0" => {
                            Some(format!("{host}:{port}"))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let snap = SysProxySnapshot {
                    enabled,
                    server,
                    bypass: None,
                    auto_config_url: None,
                };
                if snap.enabled {
                    return Ok(snap);
                }
                gnome_snap = Some(snap);
            }
        }
        if let Some(kde) = query_kde().filter(|s| s.enabled) {
            return Ok(kde);
        }
        if let Some(env_snap) = query_env_conf() {
            return Ok(env_snap);
        }
        Ok(gnome_snap.unwrap_or_default())
    }

    fn find_kreadconfig() -> Option<&'static str> {
        ["kreadconfig6", "kreadconfig5"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("--version").output().is_ok())
    }

    fn kread(bin: &str, key: &str) -> Option<String> {
        let out = Command::new(bin)
            .args([
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                key,
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!v.is_empty()).then_some(v)
    }

    /// Normalizes KDE proxy values (`http://host:port`, `socks://host:port`, `host port`).
    fn kde_value_to_server(v: &str) -> Option<String> {
        let rest = v.split_once("://").map(|(_, r)| r).unwrap_or(v).trim();
        let rest = rest.replace(' ', ":");
        (!rest.is_empty()).then_some(rest)
    }

    fn query_kde() -> Option<SysProxySnapshot> {
        let bin = find_kreadconfig()?;
        let enabled = kread(bin, "ProxyType").as_deref() == Some("1");
        let server = if enabled {
            kread(bin, "httpProxy")
                .or_else(|| kread(bin, "socksProxy"))
                .and_then(|v| kde_value_to_server(&v))
        } else {
            None
        };
        let bypass = kread(bin, "NoProxyFor");
        Some(SysProxySnapshot {
            enabled,
            server,
            bypass,
            auto_config_url: None,
        })
    }

    fn env_conf_path() -> Option<std::path::PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
            })?;
        Some(base.join("environment.d").join("99-novaproxy.conf"))
    }

    fn query_env_conf() -> Option<SysProxySnapshot> {
        let path = env_conf_path()?;
        let content = std::fs::read_to_string(path).ok()?;
        let mut server = None;
        let mut bypass = None;
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("HTTP_PROXY=") {
                let cleaned = val
                    .trim()
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .to_string();
                if !cleaned.is_empty() {
                    server = Some(cleaned);
                }
            } else if let Some(val) = trimmed.strip_prefix("NO_PROXY=") {
                let cleaned = val.trim().to_string();
                if !cleaned.is_empty() {
                    bypass = Some(cleaned);
                }
            }
        }
        server.map(|srv| SysProxySnapshot {
            enabled: true,
            server: Some(srv),
            bypass,
            auto_config_url: None,
        })
    }

    const GNOME_KEYS: [(&str, &str); 8] = [
        ("org.gnome.system.proxy.http", "host"),
        ("org.gnome.system.proxy.http", "port"),
        ("org.gnome.system.proxy.https", "host"),
        ("org.gnome.system.proxy.https", "port"),
        ("org.gnome.system.proxy.socks", "host"),
        ("org.gnome.system.proxy.socks", "port"),
        ("org.gnome.system.proxy", "ignore-hosts"),
        ("org.gnome.system.proxy", "mode"),
    ];
    const KDE_KEYS: [&str; 5] = [
        "httpProxy",
        "httpsProxy",
        "socksProxy",
        "NoProxyFor",
        "ProxyType",
    ];
    const KDE_ARGS: [&str; 5] = ["--file", "kioslaverc", "--group", "Proxy Settings", "--key"];

    // The public status report is lossy. Preserve each backend independently,
    // including a missing environment file and the original GNOME GVariants.
    type EnvFile = (std::path::PathBuf, Option<(Vec<u8>, u32)>);
    #[derive(Clone, Default)]
    pub(super) struct Baseline {
        env: Option<EnvFile>,
        gnome: Option<Vec<String>>,
        kde: Option<(&'static str, Vec<Option<String>>)>,
    }

    fn run(cmd: &mut Command) -> Result<(), SystemError> {
        if cmd.output()?.status.success() {
            Ok(())
        } else {
            Err(SystemError::General(
                "Could not update desktop proxy settings".into(),
            ))
        }
    }

    fn put_env(path: &std::path::Path, data: &[u8], mode: u32) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_file_name(format!(".novaproxy-{}", uuid::Uuid::new_v4()));
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        let result = (|| {
            f.write_all(data)?;
            f.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(tmp);
        }
        result
    }

    fn remove_env(path: &std::path::Path) -> std::io::Result<()> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn notify_kde() {
        if has_dbus_session() {
            let _ = Command::new("dbus-send")
                .args([
                    "--type=signal",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ])
                .output();
        }
    }

    impl Baseline {
        pub(super) fn capture() -> Result<Self, SystemError> {
            use std::os::unix::fs::PermissionsExt;
            let env = if let Some(path) = env_conf_path() {
                let old = match std::fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() => {
                        Some((std::fs::read(&path)?, meta.permissions().mode()))
                    }
                    Ok(_) => {
                        return Err(SystemError::General(
                            "Expected regular environment config file".into(),
                        ))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                };
                Some((path, old))
            } else {
                None
            };
            let gnome = if has_dbus_session() {
                GNOME_KEYS
                    .iter()
                    .map(|(schema, key)| {
                        let result = Command::new("gsettings")
                            .args(["get", schema, key])
                            .output()
                            .ok()?;
                        result.status.success().then(|| {
                            String::from_utf8_lossy(&result.stdout)
                                .trim_end()
                                .to_owned()
                        })
                    })
                    .collect::<Option<Vec<_>>>()
            } else {
                None
            };
            let kde = find_kwriteconfig()
                .zip(find_kreadconfig())
                .and_then(|(write, read)| {
                    let absent = uuid::Uuid::new_v4().to_string();
                    let values = KDE_KEYS
                        .iter()
                        .map(|key| {
                            let result = Command::new(read)
                                .args(KDE_ARGS)
                                .args([*key, "--default", &absent])
                                .output()
                                .ok()?;
                            if !result.status.success() {
                                return None;
                            }
                            let v = String::from_utf8_lossy(&result.stdout)
                                .trim_end_matches('\n')
                                .to_owned();
                            Some((v != absent).then_some(v))
                        })
                        .collect::<Option<Vec<_>>>()?;
                    Some((write, values))
                });
            if env.is_none() && gnome.is_none() && kde.is_none() {
                return Err(SystemError::General(
                    "No available proxy settings backend".into(),
                ));
            }
            Ok(Self { env, gnome, kde })
        }

        pub(super) fn apply(&self, target: Option<(&str, &str)>) -> Result<(), SystemError> {
            let mut result = Ok(());
            let mut record = |r: Result<(), SystemError>| {
                if result.is_ok() {
                    result = r;
                }
            };
            let (host, port) = target.map(|(s, _)| split_host_port(s)).unwrap_or_default();
            let bypass = target
                .map(|(_, b)| normalize_bypass_domains(b))
                .unwrap_or_default();
            let addr = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let http = format!("http://{addr}");
            let ignore = bypass.join(",");
            if let Some((path, old)) = &self.env {
                let r = if target.is_some() {
                    let socks = format!("socks5://{addr}");
                    let content=format!("HTTP_PROXY={http}\nHTTPS_PROXY={http}\nALL_PROXY={socks}\nNO_PROXY={ignore}\nhttp_proxy={http}\nhttps_proxy={http}\nall_proxy={socks}\nno_proxy={ignore}\n");
                    put_env(path, content.as_bytes(), 0o600)
                } else if let Some((bytes, mode)) = old {
                    put_env(path, bytes, *mode)
                } else {
                    remove_env(path)
                };
                record(r.map_err(SystemError::from));
            }
            if let Some(old) = &self.gnome {
                let list = format!(
                    "[{}]",
                    bypass
                        .iter()
                        .map(|s| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                for ((schema, key), value) in GNOME_KEYS.into_iter().zip(old) {
                    let new = match key {
                        "host" => host.clone(),
                        "port" => port.to_string(),
                        "ignore-hosts" => list.clone(),
                        _ => "manual".to_string(),
                    };
                    record(run(Command::new("gsettings").args([
                        "set",
                        schema,
                        key,
                        if target.is_some() { &new } else { value },
                    ])));
                }
            }
            if let Some((bin, old)) = &self.kde {
                let values = [
                    http.clone(),
                    http,
                    format!("socks://{addr}"),
                    ignore,
                    "1".into(),
                ];
                for ((key, value), new) in KDE_KEYS.into_iter().zip(old).zip(values) {
                    let v = if target.is_some() {
                        Some(new.as_str())
                    } else {
                        value.as_deref()
                    };
                    record(run(Command::new(bin)
                        .args(KDE_ARGS)
                        .args([key, v.unwrap_or("--delete")])));
                }
                notify_kde();
            }
            result
        }
    }

    pub fn clear() -> Result<(), SystemError> {
        if let Some(path) = env_conf_path() {
            remove_env(&path)?;
        }
        if has_dbus_session() {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "none"])
                .status();
        }
        if let Some(kw) = find_kwriteconfig() {
            let _ = Command::new(kw)
                .args([
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "ProxyType",
                    "0",
                ])
                .status();
            notify_kde();
        }
        Ok(())
    }
}

type AppliedProxyTarget = (String, Option<String>);

#[cfg(target_os = "linux")]
type Baseline = linux_proxy::Baseline;
#[cfg(not(target_os = "linux"))]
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

        #[cfg(target_os = "linux")]
        snap.apply(None)?;
        #[cfg(not(target_os = "linux"))]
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
        {
            use win32::*;
            unsafe {
                let ok1 =
                    InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
                let ok2 = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
                if ok1 == 0 || ok2 == 0 {
                    return Err(SystemError::WinINet(GetLastError()));
                }
            }
        }
        Ok(())
    }

    /// Queries the current OS system proxy configuration
    pub fn query_current() -> Result<SysProxySnapshot, SystemError> {
        #[cfg(target_os = "windows")]
        {
            use win32::*;
            let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            let mut hkey: Hkey = null_mut();

            unsafe {
                let status =
                    RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey);
                if status != 0 {
                    return Err(SystemError::Registry("RegOpenKeyExW".into(), status as u32));
                }

                let read_dword = |name: &str| -> Option<u32> {
                    let wname = to_wide(name);
                    let mut val_type: Dword = 0;
                    let mut data: u32 = 0;
                    let mut data_len: Dword = std::mem::size_of::<u32>() as Dword;
                    let ret = RegQueryValueExW(
                        hkey,
                        wname.as_ptr(),
                        null_mut(),
                        &mut val_type,
                        &mut data as *mut _ as *mut u8,
                        &mut data_len,
                    );
                    if ret == 0 && val_type == REG_DWORD {
                        Some(data)
                    } else {
                        None
                    }
                };

                let read_string = |name: &str| -> Option<String> {
                    let wname = to_wide(name);
                    let mut val_type: Dword = 0;
                    let mut data_len: Dword = 0;
                    let ret = RegQueryValueExW(
                        hkey,
                        wname.as_ptr(),
                        null_mut(),
                        &mut val_type,
                        null_mut(),
                        &mut data_len,
                    );
                    if ret != 0 || data_len == 0 {
                        return None;
                    }

                    let mut buf: Vec<u16> = vec![0u16; (data_len as usize).div_ceil(2)];
                    let ret = RegQueryValueExW(
                        hkey,
                        wname.as_ptr(),
                        null_mut(),
                        &mut val_type,
                        buf.as_mut_ptr() as *mut u8,
                        &mut data_len,
                    );
                    if ret == 0 && val_type == REG_SZ {
                        let u16_len = ((data_len as usize) / 2).min(buf.len());
                        let s = String::from_utf16_lossy(&buf[..u16_len]);
                        Some(s.trim_matches('\0').to_string())
                    } else {
                        None
                    }
                };

                let enabled = read_dword("ProxyEnable").unwrap_or(0) != 0;
                let server = read_string("ProxyServer");
                let bypass = read_string("ProxyOverride");
                let auto_config_url = read_string("AutoConfigURL");

                RegCloseKey(hkey);

                Ok(SysProxySnapshot {
                    enabled,
                    server,
                    bypass,
                    auto_config_url,
                })
            }
        }
        #[cfg(target_os = "macos")]
        {
            macos_proxy::query()
        }
        #[cfg(target_os = "linux")]
        {
            linux_proxy::query()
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
                #[cfg(target_os = "linux")]
                let original = Baseline::capture()?;
                #[cfg(not(target_os = "linux"))]
                let original = Self::query_current()?;
                *baseline = Some(original);
            }
        }
        let bypass_str = custom_bypass.unwrap_or(DEFAULT_BYPASS);

        #[cfg(target_os = "windows")]
        {
            use win32::*;
            let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            let mut hkey: Hkey = null_mut();

            unsafe {
                let status = RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    subkey.as_ptr(),
                    0,
                    KEY_SET_VALUE | KEY_READ,
                    &mut hkey,
                );
                if status != 0 {
                    return Err(SystemError::Registry(
                        "RegOpenKeyExW write".into(),
                        status as u32,
                    ));
                }

                let enable_val: u32 = 1;
                let w_enable = to_wide("ProxyEnable");
                let st_en = RegSetValueExW(
                    hkey,
                    w_enable.as_ptr(),
                    0,
                    REG_DWORD,
                    &enable_val as *const _ as *const u8,
                    std::mem::size_of::<u32>() as Dword,
                );

                let w_server_key = to_wide("ProxyServer");
                let w_server_val = to_wide(server);
                let st_srv = RegSetValueExW(
                    hkey,
                    w_server_key.as_ptr(),
                    0,
                    REG_SZ,
                    w_server_val.as_ptr() as *const u8,
                    (w_server_val.len() * 2) as Dword,
                );

                let w_bypass_key = to_wide("ProxyOverride");
                let w_bypass_val = to_wide(bypass_str);
                let st_byp = RegSetValueExW(
                    hkey,
                    w_bypass_key.as_ptr(),
                    0,
                    REG_SZ,
                    w_bypass_val.as_ptr() as *const u8,
                    (w_bypass_val.len() * 2) as Dword,
                );

                if st_en != 0 || st_srv != 0 || st_byp != 0 {
                    RegCloseKey(hkey);
                    let _ = self.inner.restore_original();
                    let failed = if st_en != 0 {
                        st_en
                    } else if st_srv != 0 {
                        st_srv
                    } else {
                        st_byp
                    };
                    return Err(SystemError::Registry(
                        "RegSetValueExW write".into(),
                        failed as u32,
                    ));
                }

                // Clear AutoConfigURL (PAC) which takes precedence over ProxyServer in WinINet;
                // original AutoConfigURL is preserved in `baseline` and restored on clear/exit.
                let w_pac_key = to_wide("AutoConfigURL");
                let _ = RegDeleteValueW(hkey, w_pac_key.as_ptr());

                RegCloseKey(hkey);

                let ok1 =
                    InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
                let ok2 = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
                if ok1 == 0 || ok2 == 0 {
                    let err_code = GetLastError();
                    let _ = self.inner.restore_original();
                    return Err(SystemError::WinINet(err_code));
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            macos_proxy::set(server, bypass_str)?;
        }
        #[cfg(target_os = "linux")]
        {
            let result = self
                .inner
                .baseline
                .lock()
                .as_ref()
                .expect("baseline captured")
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
    {
        use win32::*;
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut hkey: Hkey = null_mut();

        unsafe {
            let status = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_READ,
                &mut hkey,
            );
            if status == 0 {
                let enable_val: u32 = 0;
                let w_enable = to_wide("ProxyEnable");
                RegSetValueExW(
                    hkey,
                    w_enable.as_ptr(),
                    0,
                    REG_DWORD,
                    &enable_val as *const _ as *const u8,
                    std::mem::size_of::<u32>() as Dword,
                );
                RegCloseKey(hkey);
            }

            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
        }
    }
    #[cfg(target_os = "macos")]
    {
        macos_proxy::clear()?;
    }
    #[cfg(target_os = "linux")]
    {
        linux_proxy::clear()?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn restore_os_proxy_snapshot(snap: &SysProxySnapshot) -> Result<(), SystemError> {
    #[cfg(target_os = "windows")]
    {
        use win32::*;
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut hkey: Hkey = null_mut();

        unsafe {
            let status = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_READ,
                &mut hkey,
            );
            if status != 0 {
                return Err(SystemError::Registry(
                    "RegOpenKeyExW restore".into(),
                    status as u32,
                ));
            }
            let enable_val: u32 = if snap.enabled { 1 } else { 0 };
            let w_enable = to_wide("ProxyEnable");
            let st_en = RegSetValueExW(
                hkey,
                w_enable.as_ptr(),
                0,
                REG_DWORD,
                &enable_val as *const _ as *const u8,
                std::mem::size_of::<u32>() as Dword,
            );

            if let Some(ref srv) = snap.server {
                let w_key = to_wide("ProxyServer");
                let w_val = to_wide(srv);
                RegSetValueExW(
                    hkey,
                    w_key.as_ptr(),
                    0,
                    REG_SZ,
                    w_val.as_ptr() as *const u8,
                    (w_val.len() * 2) as Dword,
                );
            } else {
                RegDeleteValueW(hkey, to_wide("ProxyServer").as_ptr());
            }

            if let Some(ref byp) = snap.bypass {
                let w_key = to_wide("ProxyOverride");
                let w_val = to_wide(byp);
                RegSetValueExW(
                    hkey,
                    w_key.as_ptr(),
                    0,
                    REG_SZ,
                    w_val.as_ptr() as *const u8,
                    (w_val.len() * 2) as Dword,
                );
            } else {
                RegDeleteValueW(hkey, to_wide("ProxyOverride").as_ptr());
            }

            if let Some(ref url) = snap.auto_config_url {
                let w_key = to_wide("AutoConfigURL");
                let w_val = to_wide(url);
                RegSetValueExW(
                    hkey,
                    w_key.as_ptr(),
                    0,
                    REG_SZ,
                    w_val.as_ptr() as *const u8,
                    (w_val.len() * 2) as Dword,
                );
            } else {
                RegDeleteValueW(hkey, to_wide("AutoConfigURL").as_ptr());
            }

            RegCloseKey(hkey);
            if st_en != 0 {
                return Err(SystemError::Registry(
                    "RegSetValueExW restore".into(),
                    st_en as u32,
                ));
            }

            let ok1 =
                InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
            let ok2 = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
            if ok1 == 0 || ok2 == 0 {
                return Err(SystemError::WinINet(GetLastError()));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if snap.enabled {
            if let Some(ref srv) = snap.server {
                macos_proxy::set(srv, snap.bypass.as_deref().unwrap_or(DEFAULT_BYPASS))?;
            }
        } else {
            macos_proxy::clear()?;
            macos_proxy::set_bypass_domains(
                &macos_proxy::list_active_services(),
                snap.bypass.as_deref(),
            );
        }
        if let Some(ref pac_url) = snap.auto_config_url {
            for svc in &macos_proxy::list_active_services() {
                let _ = std::process::Command::new("networksetup")
                    .args(["-setautoproxyurl", svc, pac_url])
                    .status();
                let _ = std::process::Command::new("networksetup")
                    .args(["-setautoproxystate", svc, "on"])
                    .status();
            }
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = snap;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "windows")]
    use std::sync::Mutex;

    #[cfg(target_os = "windows")]
    static SYSPROXY_TEST_MUTEX: Mutex<()> = Mutex::new(());

    #[test]
    fn test_host_port_and_bypass_normalization() {
        assert_eq!(
            split_host_port("127.0.0.1:7890"),
            ("127.0.0.1".into(), 7890)
        );
        assert_eq!(split_host_port("[::1]:17890"), ("::1".into(), 17890));
        let domains = normalize_bypass_domains("<local>;localhost;127.*;192.168.*");
        assert!(domains.contains(&"localhost".to_string()));
        assert!(domains.contains(&"127.0.0.0/8".to_string()));
        assert!(!domains.contains(&"<local>".to_string()));

        let default_norm = normalize_bypass_domains(DEFAULT_BYPASS);
        assert!(default_norm.contains(&"172.16.0.0/12".to_string()));
        assert!(
            !default_norm.iter().any(|d| d.starts_with("172.17.")),
            "DEFAULT_BYPASS must not leak 172.17.* when 172.16.0.0/12 is present: {default_norm:?}"
        );

        let custom_docker = normalize_bypass_domains("localhost;172.17.*");
        assert_eq!(
            custom_docker,
            vec!["localhost".to_string(), "172.17.0.0/16".to_string()],
            "custom 172.17.* without 172.16.* must be mapped rather than dropped"
        );
    }

    #[test]
    fn test_clone_drop_does_not_clear_active_proxy_and_restore_resets_active() {
        let manager = SystemProxyManager::new();
        *manager.inner.baseline.lock() = Some(Baseline::default());
        manager.inner.is_active.store(true, Ordering::SeqCst);

        // Dropping a clone must NOT invoke restore_original or clear active flag
        {
            let cloned = manager.clone();
            assert!(cloned.is_active());
        }
        assert!(manager.is_active());

        // Clear baseline before Drop runs on test exit to avoid mutating host registry
        *manager.inner.baseline.lock() = None;
        manager.inner.is_active.store(false, Ordering::SeqCst);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_system_proxy_query_and_cycle() {
        let _guard = SYSPROXY_TEST_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let initial = SystemProxyManager::query_current().expect("query initial system proxy");

        let manager = SystemProxyManager::new();
        let set_res = manager
            .set_proxy("127.0.0.1:17890", Some("<local>;localhost;127.*"))
            .expect("set proxy");
        assert!(set_res.enabled);
        assert_eq!(set_res.server, Some("127.0.0.1:17890".to_string()));

        let cleared = manager.clear_proxy().expect("clear proxy");
        assert!(!cleared.enabled);

        manager
            .restore_original()
            .expect("restore original baseline");
        let restored = SystemProxyManager::query_current().expect("query restored");
        assert_eq!(restored.enabled, initial.enabled);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_restore_original_noop_when_inactive_without_baseline() {
        let _guard = SYSPROXY_TEST_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let initial = SystemProxyManager::query_current().expect("query initial system proxy");

        let external = SystemProxyManager::new();
        let _ = external
            .set_proxy("127.0.0.1:17891", None)
            .expect("set external");

        let passive_mgr = SystemProxyManager::new();
        assert!(!passive_mgr.is_active());
        passive_mgr
            .restore_original()
            .expect("passive restore_original should succeed");

        let after = SystemProxyManager::query_current().expect("query after passive restore");
        assert!(after.enabled);
        assert_eq!(after.server.as_deref(), Some("127.0.0.1:17891"));

        let _ = external.restore_original();
        let final_snap = SystemProxyManager::query_current().expect("query final");
        assert_eq!(final_snap.enabled, initial.enabled);
        assert_eq!(final_snap.server, initial.server);
    }
}
