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

fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn gnome_server(get: impl Fn(&str, &str) -> Option<String>) -> Option<String> {
    // A disabled protocol can still have a default port and an empty host.
    // Only take a complete pair from one schema.
    [
        "org.gnome.system.proxy.http",
        "org.gnome.system.proxy.socks",
    ]
    .into_iter()
    .find_map(|schema| {
        let host = get(schema, "host")?;
        let host = host.trim();
        if host.is_empty() {
            return None;
        }
        let port = get(schema, "port")?.trim().parse::<u16>().ok()?;
        (port != 0).then(|| endpoint(host, port))
    })
}

pub fn query() -> Result<SysProxySnapshot, SystemError> {
    let mut gnome_snap = None;
    if has_dbus_session() {
        if let Some(mode) = gsettings_get("org.gnome.system.proxy", "mode") {
            let enabled = mode.eq_ignore_ascii_case("manual");
            let server = if enabled {
                gnome_server(gsettings_get)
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
    let mut parts = rest.split_whitespace();
    let host = parts.next()?;
    match parts.next() {
        Some(port) => Some(endpoint(host, port.parse().ok()?)),
        None => Some(host.to_owned()),
    }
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
        let addr = endpoint(&host, port);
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

#[test]
fn kde_space_separated_endpoints_are_unambiguous() {
    assert_eq!(
        kde_value_to_server("  example.org   8888 ").as_deref(),
        Some("example.org:8888")
    );
    assert_eq!(
        kde_value_to_server("socks://::1\t1080").as_deref(),
        Some("[::1]:1080")
    );
    assert_eq!(
        kde_value_to_server("http://[::1]:8080").as_deref(),
        Some("[::1]:8080")
    );
}

#[test]
fn gnome_never_mixes_http_and_socks_endpoints() {
    for http_host in [None, Some("")] {
        let server = gnome_server(|schema, key| match (schema, key) {
            ("org.gnome.system.proxy.http", "host") => http_host.map(str::to_owned),
            ("org.gnome.system.proxy.http", "port") => Some("8080".into()),
            ("org.gnome.system.proxy.socks", "host") => Some("::1".into()),
            ("org.gnome.system.proxy.socks", "port") => Some("1080".into()),
            _ => None,
        });
        assert_eq!(server.as_deref(), Some("[::1]:1080"));
    }
}
