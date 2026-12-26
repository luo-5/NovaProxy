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
            "networksetup failed to apply macOS proxy settings (administrator privileges required)"
                .into(),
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

pub(super) fn restore(snap: &SysProxySnapshot) -> Result<(), SystemError> {
    if snap.enabled {
        if let Some(ref srv) = snap.server {
            set(srv, snap.bypass.as_deref().unwrap_or(DEFAULT_BYPASS))?;
        }
    } else {
        clear()?;
        set_bypass_domains(&list_active_services(), snap.bypass.as_deref());
    }
    if let Some(ref pac_url) = snap.auto_config_url {
        for svc in &list_active_services() {
            let _ = std::process::Command::new("networksetup")
                .args(["-setautoproxyurl", svc, pac_url])
                .status();
            let _ = std::process::Command::new("networksetup")
                .args(["-setautoproxystate", svc, "on"])
                .status();
        }
    }
    Ok(())
}
