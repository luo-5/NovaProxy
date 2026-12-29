//! macOS proxy settings. The public status summarizes one service, but
//! restoration must retain every service and each protocol independently.
use super::{normalize_bypass_domains, split_host_port, SysProxySnapshot, SystemError};
#[cfg(target_os = "macos")]
use std::process::Command;

const PROTOCOLS: [&str; 3] = ["webproxy", "securewebproxy", "socksfirewallproxy"];

#[cfg(target_os = "macos")]
fn networksetup(args: &[&str]) -> Result<String, SystemError> {
    let out = Command::new("networksetup")
        .env("LC_ALL", "C")
        .args(args)
        .output()?;
    let output = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || output.lines().any(|line| line.starts_with("** Error")) {
        return Err(SystemError::General(format!(
            "networksetup failed ({})",
            args[0]
        )));
    }
    Ok(output.into_owned())
}

fn list_active_services(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*') && !l.starts_with("An asterisk"))
        .map(str::to_owned)
        .collect()
}

fn field<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    raw.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| (k.trim().eq_ignore_ascii_case(name)).then_some(v.trim()))
}

fn enabled(raw: &str) -> Result<bool, SystemError> {
    match field(raw, "Enabled") {
        Some(s) if s.eq_ignore_ascii_case("yes") => Ok(true),
        Some(s) if s.eq_ignore_ascii_case("no") => Ok(false),
        _ => Err(SystemError::General(
            "Missing networksetup proxy state".into(),
        )),
    }
}

#[derive(Clone)]
struct Endpoint {
    enabled: bool,
    address: Option<(String, u16)>,
}

impl Endpoint {
    fn parse(raw: &str) -> Result<Self, SystemError> {
        let enabled = enabled(raw)?;
        let host = field(raw, "Server").filter(|host| !host.is_empty() && *host != "(null)");
        let port = field(raw, "Port")
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0);
        let address = host.map(str::to_owned).zip(port);
        if enabled && address.is_none() {
            return Err(SystemError::General(
                "Missing active macOS proxy endpoint".into(),
            ));
        }
        Ok(Self { enabled, address })
    }
}

#[derive(Clone)]
struct Service {
    name: String,
    endpoints: [Endpoint; 3],
    bypass: Vec<String>,
    pac_enabled: bool,
    pac_url: Option<String>,
}

impl Service {
    fn read(
        name: &str,
        run: &mut impl FnMut(&[&str]) -> Result<String, SystemError>,
    ) -> Result<Self, SystemError> {
        let [web, https, socks] =
            PROTOCOLS.map(|kind| Endpoint::parse(&run(&[&format!("-get{kind}"), name])?));
        let pac = run(&["-getautoproxyurl", name])?;
        let bypass = run(&["-getproxybypassdomains", name])?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("There aren't any bypass domains"))
            .map(str::to_owned)
            .collect();
        Ok(Self {
            name: name.to_owned(),
            endpoints: [web?, https?, socks?],
            bypass,
            pac_enabled: enabled(&pac)?,
            pac_url: field(&pac, "URL")
                .filter(|u| !u.is_empty() && *u != "(null)")
                .map(str::to_owned),
        })
    }

    fn summary(self) -> SysProxySnapshot {
        let active = self.endpoints.into_iter().find(|e| e.enabled);
        SysProxySnapshot {
            enabled: active.is_some(),
            server: active.and_then(|e| e.address).map(|(host, port)| {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }),
            bypass: (!self.bypass.is_empty()).then(|| self.bypass.join(";")),
            auto_config_url: self.pac_url.filter(|_| self.pac_enabled),
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Baseline(Vec<Service>);

impl Baseline {
    #[cfg(target_os = "macos")]
    pub(super) fn capture() -> Result<Self, SystemError> {
        Self::capture_with(networksetup)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn extend_new_services(&mut self) -> Result<(), SystemError> {
        self.extend_with(networksetup)
    }

    fn extend_with(
        &mut self,
        mut run: impl FnMut(&[&str]) -> Result<String, SystemError>,
    ) -> Result<(), SystemError> {
        let names = list_active_services(&run(&["-listallnetworkservices"])?);
        for name in names {
            if !self.0.iter().any(|s| s.name == name) {
                self.0.push(Service::read(&name, &mut run)?);
            }
        }
        Ok(())
    }

    fn capture_with(
        mut run: impl FnMut(&[&str]) -> Result<String, SystemError>,
    ) -> Result<Self, SystemError> {
        let names = list_active_services(&run(&["-listallnetworkservices"])?);
        if names.is_empty() {
            return Err(SystemError::General(
                "No active macOS network services".into(),
            ));
        }
        names
            .iter()
            .map(|name| Service::read(name, &mut run))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn apply(&self, target: Option<(&str, &str)>) -> Result<(), SystemError> {
        self.apply_with(target, networksetup)
    }

    fn apply_with(
        &self,
        target: Option<(&str, &str)>,
        mut run: impl FnMut(&[&str]) -> Result<String, SystemError>,
    ) -> Result<(), SystemError> {
        let address = target.map(|(server, _)| split_host_port(server));
        let bypass = target.map(|(_, domains)| normalize_bypass_domains(domains));
        // Attempt every restoration step. Propagate the first failure so the
        // manager retains the baseline for a later retry.
        let mut result = Ok(());
        let mut write = |args: &[&str]| {
            if let Err(err) = run(args) {
                if result.is_ok() {
                    result = Err(err);
                }
            }
        };
        for service in &self.0 {
            let name = service.name.as_str();
            // Only toggle PAC. Its URL belongs to this service and is never replaced.
            if target.is_some() {
                write(&["-setautoproxystate", name, "off"]);
            }
            for (kind, old) in PROTOCOLS.into_iter().zip(&service.endpoints) {
                if let Some((host, port)) = address.as_ref().or(old.address.as_ref()) {
                    write(&[&format!("-set{kind}"), name, host, &port.to_string()]);
                }
                let state = if target.is_some() || old.enabled {
                    "on"
                } else {
                    "off"
                };
                write(&[&format!("-set{kind}state"), name, state]);
            }
            let domains = bypass.as_ref().unwrap_or(&service.bypass);
            let mut args = vec!["-setproxybypassdomains", name];
            if domains.is_empty() {
                args.push("Empty");
            } else {
                args.extend(domains.iter().map(String::as_str));
            }
            write(&args);
            if target.is_none() {
                let state = if service.pac_enabled { "on" } else { "off" };
                write(&["-setautoproxystate", name, state]);
            }
        }
        result
    }
}

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
pub(super) fn query() -> Result<SysProxySnapshot, SystemError> {
    let services = list_active_services(&networksetup(&["-listallnetworkservices"])?);
    let primary = active_default_service(&services);
    let Some(name) = primary.as_ref().or_else(|| services.first()) else {
        return Ok(SysProxySnapshot::default());
    };
    Ok(Service::read(name, &mut networksetup)?.summary())
}

#[cfg(target_os = "macos")]
pub(super) fn clear() -> Result<(), SystemError> {
    let mut result = Ok(());
    for name in list_active_services(&networksetup(&["-listallnetworkservices"])?) {
        for kind in PROTOCOLS {
            result =
                result.and(networksetup(&[&format!("-set{kind}state"), &name, "off"]).map(|_| ()));
        }
    }
    result
}

#[cfg(test)]
mod tests;
