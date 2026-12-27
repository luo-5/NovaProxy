//! Port selection and coordinated inbound, controller and relay configuration patches.

use super::*;

#[derive(Clone, Copy)]
enum ListenerScope {
    Loopback,
    Ipv6Loopback,
    All,
}

impl ListenerScope {
    fn from_host(host: Option<&str>, allow_lan: bool) -> Self {
        match host {
            Some("::1" | "[::1]") => Self::Ipv6Loopback,
            Some("::" | "[::]" | "0.0.0.0" | "*") => Self::All,
            _ if allow_lan => Self::All,
            _ => Self::Loopback,
        }
    }

    fn available(self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match self {
            Self::Loopback => TcpListener::bind(("127.0.0.1", port)).is_ok(),
            Self::Ipv6Loopback => TcpListener::bind(("::1", port)).is_ok(),
            Self::All => {
                // A wildcard Go listener can also claim IPv6. Do not disqualify
                // every LAN port on hosts where IPv6 itself is unavailable.
                // On Windows, binding `0.0.0.0` or `::` can succeed while `127.0.0.1`
                // or `::1` is already bound, so check loopback and wildcard per family.
                let ipv6_loopback_ok = TcpListener::bind(("::1", port)).is_ok()
                    || TcpListener::bind(("::1", 0)).is_err();
                let ipv6_wildcard_ok = TcpListener::bind(("::", port)).is_ok()
                    || TcpListener::bind(("::", 0)).is_err();
                TcpListener::bind(("127.0.0.1", port)).is_ok()
                    && TcpListener::bind(("0.0.0.0", port)).is_ok()
                    && ipv6_loopback_ok
                    && ipv6_wildcard_ok
            }
        }
    }

    fn find(self, start_port: u16, excluded: &[u16]) -> Result<u16, ProcessError> {
        let base = start_port.max(1024);
        (base..=u16::MAX)
            .chain(10000..base)
            .find(|port| !excluded.contains(port) && self.available(*port))
            .ok_or(ProcessError::NoAvailablePort(start_port))
    }
}

/// Checks if a local TCP port is available for binding.
pub fn is_port_available(port: u16, allow_lan: bool) -> bool {
    ListenerScope::from_host(None, allow_lan).available(port)
}

/// Finds the first available TCP port starting at `start_port`, skipping any `excluded` ports.
pub fn find_available_port_excluding(
    start_port: u16,
    allow_lan: bool,
    excluded: &[u16],
) -> Result<u16, ProcessError> {
    ListenerScope::from_host(None, allow_lan).find(start_port, excluded)
}

/// Finds the first available TCP port starting at `start_port`
pub fn find_available_port(start_port: u16, allow_lan: bool) -> Result<u16, ProcessError> {
    find_available_port_excluding(start_port, allow_lan, &[])
}

/// Checks and resolves port conflicts across JSON (sing-box / Xray) and YAML (Mihomo) configs.
pub fn resolve_and_patch_core_ports(
    core: CoreType,
    config_raw: &str,
    preferred_port: u16,
    allow_lan: bool,
    auto_fallback: bool,
) -> Result<PortResolution, ProcessError> {
    resolve_and_patch_core_ports_with_reserved(
        core,
        config_raw,
        preferred_port,
        allow_lan,
        auto_fallback,
        &[],
    )
}

/// Checks and resolves port conflicts while avoiding any ports listed in `reserved_ports`
/// (such as an upstream relay core's mixed or Clash API port).
pub fn resolve_and_patch_core_ports_with_reserved(
    core: CoreType,
    config_raw: &str,
    preferred_port: u16,
    allow_lan: bool,
    auto_fallback: bool,
    reserved_ports: &[u16],
) -> Result<PortResolution, ProcessError> {
    match core {
        CoreType::SingBox | CoreType::Xray => resolve_and_patch_config_port_with_reserved(
            config_raw,
            preferred_port,
            allow_lan,
            auto_fallback,
            reserved_ports,
        ),
        CoreType::Mihomo => resolve_and_patch_mihomo_yaml_ports_with_reserved(
            config_raw,
            preferred_port,
            allow_lan,
            auto_fallback,
            reserved_ports,
        ),
    }
}

/// Inspects a JSON configuration (sing-box or Xray) for the primary inbound port
/// (plus secondary http-in / Clash API controller ports), verifies port availability,
/// and rewrites conflicting ports if `auto_fallback` is enabled.
pub fn resolve_and_patch_config_port(
    config_raw: &str,
    preferred_port: u16,
    allow_lan: bool,
    auto_fallback: bool,
) -> Result<PortResolution, ProcessError> {
    resolve_and_patch_config_port_with_reserved(
        config_raw,
        preferred_port,
        allow_lan,
        auto_fallback,
        &[],
    )
}

fn resolve_and_patch_config_port_with_reserved(
    config_raw: &str,
    preferred_port: u16,
    allow_lan: bool,
    auto_fallback: bool,
    reserved_ports: &[u16],
) -> Result<PortResolution, ProcessError> {
    let clean = config_raw.trim_start_matches('\u{feff}');
    let mut json_val: Value =
        serde_json::from_str(clean).map_err(|e| ProcessError::InvalidConfigJson(e.to_string()))?;

    // Determine the primary TCP/mixed socket inbound (skipping TUN inbound which has no port).
    let primary_idx = json_val
        .get("inbounds")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .position(|inb| inb.get("listen_port").is_some() || inb.get("port").is_some())
        });

    let primary_host = primary_idx
        .and_then(|idx| json_val["inbounds"][idx].get("listen"))
        .and_then(Value::as_str);
    let primary_scope = ListenerScope::from_host(primary_host, allow_lan);
    let detected_port = primary_idx
        .and_then(|idx| {
            json_val
                .get("inbounds")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.get(idx))
        })
        .and_then(|inb| {
            inb.get("listen_port")
                .or_else(|| inb.get("port"))
                .and_then(|p| p.as_u64())
        })
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(preferred_port);

    let (actual_port, reassigned) =
        if !reserved_ports.contains(&detected_port) && primary_scope.available(detected_port) {
            (detected_port, false)
        } else {
            if !auto_fallback {
                return Err(ProcessError::PortInUse(detected_port));
            }
            let next_start = detected_port.saturating_add(1);
            let new_port = primary_scope.find(next_start, reserved_ports)?;
            if let (Some(idx), Some(inbounds)) = (
                primary_idx,
                json_val.get_mut("inbounds").and_then(|v| v.as_array_mut()),
            ) {
                if let Some(primary) = inbounds.get_mut(idx) {
                    if primary.get("listen_port").is_some() {
                        primary["listen_port"] = Value::from(new_port);
                    } else if primary.get("port").is_some() {
                        primary["port"] = Value::from(new_port);
                    }
                }
            }
            (new_port, true)
        };

    // All sockets share the same set of reserved ports, even when automatic
    // reassignment is off. Never defer known conflicts until after spawning.
    let mut used_ports = reserved_ports.to_vec();
    used_ports.push(actual_port);
    if let Some(inbounds) = json_val.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        for (idx, inb) in inbounds.iter_mut().enumerate() {
            if Some(idx) == primary_idx {
                continue;
            }
            let key = if inb.get("listen_port").is_some() {
                "listen_port"
            } else {
                "port"
            };
            let Some(p) = inb
                .get(key)
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
            else {
                continue;
            };
            let inb_allow_lan = inb
                .get("listen")
                .and_then(Value::as_str)
                .is_some_and(|h| h != "127.0.0.1" && h != "::1");
            let scope =
                ListenerScope::from_host(inb.get("listen").and_then(Value::as_str), inb_allow_lan);
            let chosen = auxiliary_port(p, actual_port, scope, auto_fallback, &used_ports)?;
            if chosen != p {
                inb[key] = Value::from(chosen);
            }
            used_ports.push(chosen);
        }
    }
    if let Some(slot) = json_val.pointer_mut("/experimental/clash_api/external_controller") {
        if let Some((host, port)) = slot.as_str().and_then(parse_host_port) {
            let chosen = auxiliary_port(
                port,
                actual_port,
                ListenerScope::from_host(Some(host), false),
                auto_fallback,
                &used_ports,
            )?;
            if chosen != port {
                *slot = Value::String(format!("{host}:{chosen}"));
            }
        }
    }

    let formatted = serde_json::to_string_pretty(&json_val)
        .map_err(|e| ProcessError::InvalidConfigJson(e.to_string()))?;

    Ok(PortResolution {
        requested_port: detected_port,
        actual_port,
        reassigned,
        config_content: formatted,
    })
}

fn auxiliary_port(
    requested: u16,
    primary: u16,
    scope: ListenerScope,
    auto_fallback: bool,
    used_ports: &[u16],
) -> Result<u16, ProcessError> {
    if !used_ports.contains(&requested) && scope.available(requested) {
        return Ok(requested);
    }
    if !auto_fallback {
        return Err(ProcessError::PortInUse(requested));
    }
    scope.find(requested.max(primary).saturating_add(1), used_ports)
}

fn parse_host_port(addr: &str) -> Option<(&str, u16)> {
    let trimmed = addr.trim().trim_matches('"').trim_matches('\'');
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.trim().parse::<u16>().ok()?;
    Some((host, port))
}

// Only these top-level listener scalars are inspected. A trailing YAML
// comment can itself contain a colon and digits, e.g. "# previous: 9090".
fn listener_scalar(value: &str) -> &str {
    value
        .split_once('#')
        .map_or(value, |(scalar, _)| scalar)
        .trim()
}

fn resolve_and_patch_mihomo_yaml_ports_with_reserved(
    config_raw: &str,
    preferred_port: u16,
    allow_lan: bool,
    auto_fallback: bool,
    reserved_ports: &[u16],
) -> Result<PortResolution, ProcessError> {
    let clean = config_raw.trim_start_matches('\u{feff}');
    let mut detected_mixed: Option<u16> = None;
    let mut detected_ctrl: Option<(String, u16)> = None;

    for line in clean.lines() {
        let trimmed = line.trim();
        if line.starts_with(char::is_whitespace) || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("mixed-port:") {
            if let Ok(p) = listener_scalar(rest).parse::<u16>() {
                detected_mixed = Some(p);
            }
        } else if let Some(rest) = trimmed.strip_prefix("external-controller:") {
            if let Some((h, p)) = parse_host_port(listener_scalar(rest)) {
                detected_ctrl = Some((h.to_string(), p));
            }
        }
    }

    let req_port = detected_mixed.unwrap_or(preferred_port);
    let (actual_port, reassigned) =
        if !reserved_ports.contains(&req_port) && is_port_available(req_port, allow_lan) {
            (req_port, false)
        } else {
            if !auto_fallback {
                return Err(ProcessError::PortInUse(req_port));
            }
            let next = req_port.saturating_add(1);
            (
                find_available_port_excluding(next, allow_lan, reserved_ports)?,
                true,
            )
        };

    let mut used_ports = reserved_ports.to_vec();
    used_ports.push(actual_port);

    let new_ctrl = if let Some((host, port)) = detected_ctrl {
        let chosen = auxiliary_port(
            port,
            actual_port,
            ListenerScope::from_host(Some(&host), false),
            auto_fallback,
            &used_ports,
        )?;
        (chosen != port).then(|| format!("{host}:{chosen}"))
    } else {
        None
    };

    if !reassigned && new_ctrl.is_none() {
        return Ok(PortResolution {
            requested_port: req_port,
            actual_port,
            reassigned: false,
            config_content: clean.to_string(),
        });
    }

    let mut patched_lines = Vec::new();
    for line in clean.lines() {
        if !line.starts_with(char::is_whitespace) {
            let t = line.trim_start();
            if reassigned && t.starts_with("mixed-port:") {
                patched_lines.push(format!("mixed-port: {actual_port}"));
                continue;
            }
            if let Some(ref ctrl_val) = new_ctrl {
                if t.starts_with("external-controller:") {
                    if ctrl_val.starts_with('[') {
                        patched_lines.push(format!("external-controller: \"{ctrl_val}\""));
                    } else {
                        patched_lines.push(format!("external-controller: {ctrl_val}"));
                    }
                    continue;
                }
            }
        }
        patched_lines.push(line.to_string());
    }
    let mut output = patched_lines.join("\n");
    if clean.ends_with('\n') {
        output.push('\n');
    }

    Ok(PortResolution {
        requested_port: req_port,
        actual_port,
        reassigned,
        config_content: output,
    })
}

/// Extracts the Clash API controller port from a generated sing-box JSON or Mihomo YAML config.
pub fn extract_clash_api_port(core: CoreType, config_raw: &str) -> Option<u16> {
    let clean = config_raw.trim_start_matches('\u{feff}');
    match core {
        CoreType::SingBox => {
            let v: Value = serde_json::from_str(clean).ok()?;
            let ctrl = v
                .pointer("/experimental/clash_api/external_controller")?
                .as_str()?;
            parse_host_port(ctrl).map(|(_, p)| p)
        }
        CoreType::Mihomo => {
            for line in clean.lines() {
                if !line.starts_with(char::is_whitespace) {
                    if let Some(rest) = line.trim().strip_prefix("external-controller:") {
                        if let Some((_, p)) = parse_host_port(listener_scalar(rest)) {
                            return Some(p);
                        }
                    }
                }
            }
            None
        }
        CoreType::Xray => None,
    }
}

/// Extracts the loopback-only unauthenticated system-proxy inbound port (if emitted)
/// from a generated sing-box or Xray JSON config.
pub fn extract_local_sysproxy_port(core: CoreType, config_raw: &str) -> Option<u16> {
    if core == CoreType::Mihomo {
        return None;
    }
    let clean = config_raw.trim_start_matches('\u{feff}');
    let v: Value = serde_json::from_str(clean).ok()?;
    let inbounds = v.get("inbounds")?.as_array()?;
    let inb = inbounds.iter().find(|item| {
        item.get("tag").and_then(|t| t.as_str())
            == Some(crate::generator::LOCAL_SYSPROXY_INBOUND_TAG)
    })?;
    inb.get("listen_port")
        .or_else(|| inb.get("port"))
        .and_then(|p| p.as_u64())
        .and_then(|p| u16::try_from(p).ok())
}

/// Patches a primary core configuration's upstream relay outbound port if the upstream relay's
/// local port was auto-reassigned due to conflict.
pub fn patch_relay_outbound_port(
    core: CoreType,
    config_raw: &str,
    old_port: u16,
    new_port: u16,
) -> String {
    if old_port == new_port {
        return config_raw.to_string();
    }
    match core {
        CoreType::SingBox => {
            let Ok(mut val) = serde_json::from_str::<Value>(config_raw) else {
                return config_raw.to_string();
            };
            if let Some(outbounds) = val.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
                for ob in outbounds {
                    let is_relay = ob
                        .get("tag")
                        .and_then(|t| t.as_str())
                        .is_some_and(|t| t.starts_with("relay-"));
                    let matches_port = ob
                        .get("server_port")
                        .and_then(|p| p.as_u64())
                        .is_some_and(|p| p == u64::from(old_port));
                    if is_relay
                        && matches_port
                        && ob["type"] == "socks"
                        && ob["server"] == "127.0.0.1"
                    {
                        ob["server_port"] = Value::from(new_port);
                    }
                }
            }
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| config_raw.to_string())
        }
        CoreType::Mihomo => {
            // NP-P1-05: Structured YAML rewrite of only the relay proxy's `port` field (no blind `replacen`).
            if let Ok(mut doc) = serde_yaml::from_str::<serde_yaml::Value>(config_raw) {
                let mut updated = false;
                if let Some(proxies) = doc.get_mut("proxies").and_then(|v| v.as_sequence_mut()) {
                    for proxy in proxies {
                        let is_relay = proxy
                            .get("name")
                            .and_then(|v| v.as_str())
                            .is_some_and(|n| n.contains("(Relay via ") || n.contains("relay-"));
                        let port_matches = proxy
                            .get("port")
                            .and_then(|v| v.as_u64())
                            .is_some_and(|p| p == u64::from(old_port));
                        if is_relay
                            && port_matches
                            && proxy["type"] == "socks5"
                            && proxy["server"] == "127.0.0.1"
                        {
                            if let Some(map) = proxy.as_mapping_mut() {
                                map.insert(
                                    serde_yaml::Value::String("port".to_string()),
                                    serde_yaml::Value::Number(serde_yaml::Number::from(new_port)),
                                );
                                updated = true;
                                break;
                            }
                        }
                    }
                }
                if updated {
                    if let Ok(serialized) = serde_yaml::to_string(&doc) {
                        return serialized;
                    }
                }
            }
            // Never guess the relay from a display name in malformed YAML.
            config_raw.to_string()
        }
        CoreType::Xray => config_raw.to_string(),
    }
}
