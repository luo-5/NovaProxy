use crate::model::{
    AmneziaWgConfig, AnyTlsConfig, GroupType, HttpConfig, Hysteria2Config, HysteriaConfig,
    MasqueConfig, MieruConfig, MultiplexConfig, NodeGroup, ProtocolConfig, ProtocolType, ProxyNode,
    RealityConfig, ShadowTlsConfig, ShadowsocksConfig, ShadowsocksRConfig, SnellConfig,
    Socks5Config, SshConfig, SudokuConfig, TlsConfig, TransportConfig, TrojanConfig,
    TrustTunnelConfig, TuicConfig, VlessConfig, VmessConfig, WireGuardConfig,
};
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::uri_common::normalize_host;
use serde_yaml::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

fn get_str<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    map.get(Value::String(key.to_string()))
        .and_then(Value::as_str)
}

fn get_string(map: &serde_yaml::Mapping, key: &str) -> Option<String> {
    let val = map.get(Value::String(key.to_string()))?;
    match val {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn get_u64(map: &serde_yaml::Mapping, key: &str) -> Option<u64> {
    let val = map.get(Value::String(key.to_string()))?;
    match val {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn get_u16(map: &serde_yaml::Mapping, key: &str) -> Option<u16> {
    get_u64(map, key).and_then(|v| u16::try_from(v).ok())
}

fn get_u32(map: &serde_yaml::Mapping, key: &str) -> Option<u32> {
    get_u64(map, key).and_then(|v| u32::try_from(v).ok())
}

fn get_u32_mbps(map: &serde_yaml::Mapping, key: &str) -> Option<u32> {
    let val = map.get(Value::String(key.to_string()))?;
    match val {
        Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Value::String(s) => crate::parser::hysteria::parse_bandwidth_mbps(s),
        _ => None,
    }
}

/// Normalizes a Clash/Mihomo duration field (often bare integer ms or seconds) into a valid Go
/// duration string (e.g. `"10000ms"`, `"30s"`) so sing-box never fails `missing unit in duration`.
fn get_duration_with_unit(
    map: &serde_yaml::Mapping,
    key: &str,
    default_unit: &str,
) -> Option<String> {
    let raw = get_string(map, key)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("{trimmed}{default_unit}"))
    } else {
        Some(trimmed.to_string())
    }
}

fn get_bool(map: &serde_yaml::Mapping, key: &str) -> Option<bool> {
    let val = map.get(Value::String(key.to_string()))?;
    match val {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        Value::Number(n) => n.as_i64().map(|v| v != 0),
        _ => None,
    }
}

fn get_string_vec(map: &serde_yaml::Mapping, key: &str) -> Vec<String> {
    match map.get(Value::String(key.to_string())) {
        Some(Value::Sequence(seq)) => seq
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => s
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn get_submap<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a serde_yaml::Mapping> {
    map.get(Value::String(key.to_string()))
        .and_then(Value::as_mapping)
}

fn parse_clash_tls(map: &serde_yaml::Mapping, default_enabled: bool) -> Option<TlsConfig> {
    let tls_enabled = get_bool(map, "tls")
        .or_else(|| {
            if get_submap(map, "reality-opts").is_some() {
                Some(true)
            } else {
                None
            }
        })
        .unwrap_or(default_enabled);

    if !tls_enabled {
        return None;
    }

    let server_name = get_string(map, "servername").or_else(|| get_string(map, "sni"));
    let insecure = get_bool(map, "skip-cert-verify").unwrap_or(false);
    let alpn = get_string_vec(map, "alpn");
    let fingerprint =
        get_string(map, "client-fingerprint").or_else(|| get_string(map, "fingerprint"));

    let reality = get_submap(map, "reality-opts").and_then(|ro| {
        let pbk = get_string(ro, "public-key")?;
        let sid = get_string(ro, "short-id").unwrap_or_default();
        let spx = get_string(ro, "spider-x");
        let support_pq = get_bool(ro, "support-x25519mlkem768")
            .or_else(|| get_bool(ro, "support_x25519mlkem768"));
        Some(RealityConfig {
            public_key: pbk,
            short_id: sid,
            spider_x: spx,
            support_x25519mlkem768: support_pq,
        })
    });

    let ech_config = get_submap(map, "ech-opts").and_then(|o| {
        if get_bool(o, "enable").unwrap_or(true) {
            get_string(o, "config")
        } else {
            None
        }
    });

    Some(TlsConfig {
        enabled: true,
        server_name,
        insecure,
        alpn,
        fingerprint,
        reality,
        ech_config,
        fragment: None,
    })
}

/// Parses the Mihomo `smux:` block (`enabled`, `protocol`, `max-connections`, `min-streams`,
/// `padding`, `brutal-opts`) into a `MultiplexConfig`
fn parse_clash_smux(map: &serde_yaml::Mapping) -> Option<MultiplexConfig> {
    let opts = get_submap(map, "smux")?;
    if !get_bool(opts, "enabled").unwrap_or(false) {
        return None;
    }
    let brutal =
        get_submap(opts, "brutal-opts").filter(|b| get_bool(b, "enabled").unwrap_or(false));
    Some(MultiplexConfig {
        enabled: true,
        protocol: get_string(opts, "protocol")
            .map(|p| p.to_ascii_lowercase())
            .unwrap_or_else(|| "h2mux".to_string()),
        max_connections: get_u32_mbps(opts, "max-connections"),
        min_streams: get_u32_mbps(opts, "min-streams"),
        padding: get_bool(opts, "padding").unwrap_or(false),
        brutal_up_mbps: brutal.and_then(|b| get_u32_mbps(b, "up")),
        brutal_down_mbps: brutal.and_then(|b| get_u32_mbps(b, "down")),
    })
}

/// Builds `[ip/32, ipv6/128]` local addresses from Mihomo `ip` / `ipv6` keys (WireGuard-like)
fn parse_clash_local_addresses(map: &serde_yaml::Mapping) -> Vec<String> {
    let mut local_address = Vec::new();
    if let Some(ip) = get_string(map, "ip") {
        local_address.push(if ip.contains('/') {
            ip
        } else {
            format!("{ip}/32")
        });
    }
    if let Some(ipv6) = get_string(map, "ipv6") {
        local_address.push(if ipv6.contains('/') {
            ipv6
        } else {
            format!("{ipv6}/128")
        });
    }
    if local_address.is_empty() {
        local_address.push("10.0.0.2/32".to_string());
    }
    local_address
}

fn parse_clash_transport(map: &serde_yaml::Mapping) -> Option<TransportConfig> {
    let network = get_str(map, "network")
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();

    match network.as_str() {
        "ws" | "websocket" => {
            let ws_opts = get_submap(map, "ws-opts");
            let path = ws_opts
                .and_then(|o| get_string(o, "path"))
                .or_else(|| get_string(map, "ws-path"))
                .unwrap_or_else(|| "/".to_string());

            let mut headers = BTreeMap::new();
            let mut host = None;
            if let Some(opts) = ws_opts {
                if let Some(hdrs) = get_submap(opts, "headers") {
                    for (k, v) in hdrs {
                        if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                            let kt = ks.trim();
                            if !kt.is_empty()
                                && kt.bytes().all(|b| {
                                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
                                })
                            {
                                if kt.eq_ignore_ascii_case("host") {
                                    host = Some(vs.trim().to_string());
                                }
                                headers.insert(kt.to_string(), vs.trim().to_string());
                            }
                        }
                    }
                }
            }
            let max_early_data = ws_opts
                .and_then(|o| get_u64(o, "max-early-data"))
                .and_then(|v| u32::try_from(v).ok());
            let early_data_header_name =
                ws_opts.and_then(|o| get_string(o, "early-data-header-name"));

            if get_bool(ws_opts.unwrap_or(map), "v2ray-http-upgrade").unwrap_or(false) {
                Some(TransportConfig::HttpUpgrade {
                    host,
                    path,
                    headers,
                })
            } else {
                Some(TransportConfig::Ws {
                    path,
                    host,
                    headers,
                    max_early_data,
                    early_data_header_name,
                })
            }
        }
        "grpc" => {
            let grpc_opts = get_submap(map, "grpc-opts");
            let service_name = grpc_opts
                .and_then(|o| get_string(o, "grpc-service-name"))
                .unwrap_or_default();
            Some(TransportConfig::Grpc {
                service_name,
                multi_mode: false,
                authority: None,
            })
        }
        "h2" => {
            let h2_opts = get_submap(map, "h2-opts");
            let host = h2_opts
                .map(|o| get_string_vec(o, "host"))
                .unwrap_or_default();
            let path = h2_opts
                .and_then(|o| get_string(o, "path"))
                .unwrap_or_else(|| "/".to_string());
            Some(TransportConfig::Http {
                host,
                path,
                method: None,
                headers: BTreeMap::new(),
            })
        }
        "http" => {
            let http_opts = get_submap(map, "http-opts");
            let path = http_opts
                .map(|o| get_string_vec(o, "path"))
                .and_then(|v| v.into_iter().next());
            let mut http_host = Vec::new();
            if let Some(opts) = http_opts {
                if let Some(hdrs) = get_submap(opts, "headers") {
                    for (k, v) in hdrs {
                        if k.as_str().is_some_and(|ks| ks.eq_ignore_ascii_case("host")) {
                            if let Some(seq) = v.as_sequence() {
                                for item in seq {
                                    if let Some(s) = item.as_str() {
                                        let t = s.trim();
                                        if !t.is_empty() {
                                            http_host.push(t.to_string());
                                        }
                                    }
                                }
                            } else if let Some(s) = v.as_str() {
                                let t = s.trim();
                                if !t.is_empty() {
                                    http_host.push(t.to_string());
                                }
                            }
                        }
                    }
                }
            }
            Some(TransportConfig::Tcp {
                header_type: Some("http".to_string()),
                http_host,
                http_path: path,
            })
        }
        "httpupgrade" => {
            let opts = get_submap(map, "httpupgrade-opts").or_else(|| get_submap(map, "ws-opts"));
            let path = opts
                .and_then(|o| get_string(o, "path"))
                .unwrap_or_else(|| "/".to_string());
            let mut headers = BTreeMap::new();
            let mut host = opts.and_then(|o| get_string(o, "host"));
            if let Some(o) = opts {
                if let Some(hdrs) = get_submap(o, "headers") {
                    for (k, v) in hdrs {
                        if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                            let kt = ks.trim();
                            if !kt.is_empty()
                                && kt.bytes().all(|b| {
                                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
                                })
                            {
                                if kt.eq_ignore_ascii_case("host") && host.is_none() {
                                    host = Some(vs.trim().to_string());
                                }
                                headers.insert(kt.to_string(), vs.trim().to_string());
                            }
                        }
                    }
                }
            }
            Some(TransportConfig::HttpUpgrade {
                host,
                path,
                headers,
            })
        }
        "xhttp" | "splithttp" => {
            let opts = get_submap(map, "xhttp-opts");
            Some(TransportConfig::Xhttp {
                host: opts.and_then(|o| get_string(o, "host")),
                path: opts
                    .and_then(|o| get_string(o, "path"))
                    .unwrap_or_else(|| "/".to_string()),
                mode: opts.and_then(|o| get_string(o, "mode")),
                extra: None,
            })
        }
        _ => None,
    }
}

fn parse_clash_wireguard_reserved(map: &serde_yaml::Mapping) -> Option<[u8; 3]> {
    let val = map.get(Value::String("reserved".to_string()))?;
    if let Some(seq) = val.as_sequence() {
        if seq.len() >= 3 {
            let b0 = seq[0].as_u64().and_then(|v| u8::try_from(v).ok())?;
            let b1 = seq[1].as_u64().and_then(|v| u8::try_from(v).ok())?;
            let b2 = seq[2].as_u64().and_then(|v| u8::try_from(v).ok())?;
            return Some([b0, b1, b2]);
        }
    } else if let Some(s) = val.as_str() {
        let parts: Vec<u8> = s
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        if parts.len() >= 3 {
            return Some([parts[0], parts[1], parts[2]]);
        }
    }
    None
}

mod outbound;
pub use outbound::parse_clash_proxy_map;
mod subscription;
pub use subscription::{parse_clash_yaml, parse_clash_yaml_with_groups};
#[cfg(test)]
mod tests;
