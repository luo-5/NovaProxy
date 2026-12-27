use crate::model::MultiplexConfig;
use crate::model::{
    AnyTlsConfig, GroupType, HttpConfig, Hysteria2Config, HysteriaConfig, NaiveConfig, NodeGroup,
    ProtocolConfig, ProtocolType, ProxyNode, RealityConfig, ShadowTlsConfig, ShadowsocksConfig,
    ShadowsocksRConfig, Socks5Config, SshConfig, TailscaleConfig, TlsConfig, TorConfig,
    TransportConfig, TrojanConfig, TuicConfig, VlessConfig, VmessConfig, WireGuardConfig,
};
use crate::parser::error::{ParseError, ParseResult};
use crate::parser::uri_common::normalize_host;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

pub(crate) fn j_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

pub(crate) fn j_string(obj: &Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key)? {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(crate) fn j_u64(obj: &Map<String, Value>, key: &str) -> Option<u64> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

pub(crate) fn j_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

pub(crate) fn j_u32(obj: &Map<String, Value>, key: &str) -> Option<u32> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

pub(crate) fn j_bool(obj: &Map<String, Value>, key: &str) -> Option<bool> {
    match obj.get(key)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn j_string_vec(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn parse_sb_tls(obj: &Map<String, Value>) -> Option<TlsConfig> {
    let tls_obj = obj.get("tls")?.as_object()?;
    let enabled = j_bool(tls_obj, "enabled").unwrap_or(true);
    if !enabled {
        return None;
    }

    let server_name = j_string(tls_obj, "server_name");
    let insecure = j_bool(tls_obj, "insecure").unwrap_or(false);
    let alpn = j_string_vec(tls_obj, "alpn");
    let fingerprint = tls_obj
        .get("utls")
        .and_then(Value::as_object)
        .and_then(|u| j_string(u, "fingerprint"));

    let reality = tls_obj
        .get("reality")
        .and_then(Value::as_object)
        .and_then(|r| {
            if !j_bool(r, "enabled").unwrap_or(true) {
                return None;
            }
            let public_key = j_string(r, "public_key")?;
            let short_id = j_string(r, "short_id").unwrap_or_default();
            Some(RealityConfig {
                public_key,
                short_id,
                spider_x: None,
                support_x25519mlkem768: None,
            })
        });

    // `tls.ech` may be an object (`{enabled, config: [..] | "..."}`), a bare array of PEM lines,
    // or a bare string.
    let join_lines = |arr: &[Value]| -> Option<String> {
        let lines: Vec<&str> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        (!lines.is_empty()).then(|| lines.join("\n"))
    };
    let ech_config = tls_obj.get("ech").and_then(|ech| match ech {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Array(arr) => join_lines(arr),
        Value::Object(o) => {
            if !j_bool(o, "enabled").unwrap_or(true) {
                return None;
            }
            match o.get("config") {
                Some(Value::String(s)) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
                Some(Value::Array(arr)) => join_lines(arr),
                _ => None,
            }
        }
        _ => None,
    });
    let fragment = if j_bool(tls_obj, "fragment") == Some(true) {
        Some(true)
    } else {
        None
    };

    Some(TlsConfig {
        enabled: true,
        server_name,
        insecure,
        alpn,
        fingerprint,
        reality,
        ech_config,
        fragment,
    })
}

fn parse_sb_multiplex(obj: &Map<String, Value>) -> Option<MultiplexConfig> {
    let mux = obj.get("multiplex")?.as_object()?;
    if !j_bool(mux, "enabled").unwrap_or(false) {
        return None;
    }
    let brutal = mux
        .get("brutal")
        .and_then(Value::as_object)
        .filter(|b| j_bool(b, "enabled").unwrap_or(false));
    Some(MultiplexConfig {
        enabled: true,
        protocol: j_string(mux, "protocol")
            .map(|p| p.to_ascii_lowercase())
            .unwrap_or_else(|| "h2mux".to_string()),
        max_connections: j_u32(mux, "max_connections"),
        min_streams: j_u32(mux, "min_streams"),
        padding: j_bool(mux, "padding").unwrap_or(false),
        brutal_up_mbps: brutal.and_then(|b| j_u32(b, "up_mbps")),
        brutal_down_mbps: brutal.and_then(|b| j_u32(b, "down_mbps")),
    })
}

fn j_reserved(obj: &Map<String, Value>) -> Option<[u8; 3]> {
    let arr = obj.get("reserved")?.as_array()?;
    if arr.len() != 3 {
        return None;
    }
    let byte = |i: usize| arr[i].as_u64().and_then(|v| u8::try_from(v).ok());
    Some([byte(0)?, byte(1)?, byte(2)?])
}

fn j_scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_sb_transport(obj: &Map<String, Value>) -> Option<TransportConfig> {
    let tr = obj.get("transport")?.as_object()?;
    let t_type = j_str(tr, "type")?.trim().to_ascii_lowercase();

    let mut headers = BTreeMap::new();
    let mut host_from_header = None;
    if let Some(hdrs) = tr.get("headers").and_then(Value::as_object) {
        for (k, v) in hdrs {
            let val_str = match v {
                Value::String(s) => Some(s.clone()),
                Value::Array(arr) => arr.first().and_then(Value::as_str).map(ToString::to_string),
                _ => None,
            };
            if let Some(vs) = val_str {
                if k.eq_ignore_ascii_case("host") {
                    host_from_header = Some(vs.clone());
                }
                headers.insert(k.clone(), vs);
            }
        }
    }

    match t_type.as_str() {
        "ws" => Some(TransportConfig::Ws {
            path: j_string(tr, "path").unwrap_or_else(|| "/".to_string()),
            host: host_from_header,
            headers,
            max_early_data: j_u32(tr, "max_early_data"),
            early_data_header_name: j_string(tr, "early_data_header_name"),
        }),
        "grpc" => Some(TransportConfig::Grpc {
            service_name: j_string(tr, "service_name").unwrap_or_default(),
            multi_mode: false,
            authority: None,
        }),
        "http" => Some(TransportConfig::Http {
            host: j_string_vec(tr, "host"),
            path: j_string(tr, "path").unwrap_or_else(|| "/".to_string()),
            method: j_string(tr, "method"),
            headers,
        }),
        "httpupgrade" => Some(TransportConfig::HttpUpgrade {
            host: j_string(tr, "host").or(host_from_header),
            path: j_string(tr, "path").unwrap_or_else(|| "/".to_string()),
            headers,
        }),
        "quic" => Some(TransportConfig::Quic {
            security: None,
            key: None,
            header_type: None,
        }),
        _ => None,
    }
}

mod outbound;
use outbound::parse_sb_outbound;
mod subscription;
pub use subscription::{
    parse_json_subscription, parse_json_subscription_with_groups, parse_sip008_servers,
};
#[cfg(test)]
mod tests;
