//! Map provider responses to location metadata and service availability.

use super::*;

#[derive(Debug, Default)]
pub(super) struct ParsedExitIp {
    pub(super) ip: Option<String>,
    pub(super) country: Option<String>,
    pub(super) country_code: Option<String>,
    pub(super) city: Option<String>,
    pub(super) asn: Option<String>,
    pub(super) org: Option<String>,
}

pub(super) fn parse_ipwhois_json(raw: &str) -> Result<ParsedExitIp, String> {
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| format!("Bad JSON: {e}"))?;
    if v.get("success").and_then(|b| b.as_bool()) == Some(false) {
        let msg = v
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("lookup rejected");
        return Err(msg.to_string());
    }
    let ip = v.get("ip").and_then(|s| s.as_str()).map(str::to_string);
    if ip.is_none() {
        return Err("Missing 'ip' field".to_string());
    }
    let conn = v.get("connection");
    let asn = conn
        .and_then(|c| c.get("asn"))
        .and_then(|a| a.as_u64())
        .map(|n| format!("AS{n}"));
    let org = conn
        .and_then(|c| c.get("org").or_else(|| c.get("isp")))
        .and_then(|s| s.as_str())
        .map(str::to_string);
    Ok(ParsedExitIp {
        ip,
        country: v
            .get("country")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        country_code: v
            .get("country_code")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        city: v.get("city").and_then(|s| s.as_str()).map(str::to_string),
        asn,
        org,
    })
}

pub(super) fn parse_ipapi_json(raw: &str) -> Result<ParsedExitIp, String> {
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| format!("Bad JSON: {e}"))?;
    let ip = v.get("ip").and_then(|s| s.as_str()).map(str::to_string);
    if ip.is_none() {
        return Err("Missing 'ip' field".to_string());
    }
    Ok(ParsedExitIp {
        ip,
        country: v
            .get("country_name")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        country_code: v
            .get("country_code")
            .and_then(|s| s.as_str())
            .map(str::to_string),
        city: v.get("city").and_then(|s| s.as_str()).map(str::to_string),
        asn: v.get("asn").and_then(|s| s.as_str()).map(str::to_string),
        org: v.get("org").and_then(|s| s.as_str()).map(str::to_string),
    })
}

fn extract_trace_loc(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(val) = line.strip_prefix("loc=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed.len() <= 8 {
                return Some(trimmed.to_ascii_uppercase());
            }
        }
    }
    None
}

pub(super) fn classify_service_response(
    id: &str,
    status_code: u16,
    body: &str,
) -> (ServiceCheckStatus, Option<String>, Option<String>) {
    let loc = extract_trace_loc(body);
    let restricted_locs = ["CN", "HK", "RU", "BY", "IR", "KP", "SY", "CU"];
    match id {
        "youtube" => {
            if status_code == 204 || (200..400).contains(&status_code) {
                (ServiceCheckStatus::Reachable, loc, None)
            } else {
                (
                    ServiceCheckStatus::Blocked,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
        "netflix" => {
            if status_code == 200 {
                (ServiceCheckStatus::Reachable, loc, None)
            } else if status_code == 404 {
                (
                    ServiceCheckStatus::RegionRestricted,
                    loc,
                    Some("Originals only / restricted".to_string()),
                )
            } else if status_code == 403 {
                (
                    ServiceCheckStatus::Blocked,
                    loc,
                    Some("HTTP 403".to_string()),
                )
            } else {
                (
                    ServiceCheckStatus::Error,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
        "openai" | "claude" => {
            if (200..300).contains(&status_code) {
                if let Some(ref code) = loc {
                    if restricted_locs.contains(&code.as_str()) {
                        return (
                            ServiceCheckStatus::RegionRestricted,
                            loc,
                            Some("Unsupported region".to_string()),
                        );
                    }
                }
                (ServiceCheckStatus::Reachable, loc, None)
            } else if status_code == 403 || status_code == 451 {
                (
                    ServiceCheckStatus::Blocked,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            } else {
                (
                    ServiceCheckStatus::Error,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
        "gemini" => {
            let lower = body.to_ascii_lowercase();
            if status_code == 403 || status_code == 451 {
                (
                    ServiceCheckStatus::Blocked,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            } else if lower.contains("isn't currently supported in your country")
                || lower.contains("not available in your country")
            {
                (
                    ServiceCheckStatus::RegionRestricted,
                    loc,
                    Some("Unsupported region".to_string()),
                )
            } else if (200..400).contains(&status_code) {
                (ServiceCheckStatus::Reachable, loc, None)
            } else {
                (
                    ServiceCheckStatus::Error,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
        _ => {
            if (200..400).contains(&status_code) {
                (ServiceCheckStatus::Reachable, loc, None)
            } else {
                (
                    ServiceCheckStatus::Error,
                    loc,
                    Some(format!("HTTP {status_code}")),
                )
            }
        }
    }
}
