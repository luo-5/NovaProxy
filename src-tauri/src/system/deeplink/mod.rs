//! Cross-platform deep link URL scheme registration and single-instance IPC forwarding:
//! - Windows: HKCU\Software\Classes + Win32 Named Mutex + localhost IPC
//! - Linux: ~/.local/share/applications/novaproxy.desktop (`xdg-mime`) + Unix `flock` + localhost IPC
//! - macOS: Info.plist `CFBundleURLTypes` / `RunEvent::Opened` + Unix `flock` + localhost IPC
//! - Android: AndroidManifest.xml `<intent-filter>` + MainActivity intent forwarding

use serde::{Deserialize, Serialize};
#[cfg(test)]
use ts_rs::TS;
use url::Url;

// A forwarded link shares its frame with a hyphenated UUID, a tab and LF.
const MAX_INSTANCE_FRAME: usize = 16 * 1024;
const MAX_LINK_BYTES: usize = MAX_INSTANCE_FRAME - uuid::fmt::Hyphenated::LENGTH - 2;

mod instance;
mod schemes;
#[cfg(test)]
mod tests;
pub use instance::{
    acquire_single_instance_or_forward, acquire_single_instance_with_retry,
    forward_to_ipc_endpoint, start_ipc_listener, SingleInstanceGuard, SingleInstanceOutcome,
    INSTANCE_IPC_FILENAME,
};
pub use schemes::{
    get_url_scheme_status, register_url_schemes, register_url_schemes_with_options,
    set_clash_url_scheme,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLinkAction {
    pub subscription_url: String,
    pub name: Option<String>,
}

/// Pending deep-link subscription awaiting explicit user confirmation before DB write (WP-02, WP-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct PendingDeepLink {
    pub ticket_id: String,
    pub url: String,
    pub display_url: String,
    pub name: Option<String>,
    pub is_http: bool,
    pub existing_subscription_name: Option<String>,
}

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "key",
    "secret",
    "auth",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "code",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
];

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_KEYS.contains(&lower.as_str())
}

/// Masks sensitive query parameters (e.g. `token`, `key`, `secret`, `auth`, `password`,
/// `sig`, `signature`, `code`, `access_token`) and URL userinfo as `***` while preserving
/// scheme, host, path, and non-secret parameters for confirmation UI display.
pub fn mask_url_sensitive_params(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw.trim()) else {
        return "<invalid-url>".to_string();
    };
    if !parsed.username().is_empty() {
        let _ = parsed.set_username("***");
    }
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("***"));
    }
    let masked_query = parsed.query().map(|q| {
        q.split('&')
            .map(|pair| {
                if pair.is_empty() {
                    return String::new();
                }
                let Some((raw_key, _raw_val)) = pair.split_once('=') else {
                    return pair.to_string();
                };
                let decoded_key = urlencoding::decode(raw_key)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| raw_key.to_string());
                if is_sensitive_query_key(&decoded_key) {
                    format!("{raw_key}=***")
                } else {
                    pair.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    });
    parsed.set_query(None);
    parsed.set_fragment(None);
    let mut out = parsed.to_string();
    if let Some(q) = masked_query {
        if !q.is_empty() {
            out.push('?');
            out.push_str(&q);
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct UrlSchemeStatus {
    pub novaproxy_registered: bool,
    pub clash_registered_to_us: bool,
}

/// Parses a deep link URL (e.g. `novaproxy://install-config?url=...` or `clash://install-config?url=...`).
/// Enforces `http://`/`https://` target scheme and tolerates unencoded `&` inside `url=` values (B-08).
pub fn parse_deep_link(uri: &str) -> Option<DeepLinkAction> {
    let trimmed = uri.trim();
    if trimmed.len() > MAX_LINK_BYTES || trimmed.contains(char::is_control) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("novaproxy://") && !lower.starts_with("clash://") {
        return None;
    }

    let parsed = Url::parse(trimmed).ok()?;
    let mut sub_url = None;
    let mut name = None;

    // First check raw query string to preserve unencoded '&' parameters inside `url=https://...&token=...`
    if let Some(raw_q) = parsed.query() {
        let mut cursor = raw_q;
        while !cursor.is_empty() {
            if let Some(rest) = cursor.strip_prefix("url=") {
                if rest
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                    || rest
                        .get(..8)
                        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                {
                    // Unencoded URL: split before `&name=` if present so embedded `&token=` stays intact
                    if let Some(name_pos) = rest.find("&name=") {
                        let url_part = &rest[..name_pos];
                        let name_part = &rest[name_pos + 6..];
                        let name_val = name_part.split('&').next().unwrap_or(name_part);
                        sub_url = Some(url_part.trim().to_string());
                        if let Ok(dec_name) = urlencoding::decode(name_val) {
                            if !dec_name.trim().is_empty() {
                                name = Some(dec_name.into_owned());
                            }
                        }
                    } else {
                        sub_url = Some(rest.trim().to_string());
                    }
                    break;
                }
            }
            match cursor.find('&') {
                Some(idx) => cursor = &cursor[idx + 1..],
                None => break,
            }
        }
    }

    if sub_url.is_none() || name.is_none() {
        for (k, v) in parsed.query_pairs() {
            if k == "url" && sub_url.is_none() {
                let val = v.into_owned();
                if !val.trim().is_empty() {
                    sub_url = Some(val);
                }
            } else if k == "name" && name.is_none() {
                let val = v.into_owned();
                if !val.trim().is_empty() {
                    name = Some(val);
                }
            }
        }
    }

    sub_url.and_then(|u| {
        let trimmed_u = u.trim();
        let u_lower = trimmed_u.to_ascii_lowercase();
        if (u_lower.starts_with("http://") || u_lower.starts_with("https://"))
            && !trimmed_u.contains(char::is_control)
            && Url::parse(trimmed_u).is_ok_and(|url| url.has_host())
        {
            Some(DeepLinkAction {
                subscription_url: trimmed_u.to_string(),
                name,
            })
        } else {
            None
        }
    })
}

/// Returns true if any CLI argument after `arg[0]` exactly matches `flag`.
pub fn has_cli_flag<I, S>(args: I, flag: &str) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().skip(1).any(|arg| arg.as_ref() == flag)
}

/// Extracts the first deep-link CLI argument (`novaproxy://...` or `clash://...`).
pub fn extract_deep_link_from_args<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args.into_iter().skip(1) {
        let trimmed = arg.as_ref().trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("novaproxy://") || lower.starts_with("clash://") {
            return Some(trimmed.to_string());
        }
    }
    None
}
