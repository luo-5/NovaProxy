use crate::model::LogLevel;
use std::borrow::Cow;
use std::sync::OnceLock;

use super::LogStream;

/// Case-insensitive triggers for keyed fields and URI redaction. Bare UUIDs are handled separately.
/// A negative match lets an owned ring message pass through without a copy.
const SANITIZE_TRIGGER_TOKENS: &[&str] = &[
    "://",
    "pass",
    "pwd",
    "cookie",
    "secret",
    "token",
    "psk",
    "private",
    "preshared",
    "pre_shared",
    "pre-shared",
    "passphrase",
    "auth",
    "obfs",
    "pbk",
    "sid",
    "short_id",
    "shortid",
    "short-id",
    "uuid",
    "salamander",
    "bearer",
    "basic ",
    "basic\t",
    "-----begin",
    "credential",
    "key",
    "\"id\"",
];

fn needs_redaction(input: &str) -> bool {
    // Match all trigger literals in one pass. Disable Unicode case folding to retain
    // the original ASCII predicate. If compilation fails, always run the full pass.
    static TRIGGERS: OnceLock<Option<regex::Regex>> = OnceLock::new();
    TRIGGERS
        .get_or_init(|| {
            let pattern = SANITIZE_TRIGGER_TOKENS
                .iter()
                .map(|token| regex::escape(token))
                .collect::<Vec<_>>()
                .join("|");
            regex::RegexBuilder::new(&pattern)
                .case_insensitive(true)
                .unicode(false)
                .build()
                .ok()
        })
        .as_ref()
        .is_none_or(|re| re.is_match(input))
}

/// Normalizes a key name by ASCII-lowercasing and stripping `_` and `-`.
fn normalize_key_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b == b'_' || b == b'-' {
            continue;
        }
        out.push(b.to_ascii_lowercase() as char);
    }
    out
}

/// Canonical predicate shared by text sanitization and structured JSON AST redaction.
pub fn is_sensitive_key_name(raw_key: &str) -> bool {
    let norm = normalize_key_name(raw_key.trim().trim_matches('"').trim_matches('\''));
    is_sensitive_key_normalized(&norm)
}

fn is_public_obfs_mode(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "salamander"
            | "http"
            | "tls"
            | "plain"
            | "none"
            | "http_simple"
            | "http_post"
            | "random_head"
            | "tls1.2_ticket_auth"
            | "tls1.2_ticket_fastauth"
    )
}

fn is_sensitive_key_normalized(norm: &str) -> bool {
    if matches!(
        norm,
        "password"
            | "pass"
            | "pwd"
            | "cookie"
            | "setcookie"
            | "passwd"
            | "uuid"
            | "privatekey"
            | "presharedkey"
            | "secret"
            | "secretkey"
            | "clashapisecret"
            | "clientsecret"
            | "obfs"
            | "obfspassword"
            | "psk"
            | "key"
            | "apikey"
            | "authstr"
            | "authkey"
            | "auth"
            | "authorization"
            | "proxyauthorization"
            | "shortid"
            | "passphrase"
            | "privatekeypassphrase"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "salamander"
            | "credential"
            | "credentials"
            | "pbk"
            | "sid"
    ) {
        return true;
    }
    norm.ends_with("password")
        || norm.ends_with("passwd")
        || norm.ends_with("secret")
        || norm.ends_with("token")
        || norm.ends_with("apikey")
        || norm.ends_with("privatekey")
        || norm.ends_with("presharedkey")
        || norm.ends_with("passphrase")
}

/// Recursively redacts sensitive keys and URI/header secrets inside structured JSON values
/// (used for `diagnostics.json` and JSON core configs before export).
pub fn redact_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let norm = normalize_key_name(k);
                // JSON is also valid YAML. Keep the same credential policy
                // regardless of which parser accepts a runtime config first.
                if is_credential_container_key_normalized(&norm) {
                    match v {
                        serde_json::Value::Array(items) => {
                            for item in items {
                                if item.is_object() {
                                    redact_json_value(item);
                                } else if !item.is_null() {
                                    *item = serde_json::Value::String("***REDACTED***".into());
                                }
                            }
                        }
                        serde_json::Value::Object(map) => {
                            for val in map.values_mut() {
                                *val = serde_json::Value::String("***REDACTED***".into());
                            }
                        }
                        serde_json::Value::Null => {}
                        _ => *v = serde_json::Value::String("***REDACTED***".into()),
                    }
                    continue;
                }
                if norm == "obfs" {
                    match v {
                        serde_json::Value::Object(_) => {
                            redact_json_value(v);
                            continue;
                        }
                        serde_json::Value::String(s) => {
                            if !s.is_empty() && s != "***REDACTED***" && !is_public_obfs_mode(s) {
                                *v = serde_json::Value::String("***REDACTED***".to_string());
                            }
                            continue;
                        }
                        serde_json::Value::Null => continue,
                        _ => {
                            *v = serde_json::Value::String("***REDACTED***".to_string());
                            continue;
                        }
                    }
                }
                if is_sensitive_key_normalized(&norm) {
                    let is_empty = match v {
                        serde_json::Value::Null => true,
                        serde_json::Value::String(s) => s.is_empty() || s == "***REDACTED***",
                        serde_json::Value::Array(a) => a.is_empty(),
                        serde_json::Value::Object(o) => o.is_empty(),
                        _ => false,
                    };
                    if !is_empty {
                        *v = serde_json::Value::String("***REDACTED***".to_string());
                        continue;
                    }
                } else if norm == "id" {
                    if let serde_json::Value::String(s) = v {
                        if s.len() >= 8
                            && s != "***REDACTED***"
                            && !s.chars().all(|c| c.is_ascii_digit())
                        {
                            *v = serde_json::Value::String("***REDACTED***".to_string());
                            continue;
                        }
                    }
                }
                redact_json_value(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        serde_json::Value::String(s) if !s.is_empty() => {
            let clean = sanitize_log_message(s);
            if clean != *s {
                *s = clean;
            }
        }
        _ => {}
    }
}

/// YAML keys whose whole value is a credential rather than a single named field: Mihomo
/// `authentication: ["user:pass"]`, sing-box `users: [{username, password}]`, Xray `accounts`.
fn is_credential_container_key_normalized(norm: &str) -> bool {
    matches!(norm, "authentication" | "users" | "accounts")
}

fn is_empty_yaml_value(value: &serde_yaml::Value) -> bool {
    match value {
        serde_yaml::Value::Null => true,
        serde_yaml::Value::String(s) => s.is_empty() || s == "***REDACTED***",
        serde_yaml::Value::Sequence(seq) => seq.is_empty(),
        serde_yaml::Value::Mapping(map) => map.is_empty(),
        _ => false,
    }
}

fn redacted_yaml_value() -> serde_yaml::Value {
    serde_yaml::Value::String("***REDACTED***".to_string())
}

/// Redacts a credential container value: plain scalar entries such as Mihomo `"user:pass"` are
/// replaced whole, mappings are walked by `redact_yaml_value` so named password fields inside
/// `users` / `accounts` entries are masked while harmless fields (e.g. `username`) survive, and
/// a `{user: password}` mapping loses every value.
fn redact_yaml_credentials(value: &mut serde_yaml::Value) {
    match value {
        serde_yaml::Value::Sequence(items) => {
            for item in items.iter_mut() {
                match item {
                    serde_yaml::Value::Mapping(_) => redact_yaml_value(item),
                    serde_yaml::Value::Tagged(tagged) => match &mut tagged.value {
                        serde_yaml::Value::Mapping(_) => redact_yaml_value(&mut tagged.value),
                        _ => redact_yaml_credentials(&mut tagged.value),
                    },
                    serde_yaml::Value::Null => {}
                    _ => *item = redacted_yaml_value(),
                }
            }
        }
        serde_yaml::Value::Mapping(map) => {
            for (_, val) in map.iter_mut() {
                if !is_empty_yaml_value(val) {
                    *val = redacted_yaml_value();
                }
            }
        }
        serde_yaml::Value::Tagged(tagged) => redact_yaml_credentials(&mut tagged.value),
        serde_yaml::Value::Null => {}
        _ => *value = redacted_yaml_value(),
    }
}

/// Recursively redacts sensitive keys inside structured YAML documents (Mihomo runtime configs),
/// mirroring `redact_json_value`: named credential keys are replaced wholesale, credential
/// containers lose their entries, and remaining string values get the text-level treatment.
pub fn redact_yaml_value(value: &mut serde_yaml::Value) {
    match value {
        serde_yaml::Value::Mapping(map) => {
            for (key, val) in map.iter_mut() {
                let norm = key.as_str().map(normalize_key_name);
                let is_container = norm
                    .as_deref()
                    .is_some_and(is_credential_container_key_normalized);
                if is_container {
                    redact_yaml_credentials(val);
                } else if norm.as_deref().is_some_and(is_sensitive_key_normalized)
                    && !is_empty_yaml_value(val)
                {
                    *val = redacted_yaml_value();
                } else {
                    redact_yaml_value(val);
                }
            }
        }
        serde_yaml::Value::Sequence(items) => {
            for item in items.iter_mut() {
                redact_yaml_value(item);
            }
        }
        serde_yaml::Value::Tagged(tagged) => redact_yaml_value(&mut tagged.value),
        serde_yaml::Value::String(s) if !s.is_empty() => {
            let clean = sanitize_log_message(s);
            if clean != *s {
                *s = clean;
            }
        }
        _ => {}
    }
}

/// Returned instead of content whenever a redaction pass panics: omitting the text is always
/// safer than risking raw credentials.
const REDACTION_ERROR_PLACEHOLDER: &str = "[redaction error: content omitted]";

/// Runs a sanitization pass under `catch_unwind`, turning any panic into the omission
/// placeholder. The release profile keeps `panic = "unwind"` so this guard (and the
/// system-proxy-restoring panic hook) stays effective in shipped builds.
fn sanitize_with_panic_guard(sanitize: impl FnOnce() -> String) -> String {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(sanitize))
        .unwrap_or_else(|_| REDACTION_ERROR_PLACEHOLDER.to_string())
}

/// Test-only: drives the production panic guard with a sanitizer that always panics. There is
/// deliberately no production trigger; it exists to prove the `catch_unwind` fallback contract.
#[cfg(test)]
pub(super) fn panic_guard_fallback_for_test() -> String {
    sanitize_with_panic_guard(|| panic!("injected sanitization panic (test only)"))
}

/// Redacts common credential patterns (passwords, bearer/basic tokens, URI user:pass, opaque
/// base64 proxy URIs, PEM private keys, PSKs, JSON secrets, Mihomo YAML secrets) before storing
/// or exporting logs while preserving host/port/latency troubleshooting metadata.
///
/// Guarded with `catch_unwind` so malformed/adversarial inputs can never crash log pipelines
/// or fall back to plaintext.
pub fn sanitize_log_message(input: &str) -> String {
    sanitize_with_panic_guard(|| sanitize_log_message_inner(Cow::Borrowed(input)))
}

pub(super) fn sanitize_owned(input: String) -> String {
    sanitize_with_panic_guard(|| sanitize_log_message_inner(Cow::Owned(input)))
}

/// Structured redaction for runtime core configs shown on the Logs page or exported in the
/// diagnostic bundle. JSON documents go through `redact_json_value` and YAML documents through
/// `redact_yaml_value`; the result (and any unparseable input) is then passed through
/// `sanitize_log_message`, so the raw text is never returned unsanitized. A panic inside any of
/// these passes yields the omission placeholder instead of propagating.
pub fn sanitize_config_text(raw: &str) -> String {
    sanitize_with_panic_guard(|| sanitize_config_text_inner(raw))
}

fn sanitize_config_text_inner(raw: &str) -> String {
    if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw) {
        redact_json_value(&mut val);
        if let Ok(pretty) = serde_json::to_string_pretty(&val) {
            return sanitize_log_message(&pretty);
        }
    }
    // YAML is a superset of JSON, so it is only attempted once JSON parsing did not succeed.
    // Blank input parses as YAML `null`; the guard keeps it from being reported as `"null"`.
    if !raw.trim_start().is_empty() {
        if let Ok(mut doc) = serde_yaml::from_str::<serde_yaml::Value>(raw) {
            redact_yaml_value(&mut doc);
            if let Ok(yaml) = serde_yaml::to_string(&doc) {
                return sanitize_log_message(&yaml);
            }
        }
    }
    sanitize_log_message(raw)
}

fn sanitize_log_message_inner(input: Cow<'_, str>) -> String {
    let mut input = input;
    if input.len() >= 36 && input.contains('-') {
        static UUID: OnceLock<Option<regex::Regex>> = OnceLock::new();
        let Some(re) = UUID.get_or_init(|| {
            regex::Regex::new(r"(?i-u)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}").ok()
        }) else {
            return REDACTION_ERROR_PLACEHOLDER.to_owned();
        };
        if let Cow::Owned(clean) = re.replace_all(&input, "***REDACTED***") {
            input = Cow::Owned(clean);
        }
    }
    if !(needs_redaction(&input) || input.contains('%') && input.contains('=')) {
        return input.into_owned();
    }

    // 0. Mask PEM private key blocks.
    let mut masked = if input.contains("-----") {
        mask_pem_private_keys(&input)
    } else {
        input.into_owned()
    };

    // 1. Mask `scheme://credentials@host` userinfo payloads & opaque base64 proxy URIs
    //    (`vmess://`, `ssr://`, and legacy `ss://<base64>` without `@`).
    if masked.contains("://") {
        let mut out = String::with_capacity(masked.len());
        let mut rest = masked.as_str();
        while let Some(scheme_idx) = rest.find("://") {
            let prefix = &rest[..scheme_idx];
            // Scan ASCII scheme bytes backward so multi-byte UTF-8 prefixes (e.g. `「vmess://`)
            // can NEVER produce a non-char-boundary byte offset.
            let prefix_bytes = prefix.as_bytes();
            let mut scheme_start = prefix_bytes.len();
            while scheme_start > 0 {
                let b = prefix_bytes[scheme_start - 1];
                if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                    scheme_start -= 1;
                } else {
                    break;
                }
            }
            let scheme = prefix[scheme_start..].to_ascii_lowercase();

            let split_at = scheme_idx + 3;
            out.push_str(&rest[..split_at]);
            rest = &rest[split_at..];

            let boundary = rest
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}' | '」' | '”')
                })
                .unwrap_or(rest.len());
            let segment = &rest[..boundary];

            if matches!(scheme.as_str(), "vmess" | "ssr") && !segment.is_empty() {
                out.push_str("***REDACTED***");
                rest = &rest[boundary..];
                continue;
            }

            // Only inspect the authority portion before query/fragment (`?` or `#`)
            let authority_end = segment.find(['?', '#']).unwrap_or(segment.len());
            let authority = &segment[..authority_end];

            // Legacy Shadowsocks base64 URI without `@` (`ss://<base64(method:pass@host:port)>#tag`)
            if scheme == "ss" && !authority.is_empty() && !authority.contains('@') {
                out.push_str("***REDACTED***");
                out.push_str(&segment[authority_end..]);
                rest = &rest[boundary..];
                continue;
            }

            let allows_slash_in_userinfo =
                matches!(scheme.as_str(), "wireguard" | "wg" | "awg" | "masque");

            let at_opt = if allows_slash_in_userinfo {
                authority.rfind('@')
            } else {
                authority
                    .find('@')
                    .filter(|&idx| !authority[..idx].contains('/'))
            };

            if let Some(at_idx) = at_opt {
                if at_idx > 0 {
                    out.push_str("***");
                    out.push_str(&segment[at_idx..]);
                    rest = &rest[boundary..];
                    continue;
                }
            }
            out.push_str(segment);
            rest = &rest[boundary..];
        }
        out.push_str(rest);
        masked = out;
    }

    // 2. Mask query / logfmt `key=value` and `key = "value"` pairs in a single pass
    if masked.contains('=') {
        masked = mask_query_kv(&masked);
    }

    // 3. Mask JSON `"key" : value` fields (sing-box, Xray, app configs) in a single pass
    if masked.contains('"') && masked.contains(':') {
        masked = mask_json_fields(&masked, 0);
    }

    // 4. Mask Mihomo / YAML credentials (standard lines, block scalars, flow maps, log-prefixed lines)
    if masked.contains(':') {
        masked = mask_yaml_keys(&masked);
    }

    // 5. Mask all occurrences of `Bearer <token>` and `Basic <base64>` case-insensitively
    // The scheme parser requires a following space or tab. Most URLs and
    // key/value records have neither scheme. Avoid two case-folded sliding
    // windows over every byte of those lines, including diagnostic re-exports.
    static AUTH_SCHEME: OnceLock<Option<regex::Regex>> = OnceLock::new();
    if AUTH_SCHEME
        .get_or_init(|| regex::Regex::new(r"(?i-u)(?:bearer|basic)[ \t]").ok())
        .as_ref()
        .is_none_or(|re| re.is_match(&masked))
    {
        masked = mask_scheme_token(&masked, "bearer", false);
        masked = mask_scheme_token(&masked, "basic", true);
    }
    masked
}

mod credentials;
use credentials::{mask_json_fields, mask_pem_private_keys, mask_query_kv};
mod yaml;
use yaml::mask_yaml_keys;
mod auth;
pub use auth::infer_log_level;
use auth::mask_scheme_token;
