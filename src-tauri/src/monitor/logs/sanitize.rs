use crate::model::LogLevel;
use std::borrow::Cow;
use std::sync::OnceLock;

use super::LogStream;

/// Substrings that must appear (ASCII case-insensitively) for any redaction pass to match.
/// A negative match lets an owned ring message pass through without a copy.
const SANITIZE_TRIGGER_TOKENS: &[&str] = &[
    "://",
    "password",
    "passwd",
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
    "sid=",
    "\"sid\"",
    "sid:",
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

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let ndl = needle.as_bytes();
    if ndl.is_empty() {
        return true;
    }
    hay.len() >= ndl.len() && hay.windows(ndl.len()).any(|w| w.eq_ignore_ascii_case(ndl))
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

/// YAML key names that always carry credentials in core configs but are not covered by the
/// shared JSON predicate (Mihomo `pass`, `pwd`, `cookie`).
fn is_sensitive_yaml_key_normalized(norm: &str) -> bool {
    is_sensitive_key_normalized(norm) || matches!(norm, "pass" | "pwd" | "cookie")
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
                } else if norm
                    .as_deref()
                    .is_some_and(is_sensitive_yaml_key_normalized)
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
    if !needs_redaction(&input) {
        return input.into_owned();
    }

    // 0. Mask PEM private key blocks.
    let mut masked = if contains_ascii_case_insensitive(&input, "-----begin") {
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
        masked = mask_json_fields(&masked);
    }

    // 4. Mask Mihomo / YAML credentials (standard lines, block scalars, flow maps, log-prefixed lines)
    if masked.contains(':') {
        masked = mask_yaml_keys(&masked);
    }

    // 5. Mask all occurrences of `Bearer <token>` and `Basic <base64>` case-insensitively
    for (scheme, base64) in [("bearer", false), ("basic", true)] {
        if contains_ascii_case_insensitive(&masked, scheme) {
            masked = mask_scheme_token(&masked, scheme, base64);
        }
    }
    masked
}

fn mask_pem_private_keys(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("-----begin ") {
        let start = cursor + rel;
        let header_tail = &lower[start..];
        let header_end_rel = header_tail[11..].find("-----").map(|end2| 11 + end2 + 5);
        let Some(header_len) = header_end_rel else {
            break;
        };
        let header = &header_tail[..header_len];
        if !header.contains("private key") {
            let next = start + header_len;
            out.push_str(&text[cursor..next]);
            cursor = next;
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str("-----BEGIN PRIVATE KEY-----\n***REDACTED***\n-----END PRIVATE KEY-----");
        let after_header = start + header_len;
        if let Some(end_rel) = lower[after_header..].find("-----end ") {
            let end_start = after_header + end_rel;
            let end_tail = &lower[end_start + 9..];
            if let Some(end_close) = end_tail.find("-----") {
                cursor = end_start + 9 + end_close + 5;
                continue;
            }
        }
        // Truncated PEM block without closing marker: redact to end of input
        cursor = text.len();
        break;
    }
    out.push_str(&text[cursor..]);
    out
}

fn mask_query_kv(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut emitted = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'=' {
            i += 1;
            continue;
        }
        // Skip `==`, `!=`, `<=`, `>=`
        if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
            i += 2;
            continue;
        }
        if i > 0 && matches!(bytes[i - 1], b'=' | b'!' | b'<' | b'>') {
            i += 1;
            continue;
        }

        // Walk backward over optional horizontal whitespace before `=`
        let mut key_end = i;
        while key_end > 0 && matches!(bytes[key_end - 1], b' ' | b'\t') {
            key_end -= 1;
        }
        let mut key_start = key_end;
        while key_start > 0 {
            let b = bytes[key_start - 1];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                key_start -= 1;
            } else {
                break;
            }
        }
        if key_start == key_end {
            i += 1;
            continue;
        }
        let raw_key = &text[key_start..key_end];
        let norm = normalize_key_name(raw_key);
        if !is_sensitive_key_normalized(&norm) {
            i += 1;
            continue;
        }

        // Advance past `=` and optional horizontal whitespace
        let mut val_start = i + 1;
        while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
            val_start += 1;
        }
        if val_start >= bytes.len() {
            i += 1;
            continue;
        }

        if matches!(bytes[val_start], b'"' | b'\'') {
            let quote = bytes[val_start];
            let quote_char = quote as char;
            out.push_str(&text[emitted..val_start + 1]);
            let mut j = val_start + 1;
            let mut found_close = false;
            while j < bytes.len() {
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    j += 2;
                    continue;
                }
                if bytes[j] == quote {
                    found_close = true;
                    break;
                }
                if matches!(bytes[j], b'\r' | b'\n') {
                    break;
                }
                j += 1;
            }
            if j > val_start + 1 {
                out.push_str("***");
            }
            if found_close {
                out.push(quote_char);
                emitted = j + 1;
                i = j + 1;
            } else {
                emitted = j;
                i = j;
            }
            continue;
        }

        let val_tail = &text[val_start..];
        let val_end_rel = val_tail
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '&' | '#' | '"' | '\'' | ')' | ']' | '}' | ',' | ';')
            })
            .unwrap_or(val_tail.len());
        if val_end_rel > 0 {
            out.push_str(&text[emitted..val_start]);
            out.push_str("***");
            emitted = val_start + val_end_rel;
            i = emitted;
        } else {
            i = val_start;
        }
    }
    out.push_str(&text[emitted..]);
    out
}

fn find_unescaped_json_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
            }
            b'"' => return Some(i),
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn mask_json_fields(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut emitted = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let Some(key_len) = find_unescaped_json_quote(&text[i + 1..]) else {
            break;
        };
        let key_close = i + 1 + key_len;
        let raw_key = &text[i + 1..key_close];
        // Skip very long or multi-line quoted strings as keys
        if raw_key.is_empty() || raw_key.len() > 64 || raw_key.contains('\n') {
            i = key_close + 1;
            continue;
        }
        let mut after_key = key_close + 1;
        while after_key < bytes.len() && matches!(bytes[after_key], b' ' | b'\t') {
            after_key += 1;
        }
        if after_key >= bytes.len() || bytes[after_key] != b':' {
            i = key_close + 1;
            continue;
        }
        let norm = normalize_key_name(raw_key);
        let is_id = norm == "id";
        let is_sensitive = is_sensitive_key_normalized(&norm);
        if !is_sensitive && !is_id {
            i = after_key + 1;
            continue;
        }

        let mut val_start = after_key + 1;
        while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
            val_start += 1;
        }
        if val_start >= bytes.len() {
            i = val_start;
            continue;
        }

        if bytes[val_start] == b'"' {
            out.push_str(&text[emitted..val_start]);
            if let Some(close_rel) = find_unescaped_json_quote(&text[val_start + 1..]) {
                let raw_val = &text[val_start + 1..val_start + 1 + close_rel];
                let should_redact = if is_id {
                    raw_val.len() >= 8
                        && raw_val != "***REDACTED***"
                        && !raw_val.chars().all(|c| c.is_ascii_digit())
                } else {
                    !raw_val.is_empty() && raw_val != "***REDACTED***"
                };
                if should_redact {
                    out.push_str("\"***REDACTED***\"");
                } else {
                    out.push_str(&text[val_start..val_start + 1 + close_rel + 1]);
                }
                emitted = val_start + 1 + close_rel + 1;
                i = emitted;
            } else {
                // Truncated JSON string (no closing quote on this line): redact to EOL!
                let line_end = text[val_start + 1..]
                    .find(['\r', '\n'])
                    .map(|rel| val_start + 1 + rel)
                    .unwrap_or(text.len());
                let raw_val = &text[val_start + 1..line_end];
                let should_redact = if is_id {
                    raw_val.len() >= 8 && !raw_val.chars().all(|c| c.is_ascii_digit())
                } else {
                    !raw_val.is_empty()
                };
                if should_redact {
                    out.push_str("\"***REDACTED***\"");
                } else {
                    out.push_str(&text[val_start..line_end]);
                }
                emitted = line_end;
                i = line_end;
            }
            continue;
        }

        // Bare unquoted scalar (e.g. `"password": 123456`) for sensitive keys (not `"id": 42`)
        if is_sensitive && !matches!(bytes[val_start], b'{' | b'[' | b',' | b'}' | b']') {
            let val_tail = &text[val_start..];
            let val_end_rel = val_tail
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
                .unwrap_or(val_tail.len());
            let raw_val = &val_tail[..val_end_rel];
            if !raw_val.is_empty() && !matches!(raw_val, "null" | "true" | "false") {
                out.push_str(&text[emitted..val_start]);
                out.push_str("\"***REDACTED***\"");
                emitted = val_start + val_end_rel;
                i = emitted;
                continue;
            }
        }

        i = val_start;
    }
    out.push_str(&text[emitted..]);
    out
}

fn mask_yaml_keys(text: &str) -> String {
    if !text.contains(':') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    // When a sensitive YAML key begins a block scalar (`|` or `>`), track its indent
    // so all subsequent indented block body lines are redacted.
    let mut block_scalar_indent: Option<usize> = None;
    // When a credential list key (`authentication:`) begins a YAML sequence, redact list entries.
    let mut cred_list_indent: Option<usize> = None;

    for chunk in text.split_inclusive('\n') {
        let (line, ending) = if let Some(stripped) = chunk.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = chunk.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (chunk, "")
        };

        let trimmed_start = line.trim_start();
        let indent = line.len() - trimmed_start.len();

        if let Some(parent_indent) = block_scalar_indent {
            if trimmed_start.is_empty() {
                out.push_str(chunk);
                continue;
            }
            if indent > parent_indent {
                out.push_str(&line[..indent]);
                out.push_str("***REDACTED***");
                out.push_str(ending);
                continue;
            }
            block_scalar_indent = None;
        }

        if let Some(parent_indent) = cred_list_indent {
            if trimmed_start.is_empty() {
                out.push_str(chunk);
                continue;
            }
            if indent >= parent_indent && trimmed_start.starts_with('-') {
                let after_dash = trimmed_start[1..].trim_start();
                if !after_dash.is_empty()
                    && !matches!(after_dash, "\"***REDACTED***\"" | "***REDACTED***")
                    && !after_dash.starts_with('#')
                {
                    out.push_str(&line[..indent]);
                    out.push_str("- \"***REDACTED***\"");
                    out.push_str(ending);
                    continue;
                }
                out.push_str(chunk);
                continue;
            }
            if indent > parent_indent {
                out.push_str(chunk);
                continue;
            }
            cred_list_indent = None;
        }

        if trimmed_start.starts_with('#') {
            out.push_str(chunk);
            continue;
        }

        // 1) Standalone YAML mapping line (`key: val` or `- key: val`)
        let after_list_prefix = trimmed_start.strip_prefix("- ").unwrap_or(trimmed_start);
        let prefix_len = indent + (trimmed_start.len() - after_list_prefix.len());
        let mut handled_standalone = false;

        if !trimmed_start.starts_with('"') && !trimmed_start.starts_with('{') {
            if let Some(colon_rel) = after_list_prefix.find(':') {
                let raw_key = &after_list_prefix[..colon_rel];
                let after_colon = &after_list_prefix[colon_rel + 1..];
                let is_mapping_colon = after_colon.is_empty()
                    || after_colon.starts_with(' ')
                    || after_colon.starts_with('\t');
                let key_is_simple = !raw_key.contains(' ') && !raw_key.contains('\t');
                if is_mapping_colon && key_is_simple {
                    let norm_key =
                        normalize_key_name(raw_key.trim().trim_matches('"').trim_matches('\''));
                    let val_trimmed = after_colon.trim();
                    if norm_key == "authentication" {
                        if val_trimmed.is_empty() {
                            cred_list_indent = Some(indent);
                            out.push_str(chunk);
                            handled_standalone = true;
                        } else if !matches!(
                            val_trimmed,
                            "[]" | "null" | "~" | "\"***REDACTED***\"" | "***REDACTED***"
                        ) {
                            out.push_str(&line[..prefix_len + colon_rel + 1]);
                            out.push_str(" \"***REDACTED***\"");
                            out.push_str(ending);
                            handled_standalone = true;
                        }
                    } else if is_sensitive_key_normalized(&norm_key) {
                        if val_trimmed.starts_with('|') || val_trimmed.starts_with('>') {
                            // Enter block-scalar redaction mode for following indented lines
                            block_scalar_indent = Some(indent);
                            out.push_str(chunk);
                            handled_standalone = true;
                        } else {
                            let is_empty_or_container = val_trimmed.is_empty()
                                || val_trimmed.starts_with('{')
                                || val_trimmed.starts_with('[')
                                || matches!(
                                    val_trimmed,
                                    "null"
                                        | "~"
                                        | "\"\""
                                        | "''"
                                        | "\"***REDACTED***\""
                                        | "***REDACTED***"
                                );
                            if !is_empty_or_container {
                                out.push_str(&line[..prefix_len + colon_rel + 1]);
                                out.push_str(" \"***REDACTED***\"");
                                out.push_str(ending);
                                handled_standalone = true;
                            }
                        }
                    }
                }
            }
        }

        if handled_standalone {
            continue;
        }

        // 2) Inline YAML flow maps (`{ name: x, password: sec }`) or log-prefixed YAML lines
        //    (`2026-12-22 12:00:00 [INFO] password: sec`)
        out.push_str(&mask_inline_yaml_pairs(line));
        out.push_str(ending);
    }
    out
}

fn mask_inline_yaml_pairs(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut emitted = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b':' {
            i += 1;
            continue;
        }
        // Must be followed by horizontal whitespace (avoids `scheme://` and timestamps `12:34:56`)
        if i + 1 >= bytes.len() || !matches!(bytes[i + 1], b' ' | b'\t') {
            i += 1;
            continue;
        }
        // Skip JSON quoted keys (`"key":`) already handled by `mask_json_fields`
        if i > 0 && bytes[i - 1] == b'"' {
            i += 1;
            continue;
        }
        let mut key_start = i;
        while key_start > 0 {
            let b = bytes[key_start - 1];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                key_start -= 1;
            } else {
                break;
            }
        }
        if key_start == i {
            i += 1;
            continue;
        }
        // Require clean boundary before key (start, whitespace, `{`, `,`, `[`, `(`, `'`, `"`)
        if key_start > 0
            && !matches!(
                bytes[key_start - 1],
                b' ' | b'\t' | b'{' | b',' | b'[' | b'(' | b'\'' | b'"'
            )
        {
            i += 1;
            continue;
        }

        let raw_key = &line[key_start..i];
        if !is_sensitive_key_name(raw_key) {
            i += 1;
            continue;
        }

        let mut val_start = i + 1;
        while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
            val_start += 1;
        }
        if val_start >= bytes.len() {
            i += 1;
            continue;
        }
        // Skip container / already-redacted values
        if matches!(bytes[val_start], b'{' | b'[' | b'|' | b'>' | b'#') {
            i = val_start + 1;
            continue;
        }
        if line[val_start..].starts_with("\"***REDACTED***\"")
            || line[val_start..].starts_with("***REDACTED***")
        {
            i = val_start + 14;
            continue;
        }

        let val_end = if matches!(bytes[val_start], b'"' | b'\'') {
            let q = bytes[val_start];
            let mut j = val_start + 1;
            while j < bytes.len() {
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    j += 2;
                    continue;
                }
                if bytes[j] == q {
                    j += 1;
                    break;
                }
                j += 1;
            }
            j
        } else {
            let tail = &line[val_start..];
            let rel = tail
                .find([',', '}', ']', '#', '"', '\'', ')'])
                .unwrap_or(tail.len());
            val_start + tail[..rel].trim_end().len()
        };

        let raw_val = line[val_start..val_end].trim();
        if raw_val.is_empty() || matches!(raw_val, "null" | "~" | "\"\"" | "''") {
            i = val_end;
            continue;
        }

        out.push_str(&line[emitted..val_start]);
        out.push_str("\"***REDACTED***\"");
        emitted = val_end;
        i = val_end;
    }
    out.push_str(&line[emitted..]);
    out
}

fn mask_scheme_token(text: &str, scheme_lower: &str, require_base64_shape: bool) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    let slen = scheme_lower.len();

    while let Some(rel) = lower[cursor..].find(scheme_lower) {
        let idx = cursor + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_scheme = idx + slen;
        if !before_ok || after_scheme >= bytes.len() || !matches!(bytes[after_scheme], b' ' | b'\t')
        {
            let next = after_scheme.min(text.len());
            result.push_str(&text[cursor..next]);
            cursor = next;
            continue;
        }
        let mut token_start = after_scheme;
        while token_start < bytes.len() && matches!(bytes[token_start], b' ' | b'\t') {
            token_start += 1;
        }
        let tail = &text[token_start..];
        let token_end_rel = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ')' | ';'))
            .unwrap_or(tail.len());
        let token = &tail[..token_end_rel];

        let should_redact = if token.is_empty() || token == "***REDACTED***" {
            false
        } else if require_base64_shape {
            let is_b64_chars = token.len() >= 8
                && token.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                });
            let has_cred_shape = token.contains('=')
                || token.bytes().any(|b| b.is_ascii_digit())
                || (token.bytes().any(|b| b.is_ascii_uppercase())
                    && token.bytes().any(|b| b.is_ascii_lowercase()));
            let preceded_by_auth = idx >= 14
                && lower.as_bytes()[idx.saturating_sub(32)..idx]
                    .windows(b"authorization".len())
                    .any(|w| w == b"authorization");
            is_b64_chars && (has_cred_shape || preceded_by_auth)
        } else {
            true
        };

        if should_redact {
            result.push_str(&text[cursor..token_start]);
            result.push_str("***REDACTED***");
            cursor = token_start + token_end_rel;
        } else {
            let next = token_start + token_end_rel;
            result.push_str(&text[cursor..next]);
            cursor = next;
        }
    }
    result.push_str(&text[cursor..]);
    result
}

fn contains_word_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let tlen = token.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(token) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_ok = idx + tlen == bytes.len() || !bytes[idx + tlen].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + tlen;
    }
    false
}

/// Infers log level from a raw core output line (sing-box, mihomo, Xray)
pub fn infer_log_level(line: &str, stream: LogStream) -> LogLevel {
    // Avoid allocating and rescanning an uppercase copy when no level marker occurs.
    static LEVEL_MARKERS: OnceLock<Option<regex::Regex>> = OnceLock::new();
    let fallback = match stream {
        LogStream::Stderr => LogLevel::Warn,
        _ => LogLevel::Info,
    };
    if LEVEL_MARKERS
        .get_or_init(|| {
            regex::Regex::new("(?i-u:fatal|panic|err|warn|wrn|debug|dbg|trace|inf)").ok()
        })
        .as_ref()
        .is_some_and(|re| !re.is_match(line))
    {
        return fallback;
    }
    let upper = line.to_ascii_uppercase();
    // Match explicit structured level tags first so body text (e.g., DNS `NOERROR` or
    // debug messages mentioning "error") does not override the core's true log level.
    if upper.contains("FATAL")
        || upper.contains("PANIC")
        || upper.contains("LEVEL=ERROR")
        || upper.contains("[ERROR]")
        || upper.contains(" ERROR ")
        || upper.contains(" ERR ")
    {
        LogLevel::Error
    } else if upper.contains("LEVEL=WARNING")
        || upper.contains("LEVEL=WARN")
        || upper.contains("[WARNING]")
        || upper.contains("[WARN]")
        || upper.contains(" WARN ")
        || upper.contains(" WRN ")
        || upper.starts_with("WARN")
    {
        LogLevel::Warn
    } else if upper.contains("LEVEL=DEBUG")
        || upper.contains("[DEBUG]")
        || upper.contains(" DEBUG ")
        || upper.contains(" DBG ")
        || upper.starts_with("DEBUG")
    {
        LogLevel::Debug
    } else if upper.contains("LEVEL=TRACE")
        || upper.contains("[TRACE]")
        || upper.contains(" TRACE ")
        || upper.starts_with("TRACE")
    {
        LogLevel::Trace
    } else if upper.contains("LEVEL=INFO")
        || upper.contains("[INFO]")
        || upper.contains(" INFO ")
        || upper.contains(" INF ")
        || upper.starts_with("INFO")
    {
        LogLevel::Info
    } else if contains_word_token(&upper, "ERROR") {
        LogLevel::Error
    } else if contains_word_token(&upper, "WARN") || contains_word_token(&upper, "WARNING") {
        LogLevel::Warn
    } else if contains_word_token(&upper, "DEBUG") {
        LogLevel::Debug
    } else if contains_word_token(&upper, "TRACE") {
        LogLevel::Trace
    } else if contains_word_token(&upper, "INFO") {
        LogLevel::Info
    } else {
        fallback
    }
}
