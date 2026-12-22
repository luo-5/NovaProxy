use crate::model::LogLevel;

use super::LogStream;

/// Substrings that must appear (ASCII case-insensitively) for any redaction pass to match.
/// When none are present, `sanitize_log_message` returns early without allocating dozens of
/// temporary lowercase copies per log line.
const SANITIZE_TRIGGER_TOKENS: &[&str] = &[
    "://",
    "password",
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
    "pbk=",
    "sid=",
    "short_id",
    "shortid",
    "short-id",
    "uuid",
    "salamander",
    "bearer ",
    "key",
    "\"id\":",
];

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let ndl = needle.as_bytes();
    if ndl.is_empty() {
        return true;
    }
    hay.len() >= ndl.len() && hay.windows(ndl.len()).any(|w| w.eq_ignore_ascii_case(ndl))
}

/// Redacts common credential patterns (passwords, bearer tokens, URI user:pass, PSKs,
/// private keys, JSON secrets, Mihomo YAML secrets) before storing or exporting logs
/// while preserving host/port/latency troubleshooting metadata.
pub fn sanitize_log_message(input: &str) -> String {
    if !SANITIZE_TRIGGER_TOKENS
        .iter()
        .any(|needle| contains_ascii_case_insensitive(input, needle))
    {
        return input.to_string();
    }

    // 1. Mask `scheme://credentials@host` userinfo payloads & opaque base64 proxy URIs (`vmess://`, `ssr://`)
    let mut masked = if input.contains("://") {
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(scheme_idx) = rest.find("://") {
            let prefix = &rest[..scheme_idx];
            let scheme_start = prefix
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                .map(|i| i + 1)
                .unwrap_or(0);
            let scheme = prefix[scheme_start..].to_ascii_lowercase();

            let split_at = scheme_idx + 3;
            out.push_str(&rest[..split_at]);
            rest = &rest[split_at..];

            let boundary = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']'))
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
        out
    } else {
        input.to_string()
    };

    // 2. Mask query secret key-value fields case-insensitively with word-boundary guards
    if masked.contains('=') {
        for key in [
            "password=",
            "secret=",
            "token=",
            "psk=",
            "private_key=",
            "preshared_key=",
            "pre_shared_key=",
            "clash_api_secret=",
            "auth_key=",
            "auth_str=",
            "auth=",
            "obfs-password=",
            "obfs_password=",
            "pbk=",
            "sid=",
            "short_id=",
            "shortid=",
            "private_key_passphrase=",
            "salamander=",
            "uuid=",
        ] {
            masked = mask_query_key(&masked, key);
        }
    }

    // 3. Mask JSON secret key-value fields (sing-box, Xray, app configs) with proper escape handling
    if masked.contains('"') && masked.contains(':') {
        for json_key in [
            "\"password\":",
            "\"uuid\":",
            "\"psk\":",
            "\"private_key\":",
            "\"preshared_key\":",
            "\"pre_shared_key\":",
            "\"clash_api_secret\":",
            "\"secret\":",
            "\"auth_key\":",
            "\"auth_str\":",
            "\"private_key_passphrase\":",
            "\"short_id\":",
            "\"secretkey\":",
            "\"presharedkey\":",
            "\"shortid\":",
            "\"auth\":",
            "\"obfs_password\":",
            "\"salamander\":",
        ] {
            masked = mask_json_key(&masked, json_key, false);
        }
        // Xray uses `"id"` for VLESS/VMess user UUIDs/credentials; redact non-numeric credential-like values
        masked = mask_json_key(&masked, "\"id\":", true);
    }

    // 4. Mask Mihomo / YAML credential lines (`password:`, `private-key:`, `uuid:`, `secret:`, etc.)
    if masked.contains(':') {
        masked = mask_yaml_keys(&masked);
    }

    // 5. Mask all occurrences of `Bearer <token>` case-insensitively
    masked = mask_bearer_tokens(&masked);

    masked
}

fn mask_query_key(text: &str, needle: &str) -> String {
    if !contains_ascii_case_insensitive(text, needle) {
        return text.to_string();
    }
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(needle) {
        let key_start = cursor + rel;
        let boundary_ok = key_start == 0
            || !(bytes[key_start - 1].is_ascii_alphanumeric() || bytes[key_start - 1] == b'_');
        let val_start = key_start + needle.len();
        if !boundary_ok {
            result.push_str(&text[cursor..val_start]);
            cursor = val_start;
            continue;
        }
        result.push_str(&text[cursor..val_start]);
        let val_tail = &text[val_start..];
        let val_end = val_tail
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | '#' | '"' | '\'' | ')' | ']'))
            .unwrap_or(val_tail.len());
        if val_end > 0 {
            result.push_str("***");
        }
        cursor = val_start + val_end;
    }
    result.push_str(&text[cursor..]);
    result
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

fn mask_json_key(text: &str, needle: &str, only_credential_like: bool) -> String {
    if !contains_ascii_case_insensitive(text, needle) {
        return text.to_string();
    }
    let lower = text.to_ascii_lowercase();
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(needle) {
        let key_start = cursor + rel;
        let after_colon = key_start + needle.len();
        let tail = &text[after_colon..];
        let ws_len = tail.len() - tail.trim_start().len();
        let quote_idx = after_colon + ws_len;
        result.push_str(&text[cursor..quote_idx]);
        if text[quote_idx..].starts_with('"') {
            if let Some(close_rel) = find_unescaped_json_quote(&text[quote_idx + 1..]) {
                let raw_val = &text[quote_idx + 1..quote_idx + 1 + close_rel];
                let should_redact = if only_credential_like {
                    raw_val.len() >= 8 && !raw_val.chars().all(|c| c.is_ascii_digit())
                } else {
                    !raw_val.is_empty()
                };
                if should_redact {
                    result.push_str("\"***REDACTED***\"");
                } else {
                    result.push_str(&text[quote_idx..quote_idx + 1 + close_rel + 1]);
                }
                cursor = quote_idx + 1 + close_rel + 1;
                continue;
            }
        }
        cursor = quote_idx;
    }
    result.push_str(&text[cursor..]);
    result
}

fn is_sensitive_yaml_key(key: &str) -> bool {
    matches!(
        key,
        "password"
            | "uuid"
            | "private-key"
            | "private_key"
            | "preshared-key"
            | "pre-shared-key"
            | "preshared_key"
            | "pre_shared_key"
            | "secret"
            | "obfs-password"
            | "obfs_password"
            | "psk"
            | "key"
            | "auth-str"
            | "auth_str"
            | "auth-key"
            | "auth_key"
            | "short-id"
            | "short_id"
            | "passphrase"
            | "private-key-passphrase"
            | "private_key_passphrase"
            | "token"
            | "auth"
            | "salamander"
    )
}

fn mask_yaml_keys(text: &str) -> String {
    if !text.contains(':') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        let (line, ending) = if let Some(stripped) = chunk.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = chunk.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (chunk, "")
        };

        let trimmed_start = line.trim_start();
        // Skip JSON lines / quoted keys already handled by mask_json_key
        if trimmed_start.starts_with('"')
            || trimmed_start.starts_with('{')
            || trimmed_start.starts_with('#')
        {
            out.push_str(chunk);
            continue;
        }

        let leading_len = line.len() - trimmed_start.len();
        let after_list_prefix = trimmed_start.strip_prefix("- ").unwrap_or(trimmed_start);
        let prefix_len = leading_len + (trimmed_start.len() - after_list_prefix.len());

        if let Some(colon_rel) = after_list_prefix.find(':') {
            let raw_key = &after_list_prefix[..colon_rel];
            let norm_key = raw_key
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_ascii_lowercase();
            let after_colon = &after_list_prefix[colon_rel + 1..];
            // Ensure YAML mapping syntax (`key: value` or `key:` with space/tab/end, not `scheme://`)
            let is_mapping_colon = after_colon.is_empty()
                || after_colon.starts_with(' ')
                || after_colon.starts_with('\t');
            if is_mapping_colon && is_sensitive_yaml_key(&norm_key) {
                let val_trimmed = after_colon.trim();
                let is_empty_or_container = val_trimmed.is_empty()
                    || val_trimmed.starts_with('{')
                    || val_trimmed.starts_with('[')
                    || val_trimmed.starts_with('|')
                    || val_trimmed.starts_with('>')
                    || matches!(
                        val_trimmed,
                        "null" | "~" | "\"\"" | "''" | "\"***REDACTED***\"" | "***REDACTED***"
                    );
                if !is_empty_or_container {
                    out.push_str(&line[..prefix_len + colon_rel + 1]);
                    out.push_str(" \"***REDACTED***\"");
                    out.push_str(ending);
                    continue;
                }
            }
        }

        out.push_str(chunk);
    }
    out
}

fn mask_bearer_tokens(text: &str) -> String {
    if !contains_ascii_case_insensitive(text, "bearer ") {
        return text.to_string();
    }
    let lower = text.to_ascii_lowercase();
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("bearer ") {
        let idx = cursor + rel;
        let token_start = idx + "bearer ".len();
        result.push_str(&text[cursor..token_start]);
        let tail = &text[token_start..];
        let token_end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ')'))
            .unwrap_or(tail.len());
        if token_end > 0 {
            result.push_str("***REDACTED***");
        }
        cursor = token_start + token_end;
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
        match stream {
            LogStream::Stderr => LogLevel::Warn,
            LogStream::Stdout | LogStream::System | LogStream::App | LogStream::Frontend => {
                LogLevel::Info
            }
        }
    }
}
