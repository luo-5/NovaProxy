use super::*;

pub(super) fn mask_scheme_token(
    text: &str,
    scheme_lower: &str,
    require_base64_shape: bool,
) -> String {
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
