use super::*;

pub(super) fn mask_pem_private_keys(text: &str) -> String {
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

pub(super) fn mask_query_kv(text: &str) -> String {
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
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'%') {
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
        // Decode only the parameter name. Encoded delimiters inside a
        // value must not be mistaken for the start of a second parameter.
        let key = urlencoding::decode(raw_key).unwrap_or(Cow::Borrowed(raw_key));
        let norm = normalize_key_name(&key);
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

        // In unquoted logfmt the value of an Authorization field can
        // contain a scheme separated from its credentials by whitespace.
        let mut token_start = val_start;
        if matches!(norm.as_str(), "authorization" | "proxyauthorization") {
            if let Some((scheme, rest)) = text[val_start..].split_once([' ', '\t']) {
                if scheme.eq_ignore_ascii_case("basic") || scheme.eq_ignore_ascii_case("bearer") {
                    token_start = text.len() - rest.trim_start_matches([' ', '\t']).len();
                }
            }
        }
        let val_tail = &text[token_start..];
        let val_end_rel = val_tail
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '&' | '#' | '"' | '\'' | ')' | ']' | '}' | ',' | ';')
            })
            .unwrap_or(val_tail.len());
        if val_end_rel > 0 || token_start > val_start {
            out.push_str(&text[emitted..val_start]);
            out.push_str("***");
            emitted = token_start + val_end_rel;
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

fn contains_embedded_fields(text: &str) -> bool {
    text.contains(r#"\""#) && text.contains(':') && needs_redaction(text)
}

pub(super) fn mask_json_fields(text: &str, depth: u8) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut emitted = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let tail = &text[i + 1..];
        let Some(key_len) = find_unescaped_json_quote(tail) else {
            // A truncated encoded payload cannot be decoded safely.
            if contains_embedded_fields(tail) {
                out.push_str(&text[emitted..i]);
                out.push_str(r#""***REDACTED***""#);
                return out;
            }
            break;
        };
        let key_close = i + 1 + key_len;
        let raw_key = &text[i + 1..key_close];
        // A log error can contain a whole JSON document encoded as a string.
        // Decode only candidates, preserve non-sensitive context, and cap nesting.
        if contains_embedded_fields(raw_key) {
            let clean = if depth < 3 {
                serde_json::from_str::<String>(&text[i..=key_close])
                    .ok()
                    .and_then(|inner| {
                        serde_json::to_string(&mask_json_fields(&inner, depth + 1)).ok()
                    })
            } else {
                None
            };
            out.push_str(&text[emitted..i]);
            out.push_str(clean.as_deref().unwrap_or(r#""***REDACTED***""#));
            emitted = key_close + 1;
            i = emitted;
            continue;
        }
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
