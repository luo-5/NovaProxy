use super::*;

pub(super) fn mask_yaml_keys(text: &str) -> String {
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
