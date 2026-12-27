pub(super) fn parse_go_duration_to_ms(raw: &str, bare_unit_is_ms: bool) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let v = trimmed.parse::<u64>().ok()?;
        return Some(if bare_unit_is_ms {
            v
        } else {
            v.saturating_mul(1000)
        });
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut total_ms: f64 = 0.0;
    let mut matched = false;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start {
            return None;
        }
        let num: f64 = trimmed[num_start..i].parse().ok()?;
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = trimmed[unit_start..i].to_ascii_lowercase();
        let mult = match unit.as_str() {
            "ms" => 1.0,
            "s" => 1000.0,
            "m" => 60_000.0,
            "h" => 3_600_000.0,
            "" => {
                if bare_unit_is_ms {
                    1.0
                } else {
                    1000.0
                }
            }
            _ => return None,
        };
        total_ms += num * mult;
        matched = true;
    }
    (matched && total_ms.is_finite() && total_ms >= 0.0).then_some(total_ms.round() as u64)
}

pub(super) fn append_yaml_member(out: &mut String, name: &str) {
    out.push_str("      - \"");
    out.push_str(&escape_yaml(name));
    out.push_str("\"\n");
}

pub(super) fn format_yaml_string_list(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|item| format!("\"{}\"", escape_yaml(item)))
        .collect();
    format!("[{}]", quoted.join(", "))
}

/// Double-quoted scalars need escaped control characters. YAML parsers may also
/// fold Unicode line breaks into spaces, changing a name or credential.
pub(crate) fn escape_yaml(s: &str) -> std::borrow::Cow<'_, str> {
    use std::fmt::Write;
    let special = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\\' | '"' | '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
            )
    };
    let Some(start) = s.find(special) else {
        return std::borrow::Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len() + 4);
    out.push_str(&s[..start]);
    for c in s[start..].chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\0' => {}
            _ if special(c) => write!(out, "\\u{:04X}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}
