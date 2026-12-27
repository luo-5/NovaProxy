//! Fields for non-revealing terminal output, including failed daemon replies.
pub fn clean(v: &str) -> String {
    static URL: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s"']+"#).ok());
    let masked = crate::monitor::sanitize_log_message(v);
    let Some(url) = URL.as_ref() else {
        return "[redacted]".into();
    };
    url.replace_all(&masked, "[URL]")
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

pub fn render_error(code: u8, message: &str, json: bool) -> String {
    let message = clean(message);
    if json {
        serde_json::json!({"ok":false,"error":message,"code":code}).to_string()
    } else {
        message
    }
}
