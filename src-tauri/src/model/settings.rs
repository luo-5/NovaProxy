use crate::model::CoreType;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use ts_rs::TS;

/// Traffic routing mode
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    #[default]
    Rule,
    Global,
    Direct,
}

/// Application and core log verbosity level
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Trace => "trace",
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }
}

/// Global application settings
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(default)]
pub struct AppSettings {
    pub mixed_port: u16,
    #[serde(default)]
    pub socks_port: Option<u16>,
    #[serde(default)]
    pub http_port: Option<u16>,
    pub clash_api_port: u16,
    #[serde(default)]
    pub clash_api_secret: Option<String>,
    pub allow_lan: bool,
    #[serde(default)]
    pub allow_lan_username: String,
    #[serde(default)]
    pub allow_lan_password: String,
    pub ipv6: bool,
    pub log_level: LogLevel,
    pub routing_mode: RoutingMode,
    #[serde(default)]
    pub preferred_core: Option<CoreType>,
    pub tun_mode: bool,
    #[serde(default)]
    pub android_root_mode: bool,
    pub system_proxy: bool,
    #[serde(default)]
    pub active_node_id: Option<String>,
    pub auto_port_fallback: bool,
    #[serde(default)]
    pub register_clash_scheme: bool,
    #[serde(default)]
    pub verbose_diagnostics: bool,
    #[serde(default)]
    pub auto_failover_enabled: bool,
    #[serde(default = "default_failover_failure_threshold")]
    pub failover_failure_threshold: u32,
    pub language: String,
    pub theme: String,
    #[serde(default = "default_ui_theme")]
    pub ui_theme: String,
}

fn default_ui_theme() -> String {
    "architectural-sketch".to_string()
}

fn default_failover_failure_threshold() -> u32 {
    4
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            mixed_port: 7890,
            socks_port: None,
            http_port: None,
            clash_api_port: 9090,
            clash_api_secret: None,
            allow_lan: false,
            allow_lan_username: String::new(),
            allow_lan_password: String::new(),
            ipv6: true,
            log_level: LogLevel::Info,
            routing_mode: RoutingMode::Rule,
            preferred_core: None,
            tun_mode: cfg!(target_os = "android"),
            android_root_mode: false,
            system_proxy: !cfg!(target_os = "android"),
            active_node_id: None,
            auto_port_fallback: true,
            register_clash_scheme: false,
            verbose_diagnostics: false,
            auto_failover_enabled: false,
            failover_failure_threshold: default_failover_failure_threshold(),
            language: "zh-CN".to_string(),
            theme: "light".to_string(),
            ui_theme: default_ui_theme(),
        }
    }
}

impl AppSettings {
    /// Returns the effective log level passed to proxy cores and Android `hev-socks5-tunnel`.
    /// When runtime `verbose_diagnostics` is enabled, elevates `info`/`warn`/`error` to `debug`
    /// without mutating the user's persisted `log_level` field (preserving `trace` if explicitly set).
    pub fn effective_log_level(&self) -> LogLevel {
        if self.verbose_diagnostics {
            match self.log_level {
                LogLevel::Trace => LogLevel::Trace,
                _ => LogLevel::Debug,
            }
        } else {
            self.log_level
        }
    }

    /// Whether runtime verbose tracing & expanded log rotation (`10 MiB x 6`) should be active.
    pub fn should_enable_verbose_logging(&self) -> bool {
        self.verbose_diagnostics || matches!(self.log_level, LogLevel::Debug | LogLevel::Trace)
    }
}

/// Validates LAN sharing inbound authentication settings.
/// Rejects control characters/newlines unconditionally, rejects `:` in usernames (required by
/// Mihomo `user:pass` syntax), and requires non-empty username & password whenever `allow_lan` is true.
pub fn validate_allow_lan_settings(settings: &AppSettings) -> Result<(), String> {
    if settings.allow_lan_username.chars().any(char::is_control)
        || settings.allow_lan_password.chars().any(char::is_control)
    {
        return Err(
            "LAN authentication username and password must not contain newlines or control characters"
                .to_string(),
        );
    }
    if settings.allow_lan_username.contains(':') {
        return Err("LAN authentication username must not contain ':'".to_string());
    }
    if settings.allow_lan
        && (settings.allow_lan_username.trim().is_empty()
            || settings.allow_lan_password.trim().is_empty())
    {
        return Err(
            "LAN sharing requires both allow_lan_username and allow_lan_password to be configured"
                .to_string(),
        );
    }
    Ok(())
}

/// Backward-compatible alias for `AppSettings`
pub type Settings = AppSettings;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verbose_diagnostics_default_and_effective_log_level() {
        let mut settings = AppSettings::default();
        assert!(!settings.verbose_diagnostics);
        assert_eq!(settings.log_level, LogLevel::Info);
        assert_eq!(settings.effective_log_level(), LogLevel::Info);
        assert!(!settings.should_enable_verbose_logging());

        // Enabling verbose diagnostics elevates effective core level to debug without overwriting log_level
        settings.verbose_diagnostics = true;
        assert_eq!(settings.log_level, LogLevel::Info);
        assert_eq!(settings.effective_log_level(), LogLevel::Debug);
        assert!(settings.should_enable_verbose_logging());

        // Disabling restores the saved normal info level automatically
        settings.verbose_diagnostics = false;
        assert_eq!(settings.effective_log_level(), LogLevel::Info);
        assert!(!settings.should_enable_verbose_logging());

        // Explicit trace is preserved when verbose diagnostics is on
        settings.log_level = LogLevel::Trace;
        settings.verbose_diagnostics = true;
        assert_eq!(settings.effective_log_level(), LogLevel::Trace);
    }

    #[test]
    fn test_auto_failover_defaults_and_backward_compat_deserialization() {
        let defaults = AppSettings::default();
        assert!(!defaults.auto_failover_enabled);
        assert_eq!(defaults.failover_failure_threshold, 4);

        let legacy_json = r#"{"mixed_port":7890,"clash_api_port":9090}"#;
        let parsed: AppSettings = serde_json::from_str(legacy_json).expect("legacy AppSettings");
        assert!(!parsed.auto_failover_enabled);
        assert_eq!(parsed.failover_failure_threshold, 4);
        assert!(!parsed.android_root_mode);
        assert_eq!(parsed.ui_theme, "architectural-sketch");
        assert_eq!(parsed.allow_lan_username, "");
        assert_eq!(parsed.allow_lan_password, "");
    }

    #[test]
    fn test_validate_allow_lan_settings() {
        let mut settings = AppSettings::default();
        assert!(validate_allow_lan_settings(&settings).is_ok());

        settings.allow_lan = true;
        assert!(validate_allow_lan_settings(&settings).is_err());

        settings.allow_lan_username = "lanuser".to_string();
        settings.allow_lan_password = "   ".to_string();
        assert!(validate_allow_lan_settings(&settings).is_err());

        settings.allow_lan_password = "strong-password".to_string();
        assert!(validate_allow_lan_settings(&settings).is_ok());

        settings.allow_lan_username = "bad:user".to_string();
        assert!(validate_allow_lan_settings(&settings).is_err());

        settings.allow_lan_username = "bad\nuser".to_string();
        assert!(validate_allow_lan_settings(&settings).is_err());

        settings.allow_lan_username = "lanuser".to_string();
        settings.allow_lan_password = "bad\r\npass".to_string();
        assert!(validate_allow_lan_settings(&settings).is_err());

        settings.allow_lan = false;
        assert!(validate_allow_lan_settings(&settings).is_err());
    }
}
