//! System integration (System proxy, TUN mode, Service, Autostart)

pub mod autostart;
pub mod deeplink;
pub mod elevation;
pub mod helper_client;
pub mod helper_protocol;
pub mod helper_server;
pub mod network;
pub mod service;
pub mod sysproxy;
pub mod tun;

pub use autostart::*;
pub use deeplink::*;
pub use elevation::*;
pub use helper_client::*;
pub use helper_protocol::*;
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub use helper_server::*;
pub use network::*;
pub use service::*;
pub use sysproxy::*;
pub use tun::*;

use serde::{Deserialize, Serialize};
#[cfg(test)]
use ts_rs::TS;

/// Runtime platform & capability summary reported to the frontend for adaptive UI and diagnostics
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct PlatformInfo {
    pub os: String,
    pub arch: String,
    pub is_mobile: bool,
    pub supports_system_proxy: bool,
    pub supports_autostart: bool,
    pub supports_tray: bool,
    pub supports_screen_qr: bool,
    pub supports_core_update: bool,
    pub supports_tun: bool,
    pub distro: Option<String>,
    pub supports_linux_setcap: bool,
    #[serde(default)]
    pub is_debug_build: bool,
    #[serde(default)]
    pub build_channel: String,
    #[serde(default = "standard_channel")]
    pub distribution_channel: String,
    #[serde(default = "allow_in_app_update")]
    pub supports_in_app_update: bool,
}

fn standard_channel() -> String {
    "standard".to_owned()
}

fn allow_in_app_update() -> bool {
    true
}

// Both APK variants use the same Rust library. Read the installed manifest
// once, before any webview-driven update checks.
#[cfg(all(target_os = "android", feature = "gui"))]
static ANDROID_CHANNEL: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

#[cfg(all(target_os = "android", feature = "gui"))]
pub(crate) fn initialize_android_channel(channel: Option<&str>) {
    let _ = ANDROID_CHANNEL.set(match channel {
        Some("fdroid") => "fdroid",
        Some("standard") => "standard",
        _ => "unknown",
    });
}

fn distribution_channel() -> &'static str {
    #[cfg(all(target_os = "android", feature = "gui"))]
    {
        ANDROID_CHANNEL.get().copied().unwrap_or("unknown")
    }
    #[cfg(target_os = "ios")]
    {
        "ios"
    }
    #[cfg(not(any(all(target_os = "android", feature = "gui"), target_os = "ios")))]
    {
        "standard"
    }
}

pub fn supports_in_app_update() -> bool {
    distribution_channel() == "standard"
}

fn detect_distro() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/etc/os-release").ok()?;
        raw.lines().find_map(|l| {
            l.strip_prefix("PRETTY_NAME=")
                .map(|v| v.trim().trim_matches('"').to_string())
                .filter(|v| !v.is_empty())
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn detect_platform_info() -> PlatformInfo {
    let is_debug_build = cfg!(debug_assertions);
    PlatformInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        is_mobile: cfg!(any(target_os = "android", target_os = "ios")),
        supports_system_proxy: cfg!(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "linux"
        )),
        supports_autostart: cfg!(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "linux"
        )),
        supports_tray: cfg!(not(any(target_os = "android", target_os = "ios"))),
        supports_screen_qr: cfg!(not(any(target_os = "android", target_os = "ios"))),
        supports_core_update: cfg!(not(any(target_os = "android", target_os = "ios"))),
        supports_tun: true,
        distro: detect_distro(),
        supports_linux_setcap: cfg!(target_os = "linux"),
        is_debug_build,
        distribution_channel: distribution_channel().to_owned(),
        supports_in_app_update: supports_in_app_update(),
        build_channel: if is_debug_build {
            "debug".to_string()
        } else {
            "release".to_string()
        },
    }
}
