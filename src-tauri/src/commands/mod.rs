//! Tauri IPC commands
//! Thin bridge between frontend requests and backend services, modularized by domain.

mod core;
mod logs;
mod node;
mod qr;
mod routing;
mod settings;
mod subscription;
mod system;
mod update;

// Glob re-exports preserve Tauri v2's companion `__cmd__*` macro items at `crate::commands::*`.
pub use self::core::*;
pub use self::logs::*;
pub use self::node::*;
pub use self::qr::*;
pub use self::routing::*;
pub use self::settings::*;
pub use self::subscription::*;
pub use self::system::*;
pub use self::update::*;

use crate::core::{default_minimal_singbox_config, CoreManager};
use crate::storage::Database;
use crate::system::{detect_platform_info, PlatformInfo, SystemProxyManager};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub core_manager: CoreManager,
    pub sysproxy_manager: SystemProxyManager,
    pub app_data_dir: PathBuf,
    pub app_update_cancel: Arc<AtomicBool>,
    pub app_update_in_progress: Arc<AtomicBool>,
}

/// Offloads blocking SQLite, filesystem, parsing, QR, or OS calls onto Tokio's blocking pool
/// so Tauri IPC commands never stall the UI / main event loop (especially on Android).
pub(crate) async fn run_blocking<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("Background task panicked: {e}"))?
}

#[tauri::command]
pub fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[tauri::command]
pub fn get_platform_info() -> PlatformInfo {
    detect_platform_info()
}

#[tauri::command]
pub fn core_default_config(mixed_port: Option<u16>) -> String {
    default_minimal_singbox_config(mixed_port.unwrap_or(7890))
}

#[cfg(test)]
mod wave1_tests {
    use super::core::{find_target_node, select_android_vpn_dns};
    use super::*;
    use crate::model::{AppSettings, DnsSettings, ProxyNode};

    #[test]
    fn test_select_android_vpn_dns_cn_priority_and_ipv4_only() {
        let dns = DnsSettings {
            remote_dns: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
            domestic_dns: vec![
                "https://[2400:3200::1]/dns-query".to_string(),
                "https://223.5.5.5/dns-query".to_string(),
            ],
            ..Default::default()
        };

        // CN active remote DoH with domain name must NOT fall back to overseas raw IP 8.8.8.8
        let active_cn_domain = vec!["https://dns.alidns.com/dns-query".to_string()];
        let picked_cn = select_android_vpn_dns(Some(&active_cn_domain), Some(&dns), false);
        assert_eq!(picked_cn, "223.5.5.5");

        // CN active remote DoH with IPv4 extracts IP directly
        let active_cn_ip = vec!["https://1.12.12.12/dns-query".to_string()];
        let picked_cn_ip = select_android_vpn_dns(Some(&active_cn_ip), Some(&dns), false);
        assert_eq!(picked_cn_ip, "1.12.12.12");

        // Overseas IPv4-only ignores IPv6 remote DNS
        let active_overseas_v6 = vec!["https://[2606:4700:4700::1111]/dns-query".to_string()];
        let picked_v4 = select_android_vpn_dns(Some(&active_overseas_v6), Some(&dns), false);
        assert_eq!(picked_v4, "8.8.8.8");
    }

    #[test]
    fn test_merge_app_settings_patch_preserves_active_node_and_dirty_flag() {
        let base = AppSettings {
            active_node_id: Some("node-latest".to_string()),
            mixed_port: 7890,
            ..Default::default()
        };

        // UI-only patch preserves active_node_id and does NOT dirty core config
        let (ui_patched, dirty_ui) = merge_app_settings_patch(
            &base,
            &serde_json::json!({ "theme": "light", "language": "en-US" }),
        )
        .expect("UI patch");
        assert_eq!(ui_patched.active_node_id.as_deref(), Some("node-latest"));
        assert_eq!(ui_patched.theme, "light");
        assert_eq!(ui_patched.language, "en-US");
        assert!(!dirty_ui);

        // Core-affecting patch marks config dirty while still preserving active_node_id
        let (port_patched, dirty_port) =
            merge_app_settings_patch(&ui_patched, &serde_json::json!({ "mixed_port": 17890 }))
                .expect("port patch");
        assert_eq!(port_patched.active_node_id.as_deref(), Some("node-latest"));
        assert_eq!(port_patched.mixed_port, 17890);
        assert_eq!(port_patched.language, "en-US");
        assert!(dirty_port);

        // Non-object patch is rejected
        assert!(merge_app_settings_patch(&base, &serde_json::json!([1, 2, 3])).is_err());
    }

    #[test]
    fn test_find_target_node_strict_and_name_match() {
        let make_node = |id: &str, name: &str| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::Trojan(crate::model::TrojanConfig {
                password: "pw".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let nodes = vec![make_node("id-jp", "JP-Node"), make_node("id-us", "US-Node")];
        let settings = AppSettings {
            active_node_id: Some("missing-id".to_string()),
            ..Default::default()
        };
        // Explicit missing ID must return None (do NOT silently fall back to nodes[0])
        assert!(find_target_node(&nodes, &settings, None).is_none());
        // Name match works when ID differs
        assert_eq!(
            find_target_node(&nodes, &settings, Some("US-Node")).map(|n| n.id.as_str()),
            Some("id-us")
        );
        // Empty selection falls back to first node
        let empty_settings = AppSettings::default();
        assert_eq!(
            find_target_node(&nodes, &empty_settings, None).map(|n| n.id.as_str()),
            Some("id-jp")
        );
    }
}
