pub mod backup;
pub mod diagnose;
pub(crate) mod expectations;
pub mod groups;
pub mod nodes;
pub mod routing;
pub mod routing_presets;
pub mod runtime;
pub mod settings;
pub mod subscription;
#[cfg(feature = "gui")]
pub mod tickets;

use crate::core::CoreManager;
use crate::monitor::TrafficStatsRecorder;
use crate::storage::Database;
use crate::system::SystemProxyManager;

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub core_manager: CoreManager,
    pub sysproxy_manager: SystemProxyManager,
    pub traffic_stats: TrafficStatsRecorder,
    pub app_data_dir: PathBuf,
    pub app_update_cancel: Arc<AtomicBool>,
    pub app_update_in_progress: Arc<AtomicBool>,
    pub exit_check_cancel: crate::monitor::ExitCheckCancelStore,
    #[cfg(feature = "gui")]
    pub deep_link_tickets: tickets::DeepLinkTicketStore,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppSettings, RoutingMode};
    use serde_json::json;
    #[test]
    fn patch_rejects_zero_ports() {
        for k in ["mixed_port", "clash_api_port"] {
            assert!(
                settings::merge_app_settings_patch(&AppSettings::default(), &json!({(k):0}))
                    .is_err()
            )
        }
    }
    #[test]
    fn patch_rejects_conflicting_proxy_modes() {
        assert!(settings::merge_app_settings_patch(
            &AppSettings::default(),
            &json!({"tun_mode":true,"system_proxy":true})
        )
        .is_err());
    }
    #[test]
    fn proxy_modes_disable_each_other() {
        let (s, _) =
            settings::merge_app_settings_patch(&AppSettings::default(), &json!({"tun_mode":true}))
                .unwrap();
        assert!(s.tun_mode && !s.system_proxy);
        let (s, _) = settings::merge_app_settings_patch(&s, &json!({"system_proxy":true})).unwrap();
        assert!(s.system_proxy && !s.tun_mode)
    }
    #[test]
    fn unchanged_port_with_a_ui_patch_does_not_require_restart() {
        let current = AppSettings::default();
        let (_, dirty) = settings::merge_app_settings_patch(
            &current,
            &json!({"mixed_port":current.mixed_port, "theme":"light"}),
        )
        .unwrap();
        assert!(!dirty);
    }
    #[test]
    fn celestial_atlas_persists_independently_of_color_mode_without_restart() {
        let db = Database::open_in_memory().unwrap();
        let current = AppSettings {
            theme: "dark".into(),
            ..Default::default()
        };
        let (updated, dirty) =
            settings::merge_app_settings_patch(&current, &json!({"ui_theme":"celestial-atlas"}))
                .unwrap();
        assert!(!dirty);
        db.save_app_settings(&updated).unwrap();
        let saved = db.get_app_settings().unwrap();
        assert_eq!(saved.ui_theme, "celestial-atlas");
        assert_eq!(saved.theme, "dark");
    }
    #[test]
    fn toggling_mode_leaves_diagnostic_defaults_off() {
        let (s, dirty) = settings::merge_app_settings_patch(
            &AppSettings::default(),
            &json!({"routing_mode":"global"}),
        )
        .unwrap();
        assert!(dirty && s.routing_mode == RoutingMode::Global);
        assert!(!s.exit_check_enabled && !s.rule_simulator_enabled)
    }
    #[test]
    fn node_selection_does_not_overwrite_unrelated_settings() {
        let db = Database::open_in_memory().unwrap();
        let original = AppSettings {
            mixed_port: 18888,
            ..Default::default()
        };
        db.save_app_settings(&original).unwrap();
        let mut node = crate::parser::parse_share_link("socks5://example.org:1080#live").unwrap();
        node.id = "test".into();
        db.upsert_node(&node).unwrap();
        db.save_node_selection("test").unwrap();
        let actual = db.get_app_settings().unwrap();
        assert_eq!(actual.active_node_id.as_deref(), Some("test"));
        assert_eq!(actual.mixed_port, 18888);
    }
    #[test]
    fn node_selection_rejects_deleted_target_and_keeps_the_live_preference() {
        let db = Database::open_in_memory().unwrap();
        let current = crate::parser::parse_share_link("socks5://example.org:1080#live").unwrap();
        let target = crate::parser::parse_share_link("socks5://example.org:1081#queued").unwrap();
        db.upsert_node(&current).unwrap();
        db.upsert_node(&target).unwrap();
        db.save_node_selection(&current.id).unwrap();
        db.delete_node(&target.id).unwrap();
        let changes = db.settings_changes();
        assert!(db.save_node_selection(&target.id).is_err());
        assert_eq!(
            db.get_app_settings().unwrap().active_node_id,
            Some(current.id)
        );
        assert!(!changes.has_changed().unwrap());
    }
    #[test]
    fn qr_half_blocks_keep_quiet_zone() {
        let text = crate::parser::qrcode::encode_qr_terminal("https://example.org").unwrap();
        assert!(text.contains('█'));
        let w = text.lines().next().unwrap().chars().count();
        assert!(w > 21 && text.lines().all(|l| l.chars().count() == w));
        assert!(text.lines().count() == w.div_ceil(2));
    }
    #[test]
    fn qr_rejects_blank() {
        assert!(crate::parser::qrcode::encode_qr_terminal("  ").is_err());
    }
    #[cfg(all(feature = "gui", not(any(target_os = "android", target_os = "ios"))))]
    #[test]
    fn desktop_qr_roundtrip() {
        use crate::parser::qrcode::*;
        let content = "https://example.org/qr";
        let bytes = encode_qr_png_bytes(content).unwrap();
        assert_eq!(decode_qr_from_image_bytes(&bytes).unwrap(), [content])
    }
}
