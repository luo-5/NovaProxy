use super::AppState;
use crate::model::settings::{
    normalize_android_per_app_packages, normalize_ui_theme_for_platform,
    validate_allow_lan_settings,
};
use crate::model::{AppSettings, CoreType, LogLevel};
use crate::monitor::{format_verbose_env_banner, set_verbose_logging, LogStream};

/// Returns `true` when changing from `prev` to `next` modifies any setting that alters the
/// generated core configuration.
///
/// When `active_core` is `SingBox` or `Mihomo` and LAN sharing is off on both sides, toggling
/// `system_proxy` alone (Local Port <-> System Proxy without changing `tun_mode`) does not alter
/// the generated core config, avoiding unnecessary core restarts on the next node switch.
pub fn app_settings_core_config_changed(
    prev: &AppSettings,
    next: &AppSettings,
    active_core: Option<CoreType>,
) -> bool {
    let sysproxy_only_noop = prev.tun_mode == next.tun_mode
        && !prev.allow_lan
        && !next.allow_lan
        && matches!(active_core, Some(CoreType::SingBox | CoreType::Mihomo));
    let system_proxy_affects = prev.system_proxy != next.system_proxy && !sysproxy_only_noop;

    system_proxy_affects
        || prev.tun_mode != next.tun_mode
        || prev.mixed_port != next.mixed_port
        || prev.socks_port != next.socks_port
        || prev.http_port != next.http_port
        || prev.clash_api_port != next.clash_api_port
        || prev.clash_api_secret != next.clash_api_secret
        || prev.allow_lan != next.allow_lan
        || prev.allow_lan_username != next.allow_lan_username
        || prev.allow_lan_password != next.allow_lan_password
        || prev.auto_port_fallback != next.auto_port_fallback
        || prev.ipv6 != next.ipv6
        || prev.routing_mode != next.routing_mode
        || prev.preferred_core != next.preferred_core
        || prev.log_level != next.log_level
        || prev.verbose_diagnostics != next.verbose_diagnostics
        || prev.android_root_mode != next.android_root_mode
        || prev.android_per_app_mode != next.android_per_app_mode
        || prev.android_per_app_packages != next.android_per_app_packages
}
pub fn emit_verbose_env_banner(state: &AppState, settings: &AppSettings) {
    let status = state.core_manager.status();
    let active_core = status.active_core;
    let node_summary = state.db.list_nodes().ok().and_then(|nodes| {
        super::runtime::find_target_node(&nodes, settings, status.runtime_active_node_id.as_deref())
            .map(|n| format!("{} {}:{}", n.protocol.as_str(), n.server, n.port))
    });
    let banner = format_verbose_env_banner(
        env!("CARGO_PKG_VERSION"),
        settings,
        active_core,
        node_summary.as_deref(),
    );
    state.core_manager.logs_buffer().push_detailed(
        active_core,
        LogStream::System,
        LogLevel::Info,
        Some("diagnostics".to_string()),
        None,
        banner,
    );
}
/// Pure helper that merges a partial JSON patch into `AppSettings` and reports whether
/// any core-affecting field changed (F-02).
pub fn merge_app_settings_patch(
    current: &AppSettings,
    patch: &serde_json::Value,
) -> Result<(AppSettings, bool), String> {
    let Some(patch_map) = patch.as_object() else {
        return Err("patch_app_settings expects a JSON object".to_string());
    };
    let mut merged_val = serde_json::to_value(current).map_err(|e| e.to_string())?;
    let Some(base_map) = merged_val.as_object_mut() else {
        return Err("Failed to serialize current AppSettings as JSON object".to_string());
    };

    let mut affects_core_config = false;
    for (k, v) in patch_map {
        // NP-P1-06: Reject unknown keys so typos/unexpected payloads are never silently accepted.
        if !base_map.contains_key(k) {
            return Err(format!("Unknown AppSettings field in patch: '{k}'"));
        }
        if base_map.get(k) == Some(v) {
            continue;
        }
        base_map.insert(k.clone(), v.clone());
        if !matches!(
            k.as_str(),
            "theme"
                | "ui_theme"
                | "language"
                | "minimize_to_tray"
                | "auto_start"
                | "register_clash_scheme"
                | "auto_failover_enabled"
                | "failover_failure_threshold"
                | "exit_check_enabled"
                | "rule_simulator_enabled"
        ) {
            affects_core_config = true;
        }
    }

    let mut updated: AppSettings = serde_json::from_value(merged_val).map_err(|e| e.to_string())?;
    if updated.mixed_port == 0 {
        return Err("mixed_port must be between 1 and 65535".to_string());
    }
    if updated.clash_api_port == 0 {
        return Err("clash_api_port must be between 1 and 65535".to_string());
    }
    if updated.failover_failure_threshold == 0 {
        updated.failover_failure_threshold = 1;
    }
    updated.ui_theme = normalize_ui_theme_for_platform(&updated.ui_theme);
    updated.android_per_app_packages =
        normalize_android_per_app_packages(&updated.android_per_app_packages);
    validate_allow_lan_settings(&updated)?;
    // Enforce mutual exclusion when explicitly enabling TUN or System Proxy in patch
    if patch_map.get("tun_mode").and_then(|v| v.as_bool()) == Some(true)
        && patch_map.get("system_proxy").is_none()
    {
        updated.system_proxy = false;
    } else if patch_map.get("system_proxy").and_then(|v| v.as_bool()) == Some(true)
        && patch_map.get("tun_mode").is_none()
    {
        updated.tun_mode = false;
    }
    if updated.system_proxy && updated.tun_mode {
        return Err("System proxy and TUN cannot be enabled together".into());
    }
    affects_core_config = (affects_core_config && updated != *current)
        || updated.system_proxy != current.system_proxy
        || updated.tun_mode != current.tun_mode;
    Ok((updated, affects_core_config))
}

/// Atomically merges a partial JSON patch into the latest persisted `AppSettings` (F-02),
/// preventing stale frontend snapshots from reverting `active_node_id` or concurrent edits.
pub fn apply_app_settings_patch(
    state: &AppState,
    patch: serde_json::Value,
) -> Result<AppSettings, String> {
    let sync_routing = patch
        .as_object()
        .is_some_and(|m| m.contains_key("routing_mode"));
    let sync_ipv6 = patch.as_object().is_some_and(|m| m.contains_key("ipv6"));

    let active_core = state.core_manager.status().active_core;
    let (updated, affects_core_config, prev_verbose) =
        state
            .db
            .modify_app_settings_atomic(sync_routing, sync_ipv6, |current| {
                let was_verbose = current.verbose_diagnostics;
                let prev = current.clone();
                let (merged, _) = merge_app_settings_patch(current, &patch)?;
                let affects_core = app_settings_core_config_changed(&prev, &merged, active_core);
                *current = merged.clone();
                Ok((true, (merged, affects_core, was_verbose)))
            })?;

    set_verbose_logging(updated.should_enable_verbose_logging());
    if !prev_verbose && updated.verbose_diagnostics {
        emit_verbose_env_banner(state, &updated);
    }
    if affects_core_config {
        state.core_manager.mark_config_dirty();
    }
    Ok(updated)
}
