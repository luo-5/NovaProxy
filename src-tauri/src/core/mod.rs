//! Core process management and capabilities
//! Implemented in Phase P1.

pub mod capabilities;
pub mod hot_reload;
pub mod manager;
pub mod process;
pub mod rulesets;
pub mod updater;

pub use capabilities::{
    CapabilityError, CapabilityRule, CoreCapabilities, CoreCapabilitiesRegistry, CoreSelection,
    SelectionReason,
};
pub use hot_reload::{
    fetch_clash_group_selected, fetch_clash_group_selected_timeout, reconcile_startup_selector,
    try_hot_reload_config, try_hot_switch_for_core, try_hot_switch_proxy, try_smart_hot_switch,
    try_smart_hot_switch_candidates, StartupReconcileOutcome,
};
pub use manager::{
    CoreEventSink, CoreLifecycleState, CoreManager, CoreStartRequest, CoreStatusInfo, ManagerError,
};
pub use process::{
    check_core_config, default_minimal_singbox_config, extract_clash_api_port, find_available_port,
    find_available_port_excluding, is_port_available, patch_relay_outbound_port,
    resolve_and_patch_config_port, resolve_and_patch_core_ports,
    resolve_and_patch_core_ports_with_reserved, JobObject, PortResolution, ProcessError,
};
pub use rulesets::{
    load_ruleset_lock, pinned_url, resolve_verified_ruleset_cache_path, save_verified_ruleset,
    verify_ruleset_bytes, RulesetEntry, RulesetLock, CLASH_RULES_RELEASE_COMMIT,
    META_RULES_META_COMMIT, META_RULES_RELEASE_COMMIT, META_RULES_SING_COMMIT,
};
#[cfg(target_os = "windows")]
pub use updater::launch_windows_nsis_installer;
pub use updater::{
    apply_binary_update_with_rollback, build_windows_nsis_dir_arg, check_app_update,
    check_app_update_with_fallback, compute_file_sha256, download_app_update_installer,
    download_app_update_installer_with_fallback, download_wintun_dll,
    normalize_windows_install_dir, parse_github_asset_sha256_digest, resolve_current_install_dir,
    summarize_components_health, verify_installer_file_magic, AppReleaseCheckResult,
    AppUpdateInstallResult, AppUpdateProgress, ComponentsHealth, CoreBinaryStatus, CoreLockEntry,
    CoreUpdateCheckResult, CoreUpdateResult, CoreUpdater, DownloadedAppInstaller, UpdaterError,
};
