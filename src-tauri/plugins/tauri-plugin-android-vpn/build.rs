const COMMANDS: &[&str] = &[
    "prepare_vpn",
    "start_vpn",
    "stop_vpn",
    "get_vpn_status",
    "check_root_available",
    "cleanup_root_rules",
    "get_native_lib_dir",
    "can_request_package_installs",
    "install_apk",
    "read_clipboard_text",
    "write_clipboard_text",
    "scan_qr_code",
    "pick_and_decode_qr_image",
    "list_installed_apps",
    "take_pending_tile_action",
    "update_tile_state",
    "update_traffic_notification",
    "register_listener",
    "remove_listener",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
