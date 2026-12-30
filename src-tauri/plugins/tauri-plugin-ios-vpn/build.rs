const COMMANDS: &[&str] = &[
    "prepare_vpn",
    "start_vpn",
    "stop_vpn",
    "reload_vpn",
    "get_vpn_status",
    "get_app_group_dir",
    "get_or_create_master_key",
    "read_clipboard_text",
    "write_clipboard_text",
    "take_pending_deep_links",
    "register_listener",
    "remove_listener",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).ios_path("ios").build();
}
