// Prevents additional console window on Windows in release
#![cfg_attr(
    all(not(debug_assertions), not(novaproxy_debug_diagnostics)),
    windows_subsystem = "windows"
)]

fn main() {
    #[cfg(novaproxy_debug_diagnostics)]
    {
        if std::env::var_os("RUST_BACKTRACE").is_none() {
            std::env::set_var("RUST_BACKTRACE", "1");
        }
        eprintln!("[NovaProxy DEBUG] Verbose diagnostics & console logging enabled");
    }

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none()
            && (std::env::var_os("WAYLAND_DISPLAY").is_some()
                || std::path::Path::new("/proc/driver/nvidia/version").exists())
        {
            std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        }
    }
    novaproxy_lib::run();
}
