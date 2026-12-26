//! Independent Windows and macOS TUN privilege service (`NovaProxyHelper`).
//!
//! Subcommands (Windows):
//!   novaproxy-helper.exe --version
//!   novaproxy-helper.exe service
//!   novaproxy-helper.exe install --owner-sid <SID> --work-dir <DIR> --sing-box <PATH> [--mihomo <PATH>] [--wintun <PATH>]
//!   novaproxy-helper.exe uninstall

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn main() {
    eprintln!("novaproxy-helper is only supported on Windows and macOS.");
    std::process::exit(1);
}

#[cfg(target_os = "macos")]
#[path = "novaproxy-helper/macos.rs"]
mod macos_service;

#[cfg(target_os = "macos")]
fn main() {
    macos_service::entry();
}

#[cfg(target_os = "windows")]
#[path = "novaproxy-helper/windows.rs"]
mod win_service;

#[cfg(target_os = "windows")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("--version");
    let res = match cmd {
        "--version" | "-V" => {
            println!("novaproxy-helper {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "service" => win_service::run_service_mode(),
        "install" => win_service::run_install(&args[2..]),
        "uninstall" => win_service::run_uninstall(),
        other => Err(format!(
            "Unknown subcommand '{other}'. Expected --version, service, install, or uninstall."
        )),
    };
    if let Err(err) = res {
        eprintln!("novaproxy-helper error: {err}");
        std::process::exit(1);
    }
}
