//! Windows named pipe and macOS domain socket servers for the privileged TUN service.

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
pub use windows::{run_helper_pipe_server, HelperServerConfig};

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{run_helper_pipe_server, HelperServerConfig};
