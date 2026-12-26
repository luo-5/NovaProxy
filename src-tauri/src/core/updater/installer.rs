use std::io::Read;
use std::path::{Path, PathBuf};

use super::UpdaterError;

/// Validates installer extension and leading/trailing file magic bytes to guard against
/// corrupted files, truncated transfers, or HTML error pages before invoking OS installers.
pub fn verify_installer_file_magic(path: &Path, asset_name: &str) -> Result<(), UpdaterError> {
    use std::io::{Seek, SeekFrom};

    let lower = asset_name.to_ascii_lowercase();
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len < 64 {
        return Err(UpdaterError::InvalidInstaller(format!(
            "Installer '{asset_name}' is unexpectedly small ({len} bytes)"
        )));
    }
    let mut head = [0u8; 64];
    file.read_exact(&mut head)?;

    if lower.ends_with(".exe") {
        if !head.starts_with(b"MZ") {
            return Err(UpdaterError::InvalidInstaller(
                "Windows installer does not start with valid PE 'MZ' magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".apk") {
        if !head.starts_with(b"PK\x03\x04") {
            return Err(UpdaterError::InvalidInstaller(
                "Android APK does not start with valid ZIP 'PK' magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".deb") {
        if !head.starts_with(b"!<arch>\n") {
            return Err(UpdaterError::InvalidInstaller(
                "Debian package does not start with valid ar archive magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".rpm") {
        if !head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
            return Err(UpdaterError::InvalidInstaller(
                "RPM package does not start with valid RPM magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".appimage") {
        if !head.starts_with(b"\x7FELF") {
            return Err(UpdaterError::InvalidInstaller(
                "AppImage does not start with valid ELF magic bytes".to_string(),
            ));
        }
        return Ok(());
    }
    if lower.ends_with(".dmg") {
        if len < 512 {
            return Err(UpdaterError::InvalidInstaller(
                "macOS DMG image is too small to contain a valid UDIF trailer".to_string(),
            ));
        }
        let head_str = String::from_utf8_lossy(&head).to_ascii_lowercase();
        if head_str.trim_start().starts_with("<html")
            || head_str.trim_start().starts_with("<!doctype")
        {
            return Err(UpdaterError::InvalidInstaller(
                "macOS DMG download returned an HTML error page instead of a disk image"
                    .to_string(),
            ));
        }
        let mut trailer = [0u8; 4];
        file.seek(SeekFrom::End(-512))?;
        file.read_exact(&mut trailer)?;
        let valid_dmg = &trailer == b"koly"
            || head.starts_with(b"BZh")
            || head.starts_with(b"\x78\x9C")
            || head.starts_with(b"\x78\x01")
            || head.starts_with(b"\xFD7zXZ\0")
            || head.starts_with(b"koly");
        if !valid_dmg {
            return Err(UpdaterError::InvalidInstaller(
                "macOS DMG image lacks a recognized UDIF/compressed header".to_string(),
            ));
        }
        return Ok(());
    }

    Err(UpdaterError::InvalidInstaller(format!(
        "Unsupported installer extension for '{asset_name}'"
    )))
}

/// Normalizes a Windows installation directory path for NSIS `/D=<path>`:
/// strips extended-length `\\?\` prefix and trailing path separators (preserving drive roots like `C:\`)
/// and rejects control characters or embedded double quotes.
pub fn normalize_windows_install_dir(raw_dir: &Path) -> Option<String> {
    let raw = raw_dir.to_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or_else(|| raw.to_string());
    let mut normalized = stripped.replace('/', "\\");
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    if normalized.is_empty() || normalized.chars().any(|c| c.is_control() || c == '"') {
        return None;
    }
    Some(normalized)
}

/// Constructs the NSIS `/D=<dir>` command-line token.
/// Per NSIS specification, `/D=` MUST be the final argument and MUST NOT be quoted even when the
/// path contains spaces or non-ASCII characters (use `CommandExt::raw_arg` on Windows).
pub fn build_windows_nsis_dir_arg(install_dir: &Path) -> Option<String> {
    normalize_windows_install_dir(install_dir).map(|dir| format!("/D={dir}"))
}

/// Resolves the directory containing the currently running NovaProxy executable.
pub fn resolve_current_install_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
}

#[cfg(target_os = "windows")]
fn launch_windows_installer_via_shell_execute(
    installer_path: &Path,
    dir_arg: Option<&str>,
) -> Result<(), UpdaterError> {
    use std::ffi::c_void;
    use std::ptr::null;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let verb_w = to_wide("open");
    use std::os::windows::ffi::OsStrExt;
    let mut file_w: Vec<u16> = installer_path.as_os_str().encode_wide().collect();
    if file_w.is_empty() || file_w.contains(&0) || dir_arg.is_some_and(|arg| arg.contains('\0')) {
        return Err(UpdaterError::LaunchFailed(
            "Invalid installer path or argument".into(),
        ));
    }
    file_w.push(0);
    let params_w = dir_arg.map(to_wide);
    let params_ptr = params_w.as_ref().map_or(null(), |v| v.as_ptr());

    // SAFETY: All wide strings remain alive across the synchronous ShellExecuteW call, and
    // ShellExecuteW returns > 32 on success per Win32 API specification.
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            file_w.as_ptr(),
            params_ptr,
            null(),
            1, // SW_SHOWNORMAL
        )
    };
    if rc > 32 {
        Ok(())
    } else {
        Err(UpdaterError::LaunchFailed(format!(
            "ShellExecuteW failed to launch NSIS setup (code {rc})"
        )))
    }
}

/// Launches the downloaded Windows NSIS installer in interactive GUI mode (never `/S`),
/// passing `/D=<install_dir>` as the final unquoted raw argument so the wizard defaults
/// to the existing installation directory.
#[cfg(target_os = "windows")]
pub fn launch_windows_nsis_installer(
    installer_path: &Path,
    install_dir: Option<&Path>,
) -> Result<Option<String>, UpdaterError> {
    use std::os::windows::process::CommandExt;

    if !installer_path.exists() {
        return Err(UpdaterError::LaunchFailed(format!(
            "Installer not found at {}",
            installer_path.display()
        )));
    }
    let normalized_dir = install_dir.and_then(normalize_windows_install_dir);
    let dir_arg = install_dir.and_then(build_windows_nsis_dir_arg);
    let mut cmd = std::process::Command::new(installer_path);
    if let Some(ref arg) = dir_arg {
        // NSIS requires /D=<path> as the last unquoted argument; raw_arg bypasses Rust's
        // automatic quoting when paths contain spaces.
        cmd.raw_arg(arg);
    }
    match cmd.spawn() {
        Ok(_) => Ok(normalized_dir),
        Err(err) if err.raw_os_error() == Some(740) => {
            // ERROR_ELEVATION_REQUIRED: fall back to ShellExecuteW so Windows shows the UAC prompt.
            tracing::info!(
                installer = %installer_path.display(),
                "NSIS installer requires elevation; launching via ShellExecuteW"
            );
            launch_windows_installer_via_shell_execute(installer_path, dir_arg.as_deref())?;
            Ok(normalized_dir)
        }
        Err(err) => Err(UpdaterError::LaunchFailed(format!(
            "Failed to launch NSIS setup: {err}"
        ))),
    }
}
