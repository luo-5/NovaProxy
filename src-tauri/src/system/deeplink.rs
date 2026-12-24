//! Cross-platform deep link URL scheme registration and single-instance IPC forwarding:
//! - Windows: HKCU\Software\Classes + Win32 Named Mutex + localhost IPC
//! - Linux: ~/.local/share/applications/novaproxy.desktop (`xdg-mime`) + Unix `flock` + localhost IPC
//! - macOS: Info.plist `CFBundleURLTypes` / `RunEvent::Opened` + Unix `flock` + localhost IPC
//! - Android: AndroidManifest.xml `<intent-filter>` + MainActivity intent forwarding

use super::sysproxy::SystemError;
use serde::{Deserialize, Serialize};
#[cfg(all(unix, not(target_os = "android")))]
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(all(unix, not(target_os = "android")))]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
#[cfg(test)]
use ts_rs::TS;
use url::Url;

const FOCUS_COMMAND: &str = "__NOVAPROXY_FOCUS__";
pub const INSTANCE_IPC_FILENAME: &str = "instance_ipc.json";
#[cfg(target_os = "windows")]
const INSTANCE_MUTEX_NAME: &str = r"Local\NovaProxy_SingleInstance_Mutex_v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLinkAction {
    pub subscription_url: String,
    pub name: Option<String>,
}

/// Pending deep-link subscription awaiting explicit user confirmation before DB write (WP-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct PendingDeepLink {
    pub url: String,
    pub display_url: String,
    pub name: Option<String>,
    pub is_http: bool,
    pub existing_subscription_name: Option<String>,
}

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "key",
    "secret",
    "auth",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "code",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
];

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_KEYS.contains(&lower.as_str())
}

/// Masks sensitive query parameters (e.g. `token`, `key`, `secret`, `auth`, `password`,
/// `sig`, `signature`, `code`, `access_token`) and URL userinfo as `***` while preserving
/// scheme, host, path, and non-secret parameters for confirmation UI display.
pub fn mask_url_sensitive_params(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw.trim()) else {
        return "<invalid-url>".to_string();
    };
    if !parsed.username().is_empty() {
        let _ = parsed.set_username("***");
    }
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("***"));
    }
    let masked_query = parsed.query().map(|q| {
        q.split('&')
            .map(|pair| {
                if pair.is_empty() {
                    return String::new();
                }
                let Some((raw_key, _raw_val)) = pair.split_once('=') else {
                    return pair.to_string();
                };
                let decoded_key = urlencoding::decode(raw_key)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| raw_key.to_string());
                if is_sensitive_query_key(&decoded_key) {
                    format!("{raw_key}=***")
                } else {
                    pair.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    });
    parsed.set_query(None);
    parsed.set_fragment(None);
    let mut out = parsed.to_string();
    if let Some(q) = masked_query {
        if !q.is_empty() {
            out.push('?');
            out.push_str(&q);
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct UrlSchemeStatus {
    pub novaproxy_registered: bool,
    pub clash_registered_to_us: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstanceIpcEndpoint {
    pid: u32,
    port: u16,
    token: String,
}

pub enum SingleInstanceOutcome {
    Primary(SingleInstanceGuard),
    ForwardedToExisting,
}

struct GuardInner {
    #[cfg(target_os = "windows")]
    mutex_handle: isize,
    #[cfg(all(unix, not(target_os = "android")))]
    lock_file: Option<File>,
    running: Arc<AtomicBool>,
    listen_port: u16,
}

/// RAII guard for the primary single-instance lock and local IPC listener.
pub struct SingleInstanceGuard {
    inner: parking_lot::Mutex<Option<GuardInner>>,
    endpoint_file: PathBuf,
}

impl SingleInstanceGuard {
    pub fn listen_port(&self) -> u16 {
        self.inner
            .lock()
            .as_ref()
            .map(|g| g.listen_port)
            .unwrap_or(0)
    }

    pub fn shutdown(&self) {
        if let Some(guard) = self.inner.lock().as_ref() {
            guard.running.store(false, Ordering::SeqCst);
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], guard.listen_port)),
                Duration::from_millis(80),
            );
            let _ = std::fs::remove_file(&self.endpoint_file);
        }
    }

    /// Shuts down the IPC listener, removes the endpoint file, and releases the OS single-instance lock
    /// so an elevated child process can take ownership cleanly.
    pub fn release_lock(&self) {
        #[allow(unused_mut)]
        let Some(mut guard) = self.inner.lock().take() else {
            return;
        };
        guard.running.store(false, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], guard.listen_port)),
            Duration::from_millis(80),
        );
        let _ = std::fs::remove_file(&self.endpoint_file);

        #[cfg(target_os = "windows")]
        if guard.mutex_handle != 0 {
            unsafe {
                CloseHandle(guard.mutex_handle as *mut std::ffi::c_void);
            }
            guard.mutex_handle = 0;
        }

        #[cfg(all(unix, not(target_os = "android")))]
        {
            // B-08: Never unlink the flock file; unlinking creates an inode split race where two
            // instances can simultaneously hold LOCK_EX on different inodes with the same path.
            if let Some(f) = guard.lock_file.take() {
                unsafe {
                    libc::flock(f.as_raw_fd(), libc::LOCK_UN);
                }
            }
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.release_lock();
    }
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut std::ffi::c_void,
    b_inherit_handle: i32,
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *mut SecurityAttributes,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
    fn LocalFree(h_mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
}

#[cfg(target_os = "windows")]
#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut std::ffi::c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

/// Parses a deep link URL (e.g. `novaproxy://install-config?url=...` or `clash://install-config?url=...`).
/// Enforces `http://`/`https://` target scheme and tolerates unencoded `&` inside `url=` values (B-08).
pub fn parse_deep_link(uri: &str) -> Option<DeepLinkAction> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("novaproxy://") && !lower.starts_with("clash://") {
        return None;
    }

    let parsed = Url::parse(trimmed).ok()?;
    let mut sub_url = None;
    let mut name = None;

    // First check raw query string to preserve unencoded '&' parameters inside `url=https://...&token=...`
    if let Some(raw_q) = parsed.query() {
        let mut cursor = raw_q;
        while !cursor.is_empty() {
            if let Some(rest) = cursor.strip_prefix("url=") {
                if rest
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                    || rest
                        .get(..8)
                        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                {
                    // Unencoded URL: split before `&name=` if present so embedded `&token=` stays intact
                    if let Some(name_pos) = rest.find("&name=") {
                        let url_part = &rest[..name_pos];
                        let name_part = &rest[name_pos + 6..];
                        let name_val = name_part.split('&').next().unwrap_or(name_part);
                        sub_url = Some(url_part.trim().to_string());
                        if let Ok(dec_name) = urlencoding::decode(name_val) {
                            if !dec_name.trim().is_empty() {
                                name = Some(dec_name.into_owned());
                            }
                        }
                    } else {
                        sub_url = Some(rest.trim().to_string());
                    }
                    break;
                }
            }
            match cursor.find('&') {
                Some(idx) => cursor = &cursor[idx + 1..],
                None => break,
            }
        }
    }

    if sub_url.is_none() || name.is_none() {
        for (k, v) in parsed.query_pairs() {
            if k == "url" && sub_url.is_none() {
                let val = v.into_owned();
                if !val.trim().is_empty() {
                    sub_url = Some(val);
                }
            } else if k == "name" && name.is_none() {
                let val = v.into_owned();
                if !val.trim().is_empty() {
                    name = Some(val);
                }
            }
        }
    }

    sub_url.and_then(|u| {
        let trimmed_u = u.trim();
        let u_lower = trimmed_u.to_ascii_lowercase();
        if u_lower.starts_with("http://") || u_lower.starts_with("https://") {
            Some(DeepLinkAction {
                subscription_url: trimmed_u.to_string(),
                name,
            })
        } else {
            None
        }
    })
}

/// Returns true if any CLI argument after `arg[0]` exactly matches `flag`.
pub fn has_cli_flag<I, S>(args: I, flag: &str) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().skip(1).any(|arg| arg.as_ref() == flag)
}

/// Extracts the first deep-link CLI argument (`novaproxy://...` or `clash://...`).
pub fn extract_deep_link_from_args<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args.into_iter().skip(1) {
        let trimmed = arg.as_ref().trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("novaproxy://") || lower.starts_with("clash://") {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Constant-time string byte equality for IPC bearer tokens.
fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Starts a token-authenticated localhost IPC listener for single-instance focus & deep-link delivery.
pub fn start_ipc_listener<F>(
    endpoint_file: &Path,
    running: Arc<AtomicBool>,
    handler: F,
) -> Result<u16, SystemError>
where
    F: Fn(Option<String>) + Send + Sync + 'static,
{
    if let Some(parent) = endpoint_file.parent() {
        std::fs::create_dir_all(parent)?;
        crate::storage::atomic::set_owner_only_dir_perms(parent);
    }
    let listener = TcpListener::bind("127.0.0.1:0").map_err(SystemError::Io)?;
    let port = listener.local_addr().map_err(SystemError::Io)?.port();
    let token = uuid::Uuid::new_v4().to_string();

    let endpoint = InstanceIpcEndpoint {
        pid: std::process::id(),
        port,
        token: token.clone(),
    };
    let json = serde_json::to_string(&endpoint)
        .map_err(|e| SystemError::General(format!("IPC serialize failed: {e}")))?;
    crate::storage::atomic::atomic_write_private_file(endpoint_file, json.as_bytes())?;

    std::thread::Builder::new()
        .name("novaproxy-instance-ipc".to_string())
        .spawn(move || {
            use std::io::Read as _;
            const MAX_IPC_LINE_BYTES: u64 = 16 * 1024;
            for stream in listener.incoming() {
                if !running.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
                let mut line = String::new();
                let read_ok = {
                    let mut limited = (&stream).take(MAX_IPC_LINE_BYTES + 1);
                    let mut reader = BufReader::new(&mut limited);
                    reader
                        .read_line(&mut line)
                        .map(|n| n > 0 && (n as u64) <= MAX_IPC_LINE_BYTES)
                        .unwrap_or(false)
                };
                if read_ok && line.ends_with('\n') {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if let Some((recv_token, payload)) = trimmed.split_once('\t') {
                        if constant_time_eq(recv_token, &token) {
                            let _ = stream.write_all(b"OK\n");
                            let msg = if payload == FOCUS_COMMAND || payload.is_empty() {
                                None
                            } else {
                                Some(payload.to_string())
                            };
                            handler(msg);
                        }
                    }
                }
            }
        })
        .map_err(SystemError::Io)?;

    Ok(port)
}

/// Attempts to forward a deep-link URI (or window focus signal) to an existing IPC endpoint.
pub fn forward_to_ipc_endpoint(endpoint_file: &Path, deep_link: Option<&str>) -> bool {
    let Ok(bytes) = std::fs::read(endpoint_file) else {
        return false;
    };
    let Ok(info) = serde_json::from_slice::<InstanceIpcEndpoint>(&bytes) else {
        return false;
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(600)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let body = deep_link.unwrap_or(FOCUS_COMMAND);
    if body.contains(['\r', '\n']) {
        return false;
    }
    let msg = format!("{}\t{}\n", info.token, body);
    if stream.write_all(msg.as_bytes()).is_err() {
        return false;
    }
    let mut reader = BufReader::new(stream);
    let mut ack = String::new();
    reader.read_line(&mut ack).is_ok() && ack.trim() == "OK"
}

/// Acquires a desktop single-instance lock or forwards the invocation to the live primary instance.
/// When `wait_for_handoff` is true and an existing lock is held, retries up to 20 times (150ms apart)
/// before forwarding/returning `ForwardedToExisting`.
pub fn acquire_single_instance_with_retry<F>(
    app_data_dir: &Path,
    deep_link: Option<&str>,
    wait_for_handoff: bool,
    on_message: F,
) -> Result<SingleInstanceOutcome, SystemError>
where
    F: Fn(Option<String>) + Send + Sync + 'static,
{
    #[cfg(target_os = "windows")]
    let mutex_name = INSTANCE_MUTEX_NAME;
    #[cfg(not(target_os = "windows"))]
    let mutex_name = "";
    acquire_single_instance_with_mutex_name(
        app_data_dir,
        deep_link,
        wait_for_handoff,
        mutex_name,
        on_message,
    )
}

fn acquire_single_instance_with_mutex_name<F>(
    app_data_dir: &Path,
    deep_link: Option<&str>,
    wait_for_handoff: bool,
    mutex_name: &str,
    on_message: F,
) -> Result<SingleInstanceOutcome, SystemError>
where
    F: Fn(Option<String>) + Send + Sync + 'static,
{
    let endpoint_file = app_data_dir.join(INSTANCE_IPC_FILENAME);
    let max_retries = if wait_for_handoff { 20 } else { 0 };
    #[cfg(not(target_os = "windows"))]
    let _ = mutex_name;

    #[cfg(target_os = "windows")]
    let mutex_handle: isize = {
        use super::sysproxy::win32::to_wide;
        const ERROR_ACCESS_DENIED: u32 = 5;
        const ERROR_ALREADY_EXISTS: u32 = 183;
        const SDDL_REVISION_1: u32 = 1;

        // Grant Authenticated Users & Administrators SYNCHRONIZE/MUTEX access inside the
        // session-scoped `Local\` namespace so a non-elevated second instance can observe
        // an elevated primary instance cleanly instead of bypassing single-instance enforcement.
        let sddl_wide = to_wide("D:(A;;0x001F0001;;;AU)(A;;0x001F0001;;;BA)(A;;0x001F0001;;;SY)");
        let mut sd_ptr: *mut std::ffi::c_void = null_mut();
        let has_sd = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                null_mut(),
            ) != 0
                && !sd_ptr.is_null()
        };
        let mut sec_attr = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd_ptr,
            b_inherit_handle: 0,
        };
        let sa_ptr = if has_sd {
            &mut sec_attr as *mut SecurityAttributes
        } else {
            null_mut()
        };

        let wide_name = to_wide(mutex_name);
        let mut acquired = 0isize;
        let mut forwarded = false;
        for attempt in 0..=max_retries {
            let handle = unsafe { CreateMutexW(sa_ptr, 0, wide_name.as_ptr()) };
            let err = unsafe { GetLastError() };
            if handle.is_null() {
                if err == ERROR_ACCESS_DENIED || err == ERROR_ALREADY_EXISTS {
                    if attempt < max_retries {
                        std::thread::sleep(Duration::from_millis(150));
                        continue;
                    }
                    if forward_to_ipc_endpoint(&endpoint_file, deep_link) {
                        forwarded = true;
                        break;
                    }
                    if has_sd {
                        unsafe {
                            LocalFree(sd_ptr);
                        }
                    }
                    return Err(SystemError::General(
                        "Existing instance holds mutex but did not acknowledge IPC handoff"
                            .to_string(),
                    ));
                }
                if has_sd {
                    unsafe {
                        LocalFree(sd_ptr);
                    }
                }
                return Err(SystemError::General(format!(
                    "CreateMutexW failed with Win32 error {}",
                    err
                )));
            }
            if err == ERROR_ALREADY_EXISTS {
                unsafe {
                    CloseHandle(handle);
                }
                if attempt < max_retries {
                    std::thread::sleep(Duration::from_millis(150));
                    continue;
                }
                if forward_to_ipc_endpoint(&endpoint_file, deep_link) {
                    forwarded = true;
                    break;
                }
                if has_sd {
                    unsafe {
                        LocalFree(sd_ptr);
                    }
                }
                return Err(SystemError::General(
                    "Existing instance holds mutex but did not acknowledge IPC handoff".to_string(),
                ));
            }
            acquired = handle as isize;
            break;
        }
        if has_sd {
            unsafe {
                LocalFree(sd_ptr);
            }
        }
        if forwarded {
            return Ok(SingleInstanceOutcome::ForwardedToExisting);
        }
        acquired
    };

    #[cfg(all(unix, not(target_os = "android")))]
    let lock_file = {
        std::fs::create_dir_all(app_data_dir)?;
        let lp = app_data_dir.join("novaproxy.lock");
        let mut acquired_file = None;
        for attempt in 0..=max_retries {
            let f = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lp)?;
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                drop(f);
                if attempt < max_retries {
                    std::thread::sleep(Duration::from_millis(150));
                    continue;
                }
                if forward_to_ipc_endpoint(&endpoint_file, deep_link) {
                    return Ok(SingleInstanceOutcome::ForwardedToExisting);
                }
                return Err(SystemError::General(
                    "Existing instance holds lock but did not acknowledge IPC handoff".to_string(),
                ));
            }
            acquired_file = Some(f);
            break;
        }
        acquired_file
    };

    #[cfg(not(any(target_os = "windows", all(unix, not(target_os = "android")))))]
    let _ = (deep_link, max_retries);

    let running = Arc::new(AtomicBool::new(true));
    let listen_port = start_ipc_listener(&endpoint_file, running.clone(), on_message)?;

    Ok(SingleInstanceOutcome::Primary(SingleInstanceGuard {
        inner: parking_lot::Mutex::new(Some(GuardInner {
            #[cfg(target_os = "windows")]
            mutex_handle,
            #[cfg(all(unix, not(target_os = "android")))]
            lock_file,
            running,
            listen_port,
        })),
        endpoint_file,
    }))
}

/// Acquires a desktop single-instance lock or forwards the invocation to the live primary instance.
pub fn acquire_single_instance_or_forward<F>(
    app_data_dir: &Path,
    deep_link: Option<&str>,
    on_message: F,
) -> Result<SingleInstanceOutcome, SystemError>
where
    F: Fn(Option<String>) + Send + Sync + 'static,
{
    acquire_single_instance_with_retry(app_data_dir, deep_link, false, on_message)
}

#[cfg(target_os = "linux")]
const LINUX_DESKTOP_FILENAME: &str = "novaproxy.desktop";

#[cfg(target_os = "linux")]
const LINUX_DESKTOP_NAME: &str = "NovaProxy";

#[cfg(target_os = "linux")]
fn linux_desktop_scheme_path() -> Option<PathBuf> {
    dirs::data_local_dir().map(|d| d.join("applications").join(LINUX_DESKTOP_FILENAME))
}

#[cfg(target_os = "linux")]
fn sync_linux_desktop_entry(include_clash: bool) -> Result<(), SystemError> {
    let Some(path) = linux_desktop_scheme_path() else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let exe = std::env::current_exe()?;
    let escaped_exe = crate::system::autostart::escape_xdg_exec_arg(&exe.to_string_lossy());
    let mimes = if include_clash {
        "x-scheme-handler/novaproxy;x-scheme-handler/clash;"
    } else {
        "x-scheme-handler/novaproxy;"
    };
    let content = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name={}\n\
         Comment=High-performance multi-core VPN client\n\
         Exec=\"{}\" %u\n\
         Terminal=false\n\
         Categories=Network;\n\
         MimeType={}\n",
        LINUX_DESKTOP_NAME, escaped_exe, mimes
    );
    std::fs::write(&path, content)?;
    let _ = std::process::Command::new("xdg-mime")
        .args([
            "default",
            LINUX_DESKTOP_FILENAME,
            "x-scheme-handler/novaproxy",
        ])
        .status();
    if include_clash {
        let _ = std::process::Command::new("xdg-mime")
            .args(["default", LINUX_DESKTOP_FILENAME, "x-scheme-handler/clash"])
            .status();
    } else if let Some(cfg_dir) = dirs::config_dir() {
        // B-08: Clean up x-scheme-handler/clash entries pointing to NovaProxy in mimeapps.list
        let mimeapps = cfg_dir.join("mimeapps.list");
        if let Ok(raw) = std::fs::read_to_string(&mimeapps) {
            let mut changed = false;
            let mut kept_lines = Vec::new();
            for line in raw.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("x-scheme-handler/clash=") {
                    let filtered: Vec<&str> = rest
                        .split(';')
                        .filter(|entry| !entry.is_empty() && *entry != LINUX_DESKTOP_FILENAME)
                        .collect();
                    if filtered.len() != rest.split(';').filter(|e| !e.is_empty()).count() {
                        changed = true;
                        if !filtered.is_empty() {
                            kept_lines
                                .push(format!("x-scheme-handler/clash={};", filtered.join(";")));
                        }
                        continue;
                    }
                }
                kept_lines.push(line.to_string());
            }
            if changed {
                let mut out = kept_lines.join("\n");
                out.push('\n');
                let _ = std::fs::write(&mimeapps, out);
            }
        }
    }
    Ok(())
}

/// Registers `novaproxy://` always and optionally registers opt-in `clash://`.
pub fn register_url_schemes_with_options(register_clash: bool) -> Result<(), SystemError> {
    #[cfg(target_os = "windows")]
    {
        let current_exe = std::env::current_exe()?;
        let cmd = format!("\"{}\" \"%1\"", current_exe.to_string_lossy());

        register_single_scheme("novaproxy", "NovaProxy Protocol", &cmd)?;
        if register_clash {
            register_single_scheme("clash", "Clash Protocol (NovaProxy)", &cmd)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        sync_linux_desktop_entry(register_clash)?;
    }
    let _ = register_clash;
    Ok(())
}

/// Registers both `novaproxy://` and `clash://` custom URL protocols for current user.
pub fn register_url_schemes() -> Result<(), SystemError> {
    register_url_schemes_with_options(true)
}

/// Enables or disables `clash://` protocol registration for NovaProxy cleanly without clobbering
/// third-party Clash clients when disabling if not owned by NovaProxy.
pub fn set_clash_url_scheme(enabled: bool) -> Result<UrlSchemeStatus, SystemError> {
    #[cfg(target_os = "windows")]
    {
        let current_exe = std::env::current_exe()?;
        let cmd = format!("\"{}\" \"%1\"", current_exe.to_string_lossy());
        if enabled {
            register_single_scheme("clash", "Clash Protocol (NovaProxy)", &cmd)?;
        } else if is_scheme_owned_by_us("clash") {
            unregister_single_scheme("clash")?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        sync_linux_desktop_entry(enabled)?;
    }
    let _ = enabled;
    get_url_scheme_status()
}

/// Inspects current custom protocol registration status.
pub fn get_url_scheme_status() -> Result<UrlSchemeStatus, SystemError> {
    #[cfg(target_os = "windows")]
    {
        Ok(UrlSchemeStatus {
            novaproxy_registered: is_scheme_owned_by_us("novaproxy"),
            clash_registered_to_us: is_scheme_owned_by_us("clash"),
        })
    }
    #[cfg(target_os = "linux")]
    {
        let content = linux_desktop_scheme_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .unwrap_or_default();
        Ok(UrlSchemeStatus {
            novaproxy_registered: content.contains("x-scheme-handler/novaproxy"),
            clash_registered_to_us: content.contains("x-scheme-handler/clash"),
        })
    }
    #[cfg(any(target_os = "macos", target_os = "android"))]
    {
        Ok(UrlSchemeStatus {
            novaproxy_registered: true,
            clash_registered_to_us: true,
        })
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )))]
    {
        Ok(UrlSchemeStatus::default())
    }
}

#[cfg(target_os = "windows")]
fn read_scheme_command(scheme: &str) -> Option<String> {
    use super::sysproxy::win32::*;

    let subkey = format!(r"Software\Classes\{}\shell\open\command", scheme);
    let subkey_wide = to_wide(&subkey);
    let mut hkey: Hkey = null_mut();

    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != 0 || hkey.is_null() {
        return None;
    }

    let empty = [0u16];
    let mut val_type: Dword = 0;
    let mut data_len: Dword = 0;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            empty.as_ptr(),
            null_mut(),
            &mut val_type,
            null_mut(),
            &mut data_len,
        )
    };
    if q1 != 0 || data_len < 2 {
        unsafe {
            RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf: Vec<u16> = vec![0u16; (data_len as usize).div_ceil(2)];
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            empty.as_ptr(),
            null_mut(),
            &mut val_type,
            buf.as_mut_ptr() as *mut u8,
            &mut data_len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if q2 != 0 {
        return None;
    }

    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

#[cfg(target_os = "windows")]
fn is_scheme_owned_by_us(scheme: &str) -> bool {
    let Some(cmd) = read_scheme_command(scheme) else {
        return false;
    };
    let lower_cmd = cmd.to_ascii_lowercase();
    if let Ok(exe) = std::env::current_exe() {
        let exe_str = exe.to_string_lossy().to_ascii_lowercase();
        if lower_cmd.contains(&exe_str) {
            return true;
        }
    }
    lower_cmd.contains("novaproxy")
}

#[cfg(target_os = "windows")]
fn unregister_single_scheme(scheme: &str) -> Result<(), SystemError> {
    use super::sysproxy::win32::*;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegDeleteTreeW(hKey: Hkey, lpSubKey: *const u16) -> Long;
    }
    const DELETE_ACCESS: Dword = 0x0001_0000;
    let classes_wide = to_wide(r"Software\Classes");
    let scheme_wide = to_wide(scheme);
    let mut classes_key: Hkey = null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            classes_wide.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_READ | DELETE_ACCESS,
            &mut classes_key,
        )
    };
    if status == 0 && !classes_key.is_null() {
        let del_rc = unsafe {
            let rc = RegDeleteTreeW(classes_key, scheme_wide.as_ptr());
            RegCloseKey(classes_key);
            rc
        };
        if del_rc != 0 && del_rc != 2 {
            // 2 = ERROR_FILE_NOT_FOUND
            return Err(SystemError::Registry(
                format!("RegDeleteTreeW({scheme})"),
                del_rc as u32,
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn register_single_scheme(
    scheme: &str,
    description: &str,
    open_cmd: &str,
) -> Result<(), SystemError> {
    use super::sysproxy::win32::*;

    unsafe {
        let base_path = format!(r"Software\Classes\{}", scheme);
        let base_wide = to_wide(&base_path);
        let mut hkey: Hkey = null_mut();

        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            base_wide.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_READ,
            &mut hkey,
        );

        let key_to_use = if status != 0 {
            let mut created: Hkey = null_mut();
            #[link(name = "advapi32")]
            extern "system" {
                fn RegCreateKeyW(hKey: Hkey, lpSubKey: *const u16, phkResult: *mut Hkey) -> i32;
            }
            if RegCreateKeyW(HKEY_CURRENT_USER, base_wide.as_ptr(), &mut created) != 0 {
                return Ok(());
            }
            created
        } else {
            hkey
        };

        let desc_wide = to_wide(description);
        RegSetValueExW(
            key_to_use,
            null_mut(),
            0,
            REG_SZ,
            desc_wide.as_ptr() as *const u8,
            (desc_wide.len() * 2) as Dword,
        );

        let proto_wide = to_wide("URL Protocol");
        let empty_wide = to_wide("");
        RegSetValueExW(
            key_to_use,
            proto_wide.as_ptr(),
            0,
            REG_SZ,
            empty_wide.as_ptr() as *const u8,
            (empty_wide.len() * 2) as Dword,
        );

        RegCloseKey(key_to_use);

        let cmd_path = format!(r"Software\Classes\{}\shell\open\command", scheme);
        let cmd_wide = to_wide(&cmd_path);
        let mut cmd_key: Hkey = null_mut();

        #[link(name = "advapi32")]
        extern "system" {
            fn RegCreateKeyW(hKey: Hkey, lpSubKey: *const u16, phkResult: *mut Hkey) -> i32;
        }
        if RegCreateKeyW(HKEY_CURRENT_USER, cmd_wide.as_ptr(), &mut cmd_key) == 0 {
            let val_wide = to_wide(open_cmd);
            RegSetValueExW(
                cmd_key,
                null_mut(),
                0,
                REG_SZ,
                val_wide.as_ptr() as *const u8,
                (val_wide.len() * 2) as Dword,
            );
            RegCloseKey(cmd_key);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_deep_link() {
        let a = parse_deep_link(
            "novaproxy://install-config?url=https%3A%2F%2Fexample.com%2Fsub&name=TestSub",
        )
        .expect("parse novaproxy link");
        assert_eq!(a.subscription_url, "https://example.com/sub");
        assert_eq!(a.name.as_deref(), Some("TestSub"));

        let b = parse_deep_link("clash://install-config?url=https://a.invalid/c.yaml")
            .expect("parse clash link");
        assert_eq!(b.subscription_url, "https://a.invalid/c.yaml");
        assert!(b.name.is_none());

        assert!(parse_deep_link("https://example.com").is_none());
        assert!(parse_deep_link("novaproxy://install-config?url=file:///etc/passwd").is_none());
        assert!(
            parse_deep_link("novaproxy://install-config?url=javascript:alert(1)").is_none()
        );
        assert!(
            parse_deep_link("novaproxy://install-config?url=ftp://example.com/sub").is_none()
        );
        let http_link =
            parse_deep_link("novaproxy://install-config?url=http%3A%2F%2Fexample.com%2Fsub&name=HttpSub")
                .expect("parse http deep link for confirmation modal");
        assert_eq!(http_link.subscription_url, "http://example.com/sub");
        assert_eq!(http_link.name.as_deref(), Some("HttpSub"));
    }

    #[test]
    fn test_mask_url_sensitive_params() {
        let masked = mask_url_sensitive_params(
            "https://user:pw@example.com:8443/api/sub?token=sec123&flag=clash&access_token=tok9&sig=abcd&region=jp#frag",
        );
        assert_eq!(
            masked,
            "https://***:***@example.com:8443/api/sub?token=***&flag=clash&access_token=***&sig=***&region=jp"
        );
        assert!(!masked.contains("sec123"));
        assert!(!masked.contains("tok9"));
        assert!(!masked.contains("abcd"));
        assert!(!masked.contains("frag"));

        let masked_more = mask_url_sensitive_params(
            "http://example.com/sub?KEY=k1&Secret=s2&auth=a3&password=p4&signature=sg5&code=c6&name=ok",
        );
        assert_eq!(
            masked_more,
            "http://example.com/sub?KEY=***&Secret=***&auth=***&password=***&signature=***&code=***&name=ok"
        );
        assert_eq!(
            mask_url_sensitive_params("https://example.com/plain"),
            "https://example.com/plain"
        );
        assert_eq!(mask_url_sensitive_params("not a url"), "<invalid-url>");
    }

    #[test]
    fn test_extract_deep_link_from_args() {
        let args = vec![
            "novaproxy".to_string(),
            "--minimized".to_string(),
            "clash://install-config?url=https://example.com/sub".to_string(),
        ];
        assert_eq!(
            extract_deep_link_from_args(args),
            Some("clash://install-config?url=https://example.com/sub".to_string())
        );
    }

    #[test]
    fn test_single_instance_ipc_forwarding() {
        let dir = std::env::temp_dir().join(format!("novaproxy_ipc_test_{}", uuid::Uuid::new_v4()));
        let endpoint = dir.join(INSTANCE_IPC_FILENAME);
        let received = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let recv_clone = received.clone();
        let running = Arc::new(AtomicBool::new(true));

        let _port = start_ipc_listener(&endpoint, running.clone(), move |msg| {
            recv_clone.lock().push(msg);
        })
        .expect("start loopback ipc listener");

        let ok = forward_to_ipc_endpoint(
            &endpoint,
            Some("novaproxy://install-config?url=https://example.com/sub"),
        );
        assert!(ok);

        std::thread::sleep(Duration::from_millis(80));
        let items = received.lock();
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].as_deref(),
            Some("novaproxy://install-config?url=https://example.com/sub")
        );

        running.store(false, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_has_cli_flag() {
        let args = vec![
            "novaproxy.exe",
            "--elevated",
            "--minimized",
            "novaproxy://install-config?url=https://example.com",
        ];
        assert!(has_cli_flag(&args, "--elevated"));
        assert!(has_cli_flag(&args, "--minimized"));
        assert!(!has_cli_flag(&args, "--elevate"));
        assert!(!has_cli_flag(&args, "novaproxy.exe"));

        let arg0_only = vec!["--elevated", "--other"];
        assert!(!has_cli_flag(&arg0_only, "--elevated"));
        assert!(has_cli_flag(&arg0_only, "--other"));
    }

    #[test]
    fn test_release_lock_allows_reacquire() {
        let test_id = uuid::Uuid::new_v4();
        let dir = std::env::temp_dir().join(format!("novaproxy_release_lock_test_{test_id}"));
        let test_mutex = format!(r"Local\NovaProxy_Test_Mutex_{test_id}");
        let outcome1 =
            acquire_single_instance_with_mutex_name(&dir, None, false, &test_mutex, |_| {})
                .expect("first single-instance acquire");
        let guard1 = match outcome1 {
            SingleInstanceOutcome::Primary(g) => g,
            SingleInstanceOutcome::ForwardedToExisting => {
                panic!("expected primary outcome for first acquire")
            }
        };
        assert!(guard1.listen_port() > 0);

        guard1.release_lock();
        assert_eq!(guard1.listen_port(), 0);

        let outcome2 =
            acquire_single_instance_with_mutex_name(&dir, None, false, &test_mutex, |_| {})
                .expect("second single-instance acquire after release_lock");
        assert!(matches!(outcome2, SingleInstanceOutcome::Primary(_)));
        drop(outcome2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_deeplink_uppercase_scheme_and_ipc_crlf_rejected() {
        let parsed = parse_deep_link(
            "NOVAPROXY://install-config?url=HTTPS://example.com/sub?a=1&token=2&name=Upper",
        )
        .expect("parse uppercase HTTPS deep link");
        assert_eq!(
            parsed,
            DeepLinkAction {
                subscription_url: "HTTPS://example.com/sub?a=1&token=2".to_string(),
                name: Some("Upper".to_string()),
            }
        );

        let dir = std::env::temp_dir().join(format!("novaproxy_crlf_ipc_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&dir);
        let ep_file = dir.join("instance_ipc.json");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::fs::write(
            &ep_file,
            serde_json::json!({ "port": port, "token": "tok" }).to_string(),
        )
        .unwrap();
        assert!(!forward_to_ipc_endpoint(&ep_file, Some("line1\nline2")));
        assert!(!forward_to_ipc_endpoint(&ep_file, Some("line1\rline2")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
