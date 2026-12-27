//! Single-instance process lock and authenticated loopback event forwarding.
use crate::system::sysproxy::SystemError;
use serde::{Deserialize, Serialize};
#[cfg(all(unix, not(target_os = "android")))]
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(all(unix, not(target_os = "android")))]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
#[cfg(target_os = "windows")]
use std::{
    os::windows::io::{FromRawHandle, OwnedHandle},
    ptr::null_mut,
};

const FOCUS_COMMAND: &str = "__NOVAPROXY_FOCUS__";
pub const INSTANCE_IPC_FILENAME: &str = "instance_ipc.json";
#[cfg(target_os = "windows")]
const INSTANCE_MUTEX_NAME: &str = r"Local\NovaProxy_SingleInstance_Mutex_v1";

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
    _mutex_handle: OwnedHandle,
    #[cfg(all(unix, not(target_os = "android")))]
    _lock_file: Option<File>,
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
        let Some(guard) = self.inner.lock().take() else {
            return;
        };
        guard.running.store(false, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], guard.listen_port)),
            Duration::from_millis(80),
        );
        let _ = std::fs::remove_file(&self.endpoint_file);

        // Closing the owned mutex or file releases the lock, even during unwinding.
        // Keep the flock path linked to avoid concurrent locks on different inodes.
        drop(guard);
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

#[cfg(any(target_os = "windows", test))]
fn normalize_mutex_dir(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf());
    let mut normalized = resolved.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = normalized.strip_prefix("//?/") {
        normalized = stripped.to_string();
    }
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    if cfg!(target_os = "windows") {
        normalized = normalized.to_lowercase();
    }
    normalized
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn instance_mutex_name_for_data_dir(
    app_data_dir: &Path,
    default_data_dir: &Path,
) -> String {
    use sha2::{Digest, Sha256};
    let base = if cfg!(target_os = "windows") {
        #[cfg(target_os = "windows")]
        {
            INSTANCE_MUTEX_NAME
        }
        #[cfg(not(target_os = "windows"))]
        {
            unreachable!()
        }
    } else {
        r"Local\NovaProxy_SingleInstance_Mutex_v1"
    };
    let app_norm = normalize_mutex_dir(app_data_dir);
    let default_norm = normalize_mutex_dir(default_data_dir);
    if app_norm == default_norm {
        return base.to_string();
    }
    let digest = Sha256::digest(app_norm.as_bytes());
    let suffix = hex::encode(&digest[..8]);
    format!("{base}_{suffix}")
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
    let mutex_name = instance_mutex_name_for_data_dir(
        app_data_dir,
        &crate::service::runtime::resolve_default_data_dir(),
    );
    #[cfg(not(target_os = "windows"))]
    let mutex_name = String::new();
    acquire_single_instance_with_mutex_name(
        app_data_dir,
        deep_link,
        wait_for_handoff,
        &mutex_name,
        on_message,
    )
}

pub(super) fn acquire_single_instance_with_mutex_name<F>(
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
    let mutex_handle = {
        use crate::system::sysproxy::win32::to_wide;
        const ERROR_ACCESS_DENIED: u32 = 5;
        const ERROR_ALREADY_EXISTS: u32 = 183;
        const SDDL_REVISION_1: u32 = 1;

        // Grant Authenticated Users & Administrators SYNCHRONIZE/MUTEX access inside the
        // session-scoped `Local\` namespace so a non-elevated second instance can observe
        // an elevated primary instance cleanly instead of bypassing single-instance enforcement.
        let sddl_wide = to_wide("D:(A;;0x001F0001;;;AU)(A;;0x001F0001;;;BA)(A;;0x001F0001;;;SY)")?;
        struct Descriptor(*mut std::ffi::c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                // SAFETY: This guard uniquely owns a successful SDDL conversion's
                // LocalAlloc buffer. CreateMutexW has finished using it.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
        let mut sd_ptr: *mut std::ffi::c_void = null_mut();
        // SAFETY: sddl_wide is NUL-terminated and remains live. sd_ptr is a
        // writable pointer slot and the optional length output is omitted.
        let has_sd = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                null_mut(),
            ) != 0
                && !sd_ptr.is_null()
        };
        let _descriptor = has_sd.then_some(sd_ptr).map(Descriptor);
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

        let wide_name = to_wide(mutex_name)?;
        let mut attempts_remaining = max_retries;
        loop {
            // SAFETY: sa_ptr is null or points to a sized SECURITY_ATTRIBUTES with
            // live descriptor. The mutex name is terminated. Read last error
            // on this thread before any other API call can overwrite it.
            let (raw, err) =
                unsafe { (CreateMutexW(sa_ptr, 0, wide_name.as_ptr()), GetLastError()) };
            if !raw.is_null() {
                // SAFETY: CreateMutexW returns an owned CloseHandle-compatible
                // handle on every success, including ERROR_ALREADY_EXISTS.
                let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
                if err != ERROR_ALREADY_EXISTS {
                    break owned;
                }
            } else if !matches!(err, ERROR_ACCESS_DENIED | ERROR_ALREADY_EXISTS) {
                return Err(SystemError::General(format!(
                    "CreateMutexW failed with Win32 error {err}"
                )));
            }
            if attempts_remaining > 0 {
                attempts_remaining -= 1;
                std::thread::sleep(Duration::from_millis(150));
                continue;
            }
            if forward_to_ipc_endpoint(&endpoint_file, deep_link) {
                return Ok(SingleInstanceOutcome::ForwardedToExisting);
            }
            return Err(SystemError::General(
                "Existing instance holds mutex but did not acknowledge IPC handoff".to_string(),
            ));
        }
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
            // SAFETY: f retains the live descriptor until the call returns. The
            // operation requests a nonblocking exclusive lock and takes no pointer.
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
            _mutex_handle: mutex_handle,
            #[cfg(all(unix, not(target_os = "android")))]
            _lock_file: lock_file,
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
