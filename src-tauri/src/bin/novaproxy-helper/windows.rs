use novaproxy_lib::storage::atomic::{apply_windows_sddl_dacl, atomic_write_file};
use novaproxy_lib::system::helper_protocol::{
    compute_file_sha256_sync, helper_install_root, validate_windows_sid, HelperPolicy,
    HELPER_ADMIN_ONLY_DIR_SDDL, HELPER_ADMIN_ONLY_FILE_SDDL, HELPER_PIPE_NAME,
    HELPER_PROTOCOL_VERSION,
};
use novaproxy_lib::system::helper_server::{run_helper_pipe_server_with_ready, HelperServerConfig};
use novaproxy_lib::system::is_elevated;
use novaproxy_lib::system::service::SERVICE_NAME;
use std::collections::BTreeMap;
use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

type Handle = *mut c_void;
type ServiceStatusHandle = *mut c_void;
type Dword = u32;
type Bool = i32;

const SERVICE_WIN32_OWN_PROCESS: Dword = 0x0000_0010;
const SERVICE_AUTO_START: Dword = 0x0000_0002;
const SERVICE_ERROR_NORMAL: Dword = 0x0000_0001;

const SC_MANAGER_ALL_ACCESS: Dword = 0x000F_003F;
const SERVICE_ALL_ACCESS: Dword = 0x000F_01FF;
const SERVICE_NO_CHANGE: Dword = 0xFFFF_FFFF;

const SERVICE_CONTROL_STOP: Dword = 0x0000_0001;
const SERVICE_CONTROL_SHUTDOWN: Dword = 0x0000_0005;

const SERVICE_STOPPED: Dword = 0x0000_0001;
const SERVICE_START_PENDING: Dword = 0x0000_0002;
const SERVICE_STOP_PENDING: Dword = 0x0000_0003;
const SERVICE_RUNNING: Dword = 0x0000_0004;

const SERVICE_ACCEPT_STOP: Dword = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: Dword = 0x0000_0004;

const SERVICE_CONFIG_DESCRIPTION: Dword = 1;
const NO_ERROR: Dword = 0;
const ERROR_CALL_NOT_IMPLEMENTED: Dword = 120;
const ERROR_SERVICE_DOES_NOT_EXIST: Dword = 1060;
const MOVEFILE_DELAY_UNTIL_REBOOT: Dword = 0x0000_0004;

#[repr(C)]
#[derive(Clone, Copy)]
struct ServiceStatus {
    dw_service_type: Dword,
    dw_current_state: Dword,
    dw_controls_accepted: Dword,
    dw_win32_exit_code: Dword,
    dw_service_specific_exit_code: Dword,
    dw_check_point: Dword,
    dw_wait_hint: Dword,
}

#[repr(C)]
struct ServiceTableEntryW {
    lp_service_name: *mut u16,
    // SAFETY: the SCM invokes this system-ABI callback with its own argv storage.
    lp_service_proc: Option<unsafe extern "system" fn(Dword, *mut *mut u16)>,
}

#[repr(C)]
struct ServiceDescriptionW {
    lp_description: *mut u16,
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(
        lp_machine_name: *const u16,
        lp_database_name: *const u16,
        dw_desired_access: Dword,
    ) -> Handle;
    fn OpenServiceW(
        h_sc_manager: Handle,
        lp_service_name: *const u16,
        dw_desired_access: Dword,
    ) -> Handle;
    #[allow(clippy::too_many_arguments)]
    fn CreateServiceW(
        h_sc_manager: Handle,
        lp_service_name: *const u16,
        lp_display_name: *const u16,
        dw_desired_access: Dword,
        dw_service_type: Dword,
        dw_start_type: Dword,
        dw_error_control: Dword,
        lp_binary_path_name: *const u16,
        lp_load_order_group: *const u16,
        lpdw_tag_id: *mut Dword,
        lp_dependencies: *const u16,
        lp_service_start_name: *const u16,
        lp_password: *const u16,
    ) -> Handle;
    #[allow(clippy::too_many_arguments)]
    fn ChangeServiceConfigW(
        h_service: Handle,
        dw_service_type: Dword,
        dw_start_type: Dword,
        dw_error_control: Dword,
        lp_binary_path_name: *const u16,
        lp_load_order_group: *const u16,
        lpdw_tag_id: *mut Dword,
        lp_dependencies: *const u16,
        lp_service_start_name: *const u16,
        lp_password: *const u16,
        lp_display_name: *const u16,
    ) -> Bool;
    fn ChangeServiceConfig2W(
        h_service: Handle,
        dw_info_level: Dword,
        lp_info: *const c_void,
    ) -> Bool;
    fn StartServiceW(
        h_service: Handle,
        dw_num_service_args: Dword,
        lp_service_arg_vectors: *const *const u16,
    ) -> Bool;
    fn ControlService(
        h_service: Handle,
        dw_control: Dword,
        lp_service_status: *mut ServiceStatus,
    ) -> Bool;
    fn QueryServiceStatus(h_service: Handle, lp_service_status: *mut ServiceStatus) -> Bool;
    fn DeleteService(h_service: Handle) -> Bool;
    fn CloseServiceHandle(h_sc_object: Handle) -> Bool;

    fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> Bool;
    fn RegisterServiceCtrlHandlerExW(
        lp_service_name: *const u16,
        // SAFETY: the system-ABI handler receives borrowed SCM event and context pointers.
        lp_handler_proc: unsafe extern "system" fn(Dword, Dword, *mut c_void, *mut c_void) -> Dword,
        lp_context: *mut c_void,
    ) -> ServiceStatusHandle;
    fn SetServiceStatus(
        h_service_status: ServiceStatusHandle,
        lp_service_status: *const ServiceStatus,
    ) -> Bool;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> Dword;
    fn MoveFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        dw_flags: Dword,
    ) -> Bool;
}

struct ScHandle(Handle);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: ScHandle uniquely owns a handle returned by the SCM APIs.
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

fn last_error() -> Dword {
    // SAFETY: GetLastError reads only thread-local state on the calling thread.
    unsafe { GetLastError() }
}

// For source-controlled service labels. Dynamic paths use path_to_wide instead.
fn to_wide(s: &'static str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn path_to_wide(p: &Path) -> Result<Vec<u16>, String> {
    let mut wide: Vec<_> = p.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err("Service path contains an interior NUL".into());
    }
    wide.push(0);
    Ok(wide)
}

static SERVICE_SHUTDOWN: OnceLock<Arc<Notify>> = OnceLock::new();
static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

fn report_service_status(current_state: Dword, exit_code: Dword, wait_hint_ms: Dword) {
    let Some(&raw_handle) = STATUS_HANDLE.get() else {
        return;
    };
    let accepted = if current_state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = ServiceStatus {
        dw_service_type: SERVICE_WIN32_OWN_PROCESS,
        dw_current_state: current_state,
        dw_controls_accepted: accepted,
        dw_win32_exit_code: exit_code,
        dw_service_specific_exit_code: 0,
        dw_check_point: if matches!(current_state, SERVICE_START_PENDING | SERVICE_STOP_PENDING) {
            1
        } else {
            0
        },
        dw_wait_hint: wait_hint_ms,
    };
    // SAFETY: the SCM owns the non-null registered status handle for this
    // service lifetime. The initialized SERVICE_STATUS is borrowed for this call.
    unsafe {
        SetServiceStatus(raw_handle as ServiceStatusHandle, &status);
    }
}

// SAFETY: SCM supplies the control code. Neither optional event data nor the
// null context passed during registration is dereferenced or retained.
unsafe extern "system" fn service_ctrl_handler(
    dw_control: Dword,
    _dw_event_type: Dword,
    _lp_event_data: *mut c_void,
    _lp_context: *mut c_void,
) -> Dword {
    match dw_control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_service_status(SERVICE_STOP_PENDING, NO_ERROR, 5000);
            if let Some(notify) = SERVICE_SHUTDOWN.get() {
                notify.notify_waiters();
                // Keep the stop request even if the server is still starting.
                notify.notify_one();
            }
            NO_ERROR
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

// SAFETY: registered in the dispatcher table with the SCM entry-point ABI.
// The argv storage belongs to the SCM and is never accessed.
unsafe extern "system" fn service_main(_argc: Dword, _argv: *mut *mut u16) {
    let name_wide = to_wide(SERVICE_NAME);
    // SAFETY: the constant service name is NUL-terminated and live here.
    // The callback has static lifetime and requires no context pointer.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(
            name_wide.as_ptr(),
            service_ctrl_handler,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() {
        return;
    }
    let _ = STATUS_HANDLE.set(handle as usize);
    let shutdown = SERVICE_SHUTDOWN
        .get_or_init(|| Arc::new(Notify::new()))
        .clone();

    report_service_status(SERVICE_START_PENDING, NO_ERROR, 5000);

    let root = helper_install_root();
    let policy_path = root.join("policy.json");
    let policy = match std::fs::read_to_string(&policy_path)
        .map_err(|e| format!("read policy.json: {e}"))
        .and_then(|s| {
            serde_json::from_str::<HelperPolicy>(&s).map_err(|e| format!("parse policy.json: {e}"))
        }) {
        Ok(p) => p,
        Err(_) => {
            report_service_status(SERVICE_STOPPED, 1, 0);
            return;
        }
    };

    if policy.protocol_version != HELPER_PROTOCOL_VERSION
        || validate_windows_sid(&policy.owner_sid).is_err()
    {
        report_service_status(SERVICE_STOPPED, 1, 0);
        return;
    }

    let cfg = HelperServerConfig {
        pipe_name: HELPER_PIPE_NAME.to_string(),
        cores_dir: root.join("cores"),
        runtime_dir: root.join("runtime"),
        policy,
        apply_admin_acl: true,
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => {
            report_service_status(SERVICE_STOPPED, 1, 0);
            return;
        }
    };

    let res = rt.block_on(run_helper_pipe_server_with_ready(cfg, shutdown, || {
        report_service_status(SERVICE_RUNNING, NO_ERROR, 0);
    }));
    let exit_code = if res.is_ok() { NO_ERROR } else { 1 };
    report_service_status(SERVICE_STOPPED, exit_code, 0);
}

pub fn run_service_mode() -> Result<(), String> {
    let mut name_wide = to_wide(SERVICE_NAME);
    let table = [
        ServiceTableEntryW {
            lp_service_name: name_wide.as_mut_ptr(),
            lp_service_proc: Some(service_main),
        },
        ServiceTableEntryW {
            lp_service_name: std::ptr::null_mut(),
            lp_service_proc: None,
        },
    ];
    // SAFETY: table ends with a null sentinel. It and the NUL-terminated
    // name outlive the blocking dispatcher call, and service_main is static.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err(format!(
            "StartServiceCtrlDispatcherW failed (error {})",
            last_error()
        ));
    }
    Ok(())
}

fn stop_existing_service(svc: &ScHandle) -> Result<(), String> {
    let mut status = ServiceStatus {
        dw_service_type: 0,
        dw_current_state: 0,
        dw_controls_accepted: 0,
        dw_win32_exit_code: 0,
        dw_service_specific_exit_code: 0,
        dw_check_point: 0,
        dw_wait_hint: 0,
    };
    // SAFETY: the borrowed ScHandle keeps the service open. status is an
    // exclusively borrowed C-layout output buffer for both synchronous calls.
    unsafe {
        if QueryServiceStatus(svc.0, &mut status) == 0 {
            return Err(format!(
                "QueryServiceStatus failed (error {})",
                last_error()
            ));
        }
        if status.dw_current_state == SERVICE_STOPPED {
            return Ok(());
        }
        let _ = ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status);
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut delay = Duration::from_millis(150);
    while Instant::now() < deadline {
        std::thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
        delay = (delay * 2).min(Duration::from_secs(1));
        // SAFETY: svc still borrows the open service and status is writable.
        unsafe {
            if QueryServiceStatus(svc.0, &mut status) != 0
                && status.dw_current_state == SERVICE_STOPPED
            {
                return Ok(());
            }
        }
    }
    Err("Timed out waiting for NovaProxyHelper service to stop before upgrade".to_string())
}

fn ensure_regular_source_file(path: &Path, label: &str) -> Result<PathBuf, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("{label} '{}' is not accessible: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{label} '{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    std::fs::canonicalize(path).map_err(|e| format!("Failed to canonicalize {label} path: {e}"))
}

fn copy_with_admin_acl(src: &Path, dst: &Path) -> Result<(), String> {
    let tmp = dst.with_extension("tmp");
    std::fs::copy(src, &tmp).map_err(|e| {
        format!(
            "Failed copying '{}' -> '{}': {e}",
            src.display(),
            dst.display()
        )
    })?;
    let _ = apply_windows_sddl_dacl(&tmp, HELPER_ADMIN_ONLY_FILE_SDDL);
    novaproxy_lib::storage::atomic::replace_file_safely(&tmp, dst)
        .map_err(|e| format!("Failed replacing '{}': {e}", dst.display()))?;
    apply_windows_sddl_dacl(dst, HELPER_ADMIN_ONLY_FILE_SDDL)
        .map_err(|e| format!("Failed setting admin-only ACL on '{}': {e}", dst.display()))?;
    Ok(())
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find_map(|w| (w[0] == flag).then(|| w[1].clone()))
}

pub fn run_install(args: &[String]) -> Result<(), String> {
    if !is_elevated() {
        return Err("Installing NovaProxyHelper requires Administrator privileges".to_string());
    }

    let owner_sid = parse_flag_value(args, "--owner-sid")
        .ok_or_else(|| "Missing required --owner-sid argument".to_string())?;
    validate_windows_sid(&owner_sid)?;

    let work_dir_raw = parse_flag_value(args, "--work-dir")
        .ok_or_else(|| "Missing required --work-dir argument".to_string())?;
    let work_dir_path = PathBuf::from(&work_dir_raw);
    std::fs::create_dir_all(&work_dir_path).map_err(|e| {
        format!(
            "Failed creating work_dir '{}': {e}",
            work_dir_path.display()
        )
    })?;
    let work_meta = std::fs::symlink_metadata(&work_dir_path)
        .map_err(|e| format!("Failed inspecting work_dir: {e}"))?;
    if work_meta.file_type().is_symlink() || !work_meta.is_dir() {
        return Err("work_dir must be a real non-symlink directory".to_string());
    }
    let allowed_work_dir = std::fs::canonicalize(&work_dir_path)
        .map_err(|e| format!("Failed canonicalizing work_dir: {e}"))?;

    let singbox_src = parse_flag_value(args, "--sing-box")
        .ok_or_else(|| "Missing required --sing-box argument".to_string())?;
    let singbox_src = ensure_regular_source_file(Path::new(&singbox_src), "sing-box.exe")?;
    let mihomo_src = match parse_flag_value(args, "--mihomo") {
        Some(p) => Some(ensure_regular_source_file(Path::new(&p), "mihomo.exe")?),
        None => None,
    };
    let wintun_src = match parse_flag_value(args, "--wintun") {
        Some(p) => Some(ensure_regular_source_file(Path::new(&p), "wintun.dll")?),
        None => None,
    };

    let root = helper_install_root();
    let cores_dir = root.join("cores");
    let runtime_dir = root.join("runtime");
    let installed_helper = root.join("novaproxy-helper.exe");

    // Stop existing service before replacing binaries.
    // SAFETY: null names select the local default database. A successful
    // handle is transferred directly to ScHandle.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        return Err(format!("OpenSCManagerW failed (error {})", last_error()));
    }
    let scm = ScHandle(scm);
    let svc_name_wide = to_wide(SERVICE_NAME);
    // SAFETY: scm remains open and the terminated SERVICE_NAME buffer
    // is live during OpenServiceW. ScHandle takes ownership on success.
    let existing_raw = unsafe { OpenServiceW(scm.0, svc_name_wide.as_ptr(), SERVICE_ALL_ACCESS) };
    let existing = if existing_raw.is_null() {
        None
    } else {
        Some(ScHandle(existing_raw))
    };
    if let Some(ref svc) = existing {
        stop_existing_service(svc)?;
    }

    // Create admin-only protected directories.
    for dir in [&root, &cores_dir, &runtime_dir] {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Failed creating '{}': {e}", dir.display()))?;
        apply_windows_sddl_dacl(dir, HELPER_ADMIN_ONLY_DIR_SDDL)
            .map_err(|e| format!("Failed setting admin-only ACL on '{}': {e}", dir.display()))?;
    }

    // Copy helper binary (skip copy if running directly from destination path).
    let current_exe = std::env::current_exe().map_err(|e| format!("Resolve current_exe: {e}"))?;
    let cur_norm =
        novaproxy_lib::system::helper_protocol::normalize_windows_path_for_compare(&current_exe);
    let dst_norm = novaproxy_lib::system::helper_protocol::normalize_windows_path_for_compare(
        &installed_helper,
    );
    if cur_norm != dst_norm {
        copy_with_admin_acl(&current_exe, &installed_helper)?;
    }

    let mut core_hashes = BTreeMap::new();
    let singbox_dst = cores_dir.join("sing-box.exe");
    copy_with_admin_acl(&singbox_src, &singbox_dst)?;
    core_hashes.insert(
        "sing-box".to_string(),
        compute_file_sha256_sync(&singbox_dst).map_err(|e| format!("Hash sing-box.exe: {e}"))?,
    );

    let mihomo_dst = cores_dir.join("mihomo.exe");
    if let Some(m_src) = mihomo_src {
        copy_with_admin_acl(&m_src, &mihomo_dst)?;
        core_hashes.insert(
            "mihomo".to_string(),
            compute_file_sha256_sync(&mihomo_dst).map_err(|e| format!("Hash mihomo.exe: {e}"))?,
        );
    } else if mihomo_dst.is_file() {
        let _ = std::fs::remove_file(&mihomo_dst);
    }

    if let Some(w_src) = wintun_src {
        let wintun_dst = cores_dir.join("wintun.dll");
        copy_with_admin_acl(&w_src, &wintun_dst)?;
    }

    let policy = HelperPolicy {
        protocol_version: HELPER_PROTOCOL_VERSION,
        helper_version: env!("CARGO_PKG_VERSION").to_string(),
        owner_sid,
        owner_uid: None,
        allowed_work_dir: allowed_work_dir.to_string_lossy().to_string(),
        core_hashes,
    };
    let policy_path = root.join("policy.json");
    let policy_bytes =
        serde_json::to_vec_pretty(&policy).map_err(|e| format!("Serialize policy.json: {e}"))?;
    atomic_write_file(&policy_path, &policy_bytes)
        .map_err(|e| format!("Write policy.json: {e}"))?;
    apply_windows_sddl_dacl(&policy_path, HELPER_ADMIN_ONLY_FILE_SDDL)
        .map_err(|e| format!("Protect policy.json ACL: {e}"))?;

    let mut bin_cmd = OsString::from("\"");
    bin_cmd.push(&installed_helper);
    bin_cmd.push("\" service");
    let bin_cmd_wide = path_to_wide(Path::new(&bin_cmd))?;
    let display_wide = to_wide("NovaProxy TUN Helper Service");

    let svc = if let Some(existing_svc) = existing {
        // SAFETY: existing_svc owns the service. Command and display names
        // are NUL-terminated and borrowed until the call returns. Unchanged
        // optional settings permit null pointers.
        let ok = unsafe {
            ChangeServiceConfigW(
                existing_svc.0,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_NO_CHANGE,
                bin_cmd_wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                display_wide.as_ptr(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "ChangeServiceConfigW failed (error {})",
                last_error()
            ));
        }
        existing_svc
    } else {
        // SAFETY: scm owns the manager handle. Name, display and command
        // buffers are live and terminated. Optional inputs are null and
        // the new service handle is transferred to ScHandle on success.
        let created = unsafe {
            CreateServiceW(
                scm.0,
                svc_name_wide.as_ptr(),
                display_wide.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_cmd_wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if created.is_null() {
            return Err(format!("CreateServiceW failed (error {})", last_error()));
        }
        ScHandle(created)
    };

    let mut desc_wide = to_wide(
            "Privileged helper service allowing NovaProxy to manage TUN virtual adapters without running the desktop UI elevated.",
        );
    let desc = ServiceDescriptionW {
        lp_description: desc_wide.as_mut_ptr(),
    };
    // SAFETY: the info level selects SERVICE_DESCRIPTIONW. desc and the
    // NUL-terminated text it references live through this synchronous call.
    unsafe {
        let _ = ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&desc as *const ServiceDescriptionW).cast::<c_void>(),
        );
    }

    // SAFETY: svc is open. A zero argument count permits a null argv pointer.
    let started = unsafe { StartServiceW(svc.0, 0, std::ptr::null()) };
    if started == 0 {
        let err = last_error();
        const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
        if err != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!("StartServiceW failed (error {err})"));
        }
    }

    let mut status = ServiceStatus {
        dw_service_type: 0,
        dw_current_state: 0,
        dw_controls_accepted: 0,
        dw_win32_exit_code: 0,
        dw_service_specific_exit_code: 0,
        dw_check_point: 0,
        dw_wait_hint: 0,
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut delay = Duration::from_millis(150);
    while Instant::now() < deadline {
        // SAFETY: svc owns this service handle and status is a writable SERVICE_STATUS.
        unsafe {
            if QueryServiceStatus(svc.0, &mut status) != 0
                && status.dw_current_state == SERVICE_RUNNING
            {
                return Ok(());
            }
        }
        std::thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
        delay = (delay * 2).min(Duration::from_secs(1));
    }
    Err("Timed out waiting for NovaProxyHelper service to enter RUNNING state".to_string())
}

pub fn run_uninstall() -> Result<(), String> {
    if !is_elevated() {
        return Err("Uninstalling NovaProxyHelper requires Administrator privileges".to_string());
    }

    // SAFETY: null names select the local default database. A successful
    // handle is transferred directly to ScHandle.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        return Err(format!("OpenSCManagerW failed (error {})", last_error()));
    }
    let scm = ScHandle(scm);
    let svc_name_wide = to_wide(SERVICE_NAME);
    // SAFETY: scm remains open and the terminated SERVICE_NAME buffer
    // is live during OpenServiceW. ScHandle takes ownership on success.
    let svc_raw = unsafe { OpenServiceW(scm.0, svc_name_wide.as_ptr(), SERVICE_ALL_ACCESS) };
    if svc_raw.is_null() {
        let err = last_error();
        if err != ERROR_SERVICE_DOES_NOT_EXIST {
            return Err(format!("OpenServiceW failed (error {err})"));
        }
    } else {
        let svc = ScHandle(svc_raw);
        if let Err(err) = stop_existing_service(&svc) {
            eprintln!("Warning during uninstall: {err}; proceeding to mark service for deletion");
        }
        // SAFETY: svc is an open service handle and remains owned until Drop.
        let ok = unsafe { DeleteService(svc.0) };
        if ok == 0 {
            let err = last_error();
            const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
            if err != ERROR_SERVICE_DOES_NOT_EXIST && err != ERROR_SERVICE_MARKED_FOR_DELETE {
                return Err(format!("DeleteService failed (error {err})"));
            }
        }
    }

    let root = helper_install_root();
    if root.exists() && std::fs::remove_dir_all(&root).is_err() {
        // If executing from inside the install root itself, remove siblings and schedule
        // delayed removal of the remaining locked binary/dir on reboot.
        let self_exe = std::env::current_exe().ok();
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let _ = std::fs::remove_dir_all(&p);
                } else {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        if let Some(exe) = self_exe.filter(|exe| exe.parent() == Some(root.as_path())) {
            let exe_w = path_to_wide(&exe)?;
            // SAFETY: exe_w is a live terminated path. Null destination with
            // MOVEFILE_DELAY_UNTIL_REBOOT requests removal at reboot.
            unsafe {
                let _ = MoveFileExW(
                    exe_w.as_ptr(),
                    std::ptr::null(),
                    MOVEFILE_DELAY_UNTIL_REBOOT,
                );
            }
        }
        let root_w = path_to_wide(&root)?;
        // SAFETY: the terminated directory path is live and null destination
        // requests removal of the empty directory at reboot.
        unsafe {
            let _ = MoveFileExW(
                root_w.as_ptr(),
                std::ptr::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            );
        }
    }
    Ok(())
}
