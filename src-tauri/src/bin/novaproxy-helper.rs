//! Independent Windows TUN privilege service (`NovaProxyHelper`).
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
mod macos_service {
    use novaproxy_lib::storage::atomic::atomic_write_file;
    use novaproxy_lib::system::helper_protocol::{
        helper_core_binary_name_for_platform, helper_install_root, render_macos_launchdaemon_plist,
        HelperPolicy, HELPER_PROTOCOL_VERSION, MACOS_HELPER_BIN_PATH, MACOS_HELPER_LABEL,
        MACOS_HELPER_LOG_DIR, MACOS_HELPER_PLIST_PATH, MACOS_HELPER_SOCKET_PATH,
    };
    use novaproxy_lib::system::helper_server::{run_helper_pipe_server, HelperServerConfig};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Notify;

    fn is_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
        let perms = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(path, perms)
            .map_err(|e| format!("Failed to chmod {:o} on {}: {e}", mode, path.display()))
    }

    fn copy_exec_file(src: &Path, dst: &Path) -> Result<String, String> {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(src)
            .map_err(|e| format!("Source '{}' unavailable (or symlink): {e}", src.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("Stat '{}': {e}", src.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "Refusing to install non-regular file: {}",
                src.display()
            ));
        }
        let mut data = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut data)
            .map_err(|e| format!("Read '{}': {e}", src.display()))?;
        let hash = hex::encode(Sha256::digest(&data));
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Create dir '{}': {e}", parent.display()))?;
        }
        atomic_write_file(dst, &data).map_err(|e| format!("Write '{}': {e}", dst.display()))?;
        set_mode(dst, 0o755)?;
        Ok(hash)
    }

    fn run_service() -> Result<(), String> {
        if !is_root() {
            return Err("novaproxy-helper service must run as root via LaunchDaemon".to_string());
        }
        let root = helper_install_root();
        let policy_path = root.join("policy.json");
        let policy_raw = std::fs::read_to_string(&policy_path).map_err(|e| {
            format!(
                "Failed to read helper policy '{}': {e}",
                policy_path.display()
            )
        })?;
        let policy: HelperPolicy = serde_json::from_str(&policy_raw)
            .map_err(|e| format!("Failed to parse helper policy: {e}"))?;
        if policy.protocol_version != HELPER_PROTOCOL_VERSION {
            return Err(format!(
                "Unsupported helper policy protocol version {} (expected {})",
                policy.protocol_version, HELPER_PROTOCOL_VERSION
            ));
        }
        let cfg = HelperServerConfig {
            pipe_name: MACOS_HELPER_SOCKET_PATH.to_string(),
            cores_dir: root.join("cores"),
            runtime_dir: root.join("runtime"),
            policy,
        };

        let shutdown = Arc::new(Notify::new());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to build helper tokio runtime: {e}"))?;

        rt.block_on(async {
            use tokio::signal::unix::{signal, SignalKind};
            // Register both handlers before opening the socket. No polling thread is needed.
            let mut term = signal(SignalKind::terminate())
                .map_err(|e| format!("Failed to listen for SIGTERM: {e}"))?;
            let mut interrupt = signal(SignalKind::interrupt())
                .map_err(|e| format!("Failed to listen for SIGINT: {e}"))?;
            let watcher = shutdown.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = term.recv() => (),
                    _ = interrupt.recv() => (),
                }
                watcher.notify_waiters();
                watcher.notify_one();
            });
            run_helper_pipe_server(cfg, shutdown)
                .await
                .map_err(|e| format!("Helper Unix socket server exited with error: {e}"))
        })
    }

    fn run_install(args: &[String]) -> Result<(), String> {
        if !is_root() {
            return Err(
                "Administrator (root) privileges are required to install com.novaproxy.helper"
                    .to_string(),
            );
        }
        let mut owner_uid: Option<u32> = None;
        let mut work_dir: Option<PathBuf> = None;
        let mut singbox_src: Option<PathBuf> = None;
        let mut mihomo_src: Option<PathBuf> = None;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--owner-uid" => {
                    let raw = args
                        .get(i + 1)
                        .ok_or_else(|| "Missing value for --owner-uid".to_string())?;
                    owner_uid = Some(
                        raw.parse::<u32>()
                            .map_err(|_| format!("Invalid --owner-uid value: '{raw}'"))?,
                    );
                    i += 2;
                }
                "--work-dir" => {
                    let raw = args
                        .get(i + 1)
                        .ok_or_else(|| "Missing value for --work-dir".to_string())?;
                    work_dir = Some(PathBuf::from(raw));
                    i += 2;
                }
                "--sing-box" => {
                    let raw = args
                        .get(i + 1)
                        .ok_or_else(|| "Missing value for --sing-box".to_string())?;
                    singbox_src = Some(PathBuf::from(raw));
                    i += 2;
                }
                "--mihomo" => {
                    let raw = args
                        .get(i + 1)
                        .ok_or_else(|| "Missing value for --mihomo".to_string())?;
                    mihomo_src = Some(PathBuf::from(raw));
                    i += 2;
                }
                other => return Err(format!("Unknown install argument: '{other}'")),
            }
        }

        let owner_uid = owner_uid.ok_or_else(|| "--owner-uid is required".to_string())?;
        let work_dir = work_dir.ok_or_else(|| "--work-dir is required".to_string())?;
        let wd_meta = std::fs::symlink_metadata(&work_dir)
            .map_err(|e| format!("--work-dir '{}' unavailable: {e}", work_dir.display()))?;
        if wd_meta.file_type().is_symlink() || !wd_meta.is_dir() {
            return Err(format!(
                "--work-dir '{}' must be a regular non-symlink directory",
                work_dir.display()
            ));
        }
        let allowed_work_dir = std::fs::canonicalize(&work_dir)
            .map_err(|e| format!("Invalid --work-dir '{}': {e}", work_dir.display()))?;
        if singbox_src.is_none() && mihomo_src.is_none() {
            return Err("At least one of --sing-box or --mihomo must be provided".to_string());
        }

        let root = helper_install_root();
        let cores_dir = root.join("cores");
        let runtime_dir = root.join("runtime");
        std::fs::create_dir_all(&cores_dir).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&runtime_dir).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(MACOS_HELPER_LOG_DIR).map_err(|e| e.to_string())?;
        set_mode(&root, 0o755)?;
        set_mode(&cores_dir, 0o755)?;
        set_mode(&runtime_dir, 0o700)?;

        let self_exe = std::env::current_exe()
            .map_err(|e| format!("Failed to locate current helper binary: {e}"))?;
        let installed_bin = PathBuf::from(MACOS_HELPER_BIN_PATH);
        let _ = copy_exec_file(&self_exe, &installed_bin)?;

        let mut core_hashes = BTreeMap::new();
        let sb_bin_name =
            helper_core_binary_name_for_platform(novaproxy_lib::model::CoreType::SingBox, false)?;
        if let Some(sb) = singbox_src {
            let hash = copy_exec_file(&sb, &cores_dir.join(sb_bin_name))?;
            core_hashes.insert("sing-box".to_string(), hash);
        } else {
            let _ = std::fs::remove_file(cores_dir.join(sb_bin_name));
        }
        let mh_bin_name =
            helper_core_binary_name_for_platform(novaproxy_lib::model::CoreType::Mihomo, false)?;
        if let Some(mh) = mihomo_src {
            let hash = copy_exec_file(&mh, &cores_dir.join(mh_bin_name))?;
            core_hashes.insert("mihomo".to_string(), hash);
        } else {
            let _ = std::fs::remove_file(cores_dir.join(mh_bin_name));
        }

        let policy = HelperPolicy {
            protocol_version: HELPER_PROTOCOL_VERSION,
            helper_version: env!("CARGO_PKG_VERSION").to_string(),
            owner_sid: String::new(),
            owner_uid: Some(owner_uid),
            allowed_work_dir: allowed_work_dir.to_string_lossy().to_string(),
            core_hashes,
        };
        let policy_path = root.join("policy.json");
        let policy_bytes = serde_json::to_vec_pretty(&policy)
            .map_err(|e| format!("Serialize policy.json: {e}"))?;
        atomic_write_file(&policy_path, &policy_bytes)
            .map_err(|e| format!("Write policy.json: {e}"))?;
        set_mode(&policy_path, 0o600)?;

        let plist_path = PathBuf::from(MACOS_HELPER_PLIST_PATH);
        let plist_xml =
            render_macos_launchdaemon_plist(MACOS_HELPER_BIN_PATH, MACOS_HELPER_LOG_DIR);
        atomic_write_file(&plist_path, plist_xml.as_bytes())
            .map_err(|e| format!("Write LaunchDaemon plist: {e}"))?;
        set_mode(&plist_path, 0o644)?;

        let _ = std::process::Command::new("launchctl")
            .args(["bootout", &format!("system/{MACOS_HELPER_LABEL}")])
            .status();
        let mut last_boot_err = String::new();
        let mut bootstrapped = false;
        for attempt in 0..4 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(250));
            }
            match std::process::Command::new("launchctl")
                .args(["bootstrap", "system", MACOS_HELPER_PLIST_PATH])
                .status()
            {
                Ok(st) if st.success() => {
                    bootstrapped = true;
                    break;
                }
                Ok(st) => {
                    last_boot_err = format!("launchctl bootstrap exited with {st}");
                }
                Err(e) => {
                    last_boot_err = format!("launchctl bootstrap failed: {e}");
                }
            }
        }
        if !bootstrapped {
            return Err(last_boot_err);
        }
        let _ = std::process::Command::new("launchctl")
            .args(["kickstart", "-k", &format!("system/{MACOS_HELPER_LABEL}")])
            .status();
        Ok(())
    }

    fn run_uninstall() -> Result<(), String> {
        if !is_root() {
            return Err(
                "Administrator (root) privileges are required to uninstall com.novaproxy.helper"
                    .to_string(),
            );
        }
        let _ = std::process::Command::new("launchctl")
            .args(["bootout", &format!("system/{MACOS_HELPER_LABEL}")])
            .status();
        for p in [
            MACOS_HELPER_PLIST_PATH,
            MACOS_HELPER_SOCKET_PATH,
            MACOS_HELPER_BIN_PATH,
        ] {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_dir_all(helper_install_root());
        Ok(())
    }

    pub fn entry() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let res = match args.first().map(String::as_str) {
            Some("--version") | Some("-V") => {
                println!("novaproxy-helper {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            Some("service") => run_service(),
            Some("install") => run_install(&args[1..]),
            Some("uninstall") => run_uninstall(),
            _ => Err(
                "Usage: novaproxy-helper <--version | service | install ... | uninstall>"
                    .to_string(),
            ),
        };
        if let Err(err) = res {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "macos")]
fn main() {
    macos_service::entry();
}

#[cfg(target_os = "windows")]
mod win_service {
    use novaproxy_lib::storage::atomic::{apply_windows_sddl_dacl, atomic_write_file};
    use novaproxy_lib::system::helper_protocol::{
        compute_file_sha256_sync, helper_install_root, validate_windows_sid, HelperPolicy,
        HELPER_ADMIN_ONLY_DIR_SDDL, HELPER_ADMIN_ONLY_FILE_SDDL, HELPER_PIPE_NAME,
        HELPER_PROTOCOL_VERSION,
    };
    use novaproxy_lib::system::helper_server::{run_helper_pipe_server, HelperServerConfig};
    use novaproxy_lib::system::is_elevated;
    use novaproxy_lib::system::service::SERVICE_NAME;
    use std::collections::BTreeMap;
    use std::ffi::c_void;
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
            lp_handler_proc: unsafe extern "system" fn(
                Dword,
                Dword,
                *mut c_void,
                *mut c_void,
            ) -> Dword,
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
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn path_to_wide(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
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
            dw_check_point: if matches!(current_state, SERVICE_START_PENDING | SERVICE_STOP_PENDING)
            {
                1
            } else {
                0
            },
            dw_wait_hint: wait_hint_ms,
        };
        unsafe {
            SetServiceStatus(raw_handle as ServiceStatusHandle, &status);
        }
    }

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
                }
                NO_ERROR
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    unsafe extern "system" fn service_main(_argc: Dword, _argv: *mut *mut u16) {
        let name_wide = to_wide(SERVICE_NAME);
        let handle = RegisterServiceCtrlHandlerExW(
            name_wide.as_ptr(),
            service_ctrl_handler,
            std::ptr::null_mut(),
        );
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
                serde_json::from_str::<HelperPolicy>(&s)
                    .map_err(|e| format!("parse policy.json: {e}"))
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

        report_service_status(SERVICE_RUNNING, NO_ERROR, 0);
        let res = rt.block_on(run_helper_pipe_server(cfg, shutdown));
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
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            return Err(format!(
                "StartServiceCtrlDispatcherW failed (error {})",
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }

    fn stop_existing_service(svc: Handle) -> Result<(), String> {
        let mut status = ServiceStatus {
            dw_service_type: 0,
            dw_current_state: 0,
            dw_controls_accepted: 0,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
        };
        unsafe {
            if QueryServiceStatus(svc, &mut status) == 0
                || status.dw_current_state == SERVICE_STOPPED
            {
                return Ok(());
            }
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut delay = Duration::from_millis(150);
        while Instant::now() < deadline {
            std::thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
            delay = (delay * 2).min(Duration::from_secs(1));
            unsafe {
                if QueryServiceStatus(svc, &mut status) != 0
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
        let scm =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            return Err(format!("OpenSCManagerW failed (error {})", unsafe {
                GetLastError()
            }));
        }
        let scm = ScHandle(scm);
        let svc_name_wide = to_wide(SERVICE_NAME);
        let existing_raw =
            unsafe { OpenServiceW(scm.0, svc_name_wide.as_ptr(), SERVICE_ALL_ACCESS) };
        let existing = if existing_raw.is_null() {
            None
        } else {
            Some(ScHandle(existing_raw))
        };
        if let Some(ref svc) = existing {
            stop_existing_service(svc.0)?;
        }

        // Create admin-only protected directories.
        for dir in [&root, &cores_dir, &runtime_dir] {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("Failed creating '{}': {e}", dir.display()))?;
            apply_windows_sddl_dacl(dir, HELPER_ADMIN_ONLY_DIR_SDDL).map_err(|e| {
                format!("Failed setting admin-only ACL on '{}': {e}", dir.display())
            })?;
        }

        // Copy helper binary (skip copy if running directly from destination path).
        let current_exe =
            std::env::current_exe().map_err(|e| format!("Resolve current_exe: {e}"))?;
        let cur_norm = novaproxy_lib::system::helper_protocol::normalize_windows_path_for_compare(
            &current_exe,
        );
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
            compute_file_sha256_sync(&singbox_dst)
                .map_err(|e| format!("Hash sing-box.exe: {e}"))?,
        );

        let mihomo_dst = cores_dir.join("mihomo.exe");
        if let Some(m_src) = mihomo_src {
            copy_with_admin_acl(&m_src, &mihomo_dst)?;
            core_hashes.insert(
                "mihomo".to_string(),
                compute_file_sha256_sync(&mihomo_dst)
                    .map_err(|e| format!("Hash mihomo.exe: {e}"))?,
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
        let policy_bytes = serde_json::to_vec_pretty(&policy)
            .map_err(|e| format!("Serialize policy.json: {e}"))?;
        atomic_write_file(&policy_path, &policy_bytes)
            .map_err(|e| format!("Write policy.json: {e}"))?;
        apply_windows_sddl_dacl(&policy_path, HELPER_ADMIN_ONLY_FILE_SDDL)
            .map_err(|e| format!("Protect policy.json ACL: {e}"))?;

        let bin_cmd = format!("\"{}\" service", installed_helper.to_string_lossy());
        let bin_cmd_wide = to_wide(&bin_cmd);
        let display_wide = to_wide("NovaProxy TUN Helper Service");

        let svc = if let Some(existing_svc) = existing {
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
                return Err(format!("ChangeServiceConfigW failed (error {})", unsafe {
                    GetLastError()
                }));
            }
            existing_svc
        } else {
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
                return Err(format!("CreateServiceW failed (error {})", unsafe {
                    GetLastError()
                }));
            }
            ScHandle(created)
        };

        let mut desc_wide = to_wide(
            "Privileged helper service allowing NovaProxy to manage TUN virtual adapters without running the desktop UI elevated.",
        );
        let desc = ServiceDescriptionW {
            lp_description: desc_wide.as_mut_ptr(),
        };
        unsafe {
            let _ = ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_DESCRIPTION,
                (&desc as *const ServiceDescriptionW).cast::<c_void>(),
            );
        }

        let started = unsafe { StartServiceW(svc.0, 0, std::ptr::null()) };
        if started == 0 {
            let err = unsafe { GetLastError() };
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
            return Err(
                "Uninstalling NovaProxyHelper requires Administrator privileges".to_string(),
            );
        }

        let scm =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            return Err(format!("OpenSCManagerW failed (error {})", unsafe {
                GetLastError()
            }));
        }
        let scm = ScHandle(scm);
        let svc_name_wide = to_wide(SERVICE_NAME);
        let svc_raw = unsafe { OpenServiceW(scm.0, svc_name_wide.as_ptr(), SERVICE_ALL_ACCESS) };
        if svc_raw.is_null() {
            let err = unsafe { GetLastError() };
            if err != ERROR_SERVICE_DOES_NOT_EXIST {
                return Err(format!("OpenServiceW failed (error {err})"));
            }
        } else {
            let svc = ScHandle(svc_raw);
            if let Err(err) = stop_existing_service(svc.0) {
                eprintln!(
                    "Warning during uninstall: {err}; proceeding to mark service for deletion"
                );
            }
            let ok = unsafe { DeleteService(svc.0) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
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
            if let Some(exe) = self_exe {
                let exe_w = path_to_wide(&exe);
                unsafe {
                    let _ = MoveFileExW(
                        exe_w.as_ptr(),
                        std::ptr::null(),
                        MOVEFILE_DELAY_UNTIL_REBOOT,
                    );
                }
            }
            let root_w = path_to_wide(&root);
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
}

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
