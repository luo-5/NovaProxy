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
    // SAFETY: geteuid has no pointer arguments or ownership preconditions.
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
    let policy_bytes =
        serde_json::to_vec_pretty(&policy).map_err(|e| format!("Serialize policy.json: {e}"))?;
    atomic_write_file(&policy_path, &policy_bytes)
        .map_err(|e| format!("Write policy.json: {e}"))?;
    set_mode(&policy_path, 0o600)?;

    let plist_path = PathBuf::from(MACOS_HELPER_PLIST_PATH);
    let plist_xml = render_macos_launchdaemon_plist(MACOS_HELPER_BIN_PATH, MACOS_HELPER_LOG_DIR);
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
            "Usage: novaproxy-helper <--version | service | install ... | uninstall>".to_string(),
        ),
    };
    if let Err(err) = res {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
