use super::*;
use crate::model::CoreType;
use crate::system::helper_protocol::{HelperLogStream, HelperPolicy, HELPER_PROTOCOL_VERSION};
use crate::system::helper_server::{run_helper_pipe_server, HelperServerConfig};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

fn test_pipe_name() -> String {
    format!(r"\\.\pipe\novaproxy-helper-test-{}", uuid::Uuid::new_v4())
}

fn copy_stub_singbox(dst_dir: &Path) -> Option<PathBuf> {
    let bundled = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores")
        .join("sing-box.exe");
    if !bundled.is_file() {
        return None;
    }
    let target = dst_dir.join("sing-box.exe");
    std::fs::copy(&bundled, &target).ok()?;
    Some(target)
}

fn minimal_singbox_config(port: u16) -> String {
    serde_json::json!({
        "log": { "level": "info" },
        "inbounds": [
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": port }
        ],
        "outbounds": [
            { "type": "direct", "tag": "direct" }
        ]
    })
    .to_string()
}

fn pick_free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn pid_is_alive(pid: u32) -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut std::ffi::c_void;
        fn GetExitCodeProcess(h_process: *mut std::ffi::c_void, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    // SAFETY: query rights suffice for GetExitCodeProcess, code is writable
    // and we close the non-null process handle exactly once after the query.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == STILL_ACTIVE
    }
}

#[tokio::test]
async fn test_helper_pipe_ping_and_fail_closed_validation() {
    let root = std::env::temp_dir().join(format!(
        "novaproxy_helper_int_ping_{}",
        uuid::Uuid::new_v4()
    ));
    let cores = root.join("cores");
    let runtime = root.join("runtime");
    let work = root.join("work");
    let other = root.join("other");
    std::fs::create_dir_all(&cores).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&other).unwrap();

    let pipe = test_pipe_name();
    let shutdown = Arc::new(Notify::new());
    let cfg = HelperServerConfig {
        pipe_name: pipe.clone(),
        cores_dir: cores,
        runtime_dir: runtime,
        policy: HelperPolicy {
            protocol_version: HELPER_PROTOCOL_VERSION,
            helper_version: "0.1.30-test".to_string(),
            owner_sid: String::new(),
            owner_uid: None,
            allowed_work_dir: work.to_string_lossy().to_string(),
            core_hashes: BTreeMap::new(),
        },
        apply_admin_acl: false,
    };
    let srv = tokio::spawn(run_helper_pipe_server(cfg, shutdown.clone()));
    tokio::time::sleep(Duration::from_millis(80)).await;

    let pong = ping_helper_on(&pipe, Duration::from_secs(2))
        .await
        .expect("ping should succeed");
    assert_eq!(pong.protocol_version, HELPER_PROTOCOL_VERSION);
    assert_eq!(pong.helper_version, "0.1.30-test");

    // Reject Xray
    let err_xray = HelperProcessHandle::spawn_on(
        &pipe,
        CoreType::Xray,
        "{}".to_string(),
        work.clone(),
        |_, _| {},
    )
    .await;
    assert!(err_xray.is_err());

    // Reject unauthorized work_dir
    let err_dir = HelperProcessHandle::spawn_on(
        &pipe,
        CoreType::SingBox,
        minimal_singbox_config(pick_free_port()),
        other,
        |_, _| {},
    )
    .await;
    assert!(err_dir.is_err());

    // Reject invalid JSON
    let err_json = HelperProcessHandle::spawn_on(
        &pipe,
        CoreType::SingBox,
        "not-json".to_string(),
        work,
        |_, _| {},
    )
    .await;
    assert!(err_json.is_err());

    shutdown.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_helper_pipe_streams_logs_stops_cleanly_and_reaps_on_eof() {
    let root = std::env::temp_dir().join(format!(
        "novaproxy_helper_int_life_{}",
        uuid::Uuid::new_v4()
    ));
    let cores = root.join("cores");
    let runtime = root.join("runtime");
    let work = root.join("work");
    std::fs::create_dir_all(&cores).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::create_dir_all(&work).unwrap();

    if copy_stub_singbox(&cores).is_none() {
        let _ = std::fs::remove_dir_all(&root);
        return;
    }

    let pipe = test_pipe_name();
    let shutdown = Arc::new(Notify::new());
    let cfg = HelperServerConfig {
        pipe_name: pipe.clone(),
        cores_dir: cores,
        runtime_dir: runtime.clone(),
        policy: HelperPolicy {
            protocol_version: HELPER_PROTOCOL_VERSION,
            helper_version: "0.1.30-test".to_string(),
            owner_sid: String::new(),
            owner_uid: None,
            allowed_work_dir: work.to_string_lossy().to_string(),
            core_hashes: BTreeMap::new(),
        },
        apply_admin_acl: false,
    };
    let srv = tokio::spawn(run_helper_pipe_server(cfg, shutdown.clone()));
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Graceful start -> stream logs -> Stop -> verify config scrubbed & process dead
    let logs = Arc::new(Mutex::new(Vec::<(HelperLogStream, String)>::new()));
    let logs_cb = logs.clone();
    let port1 = pick_free_port();
    let mut handle = HelperProcessHandle::spawn_on(
        &pipe,
        CoreType::SingBox,
        minimal_singbox_config(port1),
        work.clone(),
        move |stream, line| {
            logs_cb.lock().push((stream, line));
        },
    )
    .await
    .expect("helper start sing-box");
    let pid1 = handle.pid();
    assert!(pid1 > 0);

    let ready_deadline = Instant::now() + Duration::from_secs(5);
    let mut port_ok = false;
    while Instant::now() < ready_deadline {
        if tokio::net::TcpStream::connect(("127.0.0.1", port1))
            .await
            .is_ok()
        {
            port_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        port_ok,
        "helper-hosted sing-box must listen on port {port1}"
    );
    assert!(
        !logs.lock().is_empty(),
        "helper must stream live stdout/stderr logs"
    );

    handle.kill_and_wait(Duration::from_secs(3)).await;
    let stop_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < stop_deadline
        && (pid_is_alive(pid1) || runtime.join("runtime_sing-box.json").exists())
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!pid_is_alive(pid1), "sing-box must exit after Stop");
    assert!(
        !runtime.join("runtime_sing-box.json").exists(),
        "runtime config must be scrubbed on Stop"
    );

    // 2. Abrupt client disconnect (drop handle without Stop) -> server reaps child on EOF
    let port2 = pick_free_port();
    let handle2 = HelperProcessHandle::spawn_on(
        &pipe,
        CoreType::SingBox,
        minimal_singbox_config(port2),
        work,
        |_, _| {},
    )
    .await
    .expect("second helper start sing-box");
    let pid2 = handle2.pid();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(pid_is_alive(pid2));

    drop(handle2);
    let reap_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < reap_deadline
        && (pid_is_alive(pid2) || runtime.join("runtime_sing-box.json").exists())
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !pid_is_alive(pid2),
        "helper must kill core on abrupt client EOF"
    );
    assert!(
        !runtime.join("runtime_sing-box.json").exists(),
        "runtime config must be scrubbed on EOF reap"
    );

    shutdown.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    let _ = std::fs::remove_dir_all(&root);
}
