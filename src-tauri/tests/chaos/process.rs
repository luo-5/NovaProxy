//! Exercise the real Linux process supervisor without installing a proxy core.
//! The child uses only Python 3's standard library. Its only TCP socket is a
//! disposable loopback listener for the manager's normal readiness check.
use novaproxy_lib::{
    core::{CoreEventSink, CoreLifecycleState, CoreManager, CoreStartRequest, CoreStatusInfo},
    model::CoreType,
    monitor::CoreLogEntry,
};
use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::Write,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, time::timeout};

// A private FIFO is ready before the TCP listener. The child only signals
// itself, so even an already-exited or recycled PID cannot target another job.
const CORE: &str = r#"#!/usr/bin/python3 -I
import json, os, signal, socket, sys

signal.alarm(20)
with open(sys.argv[3], encoding="utf-8") as config:
    inbound = json.load(config)["inbounds"][0]
if inbound["listen"] != "127.0.0.1":
    sys.exit(2)
if sys.argv[1] == "check":
    sys.exit(0)
if sys.argv[1] != "run":
    sys.exit(2)

fifo = f"crash-{os.getpid()}"
os.mkfifo(fifo, 0o600)
fd = os.open(fifo, os.O_RDWR)
with socket.socket() as listener:
    listener.bind(("127.0.0.1", inbound["listen_port"]))
    listener.listen()
    if os.read(fd, 1) == b"!":
        os.kill(os.getpid(), signal.SIGKILL)
"#;

struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Events(mpsc::UnboundedSender<CoreStatusInfo>);

impl CoreEventSink for Events {
    fn on_log(&self, _: &CoreLogEntry) {}

    fn on_status_change(&self, status: &CoreStatusInfo) {
        let _ = self.0.send(status.clone());
    }
}

#[tokio::test]
async fn sigkill_recovers_three_times_then_opens_the_one_minute_breaker() {
    let path = std::env::temp_dir().join(format!("novaproxy-chaos-{}", uuid::Uuid::new_v4()));
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    let work = WorkDir(path.clone());
    let binary = path.join(CoreType::SingBox.binary_name());
    fs::write(&binary, CORE).unwrap();
    fs::set_permissions(&binary, Permissions::from_mode(0o700)).unwrap();

    let manager = CoreManager::new(&path, &path);
    manager.set_auto_heal(true);
    let (send, mut events) = mpsc::unbounded_channel();
    manager.set_event_sink(Arc::new(Events(send)));
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let request = CoreStartRequest {
        core_type: Some(CoreType::SingBox),
        mixed_port: Some(port),
        auto_port_fallback: Some(true),
        ..Default::default()
    };

    // The entire sequence, including the real 1, 2 and 4 second backoffs, must
    // finish inside one crash window. Event delivery preserves short transitions.
    let result = timeout(Duration::from_secs(40), async {
        manager
            .start(request)
            .await
            .expect("start isolated test process");
        let mut pids = Vec::new();
        let mut earliest_restart = Instant::now();
        for crash in 1..=4 {
            let starting = events.recv().await.unwrap();
            assert!(matches!(starting.lifecycle, CoreLifecycleState::Starting));
            assert!(Instant::now() >= earliest_restart, "retry skipped backoff");
            let running = events.recv().await.unwrap();
            assert!(matches!(running.lifecycle, CoreLifecycleState::Running));
            assert_eq!(
                manager.is_config_dirty(),
                crash > 1,
                "replaying a cached request must not mark later DB edits as applied"
            );
            let pid = running.pid.expect("live child");
            assert!(pid > 1 && pid != std::process::id() && !pids.contains(&pid));
            pids.push(pid);
            assert!(path.join("runtime_sing-box.json").is_file());

            earliest_restart = Instant::now() + Duration::from_secs(1 << (crash - 1));
            OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path.join(format!("crash-{pid}")))
                .unwrap()
                .write_all(b"!")
                .unwrap();
            let exited = timeout(Duration::from_secs(3), events.recv())
                .await
                .expect("SIGKILL must be observed before the child's fallback alarm")
                .unwrap();
            assert!(matches!(
                exited.lifecycle,
                CoreLifecycleState::Crashed {
                    exit_code: None,
                    ..
                }
            ));
            assert!(exited.pid.is_none() && exited.upstream_pid.is_none());
            assert_no_live_endpoints(&exited);
            if crash == 1 {
                manager.mark_config_dirty();
            }
            assert!(
                !PathBuf::from(format!("/proc/{pid}")).exists(),
                "child must be reaped"
            );
            assert_eq!(manager.telemetry().summarize(None).crash_count, crash);
        }

        // Outwait the longest retry and verify the suspension event and cleanup.
        assert!(timeout(Duration::from_secs(5), events.recv())
            .await
            .is_err());
        assert!(matches!(
            manager.status().lifecycle,
            CoreLifecycleState::Crashed { .. }
        ));
        assert_eq!(manager.telemetry().summarize(None).total_core_starts, 4);
        assert!(manager.logs(None, None).iter().any(|entry| {
            entry.message.contains("4 times in 60s")
                && entry.message.contains("Auto-recovery suspended")
        }));
        assert!(!path.join("runtime_sing-box.json").exists());
    })
    .await;
    let stopped = timeout(Duration::from_secs(5), manager.stop())
        .await
        .expect("stop deadline")
        .unwrap();
    assert!(matches!(stopped.lifecycle, CoreLifecycleState::Stopped));
    assert!(stopped.pid.is_none() && stopped.upstream_pid.is_none());
    drop(manager);
    drop(work);
    assert!(!path.exists());
    result.expect("recovery must finish within one minute");
}

#[tokio::test]
async fn cancelled_preflight_scrubs_config_before_queued_restarts() {
    let path = std::env::temp_dir().join(format!("novaproxy-cancel-{}", uuid::Uuid::new_v4()));
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    let _work = WorkDir(path.clone());
    let binary = path.join(CoreType::SingBox.binary_name());
    fs::write(&binary, "#!/bin/sh\nexec sleep 20\n").unwrap();
    fs::set_permissions(&binary, Permissions::from_mode(0o700)).unwrap();
    let manager = CoreManager::new(&path, &path);
    let config = path.join("runtime_sing-box.json");
    let request = CoreStartRequest {
        core_type: Some(CoreType::SingBox),
        mixed_port: Some(
            TcpListener::bind(("127.0.0.1", 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port(),
        ),
        auto_port_fallback: Some(true),
        ..Default::default()
    };

    timeout(Duration::from_secs(15), async {
        for _ in 0..5 {
            let mut start = manager.start(request.clone());
            tokio::select! {
                biased;
                result = &mut start => panic!("preflight completed unexpectedly: {result:?}"),
                _ = async { while !config.is_file() { tokio::task::yield_now().await; } } => {}
            }
            assert_eq!(manager.status().lifecycle, CoreLifecycleState::Starting);
            drop(start);
            assert!(!config.exists(), "cancelled check left its runtime config");
            assert_eq!(manager.status().lifecycle, CoreLifecycleState::Stopped);
        }

        fs::write(&binary, CORE).unwrap();
        let mut previous = None;
        for _ in 0..5 {
            let (started, stopped, stopped_again) = tokio::join!(
                biased;
                manager.start(request.clone()), manager.stop(), manager.stop()
            );
            let running = started.unwrap();
            assert!(running.instance_id.is_some() && running.instance_id != previous);
            previous = running.instance_id;
            for status in [stopped.unwrap(), stopped_again.unwrap()] {
                assert_eq!(status.lifecycle, CoreLifecycleState::Stopped);
                assert!(status.instance_id.is_none() && status.ruleset_phase.is_none());
                assert!(status.pid.is_none());
                assert_no_live_endpoints(&status);
            }
            assert!(!config.exists());
            TcpListener::bind(("127.0.0.1", running.actual_mixed_port.unwrap())).unwrap();
        }
    })
    .await
    .expect("cancel and restart stress loop");
}

fn assert_no_live_endpoints(status: &CoreStatusInfo) {
    assert_eq!(status.actual_mixed_port, None);
    assert_eq!(status.actual_clash_api_port, None);
    assert_eq!(status.local_sysproxy_port, None);
    assert_eq!(status.relay_port, None);
    assert_eq!(status.started_at, None);
    assert!(!status.port_reassigned);
    assert!(status.config_path.is_none());
}
