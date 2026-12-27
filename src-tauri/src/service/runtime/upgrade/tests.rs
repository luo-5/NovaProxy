//! The Linux CI core fixture runs the real validator and opens a loopback listener.
//! The staged wrapper can fail only check or only run, independently of version.
use super::*;
use crate::{
    core::{manager::RulesetPhase, updater::compute_file_sha256, CoreManager, SelectionReason},
    monitor::TrafficStatsRecorder,
    storage::Database,
    system::SystemProxyManager,
};
use std::fs;

fn state(root: &Path) -> AppState {
    let db = Database::open_in_memory().unwrap();
    AppState {
        core_manager: CoreManager::new(root.join("bin"), root.join("runtime")),
        sysproxy_manager: SystemProxyManager::new(),
        traffic_stats: TrafficStatsRecorder::new(db.clone()),
        db,
        app_data_dir: root.to_owned(),
        app_update_cancel: Default::default(),
        app_update_in_progress: Default::default(),
        exit_check_cancel: Default::default(),
        #[cfg(feature = "gui")]
        deep_link_tickets: Default::default(),
    }
}

fn check(core: CoreType) -> CoreUpdateCheckResult {
    CoreUpdateCheckResult {
        core,
        current_version: Some("previous".into()),
        latest_version: "trial".into(),
        has_update: true,
        download_url: "https://example.invalid/core".into(),
        asset_name: "core.zip".into(),
    }
}

fn assert_clean(state: &AppState) {
    for dir in [
        state.core_manager.work_dir().to_owned(),
        state.core_manager.cores_dir(),
    ] {
        for file in fs::read_dir(dir).unwrap().flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains("preflight")
                    && !name.ends_with(".rollback")
                    && !name.ends_with(".staging"),
                "{name}"
            );
        }
    }
}

fn fixture() -> Option<PathBuf> {
    let cores = std::env::var_os("NOVAPROXY_TEST_CORES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/cores"));
    if cores.join("sing-box").is_file() {
        return Some(cores);
    }
    assert!(
        std::env::var_os("NOVAPROXY_REQUIRE_CORES").is_none(),
        "sing-box required"
    );
    None
}

#[tokio::test]
async fn upgrade_checks_the_live_config_before_stop_and_recovers_a_failed_run() {
    let Some(cores) = fixture() else { return };
    let tmp = crate::test_support::WorkDir::new();
    let state = state(&tmp.0);
    let manager = &state.core_manager;
    let core = CoreType::SingBox;
    let target = manager.binary_path(core);
    let bin = manager.cores_dir();
    fs::create_dir(&bin).unwrap();
    let engine = bin.join("engine");
    fs::copy(cores.join("sing-box"), &engine).unwrap();
    fs::hard_link(&engine, &target).unwrap();
    let previous = compute_file_sha256(&target).unwrap();
    let updater = super::super::build_core_updater(&state);
    let original_lock = fs::read(tmp.0.join("cores.lock.json")).unwrap();
    let port = crate::core::process::find_available_port(29678, false).unwrap();
    let raw = default_minimal_singbox_config(port).replace("mixed-in", "live-only-tag");
    let started = manager
        .start(CoreStartRequest {
            core_type: Some(core),
            selection_reason: Some(SelectionReason::UserPreferred),
            config_json: Some(raw),
            mixed_port: Some(port),
            ..Default::default()
        })
        .await
        .unwrap();
    manager.mark_config_dirty();

    for step in ["reject", "fail-run", "success"] {
        let candidate = tmp.0.join("candidate");
        let script = r#"#!/bin/sh
set -eu
engine="$(dirname "$0")/engine"
if [ "$1" = check ]; then
  grep -q live-only-tag "$3"
  test "$(stat -c %a "$3")" = 600
  echo "$3" >> checked-paths
  if [ STEP = reject ]; then echo "password=fixture-only" >&2; exit 41; fi
fi
if [ "$1" = run ] && [ STEP = fail-run ]; then exit 42; fi
exec "$engine" "$@"
"#
        .replace("STEP", step);
        fs::write(&candidate, script).unwrap();
        let before = manager.status();
        let result = install_candidate((), &state, &updater, check(core), &candidate).await;
        let after = manager.status();
        assert_eq!(after.lifecycle, CoreLifecycleState::Running, "{result:?}");
        assert!(after.instance_id.is_some() && after.startup_timing.is_some());
        assert_eq!(after.selection_reason, Some(SelectionReason::UserPreferred));
        assert_eq!(after.ruleset_phase, Some(RulesetPhase::Complete));
        assert!(!after.ruleset_requires_restart);
        assert!(after.ruleset_warning.is_none() && after.ruleset_degraded_items.is_none());
        assert!(
            manager.is_config_dirty(),
            "an unapplied DB edit must stay dirty"
        );
        assert!(!candidate.exists());
        assert_clean(&state);
        let checks = fs::read_to_string(manager.work_dir().join("checked-paths")).unwrap();
        fs::remove_file(manager.work_dir().join("checked-paths")).unwrap();
        assert!(checks
            .lines()
            .any(|line| line.contains("runtime_preflight_")));
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", after.actual_mixed_port.unwrap()))
                .await
                .is_ok()
        );
        match step {
            "reject" => {
                assert!(matches!(result, Err(UpgradeError::Rejected)));
                assert_eq!(started.instance_id, after.instance_id);
                assert_eq!(started.pid, after.pid);
                assert_eq!(manager.telemetry().summarize(None).total_core_starts, 1);
            }
            "fail-run" => {
                assert!(matches!(result, Err(UpgradeError::Recovered)), "{result:?}");
                assert_ne!(before.instance_id, after.instance_id);
            }
            _ => {
                let installed = result.unwrap();
                assert_ne!(before.instance_id, after.instance_id);
                assert_eq!(installed.sha256, compute_file_sha256(&target).unwrap());
                assert_eq!(updater.read_lock_file()["sing-box"].version, "trial");
                continue;
            }
        }
        assert_eq!(compute_file_sha256(&target).unwrap(), previous);
        assert_eq!(
            fs::read(tmp.0.join("cores.lock.json")).unwrap(),
            original_lock
        );
    }
    manager.stop().await.unwrap();
    assert_clean(&state);
}

#[tokio::test]
async fn upgrade_checks_the_selected_node_when_stopped_and_rejects_a_bad_upstream() {
    let tmp = crate::test_support::WorkDir::new();
    let state = state(&tmp.0);
    let node = crate::parser::parse_share_link("socks5://127.0.0.1:19823#selected").unwrap();
    state.db.upsert_node(&node).unwrap();
    state
        .db
        .save_app_settings(&crate::model::AppSettings {
            active_node_id: Some(node.id),
            routing_mode: crate::model::RoutingMode::Global,
            ..Default::default()
        })
        .unwrap();
    let updater = super::super::build_core_updater(&state);
    let candidate = tmp.0.join("candidate");
    fs::write(
        &candidate,
        b"#!/bin/sh\n[ \"$1\" = version ] || grep -q 19823 \"$3\"\n",
    )
    .unwrap();
    install_candidate((), &state, &updater, check(CoreType::SingBox), &candidate)
        .await
        .unwrap();
    let manager = &state.core_manager;
    // A slow background bootstrap must never overwrite a concurrent install.
    fs::write(&candidate, b"#!/bin/sh\nexit 0\n").unwrap();
    assert!(updater
        .finalize_candidate_update(
            CoreType::SingBox,
            check(CoreType::SingBox),
            &candidate,
            None
        )
        .await
        .is_err());
    assert!(fs::read_to_string(manager.binary_path(CoreType::SingBox))
        .unwrap()
        .contains("19823"));
    assert_eq!(manager.status().lifecycle, CoreLifecycleState::Stopped);
    assert_clean(&state);
    fs::write(&candidate, b"#!/bin/sh\n[ \"$1\" = version ] || exit 1\n").unwrap();
    let staged = updater
        .stage_candidate(CoreType::Xray, &candidate, None)
        .await
        .unwrap();
    let request = CoreStartRequest {
        core_type: Some(CoreType::SingBox),
        config_json: Some(default_minimal_singbox_config(7890)),
        upstream_core_type: Some(CoreType::Xray),
        upstream_config_json: Some(r#"{"outbounds":[{"protocol":"freedom"}]}"#.into()),
        ..Default::default()
    };
    assert!(matches!(
        validate_plan(&state, &request, CoreType::Xray, staged.path()).await,
        Err(UpgradeError::Rejected)
    ));
    drop(staged);
    assert_clean(&state);
}

#[tokio::test]
async fn upgrade_validates_both_legs_of_real_selected_relay_topologies() {
    let Some(cores) = fixture() else { return };
    if !cores.join("xray").is_file() || !cores.join("mihomo").is_file() {
        assert!(
            std::env::var_os("NOVAPROXY_REQUIRE_CORES").is_none(),
            "full core fixtures required"
        );
        return;
    }
    let tmp = crate::test_support::WorkDir::new();
    let state = state(&tmp.0);
    let manager = &state.core_manager;
    manager.set_cores_dir(&cores);
    let node = crate::parser::parse_share_link(
        "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?security=tls&type=xhttp&path=%2Ftest#relay"
    ).unwrap();
    state.db.upsert_node(&node).unwrap();
    state
        .db
        .save_app_settings(&crate::model::AppSettings {
            active_node_id: Some(node.id),
            routing_mode: crate::model::RoutingMode::Global,
            ..Default::default()
        })
        .unwrap();
    for primary in [CoreType::SingBox, CoreType::Mihomo] {
        let request = selected_plan(&state, primary).await.unwrap();
        assert_eq!(request.core_type, Some(primary));
        // XHTTP needs an Xray relay behind sing-box, but Mihomo accepts it natively.
        let upstream = (primary == CoreType::SingBox).then_some(CoreType::Xray);
        assert_eq!(request.upstream_core_type, upstream);
        for candidate in std::iter::once(primary).chain(upstream) {
            validate_plan(&state, &request, candidate, &manager.binary_path(candidate))
                .await
                .unwrap();
            assert_clean(&state);
        }
    }
}
