//! Public JSON shapes consumed by the CLI, Tauri commands and frontend.
use novaproxy_lib::{
    core::{CoreLifecycleState, CoreStatusInfo},
    generator::rule_simulator::RuleSimulationInput,
    model::{AppSettings, NodeGroup, RoutingSettings},
    monitor::TrafficSnapshot,
};
use serde_json::json;
#[cfg(feature = "cli")]
use serde_json::Value;

#[test]
fn runtime_events_preserve_nullability_and_discriminators() {
    let status = CoreStatusInfo::default();
    let legacy = json!({
        "lifecycle":{"state":"stopped"}, "active_core":null, "supports_clash_api":false,
        "pid":null, "started_at":null, "requested_port":null, "actual_mixed_port":null,
        "local_sysproxy_port":null, "port_reassigned":false, "config_path":null,
        "upstream_core":null, "upstream_pid":null, "relay_port":null, "actual_clash_api_port":null,
        "tun_routing_warning":null, "preferred_node_id":null, "runtime_active_node_id":null,
        "is_failover_active":false, "failover_reason":null, "ipv6_egress_warning":null
    });
    assert_eq!(
        serde_json::from_value::<CoreStatusInfo>(legacy.clone()).unwrap(),
        status
    );
    let mut expected = legacy;
    for field in [
        "instance_id",
        "startup_timing",
        "selection_reason",
        "ruleset_phase",
        "ruleset_degraded_items",
        "ruleset_warning",
    ] {
        expected[field] = json!(null);
    }
    expected["ruleset_requires_restart"] = json!(false);
    expected["status_seq"] = json!(0);
    assert_eq!(json!(status), expected);
    assert_eq!(
        serde_json::from_value::<CoreStatusInfo>(expected).unwrap(),
        status
    );
    let crash = CoreLifecycleState::Crashed {
        exit_code: None,
        reason: "exited".into(),
    };
    assert_eq!(
        json!(crash),
        json!({"state":"crashed","exit_code":null,"reason":"exited"})
    );
    assert_eq!(
        json!(TrafficSnapshot {
            up: 42,
            down: 5_000_000_000
        }),
        json!({"up":42,"down":5_000_000_000u64})
    );
}

#[test]
fn running_rule_phases_and_timings_round_trip_on_ipc() {
    use novaproxy_lib::core::manager::RulesetPhase;
    let mut wire = json!(CoreStatusInfo::default());
    wire["lifecycle"] = json!({"state":"running"});
    wire["instance_id"] = json!(19);
    wire["startup_timing"] = json!({"config_prep_ms":7, "ruleset_wait_ms":1800,
        "preflight_check_ms":22, "spawn_ready_ms":31, "total_ms":1860});
    for (name, phase) in [
        ("complete", RulesetPhase::Complete),
        ("fallback_refilling", RulesetPhase::FallbackRefilling),
        ("fallback_failed", RulesetPhase::FallbackFailed),
        (
            "refilled_pending_restart",
            RulesetPhase::RefilledPendingRestart,
        ),
    ] {
        wire["ruleset_phase"] = json!(name);
        wire["ruleset_requires_restart"] = json!(phase == RulesetPhase::RefilledPendingRestart);
        if phase != RulesetPhase::Complete {
            wire["ruleset_degraded_items"] = json!(["cn-domain", "ads"]);
            wire["ruleset_warning"] = json!("当前使用基础分流");
        }
        let status: CoreStatusInfo = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(status.ruleset_phase, Some(phase));
        assert_eq!(json!(status), wire);
    }
}

#[test]
fn missing_optional_fields_keep_legacy_settings_and_group_contracts() {
    let app = json!(AppSettings::default());
    let routing = json!(RoutingSettings::default());
    assert_eq!(app["exit_check_enabled"], false);
    assert_eq!(app["rule_simulator_enabled"], false);
    assert_eq!(routing["scene_routing_enabled"], false);
    let query: RuleSimulationInput =
        serde_json::from_value(json!({"query":"example.org"})).unwrap();
    assert_eq!(
        json!(query),
        json!({"query":"example.org","process_name":null,"port":null})
    );
    let group: NodeGroup = serde_json::from_value(
        json!({"id":"group","name":"线路","group_type":"selector","node_ids":["a","b"]}),
    )
    .unwrap();
    assert_eq!(
        json!(group),
        json!({"id":"group","name":"线路","group_type":"selector","node_ids":["a","b"],
        "test_url":null,"interval_secs":null,"sort_order":0,"filter_regex":null,"exclude_regex":null,
        "subscription_id":null,"tolerance_ms":null,"is_user_defined":false})
    );
}

#[cfg(feature = "cli")]
mod cli {
    use super::*;
    use std::{fs, path::PathBuf, process::Command};

    struct Profile(PathBuf);
    impl Drop for Profile {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Profile {
        fn invoke(&self, args: &[&str], code: i32) -> Value {
            let mut command = Command::new(env!("CARGO_BIN_EXE_novaproxy-cli"));
            for (key, _) in std::env::vars_os() {
                if key.to_string_lossy().starts_with("NOVAPROXY_") {
                    command.env_remove(key);
                }
            }
            let output = command
                .env_remove("CREDENTIALS_DIRECTORY")
                .arg("--data-dir")
                .arg(&self.0)
                .arg("--json")
                .args(args)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(code), "command {}", args[0]);
            serde_json::from_slice(&output.stdout).expect("one JSON value on stdout")
        }
    }

    #[test]
    fn cli_offline_status_diagnosis_and_preset_contracts() {
        let dir =
            Profile(std::env::temp_dir().join(format!("nvp-{}", uuid::Uuid::new_v4().simple())));
        assert_eq!(
            dir.invoke(&["init", "--key-mode", "file"], 0)["key_mode"],
            "file"
        );
        let status = dir.invoke(&["status"], 0);
        assert_eq!(
            status,
            json!({
                "config_dirty":true,"scene_routing_enabled":false,
                "connections_available":false,"ruleset_requires_restart":false,
                "connections":0,"core":null,"daemon":false,"down":null,"failover":false,"latency":null,
                "mixed_port":7890,"mode":"rule","node":null,"pid":null,"port":7890,"protocol":null,
                "running":false,"speed":{"down":0,"up":0},"supports_clash_api":false,"system_proxy":false,
                "tun":false,"up":null,"upstream_core":null,"upstream_pid":null,"uptime":null
            })
        );
        assert_eq!(
            dir.invoke(&["config", "get", "ui-theme"], 0),
            "architectural-sketch"
        );
        assert_eq!(
            dir.invoke(&["config", "set", "ui-theme", "celestial-atlas"], 0),
            json!({"saved":true,"requires_restart":false})
        );
        assert_eq!(
            dir.invoke(&["config", "get", "ui_theme"], 0),
            "celestial-atlas"
        );
        assert_eq!(dir.invoke(&["status"], 0), status);
        let presets = dir.invoke(&["rule", "preset", "ls"], 0);
        assert_eq!(presets.as_array().unwrap().len(), 4);
        let rules = dir.invoke(&["rule", "ls"], 0);
        let preview = dir.invoke(&["rule", "preset", "preview", "dev"], 0);
        assert_eq!(preview["dry_run"], true);
        assert_eq!(
            preview["rules"][0],
            json!({"action":"proxy","pattern":"github.com","sort_order":0,"type":"domain_suffix"})
        );
        assert_eq!(
            preview,
            dir.invoke(&["rule", "preset", "apply", "dev", "--dry-run"], 0)
        );
        assert_eq!(rules, dir.invoke(&["rule", "ls"], 0));
        for expected in [8, 0] {
            let applied = dir.invoke(&["rule", "preset", "apply", "dev"], 0);
            assert_eq!(applied["added"], expected);
            assert_eq!(applied["dry_run"], false);
        }
        let report = dir.invoke(
            &[
                "diagnose",
                "api.github.com",
                "--proto",
                "udp",
                "--process",
                "cargo",
            ],
            0,
        );
        assert_eq!(report["route"]["source"], "custom_rule");
        assert_eq!(report["route"]["action"], "proxy");
        assert_eq!(report["kind"], "domain");
        assert_eq!(report["proto"], "udp");
        assert_eq!(report["port"], 443);
        assert_eq!(report.get("online"), Some(&Value::Null));
        assert!(report["dns"]["remote"].is_array());
        assert_eq!(report["engines"]["running"], false);
        let invalid = dir.invoke(&["diagnose", "example.org/path"], 2);
        assert_eq!(invalid["code"], 2);
        assert_eq!(invalid["ok"], false);
        assert!(invalid["error"].is_string());
    }
}

#[test]
fn backup_review_and_restore_have_fixed_summary_fields() {
    use novaproxy_lib::service::backup::{BackupPreview, BackupRestoreMode, BackupRestoreSummary};
    let review = BackupPreview {
        subscriptions: 1,
        nodes: 12,
        groups: 3,
        rules: 4,
        scene_routing_enabled: true,
        warnings: vec!["review"],
    };
    let applied = BackupRestoreSummary {
        subscriptions: 1,
        nodes: 12,
        groups: 3,
        rules: 4,
    };
    assert_eq!(
        json!(review),
        json!({"subscriptions":1,"nodes":12,"groups":3,"rules":4,"scene_routing_enabled":true,"warnings":["review"]})
    );
    assert_eq!(
        json!(applied),
        json!({"subscriptions":1,"nodes":12,"groups":3,"rules":4})
    );
    assert_eq!(json!(BackupRestoreMode::Merge), "merge");
    assert_eq!(json!(BackupRestoreMode::Replace), "replace");
}
