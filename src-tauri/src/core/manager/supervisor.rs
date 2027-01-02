//! Watch both child processes and bound automatic recovery by two rolling crash windows.

use super::*;

impl CoreManager {
    async fn refill_rulesets(
        &self,
        id: u64,
        core: CoreType,
        rulesets: crate::core::rulesets::StartupRulesets,
    ) {
        if rulesets.is_empty() {
            return;
        }
        let mut changes = self.status_changes();
        let (status, listener) = self.status_with_listener();
        if status.instance_id != Some(id)
            || status.ruleset_phase != Some(RulesetPhase::FallbackRefilling)
        {
            return;
        }
        let total = rulesets.len();
        let restored = if let Some(proxy) =
            crate::service::runtime::build_updater_proxy_url(&status, listener.as_ref())
        {
            let refill = rulesets.refill(&self.work_dir, &proxy);
            tokio::pin!(refill);
            loop {
                tokio::select! {
                    count = &mut refill => break count,
                    changed = changes.changed() => {
                        let current = self.status();
                        if changed.is_err() || current.instance_id != Some(id)
                            || current.ruleset_phase != Some(RulesetPhase::FallbackRefilling) {
                            return;
                        }
                    }
                }
            }
        } else {
            0
        };
        // Serialize publication with stop/restart and hot mode changes. The
        // supervisor can cancel this wait on stop or child exit.
        let _session = self.lifecycle_lock.lock().await;
        self.finish_refill(id, core, restored, total);
    }

    pub(super) fn finish_refill(&self, id: u64, core: CoreType, restored: usize, total: usize) {
        let message = if restored == total {
            "规则集已补齐并通过校验。当前仍使用基础分流，重启内核后生效。"
        } else if restored > 0 {
            "仅补齐了部分规则集。当前使用基础分流，重启内核可加载已校验的规则。"
        } else {
            "规则集补拉失败，当前使用基础分流。请检查网络，更新规则集后重启内核。"
        };
        let snapshot = {
            let mut state = self.state.lock();
            if state.active_instance_id != id
                || state.stopping_intentionally
                || state.status.instance_id != Some(id)
                || state.status.lifecycle != CoreLifecycleState::Running
                || state.status.ruleset_phase != Some(RulesetPhase::FallbackRefilling)
                || matches!(
                    state.active_routing_mode,
                    Some(RoutingMode::Global | RoutingMode::Direct)
                )
            {
                return;
            }
            // Only a new preflight can publish a complete configuration.
            state.status.ruleset_warning = Some(message.to_owned());
            state.status.ruleset_requires_restart = restored == total;
            state.status.ruleset_phase = Some(if restored == total {
                RulesetPhase::RefilledPendingRestart
            } else {
                RulesetPhase::FallbackFailed
            });
            state.stamp_status()
        };
        self.emit_runtime_detail(&snapshot);
        self.emit_log(
            Some(core),
            LogStream::System,
            if restored == total {
                LogLevel::Info
            } else {
                LogLevel::Warn
            },
            message,
        );
    }

    pub(super) async fn monitor_child_exit(
        &self,
        watched_instance_id: u64,
        core: CoreType,
        rulesets: crate::core::rulesets::StartupRulesets,
    ) {
        // Only this task and stop_locked own the child handles after startup. Pin and
        // enable the waiter BEFORE locking child_holder or reading stopping_intentionally,
        // so a concurrent stop()'s notify_waiters() can never be lost (preventing deadlock).
        let stopping = self.stop_notify.notified();
        tokio::pin!(stopping);
        stopping.as_mut().enable();
        let mut holder = self.child_holder.lock().await;
        let Some(running) = holder.as_mut() else {
            return;
        };
        if running.instance_id != watched_instance_id || self.state.lock().stopping_intentionally {
            return;
        }
        let main_pid = running.child.id();
        let upstream_pid = running.upstream_child.as_ref().and_then(|up| up.id());
        let upstream = async {
            match (running.upstream_child.as_mut(), running.upstream_core) {
                (Some(up), Some(kind)) => up.wait().await.map(|s| (kind, s.code(), upstream_pid)),
                _ => std::future::pending().await,
            }
        };
        // The refill future is owned by this session. A stop or either child
        // exiting drops it before the child lock is released, including mid-body.
        let crashed_info = {
            let refill = self.refill_rulesets(watched_instance_id, core, rulesets);
            let primary = running.child.wait();
            tokio::pin!(primary, upstream, refill);
            let mut finished = false;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopping => return,
                    result = &mut primary => break result.map(|code| (core, code, main_pid)),
                    result = &mut upstream => break result,
                    _ = &mut refill, if !finished => finished = true,
                }
            }
        };
        match crashed_info {
            Ok((exited_core, code, reaped_pid)) => {
                if let Some(finished) = holder.take() {
                    if let Some(pid) = reaped_pid {
                        finished._job.remove_pid(pid);
                    }
                    finished._job.terminate();
                }
                drop(holder);

                let (should_retry, retry_req, backoff_ms, attempt, cleanup_on_abort) = {
                    let mut guard = self.state.lock();
                    if guard.active_instance_id != watched_instance_id
                        || guard.stopping_intentionally
                    {
                        return;
                    }

                    {
                        let now = Utc::now().timestamp_millis();
                        let (recent_1m, recent_10m, allow_recovery) =
                            record_crash_in_sliding_window(&mut guard.crash_timestamps, now);
                        let count = recent_1m as u32;
                        let auto_heal = guard.auto_heal;
                        // Retrying reuses the old rendered config, even when a
                        // DB edit happened before the crash or during backoff.
                        let req = guard
                            .last_start_request
                            .clone()
                            .zip(guard.started_generation);

                        let reason = format!(
                            "Core {} exited unexpectedly (exit code: {:?})",
                            exited_core, code
                        );
                        self.telemetry.record_crash(exited_core, code, &reason);
                        let _ = guard
                            .status
                            .lifecycle
                            .transition_to(CoreLifecycleState::Crashed {
                                exit_code: code,
                                reason: reason.clone(),
                            });
                        guard.status.clear_session();
                        guard.status.pid = None;
                        guard.status.upstream_pid = None;
                        let snap = guard.stamp_status();
                        drop(guard);
                        self.emit_log(
                            Some(exited_core),
                            LogStream::System,
                            LogLevel::Error,
                            reason,
                        );
                        self.emit_status(&snap);

                        if auto_heal && allow_recovery && req.is_some() {
                            let backoff = match recent_1m {
                                1 => 1000,
                                2 => 2000,
                                _ => 4000,
                            };
                            (true, req, backoff, count.max(1), false)
                        } else {
                            if !allow_recovery {
                                self.emit_log(
                                        Some(core),
                                        LogStream::System,
                                        LogLevel::Error,
                                        format!(
                                            "[Supervisor] Core {} crashed {} times in 60s ({} times in 10m). Auto-recovery suspended.",
                                            core, recent_1m, recent_10m
                                        ),
                                    );
                            }
                            (false, None, 0, count, true)
                        }
                    }
                };

                if should_retry {
                    if let Some((req, generation)) = retry_req {
                        let mgr = self.clone();
                        tokio::spawn(async move {
                            for cur_attempt in attempt..=3 {
                                let delay_ms = match cur_attempt {
                                    1 => backoff_ms,
                                    2 => 2000,
                                    _ => 4000,
                                };
                                mgr.emit_log(
                                        Some(core),
                                        LogStream::System,
                                        LogLevel::Warn,
                                        format!(
                                            "[Supervisor] Auto-recovering core {} in {}ms (attempt {}/3)...",
                                            core, delay_ms, cur_attempt
                                        ),
                                    );
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                let _lifecycle = mgr.lifecycle_lock.lock().await;
                                let can_recover = {
                                    let g = mgr.state.lock();
                                    g.active_instance_id == watched_instance_id
                                        && g.auto_heal
                                        && !g.stopping_intentionally
                                        && matches!(
                                            g.status.lifecycle,
                                            CoreLifecycleState::Crashed { .. }
                                        )
                                };
                                if !can_recover {
                                    // Recovery may have been disabled during backoff.
                                    // Never scrub files owned by a newer session.
                                    let cleanup = {
                                        let g = mgr.state.lock();
                                        g.active_instance_id == watched_instance_id
                                            && matches!(
                                                g.status.lifecycle,
                                                CoreLifecycleState::Crashed { .. }
                                            )
                                    };
                                    if cleanup {
                                        mgr.cleanup_runtime_configs();
                                    }
                                    break;
                                }
                                match mgr.start_locked_boxed(req.clone(), generation).await {
                                    Ok(recovered_status) => {
                                        mgr.emit_log(
                                                Some(core),
                                                LogStream::System,
                                                LogLevel::Info,
                                                format!(
                                                    "[Supervisor] Core {} successfully auto-recovered and running.",
                                                    core
                                                ),
                                            );
                                        drop(_lifecycle);
                                        mgr.emit_auto_recovered(&recovered_status);
                                        break;
                                    }
                                    Err(e) => {
                                        mgr.emit_log(
                                                Some(core),
                                                LogStream::System,
                                                LogLevel::Error,
                                                format!(
                                                    "[Supervisor] Auto-recovery attempt {}/3 failed: {}",
                                                    cur_attempt, e
                                                ),
                                            );
                                        if cur_attempt == 3 {
                                            let should_cleanup = {
                                                let g = mgr.state.lock();
                                                g.status.pid.is_none()
                                                    && g.status.upstream_pid.is_none()
                                                    && matches!(
                                                        g.status.lifecycle,
                                                        CoreLifecycleState::Crashed { .. }
                                                            | CoreLifecycleState::Stopped
                                                    )
                                            };
                                            if should_cleanup {
                                                mgr.cleanup_runtime_configs();
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                } else if cleanup_on_abort {
                    let _lifecycle = self.lifecycle_lock.lock().await;
                    let should_cleanup = {
                        let g = self.state.lock();
                        g.active_instance_id == watched_instance_id
                            && matches!(
                                g.status.lifecycle,
                                CoreLifecycleState::Crashed { .. } | CoreLifecycleState::Stopped
                            )
                    };
                    if should_cleanup {
                        self.cleanup_runtime_configs();
                    }
                }
            }
            Err(e) => {
                if let Some(finished) = holder.take() {
                    finished._job.terminate();
                }
                drop(holder);
                self.handle_wait_error(watched_instance_id, core, &e.to_string())
                    .await;
            }
        }
    }

    pub(super) async fn handle_wait_error(
        &self,
        watched_instance_id: u64,
        core: CoreType,
        err_detail: &str,
    ) {
        {
            let guard = self.state.lock();
            if guard.active_instance_id != watched_instance_id || guard.stopping_intentionally {
                return;
            }
        }
        let reason = format!("Error waiting for core {} process: {}", core, err_detail);
        self.telemetry.record_crash(core, None, &reason);
        let _ = self.update_lifecycle(CoreLifecycleState::Crashed {
            exit_code: None,
            reason: reason.clone(),
        });
        self.emit_log(Some(core), LogStream::System, LogLevel::Error, reason);
        let _lifecycle = self.lifecycle_lock.lock().await;
        let should_cleanup = {
            let g = self.state.lock();
            g.active_instance_id == watched_instance_id
                && !g.stopping_intentionally
                && matches!(
                    g.status.lifecycle,
                    CoreLifecycleState::Crashed { .. } | CoreLifecycleState::Stopped
                )
        };
        if should_cleanup {
            self.cleanup_runtime_configs();
        }
    }
}
const AUTO_HEAL_SHORT_WINDOW_MS: i64 = 60_000;
const AUTO_HEAL_LONG_WINDOW_MS: i64 = 600_000;
const AUTO_HEAL_MAX_CRASHES_1M: usize = 3;
const AUTO_HEAL_MAX_CRASHES_10M: usize = 6;

/// Records a crash timestamp into the sliding 10-minute history and returns
/// `(crashes_in_1m, crashes_in_10m, allow_auto_recovery)`.
pub(super) fn record_crash_in_sliding_window(
    timestamps: &mut std::collections::VecDeque<i64>,
    now_ms: i64,
) -> (usize, usize, bool) {
    while timestamps
        .front()
        .is_some_and(|&ts| now_ms.saturating_sub(ts) > AUTO_HEAL_LONG_WINDOW_MS)
    {
        timestamps.pop_front();
    }
    timestamps.push_back(now_ms);
    let recent_1m = timestamps
        .iter()
        .filter(|&&ts| now_ms.saturating_sub(ts) <= AUTO_HEAL_SHORT_WINDOW_MS)
        .count();
    let recent_10m = timestamps.len();
    let allow = recent_1m <= AUTO_HEAL_MAX_CRASHES_1M && recent_10m <= AUTO_HEAL_MAX_CRASHES_10M;
    (recent_1m, recent_10m, allow)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "novaproxy-supervisor-test-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&path).expect("create temp test dir");
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn wait_error_marks_crashed_and_cleans_runtime_configs() {
        let dir = TestDir::new();
        let mgr = CoreManager::new(dir.path().to_path_buf(), dir.path().to_path_buf());
        let runtime_main = dir.path().join("runtime_sing-box.json");
        let runtime_up = dir.path().join("runtime_upstream_xray.json");
        let cache_file = dir.path().join("cache.db");
        std::fs::write(&runtime_main, r#"{"password":"secret"}"#).unwrap();
        std::fs::write(&runtime_up, r#"{"uuid":"secret"}"#).unwrap();
        std::fs::write(&cache_file, b"keep").unwrap();

        {
            let mut g = mgr.state.lock();
            g.active_instance_id = 7;
            g.status.instance_id = Some(7);
            g.status.lifecycle = CoreLifecycleState::Running;
        }

        mgr.handle_wait_error(7, CoreType::SingBox, "simulated wait error")
            .await;

        assert!(matches!(
            mgr.status().lifecycle,
            CoreLifecycleState::Crashed {
                exit_code: None,
                ..
            }
        ));
        assert!(
            !runtime_main.exists(),
            "primary runtime config should be scrubbed"
        );
        assert!(
            !runtime_up.exists(),
            "upstream runtime config should be scrubbed"
        );
        assert!(
            cache_file.exists(),
            "non-runtime cache file must stay intact"
        );
    }

    #[tokio::test]
    async fn wait_error_preserves_newer_session_runtime_configs() {
        let dir = TestDir::new();
        let mgr = CoreManager::new(dir.path().to_path_buf(), dir.path().to_path_buf());
        let newer_runtime = dir.path().join("runtime_sing-box.json");
        std::fs::write(&newer_runtime, r#"{"session":8}"#).unwrap();

        {
            let mut g = mgr.state.lock();
            g.active_instance_id = 8;
            g.status.instance_id = Some(8);
            g.status.lifecycle = CoreLifecycleState::Running;
        }

        mgr.handle_wait_error(7, CoreType::SingBox, "stale wait error")
            .await;

        assert_eq!(mgr.status().lifecycle, CoreLifecycleState::Running);
        assert!(
            newer_runtime.exists(),
            "newer session runtime config must not be deleted by a stale supervisor"
        );
    }

    #[tokio::test]
    async fn stop_notify_fired_while_supervisor_waits_for_child_holder_never_deadlocks() {
        let dir = TestDir::new();
        let mgr = CoreManager::new(dir.path().to_path_buf(), dir.path().to_path_buf());
        // Hold child_holder so monitor_child_exit blocks acquiring it, then fire stop_notify
        // BEFORE releasing child_holder (the exact lost-wakeup race from v0.2.31).
        let holder_guard = mgr.child_holder.lock().await;
        let mgr_task = mgr.clone();
        let supervisor = tokio::spawn(async move {
            mgr_task
                .monitor_child_exit(
                    1,
                    CoreType::SingBox,
                    crate::core::rulesets::StartupRulesets::new(),
                )
                .await;
        });
        tokio::task::yield_now().await;
        mgr.stop_notify.notify_waiters();
        drop(holder_guard);
        tokio::time::timeout(Duration::from_secs(2), supervisor)
            .await
            .expect("supervisor must not deadlock when stop_notify fires before child_holder lock")
            .expect("supervisor task should exit cleanly");
    }
}
