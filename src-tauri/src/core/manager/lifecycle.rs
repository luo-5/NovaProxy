//! Launch checked processes, verify their listeners and selectors, and stop them as one session.
//! The lifecycle guard spans preflight through publication of the running state.

use super::preflight::PreparedStart;
use super::runtime_io::{extract_startup_failure_detail, format_startup_exit_reason};
use super::*;

/// Bound the entire readiness probe, including a connect that stalls. The
/// caller watches process exit concurrently to wake immediately on failure.
pub(super) async fn listener_ready(port: u16, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    let mut retry = Duration::from_millis(10);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        // On Windows, a TCP SYN to an unbound 127.0.0.1 port stalls in Winsock retransmission
        // (~500ms -> 2000ms) instead of failing immediately. A bound loopback port accepts in
        // <1ms, so capping each attempt at 60ms and backoff at 25ms detects bind() within ~50ms.
        let attempt_budget = Duration::from_millis(60).min(remaining);
        if matches!(
            tokio::time::timeout(
                attempt_budget,
                tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)),
            )
            .await,
            Ok(Ok(_))
        ) {
            return true;
        }
        let after = deadline.saturating_duration_since(Instant::now());
        if after.is_zero() {
            return false;
        }
        tokio::time::sleep(retry.min(after)).await;
        retry = (retry * 2).min(Duration::from_millis(25));
    }
}

/// Waits for both the local mixed proxy listener and (when configured) the local Clash API
/// controller listener within one shared startup deadline. `sing-box` starts `mixed-in` during
/// `Start` and only binds `experimental.clash_api` at the end of `PostStart` (after gateway
/// probing, ruleset loading, and initial `urltest` group checks), which on Windows TUN + verbose
/// logging can trail `mixed-in` by >2 seconds.
pub(super) async fn listeners_ready(
    mixed_port: u16,
    clash_api_port: Option<u16>,
    budget: Duration,
) -> Result<(), (&'static str, u16)> {
    let deadline = Instant::now() + budget;
    if !listener_ready(
        mixed_port,
        deadline.saturating_duration_since(Instant::now()),
    )
    .await
    {
        return Err(("mixed port", mixed_port));
    }
    if let Some(clash_port) = clash_api_port.filter(|&p| p != mixed_port) {
        if !listener_ready(
            clash_port,
            deadline.saturating_duration_since(Instant::now()),
        )
        .await
        {
            return Err(("Clash API port", clash_port));
        }
    }
    Ok(())
}

// Dropping an IPC task skips the code after its current await. The caller
// still holds lifecycle_lock when this guard runs, before any queued restart.
struct TransitionGuard<'a>(&'a CoreManager);

impl Drop for TransitionGuard<'_> {
    fn drop(&mut self) {
        let manager = self.0;
        let (phase, core) = {
            let state = manager.state.lock();
            (state.status.lifecycle.clone(), state.status.active_core)
        };
        match phase {
            CoreLifecycleState::Starting => {
                // Unpublished children are owned by the dropped start future.
                let _ = manager.finish_stop(core);
            }
            CoreLifecycleState::Stopping => {
                // The supervisor may still hold the child. A queued stop/start
                // can resume teardown first, so recheck under the same mutex.
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    let manager = manager.clone();
                    runtime.spawn(async move {
                        let _lock = manager.lifecycle_lock.lock().await;
                        if manager.state.lock().status.lifecycle == CoreLifecycleState::Stopping {
                            let _ = manager.terminate_session(core).await;
                        }
                    });
                }
            }
            _ => {}
        }
    }
}

impl CoreManager {
    pub(super) fn start_locked_boxed(
        &self,
        req: CoreStartRequest,
        target_generation: u64,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<CoreStatusInfo, ManagerError>> + Send + '_>,
    > {
        Box::pin(self.start_locked(req, target_generation))
    }

    /// Starts the proxy core with pre-flight configuration check, automatic port conflict resolution,
    /// Windows Job Object binding, readiness verification, and real-time stdout/stderr capture.
    pub fn start(
        &self,
        req: CoreStartRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<CoreStatusInfo, ManagerError>> + Send + '_>,
    > {
        // The request is already rendered. An edit while queued must still
        // require a restart, even if it happens before we acquire the mutex.
        let target_generation = req
            .planned_generation
            .unwrap_or_else(|| self.config_generation());
        Box::pin(async move {
            let _lifecycle = self.lifecycle_lock.lock().await;
            // A manual start supersedes both a running process and a crashed
            // session's pending retries, even if this request fails preflight.
            self.stop_locked().await?;
            self.start_locked_boxed(req, target_generation).await
        })
    }

    pub(super) async fn start_locked(
        &self,
        req: CoreStartRequest,
        target_generation: u64,
    ) -> Result<CoreStatusInfo, ManagerError> {
        let start = Instant::now();
        let core = req.core_type.unwrap_or(CoreType::SingBox);
        let upstream_core = req.upstream_core_type;
        let config_gen_ms = req.config_gen_ms;
        let mut metrics = super::preflight::StartMetrics::default();
        let _transition = TransitionGuard(self);
        let result = self
            .start_locked_impl(req, target_generation, start, &mut metrics)
            .await;
        let timing = result
            .as_ref()
            .ok()
            .and_then(|s| s.startup_timing)
            .unwrap_or_else(|| metrics.snapshot(start));
        self.telemetry.record_core_start(CoreStartSample {
            startup_timing: Some(timing),
            timestamp: Utc::now().timestamp_millis(),
            core,
            upstream_core,
            config_gen_ms,
            port_resolve_ms: metrics.port_ms,
            // Preserve the historical primary check + spawn interval.
            spawn_ms: metrics.legacy_spawn.map_or(0, |t| {
                timing
                    .total_ms
                    .saturating_sub((t - start).as_millis() as u64)
            }),
            total_ms: timing.total_ms,
            port_reassigned: metrics.reassigned,
            success: result.is_ok(),
            error: result.as_ref().err().map(ToString::to_string),
        });
        if result.is_err() {
            // The start attempt failed: scrub every runtime config written during it so node
            // credentials never linger on disk while no core is running.
            self.cleanup_runtime_configs();
        }
        result
    }

    async fn start_locked_impl(
        &self,
        req: CoreStartRequest,
        target_generation: u64,
        start: Instant,
        metrics: &mut super::preflight::StartMetrics,
    ) -> Result<CoreStatusInfo, ManagerError> {
        let core = req.core_type.unwrap_or(CoreType::SingBox);
        let PreparedStart {
            prepared_upstream,
            rulesets,
            port_res,
            actual_clash_api_port,
            local_sysproxy_port,
            expected_proxy_tags,
            binary_path,
            config_path,
            primary_check_fingerprint,
            upstream_check_fingerprint,
        } = self.prepare_start(&req, core, metrics).await?;
        metrics.spawning = Some(Instant::now());

        // 4. Create shared Windows Job Object and spawn upstream + primary processes
        let job = match JobObject::new() {
            Ok(j) => j,
            Err(e) => {
                self.mark_crashed(Some(core), None, &e.to_string());
                return Err(ManagerError::Process(e));
            }
        };

        let mut upstream_child: Option<tokio::process::Child> = None;
        let mut upstream_pid: Option<u32> = None;
        let mut upstream_core_out: Option<CoreType> = None;
        let mut actual_relay_port: Option<u16> = None;
        let mut upstream_log_seq: Option<u64> = None;

        if let Some((up_core, up_bin, up_cfg_path, relay_p)) = prepared_upstream {
            let up_log_seq = self.logs.latest_seq();
            upstream_log_seq = Some(up_log_seq);
            let mut up_cmd = build_core_run_command_with_role(
                up_core,
                &up_bin,
                &up_cfg_path,
                &self.work_dir,
                true,
            );
            self.inject_cores_env(&mut up_cmd);
            let mut up_proc = match up_cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let reason = format!("Failed to spawn upstream {}: {}", up_core, e);
                    self.mark_crashed(Some(up_core), None, &reason);
                    return Err(ManagerError::Io(e));
                }
            };
            let up_pid = up_proc.id().unwrap_or(0);
            if up_pid > 0 {
                if let Err(e) = job.assign_pid(up_pid) {
                    let _ = up_proc.kill().await;
                    job.terminate();
                    self.mark_crashed(Some(up_core), None, &e.to_string());
                    return Err(ManagerError::Process(e));
                }
                upstream_pid = Some(up_pid);
            }
            let up_pipe_handles = self.attach_pipe_readers(up_core, &mut up_proc);
            let failure = tokio::select! {
                biased;
                result = up_proc.wait() => match result {
                    Ok(status) => {
                        job.remove_pid(up_pid);
                        let detail = self.collect_startup_exit_detail(up_core, up_log_seq, up_pipe_handles).await;
                        let base = format!("Upstream {} exited prematurely with code {:?}", up_core, status.code());
                        Some((status.code(), format_startup_exit_reason(base, detail)))
                    }
                    Err(e) => Some((None, format!("Cannot wait for upstream {up_core}: {e}"))),
                },
                ready = listener_ready(relay_p, Duration::from_secs(15)) => {
                    (!ready).then(|| (None, format!("Upstream {up_core} failed to open relay port {relay_p} within startup deadline")))
                }
            };
            if let Some((code, reason)) = failure {
                if let Some(ref fp) = upstream_check_fingerprint {
                    self.check_cache.invalidate(fp);
                }
                job.terminate();
                let _ = up_proc.kill().await;
                self.mark_crashed(Some(up_core), code, &reason);
                return Err(ManagerError::Process(ProcessError::SpawnFailed(
                    std::io::Error::other(reason),
                )));
            }
            upstream_child = Some(up_proc);
            upstream_core_out = Some(up_core);
            actual_relay_port = Some(relay_p);
            self.emit_log(
                Some(up_core),
                LogStream::System,
                LogLevel::Info,
                format!(
                    "Upstream core {} running (PID: {:?}, relay port: {})",
                    up_core, upstream_pid, relay_p
                ),
            );
        }

        let use_tun_helper = cfg!(any(target_os = "windows", target_os = "macos"))
            && req.tun_mode == Some(true)
            && !crate::system::is_elevated()
            && matches!(core, CoreType::SingBox | CoreType::Mihomo);

        let primary_log_seq = self.logs.latest_seq();

        let (mut child, primary_pipe_handles): (
            PrimaryChild,
            Option<Vec<tokio::task::JoinHandle<()>>>,
        ) = if use_tun_helper {
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            {
                let mgr_for_log = self.clone();
                let handle = match crate::system::helper_client::HelperProcessHandle::spawn(
                    core,
                    port_res.config_content.clone(),
                    self.work_dir.clone(),
                    move |stream, line| {
                        let mapped = match stream {
                            crate::system::helper_protocol::HelperLogStream::Stdout => {
                                LogStream::Stdout
                            }
                            crate::system::helper_protocol::HelperLogStream::Stderr => {
                                LogStream::Stderr
                            }
                        };
                        mgr_for_log.inspect_core_output_line(&line);
                        let _ = mgr_for_log.logs.push(Some(core), mapped, line);
                    },
                )
                .await
                {
                    Ok(h) => h,
                    Err(reason) => {
                        if let Some(ref fp) = primary_check_fingerprint {
                            self.check_cache.invalidate(fp);
                        }
                        if let Some(mut up) = upstream_child {
                            let _ = up.kill().await;
                        }
                        job.terminate();
                        let msg = format!("Failed to start {core} via NovaProxyHelper: {reason}");
                        self.mark_crashed(Some(core), None, &msg);
                        return Err(ManagerError::Process(ProcessError::SpawnFailed(
                            std::io::Error::other(msg),
                        )));
                    }
                };
                self.emit_log(
                    Some(core),
                    LogStream::System,
                    LogLevel::Info,
                    format!(
                        "Delegated privileged TUN core {} to NovaProxyHelper service (PID: {})",
                        core,
                        handle.pid()
                    ),
                );
                (PrimaryChild::Helper(handle), None)
            }
            #[cfg(not(any(target_os = "windows", target_os = "macos")))]
            {
                return Err(ManagerError::InvalidConfig(
                    "Privileged TUN helper is unavailable on this platform".into(),
                ));
            }
        } else {
            let mut cmd = build_core_run_command_with_role(
                core,
                &binary_path,
                &config_path,
                &self.work_dir,
                false,
            );
            self.inject_cores_env(&mut cmd);
            let mut local_child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    if let Some(ref fp) = primary_check_fingerprint {
                        self.check_cache.invalidate(fp);
                    }
                    if let Some(mut up) = upstream_child {
                        let _ = up.kill().await;
                    }
                    job.terminate();
                    let reason = format!("Failed to spawn {}: {}", core, e);
                    self.mark_crashed(Some(core), None, &reason);
                    return Err(ManagerError::Io(e));
                }
            };

            let local_pid = local_child.id().unwrap_or(0);
            if local_pid > 0 {
                if let Err(e) = job.assign_pid(local_pid) {
                    let _ = local_child.kill().await;
                    if let Some(mut up) = upstream_child {
                        let _ = up.kill().await;
                    }
                    job.terminate();
                    self.mark_crashed(Some(core), None, &e.to_string());
                    return Err(ManagerError::Process(e));
                }
            }

            // 5. Attach primary stdout and stderr readers to ring buffer + event sink
            let pipe_handles = self.attach_pipe_readers(core, &mut local_child);
            (
                PrimaryChild::Local(Box::new(local_child)),
                Some(pipe_handles),
            )
        };

        let pid = child.id().unwrap_or(0);
        let effective_mode = req.routing_mode.unwrap_or(RoutingMode::Rule);
        let needs_selector_guard = actual_clash_api_port.is_some()
            && core != CoreType::Xray
            && ((effective_mode != RoutingMode::Direct && !expected_proxy_tags.is_empty())
                || !req.scene_reconcile_targets.is_empty());
        // On sing-box TUN mode, `tun-in` + `mixed-in` already route traffic cleanly via pre-start
        // `cache_id` isolation, while Windows `PostStart` (WFP/strict_route/urltest) can delay
        // `clash_api` binding by 2–5s. Give `clash_api` a short synchronous fast-path wait and,
        // if still binding, publish `Running` immediately and finish verification asynchronously.
        let defer_clash_api_for_singbox_tun =
            core == CoreType::SingBox && req.tun_mode == Some(true) && needs_selector_guard;
        let sync_clash_port = if needs_selector_guard && !defer_clash_api_for_singbox_tun {
            actual_clash_api_port
        } else {
            None
        };

        // 5.5 Verify primary core does not exit immediately (e.g. missing TUN privilege / bind failure)
        // and wait until its local mixed inbound (and Clash API when synchronously required) starts
        // accepting connections (fail closed on timeout).
        let mut startup_failure = tokio::select! {
            biased;
            result = child.wait() => match result {
                Ok(code) => {
                    job.remove_pid(pid);
                    let base = format!("Core {} exited prematurely during startup (exit code: {:?})", core, code);
                    let detail = if let Some(handles) = primary_pipe_handles {
                        self.collect_startup_exit_detail(core, primary_log_seq, handles).await
                    } else {
                        child.drain_startup_logs().await;
                        let entries = self.logs.list(Some(primary_log_seq), Some(64));
                        extract_startup_failure_detail(&entries, core)
                    };
                    Some((Some(core), code, format_startup_exit_reason(base, detail)))
                }
                Err(e) => Some((Some(core), None, format!("Cannot wait for core {core}: {e}"))),
            },
            result = async {
                match upstream_child.as_mut() {
                    Some(up) => up.wait().await,
                    None => std::future::pending().await,
                }
            } => match result {
                Ok(status) => {
                    if let Some(pid) = upstream_pid {
                        job.remove_pid(pid);
                    }
                    let base = format!("Upstream core {:?} exited while primary {} was starting (exit code: {:?})",
                        upstream_core_out, core, status.code());
                    let detail = match (upstream_core_out, upstream_log_seq) {
                        (Some(up_core), Some(seq)) => {
                            let entries = self.logs.list(Some(seq), Some(64));
                            extract_startup_failure_detail(&entries, up_core)
                        }
                        _ => None,
                    };
                    Some((upstream_core_out, status.code(), format_startup_exit_reason(base, detail)))
                }
                Err(e) => Some((upstream_core_out, None, format!("Cannot wait for upstream core: {e}"))),
            },
            ready = listeners_ready(
                port_res.actual_port,
                sync_clash_port,
                Duration::from_secs(20),
            ) => {
                ready.err().map(|(label, failed_port)| (Some(core), None, format!(
                    "Core {} failed to open local {} {} within startup deadline",
                    core, label, failed_port
                )))
            }
        };

        let mut clash_api_ready_sync = !defer_clash_api_for_singbox_tun;
        if startup_failure.is_none() && defer_clash_api_for_singbox_tun {
            if let Some(clash_port) = actual_clash_api_port {
                tokio::select! {
                    biased;
                    result = child.wait() => {
                        job.remove_pid(pid);
                        let code = result.as_ref().ok().copied().flatten();
                        let base = match result {
                            Ok(c) => format!("Core {} exited prematurely during startup (exit code: {:?})", core, c),
                            Err(e) => format!("Cannot wait for core {core}: {e}"),
                        };
                        child.drain_startup_logs().await;
                        let entries = self.logs.list(Some(primary_log_seq), Some(64));
                        let detail = extract_startup_failure_detail(&entries, core);
                        startup_failure = Some((Some(core), code, format_startup_exit_reason(base, detail)));
                    }
                    result = async {
                        match upstream_child.as_mut() {
                            Some(up) => up.wait().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let code = result.as_ref().ok().and_then(|s| s.code());
                        if let Some(up_pid) = upstream_pid {
                            job.remove_pid(up_pid);
                        }
                        let base = match result {
                            Ok(s) => format!("Upstream core {:?} exited while primary {} was starting (exit code: {:?})", upstream_core_out, core, s.code()),
                            Err(e) => format!("Cannot wait for upstream core: {e}"),
                        };
                        startup_failure = Some((upstream_core_out, code, base));
                    }
                    ready = listener_ready(clash_port, Duration::from_millis(180)) => {
                        clash_api_ready_sync = ready;
                    }
                }
            }
        }

        if let Some((failed_core, code, reason)) = startup_failure {
            if let Some(ref fp) = primary_check_fingerprint {
                self.check_cache.invalidate(fp);
            }
            if let Some(ref fp) = upstream_check_fingerprint {
                self.check_cache.invalidate(fp);
            }
            job.terminate();
            child.kill_and_wait().await;
            if let Some(mut up) = upstream_child {
                let _ = up.kill().await;
            }
            self.mark_crashed(failed_core, code, &reason);
            return Err(ManagerError::Process(ProcessError::SpawnFailed(
                std::io::Error::other(reason),
            )));
        }

        // 5.6 Post-start Clash API strong verification & self-healing (double insurance):
        // Runs synchronously whenever Clash API is already bound (always true for non-TUN &
        // Mihomo, and fast-path TUN starts); for slow Windows TUN PostStart it runs in the
        // background right after `Running` is published so the UI never freezes for 4–5s after
        // `tun-in` + `mixed-in` are already forwarding traffic.
        let deferred_guard_port = if needs_selector_guard && !clash_api_ready_sync {
            actual_clash_api_port
        } else {
            None
        };
        if needs_selector_guard && clash_api_ready_sync {
            if let Some(clash_port) = actual_clash_api_port {
                if effective_mode != RoutingMode::Direct && !expected_proxy_tags.is_empty() {
                    let expected_refs: Vec<&str> =
                        expected_proxy_tags.iter().map(String::as_str).collect();
                    match reconcile_startup_selector(
                        core,
                        effective_mode,
                        clash_port,
                        req.clash_api_secret.as_deref(),
                        &expected_refs,
                        Duration::from_millis(5000),
                    )
                    .await
                    {
                        Ok(Some(outcome)) if outcome.reconciled => {
                            self.emit_log(
                                Some(core),
                                LogStream::System,
                                LogLevel::Warn,
                                format!(
                                    "[Selector Guard] Startup selector '{}' drifted (was {:?}, expected {:?}); reconciled to '{}'",
                                    outcome.verified_group,
                                    outcome.previous,
                                    expected_refs,
                                    outcome.selected
                                ),
                            );
                            if core == CoreType::SingBox {
                                record_singbox_selector_state(
                                    &self.work_dir,
                                    Some(outcome.selected),
                                    false,
                                );
                            }
                        }
                        Ok(Some(outcome)) => {
                            tracing::info!(
                                "[Selector Guard] Startup selector '{}' verified on {} -> '{}'",
                                outcome.verified_group,
                                core,
                                outcome.selected
                            );
                            if core == CoreType::SingBox {
                                record_singbox_selector_state(
                                    &self.work_dir,
                                    Some(outcome.selected),
                                    false,
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            if let Some(ref fp) = primary_check_fingerprint {
                                self.check_cache.invalidate(fp);
                            }
                            child.kill_and_wait().await;
                            if let Some(mut up) = upstream_child {
                                let _ = up.kill().await;
                                let _ =
                                    tokio::time::timeout(Duration::from_secs(1), up.wait()).await;
                            }
                            job.terminate();
                            let reason = format!(
                                "[Selector Guard] Startup selector verification failed on {}: {}",
                                core, err
                            );
                            self.mark_crashed(Some(core), None, &reason);
                            return Err(ManagerError::Process(ProcessError::SpawnFailed(
                                std::io::Error::other(reason),
                            )));
                        }
                    }
                }
                if !req.scene_reconcile_targets.is_empty() {
                    let healed = reconcile_scene_group_selectors(
                        core,
                        clash_port,
                        req.clash_api_secret.as_deref(),
                        &req.scene_reconcile_targets,
                        Duration::from_millis(800),
                    )
                    .await;
                    if !healed.is_empty() {
                        self.emit_log(
                            Some(core),
                            LogStream::System,
                            LogLevel::Warn,
                            format!("[Scene Guard] Reconciled {} scene selectors", healed.len()),
                        );
                    }
                }
            }
        }

        let instance_id = self.instance_seq.fetch_add(1, Ordering::SeqCst);

        {
            let mut holder = self.child_holder.lock().await;
            *holder = Some(RunningChild {
                instance_id,
                child,
                upstream_child,
                upstream_core: upstream_core_out,
                _job: job,
            });
        }

        // 6. Transition to Running (holding lifecycle_lock guarantees no interleaved stop())
        let timing = metrics.snapshot(start);
        let transition_res = {
            let mut guard = self.state.lock();
            guard.active_instance_id = instance_id;
            guard
                .status
                .lifecycle
                .transition_to(CoreLifecycleState::Running)
                .map(|()| {
                    guard.using_tun_helper = use_tun_helper;
                    guard.status.pid = Some(pid);
                    guard.status.started_at = Some(Utc::now().timestamp_millis());
                    guard.status.actual_mixed_port = Some(port_res.actual_port);
                    guard.status.local_sysproxy_port = local_sysproxy_port;
                    guard.status.port_reassigned = port_res.reassigned;
                    guard.status.config_path = Some(config_path.display().to_string());
                    guard.status.upstream_core = upstream_core_out;
                    guard.status.upstream_pid = upstream_pid;
                    guard.status.relay_port = actual_relay_port;
                    guard.status.actual_clash_api_port = actual_clash_api_port;
                    guard.started_generation = Some(target_generation);
                    guard.status.instance_id = Some(instance_id);
                    guard.status.startup_timing = Some(timing);
                    let items = if matches!(
                        guard.active_routing_mode,
                        Some(RoutingMode::Global | RoutingMode::Direct)
                    ) {
                        Vec::new()
                    } else {
                        rulesets.degraded_items()
                    };
                    guard.status.begin_rulesets(items);
                    guard.stamp_status()
                })
        };
        let running_status = match transition_res {
            Ok(status) => status,
            Err(err) => {
                if let Some(mut running) = self.child_holder.lock().await.take() {
                    running.child.kill_and_wait().await;
                    if let Some(mut up) = running.upstream_child.take() {
                        let _ = up.kill().await;
                    }
                    running._job.terminate();
                }
                return Err(err);
            }
        };
        self.emit_status(&running_status);

        let _ = self.logs.push_detailed(
            Some(core),
            LogStream::System,
            LogLevel::Info,
            Some("core::manager".to_string()),
            Some(timing.total_ms),
            format!(
                "Core {} is running (PID: {}, mixed port: {}, config: {}ms, rulesets: {}ms, check: {}ms, ready: {}ms)",
                core, pid, port_res.actual_port, timing.config_prep_ms, timing.ruleset_wait_ms, timing.preflight_check_ms, timing.spawn_ready_ms
            ),
        );

        if let Some(message) = self.ruleset_warning() {
            self.emit_log(Some(core), LogStream::System, LogLevel::Warn, message);
        }

        // 6.5 Deferred Clash API selector verification for slow Windows sing-box TUN PostStart.
        // Bound strictly to (instance_id, initial runtime_active_node_id) so a stop, restart, or
        // newer user node switch immediately cancels verification and can never be reverted.
        if let Some(clash_port) = deferred_guard_port {
            let mgr_bg = self.clone();
            let secret_bg = req.clash_api_secret.clone();
            let expected_bg = expected_proxy_tags.clone();
            let scene_bg = req.scene_reconcile_targets.clone();
            let initial_node_bg = req.runtime_active_node_id.clone();
            tokio::spawn(async move {
                let stopping = mgr_bg.stop_notify.notified();
                tokio::pin!(stopping);
                stopping.as_mut().enable();
                let still_same_session = || {
                    let state = mgr_bg.state.lock();
                    state.active_instance_id == instance_id
                        && state.status.lifecycle == CoreLifecycleState::Running
                        && state.status.runtime_active_node_id == initial_node_bg
                };
                if !still_same_session() {
                    return;
                }
                let ready = tokio::select! {
                    biased;
                    _ = &mut stopping => return,
                    r = listener_ready(clash_port, Duration::from_secs(20)) => r,
                };
                if !still_same_session() {
                    return;
                }
                if !ready {
                    mgr_bg.emit_log(
                        Some(core),
                        LogStream::System,
                        LogLevel::Warn,
                        format!(
                            "[Selector Guard] Deferred Clash API port {} did not become ready within 20s on {}",
                            clash_port, core
                        ),
                    );
                    return;
                }
                // Serialize deferred selector reconciliation with manual/failover hot-switches
                // so a background PUT can never overwrite a newer user node switch.
                let _switch_guard = mgr_bg.hot_switch_lock.lock().await;
                if !still_same_session() {
                    return;
                }
                if effective_mode != RoutingMode::Direct && !expected_bg.is_empty() {
                    let expected_refs: Vec<&str> = expected_bg.iter().map(String::as_str).collect();
                    match reconcile_startup_selector(
                        core,
                        effective_mode,
                        clash_port,
                        secret_bg.as_deref(),
                        &expected_refs,
                        Duration::from_millis(5000),
                    )
                    .await
                    {
                        Ok(Some(outcome)) if still_same_session() => {
                            if outcome.reconciled {
                                mgr_bg.emit_log(
                                    Some(core),
                                    LogStream::System,
                                    LogLevel::Warn,
                                    format!(
                                        "[Selector Guard] Background selector '{}' drifted (was {:?}, expected {:?}); reconciled to '{}'",
                                        outcome.verified_group,
                                        outcome.previous,
                                        expected_refs,
                                        outcome.selected
                                    ),
                                );
                            } else {
                                tracing::info!(
                                    "[Selector Guard] Background startup selector '{}' verified on {} -> '{}'",
                                    outcome.verified_group,
                                    core,
                                    outcome.selected
                                );
                            }
                            if core == CoreType::SingBox {
                                record_singbox_selector_state(
                                    &mgr_bg.work_dir,
                                    Some(outcome.selected),
                                    false,
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(err) if still_same_session() => {
                            mgr_bg.emit_log(
                                Some(core),
                                LogStream::System,
                                LogLevel::Warn,
                                format!(
                                    "[Selector Guard] Background selector check on {} failed: {}",
                                    core, err
                                ),
                            );
                        }
                        Err(_) => return,
                    }
                }
                if !scene_bg.is_empty() && still_same_session() {
                    let healed = reconcile_scene_group_selectors(
                        core,
                        clash_port,
                        secret_bg.as_deref(),
                        &scene_bg,
                        Duration::from_millis(800),
                    )
                    .await;
                    if !healed.is_empty() && still_same_session() {
                        mgr_bg.emit_log(
                            Some(core),
                            LogStream::System,
                            LogLevel::Warn,
                            format!(
                                "[Scene Guard] Background reconciled {} scene selectors",
                                healed.len()
                            ),
                        );
                    }
                }
            });
        }

        // 7. Spawn background process exit monitor for unexpected crashes
        let mgr = self.clone();
        tokio::spawn(async move {
            mgr.monitor_child_exit(instance_id, core, rulesets).await;
        });

        Ok(running_status)
    }

    /// Stops the currently running core process cleanly
    pub async fn stop(&self) -> Result<CoreStatusInfo, ManagerError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await
    }

    pub(super) async fn stop_locked(&self) -> Result<CoreStatusInfo, ManagerError> {
        let (current_core, pre_stop_clash_api) = {
            let mut guard = self.state.lock();
            match guard.status.lifecycle {
                CoreLifecycleState::Stopped => return Ok(guard.status.clone()),
                CoreLifecycleState::Stopping => (guard.status.active_core, None),
                CoreLifecycleState::Crashed { .. } => {
                    guard.stopping_intentionally = true;
                    guard.crash_timestamps.clear();
                    // Already exited. Skip the Clash API query but perform the
                    // same state reset and file cleanup as a normal stop.
                    (guard.status.active_core, None)
                }
                _ => {
                    guard.stopping_intentionally = true;
                    guard.crash_timestamps.clear();
                    guard
                        .status
                        .lifecycle
                        .transition_to(CoreLifecycleState::Stopping)?;
                    let active_core = guard.status.active_core;
                    let clash_info = if guard.active_routing_mode == Some(RoutingMode::Direct) {
                        None
                    } else {
                        guard
                            .status
                            .actual_clash_api_port
                            .map(|p| (p, guard.active_clash_api_secret.clone()))
                    };
                    guard.status.clear_session();
                    let snap = guard.stamp_status();
                    drop(guard);
                    self.emit_status(&snap);
                    (active_core, clash_info)
                }
            }
        };

        let _transition = TransitionGuard(self);
        // Capture exact last selected outbound from sing-box BEFORE terminating so clean restarts
        // on the same node preserve both FakeIP and RuleSet caches while switching nodes isolates cache_id.
        if current_core == Some(CoreType::SingBox) {
            if let Some((clash_port, clash_secret)) = pre_stop_clash_api {
                if let Ok(actual) = fetch_clash_group_selected_timeout(
                    clash_port,
                    clash_secret.as_deref(),
                    "proxy",
                    Duration::from_millis(200),
                )
                .await
                {
                    record_singbox_selector_state(&self.work_dir, Some(actual), true);
                }
            }
        }

        self.terminate_session(current_core).await
    }

    async fn terminate_session(
        &self,
        current_core: Option<CoreType>,
    ) -> Result<CoreStatusInfo, ManagerError> {
        self.stop_notify.notify_waiters();

        if let Some(mut running) = self.child_holder.lock().await.take() {
            let main_pid = running.child.id();
            running.child.gracefully_stop().await;
            if let Some(pid) = main_pid {
                running._job.remove_pid(pid);
            }
            if let Some(mut up) = running.upstream_child.take() {
                let up_pid = up.id();
                gracefully_stop_child(&mut up).await;
                if let Some(pid) = up_pid {
                    running._job.remove_pid(pid);
                }
            }
            running._job.terminate();
        }

        self.finish_stop(current_core)
    }

    fn finish_stop(&self, current_core: Option<CoreType>) -> Result<CoreStatusInfo, ManagerError> {
        self.cleanup_runtime_configs();

        let stopped_status = {
            let mut guard = self.state.lock();
            guard
                .status
                .lifecycle
                .transition_to(CoreLifecycleState::Stopped)?;
            guard.status.clear_session();
            guard.active_instance_id = 0;
            guard.last_start_request = None;
            guard.active_clash_api_secret = None;
            guard.active_effective_remote_dns = None;
            guard.active_effective_ipv6 = true;
            guard.active_routing_mode = None;
            guard.active_tun_excluded_ips = None;
            guard.status.pid = None;
            guard.status.upstream_core = None;
            guard.status.upstream_pid = None;
            guard.status.tun_routing_warning = None;
            guard.status.preferred_node_id = None;
            guard.status.runtime_active_node_id = None;
            guard.status.is_failover_active = false;
            guard.status.failover_reason = None;
            guard.status.ipv6_egress_warning = None;
            guard.ipv6_egress_error_count = 0;
            guard.started_generation = None;
            guard.stopping_intentionally = false;
            guard.using_tun_helper = false;
            guard.stamp_status()
        };

        self.emit_log(
            current_core,
            LogStream::System,
            LogLevel::Info,
            "Core stopped.",
        );
        self.emit_status(&stopped_status);

        Ok(stopped_status)
    }

    /// Restarts the core with the given request under the same lifecycle mutex
    pub async fn restart(&self, req: CoreStartRequest) -> Result<CoreStatusInfo, ManagerError> {
        self.start(req).await
    }
}
