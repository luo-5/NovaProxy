//! Validate settings, reserve relay ports, rewrite verified rule sets and check both configs.
//! The caller removes credential-bearing files if any step fails.

use super::*;

/// Per-attempt counters remain available even when preflight fails.
#[derive(Default)]
pub(super) struct StartMetrics {
    pub(super) port_ms: u64,
    pub(super) reassigned: bool,
    pub(super) legacy_spawn: Option<Instant>,
    pub(super) spawning: Option<Instant>,
    wait: Duration,
    checks: Duration,
}

impl StartMetrics {
    pub(super) fn snapshot(&self, start: Instant) -> StartupTiming {
        let now = Instant::now();
        let total_ms = (now - start).as_millis() as u64;
        let ruleset_wait_ms = self.wait.as_millis() as u64;
        let preflight_check_ms = self.checks.as_millis() as u64;
        let spawn_ready_ms = self.spawning.map_or(0, |t| (now - t).as_millis() as u64);
        StartupTiming {
            config_prep_ms: total_ms
                .saturating_sub(ruleset_wait_ms + preflight_check_ms + spawn_ready_ms),
            ruleset_wait_ms,
            preflight_check_ms,
            spawn_ready_ms,
            total_ms,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn check(
        &mut self,
        cache: &check_cache::ConfigCheckCache,
        core: CoreType,
        bin: &Path,
        config: &Path,
        config_bytes: &[u8],
        work: &Path,
        extra_identity: Option<String>,
    ) -> Result<(Option<String>, bool), ProcessError> {
        // Fail-closed: when caller cannot establish a trustworthy execution identity
        // (e.g. Helper TUN mode where the running helper binary digest is unknown),
        // bypass the cache and run the real pre-flight check.
        let fingerprint = if let Some(identity) = extra_identity {
            let bin_owned = bin.to_path_buf();
            let work_owned = work.to_path_buf();
            let bytes_owned = config_bytes.to_vec();
            tokio::task::spawn_blocking(move || {
                check_cache::ConfigCheckCache::fingerprint(
                    core,
                    &bin_owned,
                    &work_owned,
                    &bytes_owned,
                    Some(identity.as_str()),
                )
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };
        if let Some(ref fp) = fingerprint {
            if cache.contains(fp) {
                return Ok((Some(fp.clone()), true));
            }
        }
        let started = Instant::now();
        check_core_config(core, bin, config, work).await?;
        self.checks += started.elapsed();
        if let Some(ref fp) = fingerprint {
            cache.record(fp.clone());
        }
        Ok((fingerprint, false))
    }
}

/// All inputs verified before creating either child process.
pub(super) struct PreparedStart {
    pub(super) prepared_upstream: Option<(CoreType, PathBuf, PathBuf, u16)>,
    pub(super) port_res: crate::core::process::PortResolution,
    pub(super) actual_clash_api_port: Option<u16>,
    pub(super) local_sysproxy_port: Option<u16>,
    pub(super) expected_proxy_tags: Vec<String>,
    pub(super) binary_path: PathBuf,
    pub(super) config_path: PathBuf,
    pub(super) primary_check_fingerprint: Option<String>,
    pub(super) upstream_check_fingerprint: Option<String>,
    pub(super) rulesets: crate::core::rulesets::StartupRulesets,
}

impl CoreManager {
    pub(super) async fn prepare_start(
        &self,
        req: &CoreStartRequest,
        core: CoreType,
        metrics: &mut StartMetrics,
    ) -> Result<PreparedStart, ManagerError> {
        let preferred_port = req.mixed_port.unwrap_or(7890);
        let allow_lan = req.allow_lan.unwrap_or(false);
        if allow_lan {
            let check = AppSettings {
                allow_lan: true,
                allow_lan_username: req.allow_lan_username.clone().unwrap_or_default(),
                allow_lan_password: req.allow_lan_password.clone().unwrap_or_default(),
                ..Default::default()
            };
            crate::model::settings::validate_allow_lan_settings(&check)
                .map_err(ManagerError::InvalidConfig)?;
        }
        let auto_fallback = req.auto_port_fallback.unwrap_or(true);
        let preflight_tun_warning = if req.tun_mode == Some(true) {
            crate::system::format_windows_ipv4_forwarding_warning()
        } else {
            None
        };

        // Transition to Starting
        {
            let mut guard = self.state.lock();
            guard
                .status
                .lifecycle
                .transition_to(CoreLifecycleState::Starting)?;
            guard.status.clear_session();
            guard
                .status
                .selection_reason
                .clone_from(&req.selection_reason);
            guard.status.active_core = Some(core);
            guard.status.sync_supports_clash_api();
            guard.status.pid = None;
            guard.status.requested_port = Some(preferred_port);
            guard.status.upstream_core = req.upstream_core_type;
            guard.status.upstream_pid = None;
            guard.status.relay_port = req.relay_port;
            guard.status.tun_routing_warning = preflight_tun_warning.clone();
            guard.status.preferred_node_id = req.preferred_node_id.clone();
            guard.status.runtime_active_node_id = req.runtime_active_node_id.clone();
            guard.status.is_failover_active = req.is_failover_active;
            guard.status.failover_reason = req.failover_reason.clone();
            guard.status.ipv6_egress_warning = None;
            guard.ipv6_egress_error_count = 0;
            guard.started_generation = None;
            guard.stopping_intentionally = false;
            guard.using_tun_helper = false;
            guard.active_effective_remote_dns = req.effective_remote_dns.clone();
            guard.active_effective_ipv6 = req.effective_ipv6.unwrap_or(true);
            guard.active_clash_api_secret = req.clash_api_secret.clone();
            guard.active_routing_mode = req.routing_mode;
            guard.active_tun_excluded_ips = req.tun_excluded_ips.clone();
            guard.last_start_request = Some(req.clone());
            let snap = guard.stamp_status();
            drop(guard);
            self.emit_status(&snap);
        }

        if let Some(ref warn_msg) = preflight_tun_warning {
            self.emit_log(
                Some(core),
                LogStream::System,
                LogLevel::Warn,
                format!("[TUN Pre-flight] {warn_msg}"),
            );
        }

        self.emit_log(
            Some(core),
            LogStream::System,
            LogLevel::Info,
            format!(
                "Starting core {} (requested port: {})...",
                core, preferred_port
            ),
        );

        let mut raw_config = req
            .config_json
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_minimal_singbox_config(preferred_port));
        if let Err(e) = std::fs::create_dir_all(&self.work_dir) {
            let msg = format!("Failed to prepare runtime dir: {e}");
            self.mark_crashed(Some(core), None, &msg);
            return Err(ManagerError::Io(e));
        }

        // Optional Stage 0: Prepare, check, and resolve ports for upstream cooperative relay core
        let mut rulesets = crate::core::rulesets::StartupRulesets::new();
        let mut prepared_upstream: Option<(CoreType, PathBuf, PathBuf, u16)> = None;
        let mut upstream_check_fingerprint: Option<String> = None;
        let mut reserved_primary_ports: Vec<u16> = Vec::new();
        if let (Some(up_core), Some(up_raw)) = (
            req.upstream_core_type,
            req.upstream_config_json
                .as_ref()
                .filter(|s| !s.trim().is_empty()),
        ) {
            let req_relay = req.relay_port.unwrap_or(18889);
            let mut up_port_res = match resolve_and_patch_core_ports(
                up_core,
                up_raw,
                req_relay,
                false,
                auto_fallback,
            ) {
                Ok(r) => r,
                Err(e) => {
                    self.mark_crashed(Some(up_core), None, &e.to_string());
                    return Err(ManagerError::Process(e));
                }
            };
            reserved_primary_ports.push(up_port_res.actual_port);
            if let Some(up_api_port) = extract_clash_api_port(up_core, &up_port_res.config_content)
            {
                reserved_primary_ports.push(up_api_port);
            }
            if up_port_res.actual_port != req_relay {
                self.emit_log(
                    Some(up_core),
                    LogStream::System,
                    LogLevel::Warn,
                    format!(
                        "Upstream relay port {} was in use; reassigned to {}",
                        req_relay, up_port_res.actual_port
                    ),
                );
                raw_config = patch_relay_outbound_port(
                    core,
                    &raw_config,
                    req_relay,
                    up_port_res.actual_port,
                );
            }
            // WP-06: Verify default locked rulesets against rulesets.lock.json SHA-256
            // before writing the upstream runtime config or invoking the core.
            let rewritten = rulesets
                .prepare(up_core, &up_port_res.config_content, &self.work_dir)
                .await;
            metrics.wait = rulesets.wait;
            up_port_res.config_content = match rewritten {
                Ok(verified_cfg) => verified_cfg,
                Err(msg) => {
                    self.mark_crashed(Some(up_core), None, &msg);
                    return Err(ManagerError::InvalidConfig(msg));
                }
            };
            let up_ext = if up_core == CoreType::Mihomo {
                "yaml"
            } else {
                "json"
            };
            let up_cfg_path =
                self.work_dir
                    .join(format!("runtime_upstream_{}.{}", up_core.as_str(), up_ext));
            if let Err(e) = crate::storage::atomic::atomic_write_private_file(
                &up_cfg_path,
                up_port_res.config_content.as_bytes(),
            ) {
                let msg = format!("Failed to write upstream config: {e}");
                self.mark_crashed(Some(up_core), None, &msg);
                return Err(ManagerError::Io(e));
            }
            let up_bin = self.binary_path(up_core);
            let up_cached = match metrics
                .check(
                    &self.check_cache,
                    up_core,
                    &up_bin,
                    &up_cfg_path,
                    up_port_res.config_content.as_bytes(),
                    &self.work_dir,
                    Some("local".to_string()),
                )
                .await
            {
                Ok((fp, cached)) => {
                    upstream_check_fingerprint = fp;
                    cached
                }
                Err(e) => {
                    self.mark_crashed(Some(up_core), None, &e.to_string());
                    return Err(ManagerError::Process(e));
                }
            };
            self.emit_log(
                Some(up_core),
                LogStream::System,
                LogLevel::Info,
                format!(
                    "Upstream cooperative relay check {} for {} (port {})",
                    if up_cached { "cached" } else { "passed" },
                    up_core,
                    up_port_res.actual_port
                ),
            );
            prepared_upstream = Some((up_core, up_bin, up_cfg_path, up_port_res.actual_port));
        }

        // 1. Resolve port conflicts for primary engine while avoiding upstream reserved ports
        let port_timer = Instant::now();
        let mut port_res = match crate::core::process::resolve_and_patch_core_ports_with_reserved(
            core,
            &raw_config,
            preferred_port,
            allow_lan,
            auto_fallback,
            &reserved_primary_ports,
        ) {
            Ok(res) => res,
            Err(e) => {
                self.mark_crashed(Some(core), None, &e.to_string());
                metrics.port_ms = port_timer.elapsed().as_millis() as u64;
                return Err(ManagerError::Process(e));
            }
        };
        metrics.port_ms = port_timer.elapsed().as_millis() as u64;
        metrics.reassigned = port_res.reassigned;
        let actual_clash_api_port = extract_clash_api_port(core, &port_res.config_content);
        let local_sysproxy_port =
            crate::core::process::extract_local_sysproxy_port(core, &port_res.config_content);

        // Determine expected startup selector targets (for pre-start cache isolation and post-start verification)
        let expected_proxy_tags: Vec<String> = if !req.expected_proxy_tags.is_empty() {
            req.expected_proxy_tags.clone()
        } else if core == CoreType::SingBox {
            extract_singbox_default_selector_tag(&port_res.config_content)
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };

        // Pre-start sing-box cache_id isolation: guarantees 0ms first-packet fidelity even when
        // cache.db holds a stale selector entry from a prior hot-switch or v0.0.7 upgrade,
        // while keeping root fakeip_* mappings intact.
        if core == CoreType::SingBox {
            let cache_id = prepare_singbox_cache_before_start(
                &self.work_dir,
                expected_proxy_tags.first().map(String::as_str),
            );
            port_res.config_content = patch_singbox_cache_id(&port_res.config_content, &cache_id);
        }

        if port_res.reassigned {
            self.emit_log(
                Some(core),
                LogStream::System,
                LogLevel::Warn,
                format!(
                    "Port {} was in use; automatically switched inbound port to {}",
                    port_res.requested_port, port_res.actual_port
                ),
            );
        }

        // WP-06: Verify default locked rulesets against rulesets.lock.json SHA-256
        // and rewrite the runtime config to reference verified local files before check/spawn.
        let rewritten = rulesets
            .prepare(core, &port_res.config_content, &self.work_dir)
            .await;
        metrics.wait = rulesets.wait;
        port_res.config_content = match rewritten {
            Ok(verified_cfg) => verified_cfg,
            Err(msg) => {
                self.mark_crashed(Some(core), None, &msg);
                return Err(ManagerError::InvalidConfig(msg));
            }
        };

        // 2. Write runtime configuration file into work_dir (UTF-8 without BOM)
        let ext = if core == CoreType::Mihomo {
            "yaml"
        } else {
            "json"
        };
        let config_path = self
            .work_dir
            .join(format!("runtime_{}.{}", core.as_str(), ext));
        if let Err(e) = crate::storage::atomic::atomic_write_private_file(
            &config_path,
            port_res.config_content.as_bytes(),
        ) {
            let msg = format!("Failed to write runtime config: {e}");
            self.mark_crashed(Some(core), None, &msg);
            return Err(ManagerError::Io(e));
        }

        // 3. Run pre-flight `check` command (`sing-box check`, `mihomo -t`, `xray run -test`),
        // skipping redundant re-validation when the binary + config + rulesets fingerprint is cached.
        metrics.legacy_spawn = Some(Instant::now());
        let binary_path = self.binary_path(core);
        let helper_identity = self.helper_binary_cache_identity(req, core).await;
        let (primary_check_fingerprint, check_cached) = match metrics
            .check(
                &self.check_cache,
                core,
                &binary_path,
                &config_path,
                port_res.config_content.as_bytes(),
                &self.work_dir,
                helper_identity,
            )
            .await
        {
            Ok(res) => res,
            Err(e) => {
                self.mark_crashed(Some(core), None, &e.to_string());
                return Err(ManagerError::Process(e));
            }
        };

        self.emit_log(
            Some(core),
            LogStream::System,
            LogLevel::Info,
            if check_cached {
                format!("Configuration check cached for {}", core)
            } else {
                format!("Configuration check passed for {}", core)
            },
        );
        Ok(PreparedStart {
            prepared_upstream,
            port_res,
            actual_clash_api_port,
            local_sysproxy_port,
            expected_proxy_tags,
            binary_path,
            config_path,
            primary_check_fingerprint,
            upstream_check_fingerprint,
            rulesets,
        })
    }
}
