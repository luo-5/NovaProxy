//! Validate settings, reserve relay ports, rewrite verified rule sets and check both configs.
//! The caller removes credential-bearing files if any step fails.

use super::*;

/// All inputs verified before creating either child process.
pub(super) struct PreparedStart {
    pub(super) prepared_upstream: Option<(CoreType, PathBuf, PathBuf, u16)>,
    pub(super) port_res: crate::core::process::PortResolution,
    pub(super) port_resolve_ms: u64,
    pub(super) actual_clash_api_port: Option<u16>,
    pub(super) local_sysproxy_port: Option<u16>,
    pub(super) expected_proxy_tags: Vec<String>,
    pub(super) binary_path: PathBuf,
    pub(super) config_path: PathBuf,
    pub(super) spawn_timer: Instant,
}

impl CoreManager {
    pub(super) async fn prepare_start(
        &self,
        req: &CoreStartRequest,
        core: CoreType,
        record_start_err: &(dyn Fn(u64, u64, bool, &str) + Sync),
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
            guard.status.active_core = Some(core);
            guard.status.sync_supports_clash_api();
            guard.status.pid = None;
            guard.status.started_at = None;
            guard.status.requested_port = Some(preferred_port);
            guard.status.actual_mixed_port = None;
            guard.status.local_sysproxy_port = None;
            guard.status.port_reassigned = false;
            guard.status.upstream_core = req.upstream_core_type;
            guard.status.upstream_pid = None;
            guard.status.relay_port = req.relay_port;
            guard.status.actual_clash_api_port = None;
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
            let snap = guard.status.clone();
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
            record_start_err(0, 0, false, &msg);
            return Err(ManagerError::Io(e));
        }

        // Optional Stage 0: Prepare, check, and resolve ports for upstream cooperative relay core
        let mut prepared_upstream: Option<(CoreType, PathBuf, PathBuf, u16)> = None;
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
                    record_start_err(0, 0, false, &e.to_string());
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
            let rulesets_cache_dir = self.work_dir.join("rulesets");
            up_port_res.config_content =
                match crate::core::rulesets::verify_and_rewrite_core_rulesets(
                    up_core,
                    &up_port_res.config_content,
                    &rulesets_cache_dir,
                    &self.work_dir,
                )
                .await
                {
                    Ok(verified_cfg) => verified_cfg,
                    Err(msg) => {
                        self.mark_crashed(Some(up_core), None, &msg);
                        record_start_err(0, 0, false, &msg);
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
                record_start_err(0, 0, false, &msg);
                return Err(ManagerError::Io(e));
            }
            let up_bin = self.binary_path(up_core);
            if let Err(e) = check_core_config(up_core, &up_bin, &up_cfg_path, &self.work_dir).await
            {
                self.mark_crashed(Some(up_core), None, &e.to_string());
                record_start_err(0, 0, false, &e.to_string());
                return Err(ManagerError::Process(e));
            }
            self.emit_log(
                Some(up_core),
                LogStream::System,
                LogLevel::Info,
                format!(
                    "Upstream cooperative relay check passed for {} (port {})",
                    up_core, up_port_res.actual_port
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
                record_start_err(
                    port_timer.elapsed().as_millis() as u64,
                    0,
                    false,
                    &e.to_string(),
                );
                return Err(ManagerError::Process(e));
            }
        };
        let port_resolve_ms = port_timer.elapsed().as_millis() as u64;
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
        let rulesets_cache_dir = self.work_dir.join("rulesets");
        port_res.config_content = match crate::core::rulesets::verify_and_rewrite_core_rulesets(
            core,
            &port_res.config_content,
            &rulesets_cache_dir,
            &self.work_dir,
        )
        .await
        {
            Ok(verified_cfg) => verified_cfg,
            Err(msg) => {
                self.mark_crashed(Some(core), None, &msg);
                record_start_err(port_resolve_ms, 0, port_res.reassigned, &msg);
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
            record_start_err(port_resolve_ms, 0, port_res.reassigned, &msg);
            return Err(ManagerError::Io(e));
        }

        // 3. Run pre-flight `check` command (`sing-box check`, `mihomo -t`, `xray run -test`)
        let spawn_timer = Instant::now();
        let binary_path = self.binary_path(core);
        if let Err(e) = check_core_config(core, &binary_path, &config_path, &self.work_dir).await {
            self.mark_crashed(Some(core), None, &e.to_string());
            record_start_err(
                port_resolve_ms,
                spawn_timer.elapsed().as_millis() as u64,
                port_res.reassigned,
                &e.to_string(),
            );
            return Err(ManagerError::Process(e));
        }

        self.emit_log(
            Some(core),
            LogStream::System,
            LogLevel::Info,
            format!("Configuration check passed for {}", core),
        );
        Ok(PreparedStart {
            prepared_upstream,
            port_res,
            port_resolve_ms,
            actual_clash_api_port,
            local_sysproxy_port,
            expected_proxy_tags,
            binary_path,
            config_path,
            spawn_timer,
        })
    }
}
