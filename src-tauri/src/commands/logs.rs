use crate::core::{CoreLifecycleState, CoreStatusInfo};
use crate::model::{AppSettings, LogLevel, RoutingMode};
use crate::monitor::{
    list_log_files, read_log_file_tail, redact_json_value, sanitize_log_message, CoreLogEntry,
    DiagnosticBundleResult, LogFileInfo, LogStream, TelemetrySummary,
};
use crate::storage::atomic::set_owner_only_file_perms;
use crate::system::{detect_platform_info, SystemProxyManager};
use std::io::Write;
use std::path::PathBuf;
use tauri::State;

use super::core::{find_target_node, resolve_target_node_ips};
use super::{run_blocking, AppState};

struct TempFileGuard(Option<PathBuf>);
impl TempFileGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn sanitize_config_text(raw: &str) -> String {
    if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw) {
        redact_json_value(&mut val);
        if let Ok(pretty) = serde_json::to_string_pretty(&val) {
            return sanitize_log_message(&pretty);
        }
    }
    sanitize_log_message(raw)
}

#[tauri::command]
pub async fn get_telemetry_summary(state: State<'_, AppState>) -> Result<TelemetrySummary, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let log_dir = state
            .core_manager
            .logs_buffer()
            .log_dir()
            .unwrap_or_else(|| state.app_data_dir.join("logs"));
        Ok(state.core_manager.telemetry().summarize(Some(&log_dir)))
    })
    .await
}

#[tauri::command]
pub async fn get_log_files(state: State<'_, AppState>) -> Result<Vec<LogFileInfo>, String> {
    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));
    run_blocking(move || Ok(list_log_files(&log_dir))).await
}

#[tauri::command]
pub async fn read_log_file(
    state: State<'_, AppState>,
    file_name: String,
    tail_lines: Option<usize>,
) -> Result<String, String> {
    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));
    run_blocking(move || read_log_file_tail(&log_dir, &file_name, tail_lines.unwrap_or(400))).await
}

#[tauri::command]
pub async fn open_log_directory(state: State<'_, AppState>) -> Result<String, String> {
    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));
    run_blocking(move || {
        std::fs::create_dir_all(&log_dir).map_err(|e| e.to_string())?;
        let dir_str = log_dir.to_string_lossy().to_string();

        #[cfg(target_os = "windows")]
        {
            std::process::Command::new("explorer")
                .arg(&log_dir)
                .spawn()
                .map_err(|e| e.to_string())?;
            Ok(dir_str)
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(&log_dir)
                .spawn()
                .map_err(|e| e.to_string())?;
            Ok(dir_str)
        }
        #[cfg(target_os = "linux")]
        {
            std::process::Command::new("xdg-open")
                .arg(&log_dir)
                .spawn()
                .map_err(|e| e.to_string())?;
            Ok(dir_str)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            Err(format!(
                "Open folder is not supported on mobile (logs at: {dir_str})"
            ))
        }
    })
    .await
}

#[tauri::command]
pub fn log_frontend_event(
    state: State<'_, AppState>,
    level: LogLevel,
    component: String,
    message: String,
) -> Result<(), String> {
    let clean_component = if component.trim().is_empty() {
        "frontend".to_string()
    } else {
        format!("frontend::{}", component.trim())
    };
    state.core_manager.logs_buffer().push_detailed(
        None,
        LogStream::Frontend,
        level,
        Some(clean_component.clone()),
        None,
        message.clone(),
    );
    if matches!(level, LogLevel::Error | LogLevel::Warn) {
        state
            .core_manager
            .telemetry()
            .record_frontend_error(level, clean_component, message);
    }
    Ok(())
}

fn build_redacted_diagnostics_value(state: &AppState) -> Result<serde_json::Value, String> {
    let mut settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    if settings.clash_api_secret.is_some() {
        settings.clash_api_secret = Some("***REDACTED***".to_string());
    }
    let log_dir = state
        .core_manager
        .logs_buffer()
        .log_dir()
        .unwrap_or_else(|| state.app_data_dir.join("logs"));
    let telemetry = state.core_manager.telemetry().summarize(Some(&log_dir));

    let mut payload = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "app_version": env!("CARGO_PKG_VERSION"),
        "platform": detect_platform_info(),
        "os_platform": std::env::consts::OS,
        "os_arch": std::env::consts::ARCH,
        "core_status": state.core_manager.status(),
        "available_cores": state.core_manager.available_cores(),
        "sysproxy_status": SystemProxyManager::query_current().ok(),
        "node_count": state.db.list_nodes().map(|v| v.len()).unwrap_or(0),
        "subscription_count": state.db.list_subscriptions().map(|v| v.len()).unwrap_or(0),
        "rule_count": state.db.list_routing_rules().map(|v| v.len()).unwrap_or(0),
        "app_settings": settings,
        "dns_settings": state.db.get_dns_settings().ok(),
        "routing_settings": state.db.get_routing_settings().ok(),
        "telemetry": telemetry,
        "recent_logs": state.core_manager.logs(None, Some(200)),
    });
    redact_json_value(&mut payload);
    Ok(payload)
}

#[tauri::command]
pub async fn export_diagnostics_report(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let state = state.inner().clone();
    run_blocking(move || build_redacted_diagnostics_value(&state)).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_bug_report_summary_markdown(
    timestamp_utc: &str,
    app_version: &str,
    os: &str,
    arch: &str,
    settings: Option<&AppSettings>,
    core_status: &CoreStatusInfo,
    active_node_summary: Option<&str>,
    recent_logs: &[CoreLogEntry],
    log_files: &[LogFileInfo],
) -> String {
    let mut out = String::with_capacity(2048);
    let verbose_enabled = settings.is_some_and(AppSettings::should_enable_verbose_logging);
    let verbose_flag = settings.is_some_and(|s| s.verbose_diagnostics);

    out.push_str("# NovaProxy Bug Report Summary\n\n");
    out.push_str(&format!("- **Timestamp (UTC):** `{timestamp_utc}`\n"));
    out.push_str(&format!(
        "- **App Version:** `v{}`\n",
        app_version.trim().trim_start_matches(['v', 'V'])
    ));
    out.push_str(&format!("- **Platform:** `{os}/{arch}`\n"));
    out.push_str(&format!(
        "- **Verbose Diagnostics:** `{}` (effective verbose logging: `{}`)\n\n",
        if verbose_flag { "ON" } else { "OFF" },
        if verbose_enabled { "ON" } else { "OFF" }
    ));

    out.push_str("## Effective Settings (Redacted)\n\n");
    if let Some(s) = settings {
        let routing_mode = match s.routing_mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        };
        let preferred_core = s
            .preferred_core
            .as_ref()
            .map(|c| c.as_str())
            .unwrap_or("auto");
        let secret_state = if s.clash_api_secret.is_some() {
            "***REDACTED***"
        } else {
            "none"
        };
        let socks_port = s
            .socks_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "none".to_string());
        let http_port = s
            .http_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "none".to_string());
        out.push_str(&format!(
            "- **Ports:** mixed=`{}`, socks=`{socks_port}`, http=`{http_port}`, clash_api=`{}` (secret: `{secret_state}`)\n",
            s.mixed_port, s.clash_api_port
        ));
        out.push_str(&format!("- **Routing Mode:** `{routing_mode}`\n"));
        out.push_str(&format!(
            "- **TUN / System Proxy / IPv6:** tun=`{}`, system_proxy=`{}`, ipv6=`{}`\n",
            s.tun_mode, s.system_proxy, s.ipv6
        ));
        out.push_str(&format!(
            "- **Allow LAN / Auto Port Fallback:** allow_lan=`{}`, auto_port_fallback=`{}`\n",
            s.allow_lan, s.auto_port_fallback
        ));
        out.push_str(&format!(
            "- **Auto Failover:** enabled=`{}`, threshold=`{}`\n",
            s.auto_failover_enabled, s.failover_failure_threshold
        ));
        out.push_str(&format!("- **Preferred Core:** `{preferred_core}`\n"));
        out.push_str(&format!(
            "- **Log Level:** configured=`{}`, effective=`{}`\n\n",
            s.log_level.as_str(),
            s.effective_log_level().as_str()
        ));
    } else {
        out.push_str("- (settings unavailable)\n\n");
    }

    out.push_str("## Active Core & Node\n\n");
    let lifecycle_label = match &core_status.lifecycle {
        CoreLifecycleState::Stopped => "stopped".to_string(),
        CoreLifecycleState::Starting => "starting".to_string(),
        CoreLifecycleState::Running => "running".to_string(),
        CoreLifecycleState::Stopping => "stopping".to_string(),
        CoreLifecycleState::Crashed { exit_code, reason } => format!(
            "crashed (exit_code={:?}, reason={})",
            exit_code,
            sanitize_log_message(reason).replace(['\r', '\n'], " ")
        ),
    };
    let active_core = core_status
        .active_core
        .as_ref()
        .map(|c| c.as_str())
        .unwrap_or("none");
    let upstream_core = core_status
        .upstream_core
        .as_ref()
        .map(|c| c.as_str())
        .unwrap_or("none");
    let pid_str = core_status
        .pid
        .map(|p| p.to_string())
        .unwrap_or_else(|| "none".to_string());
    let actual_mixed = core_status
        .actual_mixed_port
        .map(|p| p.to_string())
        .unwrap_or_else(|| "none".to_string());
    let actual_api = core_status
        .actual_clash_api_port
        .map(|p| p.to_string())
        .unwrap_or_else(|| "none".to_string());
    out.push_str(&format!("- **Lifecycle:** `{lifecycle_label}`\n"));
    out.push_str(&format!(
        "- **Core:** `{active_core}` (pid=`{pid_str}`, upstream=`{upstream_core}`)\n"
    ));
    out.push_str(&format!(
        "- **Runtime Ports:** mixed=`{actual_mixed}` (reassigned=`{}`), clash_api=`{actual_api}`\n",
        core_status.port_reassigned
    ));
    if let Some(relay_port) = core_status.relay_port {
        out.push_str(&format!("- **Relay Port:** `{relay_port}`\n"));
    }
    if core_status.is_failover_active {
        let reason = core_status
            .failover_reason
            .as_deref()
            .map(|r| sanitize_log_message(r).replace(['\r', '\n'], " "))
            .unwrap_or_else(|| "unspecified".to_string());
        out.push_str(&format!("- **Failover Active:** `true` ({reason})\n"));
    }
    if let Some(warn) = core_status.tun_routing_warning.as_deref() {
        out.push_str(&format!(
            "- **TUN Warning:** {}\n",
            sanitize_log_message(warn).replace(['\r', '\n'], " ")
        ));
    }
    if let Some(warn) = core_status.ipv6_egress_warning.as_deref() {
        out.push_str(&format!(
            "- **IPv6 Warning:** {}\n",
            sanitize_log_message(warn).replace(['\r', '\n'], " ")
        ));
    }
    let clean_node = active_node_summary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_log_message(s).replace(['\r', '\n'], " "))
        .unwrap_or_else(|| "none".to_string());
    out.push_str(&format!("- **Active Node (Redacted):** `{clean_node}`\n\n"));

    let warn_error_entries: Vec<&CoreLogEntry> = recent_logs
        .iter()
        .filter(|e| matches!(e.level, LogLevel::Error | LogLevel::Warn))
        .rev()
        .take(50)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    out.push_str(&format!(
        "## Recent Errors & Warnings ({} shown, max 50)\n\n",
        warn_error_entries.len()
    ));
    if warn_error_entries.is_empty() {
        out.push_str("- (none)\n\n");
    } else {
        for entry in warn_error_entries {
            let ts = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(entry.timestamp)
                .map(|dt| dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
                .unwrap_or_else(|| entry.timestamp.to_string());
            let level_label = match entry.level {
                LogLevel::Error => "ERROR",
                LogLevel::Warn => "WARN",
                _ => "INFO",
            };
            let src = sanitize_log_message(
                entry
                    .source
                    .as_deref()
                    .or_else(|| entry.core.as_ref().map(|c| c.as_str()))
                    .unwrap_or("system"),
            )
            .replace(['\r', '\n'], " ");
            let clean_msg = sanitize_log_message(&entry.message).replace(['\r', '\n'], " ");
            out.push_str(&format!(
                "- `{ts}` **[{level_label}]** `#{}` `[{src}]` {clean_msg}\n",
                entry.seq
            ));
        }
        out.push('\n');
    }

    out.push_str("## Disk Log Files\n\n");
    if log_files.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for lf in log_files {
            out.push_str(&format!("- `{}` — {} bytes\n", lf.name, lf.size_bytes));
        }
    }
    out
}

#[tauri::command]
pub async fn export_diagnostic_bundle(
    state: State<'_, AppState>,
) -> Result<DiagnosticBundleResult, String> {
    use std::io::{BufRead, Seek, SeekFrom};

    let state_clone = state.inner().clone();
    // Flush async log writer, snapshot diagnostics & DB inputs off the Tokio worker thread
    let (diag_json, bug_report_md, disk_log_files, plan_inputs, log_dir, exports_dir) =
        run_blocking(move || {
            state_clone.core_manager.logs_buffer().flush_file_writer();
            let exports_dir = state_clone.app_data_dir.join("exports");
            let diag_val = build_redacted_diagnostics_value(&state_clone)?;
            let diag_json = serde_json::to_string_pretty(&diag_val).map_err(|e| e.to_string())?;
            let log_dir = state_clone
                .core_manager
                .logs_buffer()
                .log_dir()
                .unwrap_or_else(|| state_clone.app_data_dir.join("logs"));
            let disk_log_files = list_log_files(&log_dir);
            let core_status = state_clone.core_manager.status();
            let recent_logs = state_clone.core_manager.logs(None, None);
            let inputs = match (
                state_clone.db.get_app_settings().ok(),
                state_clone.db.list_nodes().ok(),
                state_clone.db.list_groups().ok(),
                state_clone.db.get_dns_settings().ok(),
                state_clone.db.get_routing_settings().ok(),
            ) {
                (Some(settings), Some(nodes), Some(groups), Some(dns), Some(mut routing)) => {
                    routing.mode = settings.routing_mode;
                    Some((settings, nodes, groups, dns, routing))
                }
                _ => None,
            };
            let active_node_summary = inputs.as_ref().and_then(|(settings, nodes, _, _, _)| {
                find_target_node(
                    nodes,
                    settings,
                    core_status.runtime_active_node_id.as_deref(),
                )
                .map(|n| format!("{} {}:{}", n.protocol.as_str(), n.server, n.port))
            });
            let bug_report_md = build_bug_report_summary_markdown(
                &chrono::Utc::now().to_rfc3339(),
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                inputs.as_ref().map(|(s, _, _, _, _)| s),
                &core_status,
                active_node_summary.as_deref(),
                &recent_logs,
                &disk_log_files,
            );
            Ok((
                diag_json,
                bug_report_md,
                disk_log_files,
                inputs,
                log_dir,
                exports_dir,
            ))
        })
        .await?;

    // Resolve active node IPs asynchronously so effective_config reflects actual runtime DNS/TUN adaptation
    let (effective_cfg_opt, upstream_cfg_opt) =
        if let Some((settings, nodes, groups, dns, routing)) = plan_inputs {
            let resolved_ips = resolve_target_node_ips(&nodes, &settings, &dns, None).await;
            let cm = state.core_manager.clone();
            run_blocking(move || {
                Ok(
                    match cm.plan_start_request_with_resolved_ips(
                        None,
                        None,
                        None,
                        None,
                        &nodes,
                        &groups,
                        &settings,
                        &dns,
                        &routing,
                        None,
                        &resolved_ips,
                    ) {
                        Ok(planned) => (
                            planned.config_json.map(|c| sanitize_config_text(&c)),
                            planned
                                .upstream_config_json
                                .map(|c| sanitize_config_text(&c)),
                        ),
                        Err(_) => (None, None),
                    },
                )
            })
            .await?
        } else {
            (None, None)
        };

    tokio::task::spawn_blocking(move || -> Result<DiagnosticBundleResult, String> {
        const MAX_EXPORT_BYTES_PER_LOG: u64 = 8 * 1024 * 1024;

        std::fs::create_dir_all(&exports_dir).map_err(|e| e.to_string())?;
        let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let uniq = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let filename = format!("novaproxy-diag-{stamp}-{uniq}.zip");
        let zip_path = exports_dir.join(&filename);
        let tmp_path = exports_dir.join(format!("{filename}.tmp.{uniq}"));
        let mut tmp_guard = TempFileGuard(Some(tmp_path.clone()));

        {
            let file = std::fs::File::create(&tmp_path).map_err(|e| e.to_string())?;
            set_owner_only_file_perms(&tmp_path);
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);

            zip.start_file("diagnostics.json", opts)
                .map_err(|e| e.to_string())?;
            zip.write_all(diag_json.as_bytes())
                .map_err(|e| e.to_string())?;

            zip.start_file("bug_report_summary.md", opts)
                .map_err(|e| e.to_string())?;
            zip.write_all(bug_report_md.as_bytes())
                .map_err(|e| e.to_string())?;

            if let Some(cfg) = effective_cfg_opt {
                if zip.start_file("effective_config.txt", opts).is_ok() {
                    let _ = zip.write_all(cfg.as_bytes());
                }
            }
            if let Some(up_cfg) = upstream_cfg_opt {
                if zip.start_file("effective_upstream_config.txt", opts).is_ok() {
                    let _ = zip.write_all(up_cfg.as_bytes());
                }
            }

            // Stream each log file line-by-line (capped to trailing 8 MiB per file) to avoid OOM
            for lf in disk_log_files {
                let src = log_dir.join(&lf.name);
                let Ok(mut f) = std::fs::File::open(&src) else {
                    continue;
                };
                let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                let truncated = file_len > MAX_EXPORT_BYTES_PER_LOG;
                if truncated {
                    let _ = f.seek(SeekFrom::Start(file_len - MAX_EXPORT_BYTES_PER_LOG));
                }
                let archive_name = format!("logs/{}", lf.name);
                if zip.start_file(&archive_name, opts).is_err() {
                    continue;
                }
                let mut reader = std::io::BufReader::with_capacity(64 * 1024, f);
                let mut line_buf = Vec::with_capacity(4096);
                if truncated {
                    // Discard partial first line after seek
                    let _ = reader.read_until(b'\n', &mut line_buf);
                    let _ = zip.write_all(
                        format!(
                            "[diagnostic export truncated: showing trailing {} bytes of {} bytes]\n",
                            MAX_EXPORT_BYTES_PER_LOG, file_len
                        )
                        .as_bytes(),
                    );
                }
                loop {
                    line_buf.clear();
                    match reader.read_until(b'\n', &mut line_buf) {
                        Ok(0) => break,
                        Ok(_) => {
                            let line_str = String::from_utf8_lossy(&line_buf);
                            let clean = sanitize_log_message(&line_str);
                            if zip.write_all(clean.as_bytes()).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }

            zip.finish().map_err(|e| e.to_string())?;
        }

        if zip_path.exists() {
            let _ = std::fs::remove_file(&zip_path);
        }
        std::fs::rename(&tmp_path, &zip_path).map_err(|e| e.to_string())?;
        tmp_guard.disarm();
        set_owner_only_file_perms(&zip_path);
        let size_bytes = std::fs::metadata(&zip_path).map(|m| m.len()).unwrap_or(0);

        tracing::info!(
            target: "novaproxy::diagnostics",
            "Exported redacted diagnostic bundle to {} ({} bytes)",
            zip_path.display(),
            size_bytes
        );

        Ok(DiagnosticBundleResult {
            path: zip_path.to_string_lossy().to_string(),
            filename,
            size_bytes,
        })
    })
    .await
    .map_err(|e| format!("Diagnostic bundle export task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CoreType;

    #[test]
    fn test_build_bug_report_summary_markdown_redacts_and_caps_warn_error() {
        let settings = AppSettings {
            verbose_diagnostics: true,
            mixed_port: 17890,
            clash_api_port: 19090,
            clash_api_secret: Some("top_secret_api_token".to_string()),
            routing_mode: RoutingMode::Global,
            tun_mode: true,
            system_proxy: false,
            ipv6: false,
            auto_failover_enabled: true,
            ..Default::default()
        };

        let core_status = CoreStatusInfo {
            lifecycle: CoreLifecycleState::Running,
            active_core: Some(CoreType::SingBox),
            pid: Some(4242),
            actual_mixed_port: Some(17890),
            actual_clash_api_port: Some(19090),
            ..CoreStatusInfo::default()
        };

        let mut logs = Vec::new();
        for i in 1..=60u64 {
            logs.push(CoreLogEntry {
                seq: i,
                timestamp: 1_700_000_000_000 + (i as i64) * 1000,
                core: Some(CoreType::SingBox),
                stream: LogStream::Stderr,
                level: if i % 2 == 0 {
                    LogLevel::Error
                } else {
                    LogLevel::Warn
                },
                source: Some("core::test".to_string()),
                duration_ms: None,
                message: if i == 60 {
                    "dial failed password=leak_me_not".to_string()
                } else {
                    format!("issue-{i}")
                },
            });
        }
        logs.push(CoreLogEntry {
            seq: 61,
            timestamp: 1_700_000_100_000,
            core: Some(CoreType::SingBox),
            stream: LogStream::Stdout,
            level: LogLevel::Info,
            source: Some("core::test".to_string()),
            duration_ms: None,
            message: "info-only-ignored".to_string(),
        });

        let files = vec![
            LogFileInfo {
                name: "novaproxy.log".to_string(),
                size_bytes: 2048,
                modified_at: 1_700_000_000,
            },
            LogFileInfo {
                name: "events.jsonl".to_string(),
                size_bytes: 4096,
                modified_at: 1_700_000_001,
            },
        ];

        let md = build_bug_report_summary_markdown(
            "2026-12-24T05:00:00Z",
            "0.0.24",
            "linux",
            "aarch64",
            Some(&settings),
            &core_status,
            Some("vless vpn.example.invalid:443"),
            &logs,
            &files,
        );

        assert!(md.contains("2026-12-24T05:00:00Z"));
        assert!(md.contains("v0.0.24"));
        assert!(md.contains("linux/aarch64"));
        assert!(md.contains("Verbose Diagnostics:** `ON`"));
        assert!(md.contains("effective=`debug`"));
        assert!(md.contains("***REDACTED***"));
        assert!(!md.contains("top_secret_api_token"));
        assert!(md.contains("sing-box"));
        assert!(md.contains("vless vpn.example.invalid:443"));
        assert!(md.contains("50 shown, max 50"));
        assert!(!md.contains("`#1`"));
        assert!(!md.contains("`#10`"));
        assert!(md.contains("`#11`"));
        assert!(md.contains("`#60`"));
        assert!(!md.contains("leak_me_not"));
        assert!(!md.contains("info-only-ignored"));
        assert!(md.contains("novaproxy.log"));
        assert!(md.contains("2048 bytes"));
        assert!(md.contains("events.jsonl"));
        assert!(md.contains("4096 bytes"));
    }
}
