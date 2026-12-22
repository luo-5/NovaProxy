use crate::model::LogLevel;
use crate::monitor::{
    list_log_files, read_log_file_tail, redact_json_value, sanitize_log_message,
    DiagnosticBundleResult, LogFileInfo, LogStream, TelemetrySummary,
};
use crate::storage::atomic::set_owner_only_file_perms;
use crate::system::{detect_platform_info, SystemProxyManager};
use std::io::Write;
use std::path::PathBuf;
use tauri::State;

use super::core::resolve_target_node_ips;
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

#[tauri::command]
pub async fn export_diagnostic_bundle(
    state: State<'_, AppState>,
) -> Result<DiagnosticBundleResult, String> {
    use std::io::{BufRead, Seek, SeekFrom};

    let state_clone = state.inner().clone();
    // Flush async log writer, snapshot diagnostics & DB inputs off the Tokio worker thread
    let (diag_json, plan_inputs, log_dir, exports_dir) = run_blocking(move || {
        state_clone.core_manager.logs_buffer().flush_file_writer();
        let exports_dir = state_clone.app_data_dir.join("exports");
        let diag_val = build_redacted_diagnostics_value(&state_clone)?;
        let diag_json = serde_json::to_string_pretty(&diag_val).map_err(|e| e.to_string())?;
        let log_dir = state_clone
            .core_manager
            .logs_buffer()
            .log_dir()
            .unwrap_or_else(|| state_clone.app_data_dir.join("logs"));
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
        Ok((diag_json, inputs, log_dir, exports_dir))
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
            for lf in list_log_files(&log_dir) {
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
