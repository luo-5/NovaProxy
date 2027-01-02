//! A manual upgrade checks the plan that will actually be restarted. No
//! lifecycle lock is held while downloading or probing an untrusted candidate.
use super::{resolve_target_node_ips, AppState, Platform};
use crate::{
    core::{
        process::{check_core_config, default_minimal_singbox_config},
        rulesets::StartupRulesets,
        CoreLifecycleState, CoreStartRequest, CoreUpdateCheckResult, CoreUpdateResult, CoreUpdater,
        UpdaterError,
    },
    model::CoreType,
    storage::atomic::atomic_write_private_file,
};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub(crate) enum UpgradeError {
    #[error("内核下载或完整性验证失败")]
    Download(#[from] UpdaterError),
    #[error("无法为候选内核生成当前配置，请检查所选节点与内核是否兼容")]
    Plan,
    #[error("新版内核未通过当前配置预检，原内核未被替换")]
    Rejected,
    #[error("内核状态或配置已变化，请重新检查更新")]
    Changed,
    #[error("升级失败，已恢复校验通过的上一版内核和原连接")]
    Recovered,
    #[error("上一版内核校验或还原失败，已停止自动恢复，请重新安装可信内核")]
    RestoreFailed,
    #[error("更新后无法恢复原连接，请检查内核和系统代理状态")]
    RestartFailed,
}

#[cfg(feature = "gui")]
impl UpgradeError {
    pub(crate) fn ipc_code(&self) -> String {
        match self {
            Self::Download(_) => "core-upgrade:download",
            Self::Plan => "core-upgrade:plan",
            Self::Rejected => "core-upgrade:rejected",
            Self::Changed => "core-upgrade:changed",
            Self::Recovered => "core-upgrade:recovered",
            Self::RestoreFailed => "core-upgrade:restore-failed",
            Self::RestartFailed => "core-upgrade:restart-failed",
        }
        .into()
    }
}

struct CheckFile(PathBuf);
impl Drop for CheckFile {
    fn drop(&mut self) {
        if std::fs::remove_file(&self.0).is_err() {
            // A Windows child may still be releasing its handle after cancellation.
            if let Ok(file) = std::fs::File::options().write(true).open(&self.0) {
                let _ = file.set_len(0);
                drop(file);
                let _ = std::fs::remove_file(&self.0);
            }
        }
    }
}

async fn validate_plan(
    state: &AppState,
    request: &CoreStartRequest,
    candidate_core: CoreType,
    candidate: &Path,
) -> Result<(), UpgradeError> {
    let manager = &state.core_manager;
    let work = manager.work_dir();
    let mut rulesets = StartupRulesets::new();
    let mut checked = false;
    for (kind, content) in [
        (
            request.upstream_core_type,
            request.upstream_config_json.as_deref(),
        ),
        (request.core_type, request.config_json.as_deref()),
    ] {
        let Some(core) = kind else { continue };
        let raw = match content {
            Some(s) if !s.trim().is_empty() => s.to_owned(),
            _ if core == CoreType::SingBox && request.core_type == Some(core) => {
                default_minimal_singbox_config(request.mixed_port.unwrap_or(7890))
            }
            _ => return Err(UpgradeError::Plan),
        };
        let config = rulesets
            .prepare(core, &raw, work)
            .await
            .map_err(|_| UpgradeError::Plan)?;
        let ext = if core == CoreType::Mihomo {
            "yaml"
        } else {
            "json"
        };
        // The runtime_ prefix also lets orphan cleanup scrub interrupted writes.
        let file =
            CheckFile(work.join(format!("runtime_preflight_{}.{ext}", uuid::Uuid::new_v4())));
        atomic_write_private_file(&file.0, config.as_bytes()).map_err(|_| UpgradeError::Plan)?;
        let binary = if core == candidate_core {
            checked = true;
            candidate.to_owned()
        } else {
            manager.binary_path(core)
        };
        // Never return child stderr, which can quote input credentials.
        check_core_config(core, &binary, &file.0, work)
            .await
            .map_err(|_| UpgradeError::Rejected)?;
    }
    if !checked {
        return Err(UpgradeError::Plan);
    }
    Ok(())
}

async fn selected_plan(state: &AppState, core: CoreType) -> Result<CoreStartRequest, UpgradeError> {
    let db = &state.db;
    let settings = db.get_app_settings().map_err(|_| UpgradeError::Plan)?;
    let nodes = db.list_nodes().map_err(|_| UpgradeError::Plan)?;
    let groups = db.list_groups().map_err(|_| UpgradeError::Plan)?;
    let dns = db.get_dns_settings().map_err(|_| UpgradeError::Plan)?;
    let mut routing = db.get_routing_settings().map_err(|_| UpgradeError::Plan)?;
    routing.mode = settings.routing_mode;
    let ips = resolve_target_node_ips(&nodes, &settings, &dns, None).await;
    let mut available = state.core_manager.available_cores();
    if !available.contains(&core) {
        available.push(core);
    }
    state
        .core_manager
        .plan_with_available_cores(
            Some(core),
            None,
            None,
            None,
            &nodes,
            &groups,
            &settings,
            &dns,
            &routing,
            None,
            &ips,
            &available,
        )
        .map_err(|_| UpgradeError::Plan)
}

pub(crate) async fn install(
    platform: impl Platform + Send + 'static,
    state: &AppState,
    updater: &CoreUpdater,
    core: CoreType,
    proxy: Option<&str>,
) -> Result<CoreUpdateResult, UpgradeError> {
    let (check, path) = updater.download_core_candidate(core, proxy).await?;
    install_candidate(platform, state, updater, check, &path).await
}

async fn install_candidate(
    platform: impl Platform + Send + 'static,
    state: &AppState,
    updater: &CoreUpdater,
    check: CoreUpdateCheckResult,
    path: &Path,
) -> Result<CoreUpdateResult, UpgradeError> {
    let core = check.core;
    let staged = updater.stage_candidate(core, path, None).await?;
    let manager = &state.core_manager;
    let snapshot = manager.switch_snapshot();
    let status = &snapshot.status;
    let live = status.lifecycle == CoreLifecycleState::Running
        && (status.active_core == Some(core) || status.upstream_core == Some(core));
    let old_path = manager.binary_path(core);
    let request = if live {
        if !old_path.is_file() {
            return Err(UpgradeError::Plan);
        }
        manager.running_plan().ok_or(UpgradeError::Changed)?
    } else {
        selected_plan(state, core).await?
    };
    validate_plan(state, &request, core, staged.path()).await?;
    let mut swap = staged.protect_previous(Some(old_path)).await?;
    let state = state.clone();
    let updater = updater.clone();
    // Losing the IPC caller after stop must not cancel the recovery path.
    tokio::spawn(async move {
        let manager = &state.core_manager;
        let _hot = manager.lock_hot_switch().await;
        let session = manager
            .begin_upgrade(&snapshot)
            .ok_or(UpgradeError::Changed)?;
        let proxy_was_active = state.sysproxy_manager.is_active();
        if live {
            session.stop().await.map_err(|_| UpgradeError::Changed)?;
            platform.stop_vpn();
            let _ = state.traffic_stats.flush_and_reset();
        }
        let resume = || async {
            let status = session
                .restart(request.clone())
                .await
                .map_err(|_| UpgradeError::RestartFailed)?;
            // A failed startup can trigger the crash handler's baseline restore.
            // Reattach to the actual listener, preserving the previous runtime
            // choice even when there are unapplied settings in SQLite.
            if proxy_was_active {
                let port = status
                    .local_sysproxy_port
                    .or(status.actual_mixed_port)
                    .ok_or(UpgradeError::RestartFailed)?;
                state
                    .sysproxy_manager
                    .set_proxy(&format!("127.0.0.1:{port}"), None)
                    .map_err(|_| UpgradeError::RestartFailed)?;
            } else if state.sysproxy_manager.is_active() {
                state
                    .sysproxy_manager
                    .restore_original()
                    .map_err(|_| UpgradeError::RestartFailed)?;
            }
            platform
                .sync_vpn(&state, &status)
                .map_err(|_| UpgradeError::RestartFailed)
        };
        let published = swap.publish();
        let replaced = published.is_ok();
        let result = async {
            published?;
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            crate::system::helper_client::invalidate_helper_cache();
            if live {
                resume().await?;
            }
            // Publish version metadata only after the new instance is ready.
            Ok(updater.record_install(&check, swap.digest())?)
        }
        .await;
        if result.is_ok() {
            return result;
        }
        if replaced {
            if live && session.stop().await.is_err() {
                platform.rollback(&state);
                return Err(UpgradeError::RestartFailed);
            }
            if swap.restore().await.is_err() {
                if live {
                    platform.rollback(&state);
                }
                return Err(UpgradeError::RestoreFailed);
            }
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            crate::system::helper_client::invalidate_helper_cache();
        }
        if live {
            if resume().await.is_err() {
                let _ = session.stop().await;
                platform.rollback(&state);
                return Err(UpgradeError::RestartFailed);
            }
            return Err(UpgradeError::Recovered);
        }
        result
    })
    .await
    .map_err(|_| UpgradeError::RestartFailed)?
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
