//! iOS NetworkExtension (`NEPacketTunnelProvider` + embedded `Libbox`) runtime controller.
//!
//! Because iOS forbids spawning external core subprocesses, `core_start` / `core_stop` /
//! `core_restart` / `core_status` / `select_active_node` on `target_os = "ios"` drive the
//! PacketTunnel extension through `tauri-plugin-ios-vpn` using the memory-bounded `Libbox`
//! configuration profile (`generate_singbox_ios_extension_config`).

#[cfg(any(target_os = "ios", test))]
use crate::core::{CoreLifecycleState, CoreStatusInfo};
#[cfg(any(target_os = "ios", test))]
use crate::generator::singbox::{
    generate_singbox_ios_extension_config, IosExtensionConfigOptions, DEFAULT_IOS_TUN_MTU,
};
#[cfg(any(target_os = "ios", test))]
use crate::model::{
    AppSettings, CoreType, DnsSettings, NodeGroup, ProxyNode, RoutingMode, RoutingSettings,
};
#[cfg(any(target_os = "ios", test))]
use tauri_plugin_ios_vpn::{IosVpnStatus, StartIosVpnOptions};

#[cfg(target_os = "ios")]
use super::AppState;
#[cfg(target_os = "ios")]
use crate::core::hot_reload::try_hot_switch_for_core;
#[cfg(target_os = "ios")]
use crate::core::CoreStartRequest;
#[cfg(target_os = "ios")]
use parking_lot::Mutex;
#[cfg(target_os = "ios")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "ios")]
use std::sync::OnceLock;
#[cfg(target_os = "ios")]
use tauri::{AppHandle, Emitter};
#[cfg(target_os = "ios")]
use tauri_plugin_ios_vpn::IosVpnExt;

#[cfg(target_os = "ios")]
#[derive(Debug, Default)]
struct IosRuntimeSession {
    status: CoreStatusInfo,
    clash_api_secret: Option<String>,
    routing_mode: RoutingMode,
}

#[cfg(target_os = "ios")]
static IOS_SESSION: OnceLock<Mutex<IosRuntimeSession>> = OnceLock::new();
#[cfg(target_os = "ios")]
static IOS_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(target_os = "ios")]
fn session() -> &'static Mutex<IosRuntimeSession> {
    IOS_SESSION.get_or_init(|| Mutex::new(IosRuntimeSession::default()))
}

#[cfg(any(target_os = "ios", test))]
fn generate_ephemeral_clash_secret() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_ok() {
        hex::encode(bytes)
    } else {
        uuid::Uuid::new_v4().simple().to_string()
    }
}

#[cfg(any(target_os = "ios", test))]
#[allow(clippy::too_many_arguments)]
fn build_ios_start_payload(
    nodes: &[ProxyNode],
    groups: &[NodeGroup],
    base_settings: &AppSettings,
    dns: &DnsSettings,
    base_routing: &RoutingSettings,
    explicit_node_id: Option<&str>,
    app_group_dir: Option<&str>,
    instance_id: u64,
) -> Result<
    (
        StartIosVpnOptions,
        CoreStatusInfo,
        Option<String>,
        RoutingMode,
    ),
    String,
> {
    let mut app_settings = base_settings.clone();
    let mut routing = base_routing.clone();
    routing.mode = app_settings.routing_mode;

    let desired_node = explicit_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            app_settings
                .active_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let resolved_node = desired_node
        .as_deref()
        .and_then(|target| {
            nodes
                .iter()
                .find(|n| n.id == target || n.name.trim() == target)
                .map(|n| (n.id.clone(), Some(n.name.clone())))
        })
        .or_else(|| {
            if routing.mode == RoutingMode::Direct {
                None
            } else {
                nodes.first().map(|n| (n.id.clone(), Some(n.name.clone())))
            }
        });

    if routing.mode != RoutingMode::Direct && resolved_node.is_none() {
        return Err("尚未添加可用节点，请先导入订阅或添加节点".to_string());
    }

    let (active_id, active_name) = match resolved_node {
        Some((id, name)) => (Some(id), name),
        None => (None, None),
    };

    let clash_secret = app_settings
        .clash_api_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(generate_ephemeral_clash_secret);
    app_settings.clash_api_secret = Some(clash_secret.clone());

    let cache_file_path = app_group_dir
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(|dir| format!("{}/runtime/cache.db", dir.trim_end_matches('/')));

    let opts = IosExtensionConfigOptions {
        cache_file_path,
        include_mixed_inbound: true,
        tun_mtu: DEFAULT_IOS_TUN_MTU,
        ..IosExtensionConfigOptions::default()
    };

    let plan = generate_singbox_ios_extension_config(
        nodes,
        groups,
        &app_settings,
        dns,
        &routing,
        active_id.as_deref(),
        &[],
        &opts,
    )
    .map_err(|e| e.to_string())?;

    let status = CoreStatusInfo {
        lifecycle: CoreLifecycleState::Running,
        active_core: Some(CoreType::SingBox),
        supports_clash_api: true,
        started_at: Some(chrono::Utc::now().timestamp_millis()),
        requested_port: Some(app_settings.mixed_port),
        actual_mixed_port: Some(app_settings.mixed_port),
        actual_clash_api_port: Some(app_settings.clash_api_port),
        instance_id: Some(instance_id),
        preferred_node_id: active_id.clone(),
        runtime_active_node_id: active_id,
        ..CoreStatusInfo::default()
    };

    let payload = StartIosVpnOptions {
        config_json: plan.config_json,
        clash_api_port: app_settings.clash_api_port,
        clash_api_secret: Some(clash_secret.clone()),
        active_node_name: active_name,
        tun_mtu: DEFAULT_IOS_TUN_MTU,
    };

    Ok((payload, status, Some(clash_secret), routing.mode))
}

#[cfg(any(target_os = "ios", test))]
fn apply_live_vpn_status(status: &mut CoreStatusInfo, live: IosVpnStatus) {
    match live.state.as_str() {
        "running" => {
            status.lifecycle = CoreLifecycleState::Running;
            status.active_core = Some(CoreType::SingBox);
            status.supports_clash_api = true;
        }
        "starting" => {
            status.lifecycle = CoreLifecycleState::Starting;
            status.active_core = Some(CoreType::SingBox);
        }
        "stopping" => {
            status.lifecycle = CoreLifecycleState::Stopping;
        }
        _ => {
            if let Some(reason) = live
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                status.lifecycle = CoreLifecycleState::Crashed {
                    exit_code: None,
                    reason: reason.to_string(),
                };
            } else {
                status.lifecycle = CoreLifecycleState::Stopped;
            }
        }
    }
}

#[cfg(target_os = "ios")]
fn prepare_ios_start_payload(
    app: &AppHandle,
    state: &AppState,
    explicit_node_id: Option<&str>,
) -> Result<
    (
        StartIosVpnOptions,
        CoreStatusInfo,
        Option<String>,
        RoutingMode,
    ),
    String,
> {
    let app_settings = state.db.get_app_settings().map_err(|e| e.to_string())?;
    let nodes = state.db.list_nodes().map_err(|e| e.to_string())?;
    let groups = state.db.list_groups().map_err(|e| e.to_string())?;
    let dns = state.db.get_dns_settings().map_err(|e| e.to_string())?;
    let routing = state.db.get_routing_settings().map_err(|e| e.to_string())?;
    let app_group_dir = app.ios_vpn().get_app_group_dir().ok().flatten();
    let instance_id = IOS_INSTANCE_SEQ.fetch_add(1, Ordering::SeqCst);

    let (payload, status, secret, mode) = build_ios_start_payload(
        &nodes,
        &groups,
        &app_settings,
        &dns,
        &routing,
        explicit_node_id,
        app_group_dir.as_deref(),
        instance_id,
    )?;

    if let Some(ref id) = status.runtime_active_node_id {
        let _ = state.db.reconcile_start_selection(Some(id), false);
    }

    Ok((payload, status, secret, mode))
}

#[cfg(target_os = "ios")]
pub async fn core_start(
    app: &AppHandle,
    state: &AppState,
    _request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    let (payload, status, secret, routing_mode) = prepare_ios_start_payload(app, state, None)?;
    if !app.ios_vpn().prepare_vpn()? {
        return Err("iOS VPN 权限被用户拒绝".to_string());
    }
    app.ios_vpn().start_vpn(payload)?;
    {
        let mut guard = session().lock();
        guard.status = status.clone();
        guard.clash_api_secret = secret;
        guard.routing_mode = routing_mode;
    }
    let _ = app.emit("core://status-changed", &status);
    Ok(status)
}

#[cfg(target_os = "ios")]
pub async fn core_stop(app: &AppHandle, _state: &AppState) -> Result<CoreStatusInfo, String> {
    app.ios_vpn().stop_vpn()?;
    let stopped = CoreStatusInfo::default();
    {
        let mut guard = session().lock();
        guard.status = stopped.clone();
        guard.clash_api_secret = None;
    }
    let _ = app.emit("core://status-changed", &stopped);
    Ok(stopped)
}

#[cfg(target_os = "ios")]
pub async fn core_restart(
    app: &AppHandle,
    state: &AppState,
    _request: Option<CoreStartRequest>,
) -> Result<CoreStatusInfo, String> {
    let (payload, status, secret, routing_mode) = prepare_ios_start_payload(app, state, None)?;
    app.ios_vpn().reload_vpn(payload)?;
    {
        let mut guard = session().lock();
        guard.status = status.clone();
        guard.clash_api_secret = secret;
        guard.routing_mode = routing_mode;
    }
    let _ = app.emit("core://status-changed", &status);
    Ok(status)
}

#[cfg(target_os = "ios")]
pub fn core_status(app: &AppHandle) -> Result<CoreStatusInfo, String> {
    let live = app.ios_vpn().get_vpn_status().unwrap_or_default();
    let mut guard = session().lock();
    apply_live_vpn_status(&mut guard.status, live);
    Ok(guard.status.clone())
}

#[cfg(target_os = "ios")]
pub fn resolve_clash_api_credentials() -> Option<(u16, Option<String>)> {
    let guard = session().lock();
    if matches!(guard.status.lifecycle, CoreLifecycleState::Running) {
        guard
            .status
            .actual_clash_api_port
            .map(|p| (p, guard.clash_api_secret.clone()))
    } else {
        None
    }
}

#[cfg(target_os = "ios")]
pub async fn select_active_node(
    app: &AppHandle,
    state: &AppState,
    id: String,
) -> Result<(), String> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err("节点 ID 不能为空".to_string());
    }
    state
        .db
        .modify_app_settings_atomic(false, false, |s| {
            s.active_node_id = Some(trimmed.to_string());
            Ok((true, ()))
        })
        .map_err(|e| e.to_string())?;

    let (is_running, clash_port, secret, routing_mode) = {
        let guard = session().lock();
        (
            matches!(guard.status.lifecycle, CoreLifecycleState::Running),
            guard.status.actual_clash_api_port,
            guard.clash_api_secret.clone(),
            guard.routing_mode,
        )
    };
    if !is_running {
        return Ok(());
    }

    if let Some(port) = clash_port {
        if try_hot_switch_for_core(
            CoreType::SingBox,
            routing_mode,
            port,
            secret.as_deref(),
            &[trimmed],
        )
        .await
        .is_ok()
        {
            let snapshot = {
                let mut guard = session().lock();
                guard.status.preferred_node_id = Some(trimmed.to_string());
                guard.status.runtime_active_node_id = Some(trimmed.to_string());
                guard.status.clone()
            };
            let _ = app.emit("core://status-changed", &snapshot);
            return Ok(());
        }
    }

    // Selected node was outside the 64-node trimmed extension table or Clash API wasn't reachable:
    // regenerate the extension config pinning the newly selected node and hot-reload Libbox.
    let (payload, status, next_secret, next_mode) =
        prepare_ios_start_payload(app, state, Some(trimmed))?;
    app.ios_vpn().reload_vpn(payload)?;
    {
        let mut guard = session().lock();
        guard.status = status.clone();
        guard.clash_api_secret = next_secret;
        guard.routing_mode = next_mode;
    }
    let _ = app.emit("core://status-changed", &status);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ios_payload_builds_valid_libbox_config_and_maps_live_errors() {
        let node = crate::parser::parse_share_link("socks5://1.2.3.4:1080#Tokyo").unwrap();
        let settings = AppSettings {
            active_node_id: Some(node.id.clone()),
            ..AppSettings::default()
        };
        let (payload, mut status, secret, mode) = build_ios_start_payload(
            std::slice::from_ref(&node),
            &[],
            &settings,
            &DnsSettings::default(),
            &RoutingSettings::default(),
            None,
            Some("/var/mobile/Containers/Shared/AppGroup/group.com.novaproxy.app"),
            7,
        )
        .expect("iOS payload");

        assert!(payload.validate().is_ok());
        assert_eq!(payload.active_node_name.as_deref(), Some("Tokyo"));
        assert!(secret.is_some());
        assert_eq!(mode, RoutingMode::Rule);
        assert_eq!(status.instance_id, Some(7));
        assert_eq!(status.active_core, Some(CoreType::SingBox));
        assert!(status.supports_clash_api);

        apply_live_vpn_status(
            &mut status,
            IosVpnStatus {
                running: false,
                state: "stopped".to_string(),
                prepared: true,
                app_group_dir: None,
                active_node_name: None,
                last_error: Some("Jetsam OOM".to_string()),
            },
        );
        assert!(matches!(
            status.lifecycle,
            CoreLifecycleState::Crashed { ref reason, .. } if reason == "Jetsam OOM"
        ));
    }
}
