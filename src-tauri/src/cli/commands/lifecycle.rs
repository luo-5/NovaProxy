use super::*;
use crate::core::CoreStartRequest;

// An asynchronous start can finish after a concurrent settings update.
// Only revert requested fields whose values still match the failed attempt.
fn rollback_start(
    current: &mut AppSettings,
    changes: &Value,
    before: &AppSettings,
    attempted: &AppSettings,
) -> std::result::Result<(bool, bool), String> {
    let fields = changes
        .as_object()
        .ok_or("Expected an object for startup options")?;
    let snapshot = json!(current);
    let attempted = json!(attempted);
    let before = json!(before);
    let mut rollback = serde_json::Map::new();
    for key in fields.keys() {
        if snapshot[key] == attempted[key] && snapshot[key] != before[key] {
            rollback.insert(key.clone(), before[key].clone());
        }
    }
    if rollback.is_empty() {
        return Ok((false, false));
    }
    let (merged, dirty) = settings::merge_app_settings_patch(current, &Value::Object(rollback))?;
    *current = merged;
    Ok((true, dirty))
}

pub async fn start(rt: &Runtime, up: Up, restart: bool) -> Result<Value> {
    let s = &rt.state;
    if !rt.online {
        return Err(offline());
    }
    let before = s.db.get_app_settings()?;
    let mut changes = json!({});
    if let Some(q) = &up.node {
        changes["active_node_id"] = json!(node_id(s, q)?)
    }
    if let Some(p) = up.port {
        changes["mixed_port"] = json!(p)
    }
    if let Some(mode) = up.mode {
        changes["routing_mode"] = json!(mode)
    }
    if let Some(core) = &up.core {
        changes["preferred_core"] = if core == "auto" {
            Value::Null
        } else {
            json!(core)
        }
    }
    if up.lan || up.no_lan {
        changes["allow_lan"] = json!(up.lan)
    }
    if up.tun || up.no_tun {
        changes["tun_mode"] = json!(up.tun)
    }
    if up.sysproxy || up.no_sysproxy {
        changes["system_proxy"] = json!(up.sysproxy)
    }
    let (next, _) = settings::merge_app_settings_patch(&before, &changes)
        .map_err(|_| invalid("端口或 LAN 认证设置无效"))?;
    if next.tun_mode && !system::tun_status(s).ready {
        return Err(Error(3, "TUN 未就绪，请运行 tun status".into()));
    }
    if next.active_node_id.is_none()
        && s.db.inventory_counts()?.0 == 0
        && next.routing_mode != RoutingMode::Direct
    {
        return Err(invalid("请先添加节点"));
    }
    let changed = next != before;
    if changed {
        patch(s, changes.clone())?;
    }
    let req = Some(CoreStartRequest {
        core_type: next.preferred_core,
        ..Default::default()
    });
    let result = if running(s) || restart {
        if !restart && !changed && !s.core_manager.is_config_dirty() {
            return status(rt).await;
        }
        runtime::core_restart(&(), s, req).await
    } else {
        runtime::core_start(&(), s, req).await
    };
    if let Err(cause) = result {
        if changed {
            let dirty =
                s.db.modify_app_settings_atomic(
                    changes.get("routing_mode").is_some(),
                    false,
                    |current| rollback_start(current, &changes, &before, &next),
                )
                .map_err(|_| failed("启动失败且无法恢复启动前设置，请检查数据库状态"))?;
            if dirty {
                s.core_manager.mark_config_dirty();
            }
        }
        return Err(Error(
            if !s
                .core_manager
                .binary_path(next.preferred_core.unwrap_or(CoreType::SingBox))
                .exists()
            {
                3
            } else {
                1
            },
            runtime::selection_error_message(&cause).unwrap_or_else(|| {
                "启动失败，请检查核心、端口、节点与规则集，运行 doctor 或 logs --file".into()
            }),
        ));
    }
    if !next.system_proxy && s.sysproxy_manager.is_active() {
        s.sysproxy_manager
            .restore_original()
            .safe("恢复系统代理失败")?;
    }
    status(rt).await
}

pub async fn pick(rt: &Runtime, p: Pick) -> Result<Value> {
    let s = &rt.state;
    let id = node_id(s, p.node.as_deref().ok_or_else(|| invalid("请指定节点"))?)?;
    let old = s.core_manager.status().pid;
    runtime::hot_switch_or_restart_node(&(), s, id)
        .await
        .map_err(|cause| selection_failure(&cause, "节点切换失败，请检查配置和核心"))?;
    if !running(s) && p.up {
        return start(rt, Up::default(), false).await;
    }
    let mut v = status(rt).await?;
    v["hot_switched"] = json!(old.is_some() && old == s.core_manager.status().pid);
    Ok(v)
}

pub(super) fn ruleset_fields(result: &mut Value, st: &crate::core::CoreStatusInfo) {
    result["ruleset_requires_restart"] = json!(st.ruleset_requires_restart);
    if let Some(phase) = st.ruleset_phase {
        result["ruleset_phase"] = json!(phase);
    }
    if let Some(items) = &st.ruleset_degraded_items {
        result["ruleset_degraded_items"] = json!(items);
    }
    if let Some(warning) = &st.ruleset_warning {
        result["ruleset_warning"] = json!(warning);
    }
}

pub(super) fn runtime_fields(result: &mut Value, st: &crate::core::CoreStatusInfo) {
    ruleset_fields(result, st);
    if let Some(id) = st.instance_id {
        result["instance_id"] = json!(id);
    }
    if let Some(timing) = st.startup_timing {
        result["startup_timing"] = json!(timing);
    }
    if let Some(notice) = st.selection_notice() {
        result["selection_notice"] = json!(notice);
    }
    if let Some(reason) = &st.selection_reason {
        result["selection_reason"] = json!(reason);
    }
}

pub async fn status(rt: &Runtime) -> Result<Value> {
    let s = &rt.state;
    let st = s.core_manager.status();
    let a = s.db.get_app_settings()?;
    let id = st.runtime_active_node_id.clone().or(a.active_node_id);
    let n = id.as_ref().and_then(|k| s.db.get_node(k).ok().flatten());
    let (traffic, conn) = if let Some((port, secret)) = runtime::resolve_running_clash_api(s) {
        let (traffic, conn) = tokio::join!(
            monitor::fetch_clash_traffic(port, secret.as_deref()),
            s.core_manager.connection_snapshot(st.instance_id)
        );
        (traffic, conn.ok())
    } else {
        (Default::default(), None)
    };
    let conn = conn.as_deref().unwrap_or(&Value::Null);
    let port = st
        .local_sysproxy_port
        .or(st.actual_mixed_port)
        .unwrap_or(a.mixed_port);
    let mut result = json!({
        "running": st.lifecycle == crate::core::CoreLifecycleState::Running,
        "daemon": rt.online,
        "scene_routing_enabled": s.db.scene_routing_enabled()?,
        "config_dirty": s.core_manager.is_config_dirty(),
        "node": n.as_ref().map(|v|output::clean(&v.name)),
        "protocol": n.as_ref().map(|v|v.protocol.as_str()),
        "latency": n.and_then(|n|n.latency),
        "core": st.active_core,
        "pid": st.pid,
        "upstream_core":st.upstream_core,
        "upstream_pid":st.upstream_pid,
        "supports_clash_api":st.supports_clash_api,
        "mode": a.routing_mode,
        "port": port,
        "mixed_port": st.actual_mixed_port.unwrap_or(a.mixed_port),
        "tun": a.tun_mode,
        "system_proxy": a.system_proxy,
        "failover": st.is_failover_active,
        "uptime": st.started_at.map(|t|(chrono::Utc::now().timestamp_millis()-t)/1000),
        "speed": traffic,
        "connections_available": !conn.is_null(),
        "connections": conn["connections"].as_array().map_or(0,Vec::len),
        "up": conn["uploadTotal"],
        "down": conn["downloadTotal"],
    });
    runtime_fields(&mut result, &st);
    Ok(result)
}

async fn activate_mihomo_global(s: &AppState) -> bool {
    let snapshot = s.core_manager.switch_snapshot();
    if snapshot.status.active_core != Some(CoreType::Mihomo)
        || s.core_manager.active_routing_mode() != Some(RoutingMode::Rule)
    {
        return false;
    }
    // Native Mihomo `mode: global` skips `rules:` completely, which would drop `private_direct`,
    // TUN self-process bypass, and IPv4-only IPv6 rejection. Only hot-patch `mode: global` when
    // none of those guard rules are needed; otherwise let `core_restart` apply the rule-guarded config.
    let Ok(settings) = s.db.get_app_settings() else {
        return false;
    };
    let Ok(routing) = s.db.get_routing_settings() else {
        return false;
    };
    if routing.private_direct || settings.tun_mode || !settings.ipv6 {
        return false;
    }
    // Crash recovery replays the last rendered request. Plan Global now so a
    // subsequent recovery cannot restore Rule and contact its mirrors.
    let Ok(recovery) = runtime::plan_core_request_with_auto_download(
        s,
        Some(CoreType::Mihomo),
        snapshot.status.requested_port,
        None,
        None,
        snapshot.status.runtime_active_node_id.as_deref(),
    )
    .await
    else {
        return false;
    };
    let Some(_session) = s.core_manager.try_lock_lifecycle() else {
        return false;
    };
    if recovery.core_type != Some(CoreType::Mihomo)
        || recovery.routing_mode != Some(RoutingMode::Global)
        || recovery.effective_ipv6 == Some(false)
        || recovery.upstream_core_type != snapshot.status.upstream_core
        || !s.core_manager.switch_is_current(&snapshot, false)
    {
        return false;
    }
    let Some((port, secret)) = runtime::resolve_running_clash_api(s) else {
        return false;
    };
    // Mihomo initializes GLOBAL to DIRECT. Bind it to the live PROXY selector
    // (including any failover) and verify readback BEFORE enabling global mode.
    if crate::core::hot_reload::try_hot_switch_proxy(port, secret.as_deref(), "GLOBAL", "PROXY")
        .await
        .is_err()
    {
        return false;
    }
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return false;
    };
    let mut req = client
        .patch(format!("http://127.0.0.1:{port}/configs"))
        .json(&json!({"mode": RoutingMode::Global}));
    if let Some(token) = secret {
        req = req.bearer_auth(token);
    }
    if !req.send().await.is_ok_and(|r| r.status().is_success())
        || !s.core_manager.switch_is_current(&snapshot, false)
    {
        return false;
    }
    s.core_manager.record_global_mode(recovery);
    true
}

pub async fn mode(s: &AppState, new: Option<String>) -> Result<Value> {
    let old = s.db.get_app_settings()?.routing_mode;
    let Some(new) = new else {
        return Ok(json!(old));
    };
    let mode: RoutingMode = parse(json!(new))?;
    if old == mode {
        return Ok(json!(mode));
    }
    let clean = !s.core_manager.is_config_dirty();
    patch(s, json!({"routing_mode":mode}))?;
    if running(s) {
        let hot = clean
            && old == RoutingMode::Rule
            && mode == RoutingMode::Global
            && activate_mihomo_global(s).await;
        if !hot {
            if let Err(cause) = runtime::core_restart(&(), s, None).await {
                patch(s, json!({"routing_mode":old}))?;
                return Err(selection_failure(&cause, "路由重载失败"));
            }
        }
    }
    Ok(json!(mode))
}
const VARS: [&str; 8] = [
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];
fn variables(s: &AppState) -> Result<Vec<(String, String)>> {
    let (st, listener) = s.core_manager.status_with_listener();
    let a = match listener {
        Some(live) => live,
        None => s.db.get_app_settings()?,
    };
    let port = st
        .local_sysproxy_port
        .or(st.actual_mixed_port)
        .unwrap_or(a.mixed_port);
    let auth = if st.local_sysproxy_port.is_none()
        && a.allow_lan
        && !a.allow_lan_username.is_empty()
        && !a.allow_lan_password.is_empty()
    {
        format!(
            "{}:{}@",
            urlencoding::encode(a.allow_lan_username.trim()),
            urlencoding::encode(&a.allow_lan_password)
        )
    } else {
        String::new()
    };
    let socks_only = st.local_sysproxy_port.is_none()
        && st.active_core == Some(CoreType::Xray)
        && (!a.system_proxy || a.http_port.is_some());
    Ok(VARS
        .iter()
        .map(|k| {
            (
                k.to_string(),
                match k.to_ascii_lowercase().as_str() {
                    "no_proxy" => "localhost,127.0.0.1,::1".to_string(),
                    _ if socks_only => format!("socks5h://{auth}127.0.0.1:{port}"),
                    "all_proxy" => format!("socks5h://{auth}127.0.0.1:{port}"),
                    _ => format!("http://{auth}127.0.0.1:{port}"),
                },
            )
        })
        .collect())
}

fn line(shell: &str, k: &str, v: &str, unset: bool) -> String {
    match (shell, unset) {
        ("fish", true) => format!("set -e {k}"),
        ("fish", false) => format!("set -gx {k} '{v}'"),
        ("powershell", true) => format!("Remove-Item Env:{k} -ErrorAction SilentlyContinue"),
        ("powershell", false) => format!("$env:{k} = '{v}'"),
        (_, true) => format!("unset {k}"),
        (_, false) => format!("export {k}='{v}'"),
    }
}

pub fn env(s: &AppState, unset: bool, shell: &str) -> Result<Value> {
    let auto = std::env::var("SHELL").unwrap_or_default();
    let shell = if shell == "auto" {
        if auto.ends_with("fish") {
            "fish"
        } else if cfg!(windows) || auto.ends_with("pwsh") {
            "powershell"
        } else {
            "sh"
        }
    } else {
        shell
    };
    let vars = variables(s)?;
    if shell == "internal" {
        return Ok(json!(vars));
    }
    Ok(json!(vars
        .iter()
        .map(|(k, v)| line(shell, k, v, unset))
        .collect::<Vec<_>>()
        .join("\n")))
}

pub async fn child(ctx: &Context, auto: bool, cmd: &[String]) -> Result<u8> {
    let (program, arguments) = cmd
        .split_first()
        .ok_or_else(|| invalid("请指定要运行的命令"))?;
    if ctx.request(Cmd::Status { watch: false }).await?["running"] != true {
        if !auto {
            return Err(offline());
        }
        ctx.request(Cmd::Up(Up::default())).await?;
    }
    let vars: Vec<(String, String)> = parse(
        ctx.request(Cmd::Env {
            unset: false,
            shell: "internal".into(),
        })
        .await?,
    )?;
    let mut child = tokio::process::Command::new(program);
    child.args(arguments).envs(vars);
    let status = if ctx.args.json {
        let out = child.output().await?;
        println!(
            "{}",
            json!({
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
                "code": out.status.code(),
            })
        );
        out.status
    } else {
        child.status().await?
    };
    Ok(normalize_child_exit_code(status.code()))
}

fn normalize_child_exit_code(code: Option<i32>) -> u8 {
    match code {
        Some(0) => 0,
        Some(c) => u8::try_from(c).ok().filter(|&b| b != 0).unwrap_or(1),
        None => 130,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shells() {
        for sh in ["sh", "bash", "zsh"] {
            assert_eq!(line(sh, "X", "v", false), "export X='v'");
            assert_eq!(line(sh, "X", "", true), "unset X")
        }
        assert_eq!(line("fish", "X", "v", false), "set -gx X 'v'");
        assert_eq!(line("fish", "X", "", true), "set -e X");
        assert_eq!(line("powershell", "X", "v", false), "$env:X = 'v'");
        assert_eq!(
            line("powershell", "X", "", true),
            "Remove-Item Env:X -ErrorAction SilentlyContinue"
        )
    }

    #[test]
    fn child_exit_codes_never_truncate_nonzero_multiples_of_256_to_zero() {
        assert_eq!(normalize_child_exit_code(Some(0)), 0);
        assert_eq!(normalize_child_exit_code(Some(1)), 1);
        assert_eq!(normalize_child_exit_code(Some(42)), 42);
        assert_eq!(normalize_child_exit_code(Some(255)), 255);
        assert_eq!(normalize_child_exit_code(Some(256)), 1);
        assert_eq!(normalize_child_exit_code(Some(512)), 1);
        assert_eq!(normalize_child_exit_code(Some(-256)), 1);
        assert_eq!(normalize_child_exit_code(Some(-1)), 1);
        assert_eq!(normalize_child_exit_code(None), 130);
    }
}

#[test]
fn failed_start_only_reverts_fields_owned_by_the_attempt() {
    let before = AppSettings::default();
    let changes = json!({"mixed_port": 12345,"tun_mode":true});
    let (attempt, _) = settings::merge_app_settings_patch(&before, &changes).unwrap();
    let mut edited = AppSettings {
        mixed_port: 12346,
        exit_check_enabled: true,
        ..attempt.clone()
    };
    assert_eq!(
        rollback_start(&mut edited, &changes, &before, &attempt).unwrap(),
        (true, true)
    );
    assert_eq!(edited.mixed_port, 12346);
    assert!(edited.exit_check_enabled);
    assert!(!edited.tun_mode);
    assert_eq!(
        rollback_start(&mut edited, &changes, &before, &attempt).unwrap(),
        (false, false)
    );
}
