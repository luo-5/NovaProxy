use super::*;
use crate::core::CoreStartRequest;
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
    if result.is_err() {
        if changed {
            let mut rollback = changes;
            let old = json!(before);
            for (k, v) in rollback.as_object_mut().unwrap() {
                *v = old[k].clone()
            }
            let _ = patch(s, rollback);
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
            "启动失败，请检查核心、端口、节点与规则集，运行 doctor 或 logs --file".into(),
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
        .safe("节点切换失败，请检查配置和核心")?;
    if !running(s) && p.up {
        return start(rt, Up::default(), false).await;
    }
    let mut v = status(rt).await?;
    v["hot_switched"] = json!(old.is_some() && old == s.core_manager.status().pid);
    Ok(v)
}

pub async fn status(rt: &Runtime) -> Result<Value> {
    let s = &rt.state;
    let st = s.core_manager.status();
    let a = s.db.get_app_settings()?;
    let id = st.runtime_active_node_id.or(a.active_node_id);
    let n = id.as_ref().and_then(|k| s.db.get_node(k).ok().flatten());
    let (traffic, conn) = if let Some((port, secret)) = runtime::resolve_running_clash_api(s) {
        tokio::join!(
            monitor::fetch_clash_traffic(port, secret.as_deref()),
            monitor::fetch_clash_connections(port, secret.as_deref())
        )
    } else {
        (Default::default(), Value::Null)
    };
    let port = st
        .local_sysproxy_port
        .or(st.actual_mixed_port)
        .unwrap_or(a.mixed_port);
    Ok(json!({
        "running": running(s),
        "daemon": rt.online,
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
        "connections": conn["connections"].as_array().map_or(0,Vec::len),
        "up": conn["uploadTotal"],
        "down": conn["downloadTotal"],
    }))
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
    patch(s, json!({"routing_mode":mode}))?;
    if running(s) {
        // sing-box has static routing rules and Direct omits proxy outbounds.
        let hot = if let Some((port, secret)) = runtime::resolve_running_clash_api(s) {
            let mut req = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()
                .safe("客户端错误")?
                .patch(format!("http://127.0.0.1:{port}/configs"))
                .json(&json!({"mode":mode}));
            if let Some(token) = secret {
                req = req.bearer_auth(token)
            }
            req.send().await.is_ok_and(|r| r.status().is_success())
                && s.core_manager.status().active_core == Some(CoreType::Mihomo)
                && old == RoutingMode::Rule
                && mode != RoutingMode::Direct
        } else {
            false
        };
        if hot {
            s.core_manager.record_mode(mode)
        } else if runtime::core_restart(&(), s, None).await.is_err() {
            patch(s, json!({"routing_mode":old}))?;
            return Err(failed("路由重载失败"));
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
    let st = s.core_manager.status();
    let a = s.db.get_app_settings()?;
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
            urlencoding::encode(&a.allow_lan_username),
            urlencoding::encode(&a.allow_lan_password)
        )
    } else {
        String::new()
    };
    let socks_only =
        st.active_core == Some(CoreType::Xray) && (!a.system_proxy || a.http_port.is_some());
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
    let mut child = tokio::process::Command::new(&cmd[0]);
    child.args(&cmd[1..]).envs(vars);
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
    Ok(status.code().unwrap_or(130) as u8)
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
}
