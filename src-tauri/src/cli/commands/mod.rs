use super::*;
use crate::{
    model::*,
    monitor, parser,
    service::{routing as shared, settings, subscription},
};
use daemon::Runtime;
pub mod backup;
pub(crate) mod group;
pub(super) mod lifecycle;
mod node;
mod routing;
mod ruleset;
pub(super) mod system;
mod telemetry;
fn selection_failure(cause: &str, fallback: &str) -> Error {
    Error(
        1,
        runtime::selection_error_message(cause).unwrap_or_else(|| fallback.into()),
    )
}

fn running(s: &AppState) -> bool {
    matches!(
        s.core_manager.status().lifecycle,
        crate::core::CoreLifecycleState::Running
    )
}

fn node_id(s: &AppState, key: &str) -> Result<String> {
    Ok(
        selector::select(&s.db.list_nodes()?, key, |v| (&v.id, &v.name))?
            .id
            .clone(),
    )
}

fn sub_id(s: &AppState, key: &str) -> Result<String> {
    Ok(
        selector::select(&s.db.list_subscriptions()?, key, |v| (&v.id, &v.name))?
            .id
            .clone(),
    )
}

fn patch(s: &AppState, v: Value) -> Result<AppSettings> {
    settings::apply_app_settings_patch(s, v)
        .map_err(|_| invalid("设置无效，请检查键、类型、端口和 LAN 认证"))
}

pub(super) fn parse<T: serde::de::DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| invalid("参数值不支持"))
}

pub async fn execute(rt: &Runtime, cmd: Cmd) -> Result<Value> {
    let s = &rt.state;
    match cmd {
        Cmd::Ping => Ok(json!("pong")),
        Cmd::Shutdown | Cmd::Down { .. } => {
            runtime::core_stop(&(), s).await.safe("停止核心失败")?;
            Ok(json!("已停止"))
        }
        Cmd::Up(up) => lifecycle::start(rt, up, false).await,
        Cmd::Restart { core, port } => {
            lifecycle::start(
                rt,
                Up {
                    core,
                    port,
                    ..Default::default()
                },
                true,
            )
            .await
        }
        Cmd::Status { .. } => lifecycle::status(rt).await,
        Cmd::Use(p) | Cmd::Node(Node::Use(p)) => lifecycle::pick(rt, p).await,
        Cmd::Mode { mode } => lifecycle::mode(s, mode).await,
        Cmd::Env { unset, shell } => lifecycle::env(s, unset, &shell),
        Cmd::Group(g) => group::group(s, g).await,
        Cmd::Ruleset(r) => ruleset::execute(s, r).await,
        Cmd::Node(n) => node::nodes(s, n).await,
        Cmd::Sub(sub) => node::subs(s, sub).await,
        Cmd::Diagnose {
            target,
            port,
            proto,
            process,
            online,
        } => {
            let input = crate::generator::rule_simulator::RuleSimulationInput {
                query: target,
                port: Some(port),
                process_name: process,
            };
            crate::service::diagnose::diagnose(s, input, &proto, online, true)
                .await
                .map_err(|e| invalid(&e))
        }
        Cmd::Rule(r) => routing::rule(s, r).await,
        Cmd::Scene(sc) => routing::scene(s, sc).await,
        Cmd::Config(c) => routing::config(rt, c).await,
        Cmd::Core(c) => system::core(s, c).await,
        Cmd::Tun(t) => system::tun(rt, t).await,
        Cmd::Doctor { online } => system::doctor(rt, online).await,
        Cmd::Init {
            download_core, sub, ..
        } if !rt.online => {
            if download_core && !s.core_manager.binary_path(CoreType::SingBox).is_file() {
                system::core(
                    s,
                    Core::Update {
                        core: Some("sing-box".into()),
                        all: false,
                        check: false,
                        proxy: false,
                        no_proxy: true,
                    },
                )
                .await?;
            }
            let mut v = json!({
                "key_mode": rt.mode,
                "data_dir": s.app_data_dir,
                "sing-box": s.core_manager.binary_path(CoreType::SingBox).is_file(),
            });
            if let Some(url) = sub {
                v["subscription"] = node::subs(
                    s,
                    Sub::Add {
                        url,
                        name: None,
                        proxy: false,
                        interval: 0,
                        allow_http: false,
                        no_refresh: false,
                    },
                )
                .await?
            }
            Ok(v)
        }
        Cmd::Conn(c) => telemetry::connections(s, c).await,
        Cmd::Logs {
            lines,
            level,
            file,
            clear,
            ..
        } => telemetry::logs(s, lines, level, file, clear),
        Cmd::Traffic { days, clear, yes } => telemetry::traffic(s, &days, clear, yes),
        _ => Err(invalid("该命令仅支持本地执行")),
    }
}
