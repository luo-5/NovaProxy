//! One typed command tree for local and authenticated remote execution.
mod args;
mod commands;
mod daemon;
mod ipc;
mod keyring;
mod output;
mod selector;
mod tui;
mod update;
use crate::service::{runtime, AppState};
use args::*;
use clap::{CommandFactory, Parser};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::{IsTerminal, Read},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
pub use tui::restore_terminal;
use zeroize::Zeroizing;

#[cfg(unix)]
fn effective_uid() -> libc::uid_t {
    // SAFETY: POSIX geteuid has no arguments, memory requirements or failure case.
    unsafe { libc::geteuid() }
}

#[derive(Debug)]
struct Error(u8, String);
type Result<T> = std::result::Result<T, Error>;
fn invalid(s: &str) -> Error {
    Error(2, s.into())
}

fn failed(s: &str) -> Error {
    Error(1, s.into())
}

fn offline() -> Error {
    Error(5, "守护进程或核心未运行，请先执行 novaproxy-cli up".into())
}

fn cancel() -> Error {
    Error(130, "操作已取消".into())
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(1, format!("I/O 操作失败 ({:?})", e.kind()))
    }
}

impl From<crate::storage::StorageError> for Error {
    fn from(_: crate::storage::StorageError) -> Self {
        failed("数据库读写失败，请检查主密钥及目录权限")
    }
}
trait Safe<T> {
    fn safe(self, msg: &str) -> Result<T>;
}
impl<T, E> Safe<T> for std::result::Result<T, E> {
    fn safe(self, msg: &str) -> Result<T> {
        self.map_err(|_| failed(msg))
    }
}

struct Context {
    args: Cli,
    dir: PathBuf,
    socket: PathBuf,
    pass: Option<Zeroizing<String>>,
    backup: Option<Zeroizing<String>>,
    local: tokio::sync::OnceCell<daemon::Runtime>,
}

impl Context {
    fn interactive(&self) -> bool {
        !tui::active()
            && !self.args.json
            && std::io::stdout().is_terminal()
            && std::io::stdin().is_terminal()
    }
    async fn request(&self, cmd: Cmd) -> Result<Value> {
        let starts = matches!(
            cmd,
            Cmd::Up(_)
                | Cmd::Restart { .. }
                | Cmd::Use(Pick { up: true, .. })
                | Cmd::Node(Node::Use(Pick { up: true, .. }))
        );
        let online = ipc::connect(self).await?;
        if online.is_some() && matches!(cmd, Cmd::Init { .. }) {
            return Err(invalid("请先停止守护进程再初始化"));
        }
        let stream = match online {
            None if starts => Some(daemon::spawn(self).await?),
            s => s,
        };
        if let Some(stream) = stream {
            return ipc::call(stream, &cmd).await;
        }
        if matches!(
            cmd,
            Cmd::Down { .. } | Cmd::Conn(_) | Cmd::Logs { file: false, .. } | Cmd::Shutdown
        ) {
            return Err(offline());
        }
        let rt = self
            .local
            .get_or_try_init(|| async { daemon::open(self, &cmd, false) })
            .await?;
        commands::execute(rt, cmd).await
    }
}

fn error(e: Error, json: bool) -> u8 {
    let message = crate::monitor::logs::terminal::render_error(e.0, &e.1, json);
    if json {
        println!("{message}")
    } else {
        eprintln!("{message}")
    }
    e.0
}

pub async fn main(pass: Option<Zeroizing<String>>, backup: Option<Zeroizing<String>>) -> u8 {
    let json = std::env::args_os()
        .take_while(|s| s != "--")
        .any(|s| s == "--json")
        || std::env::var("NOVAPROXY_JSON").is_ok_and(|s| matches!(s.as_str(), "1" | "true"));
    let mut args = match Cli::try_parse() {
        Ok(a) => a,
        Err(e) if e.exit_code() == 0 => {
            let msg = if e.kind() == clap::error::ErrorKind::DisplayVersion {
                format!(
                    "novaproxy-cli {} {}-{} headless",
                    env!("CARGO_PKG_VERSION"),
                    std::env::consts::OS,
                    std::env::consts::ARCH
                )
            } else {
                e.to_string()
            };
            output::print(json!(msg), json, false);
            return 0;
        }
        Err(_) => return error(invalid("参数错误，请用 --help 查看用法"), json),
    };
    let cmd = args.cmd.take();
    // Only the backup commands need this key. In particular do not retain it in the daemon.
    let backup = if matches!(cmd, Some(Cmd::Backup(_))) {
        backup
    } else {
        None
    };
    if matches!(cmd, Some(Cmd::Daemon { .. })) {
        args.cmd = cmd.clone();
    }
    let dir = args
        .data_dir
        .clone()
        .unwrap_or_else(runtime::resolve_default_data_dir);
    let dir = match std::path::absolute(dir) {
        Ok(path) => path,
        Err(e) => return error(e.into(), json),
    };
    let socket = ipc::path(&args, &dir);
    let mut ctx = Context {
        args,
        dir,
        socket,
        pass,
        backup,
        local: Default::default(),
    };
    match run(&mut ctx, cmd).await {
        Ok(code) => code,
        Err(e) => error(e, ctx.args.json),
    }
}

fn read_setting() -> Result<String> {
    let mut data = Zeroizing::new(String::new());
    std::io::stdin()
        .take(65537)
        .read_to_string(&mut data)
        .safe("输入读取失败")?;
    let value = data.trim_end_matches(['\r', '\n']);
    if data.len() > 65536 || value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(invalid("需要不超过 64 KiB 的单行输入"));
    }
    Ok(value.to_owned())
}

async fn run(ctx: &mut Context, cmd: Option<Cmd>) -> Result<u8> {
    // A long-running daemon has no further need for the passphrase after opening SQLite.
    match &cmd {
        Some(Cmd::Daemon {
            auto_connect,
            auto_spawned,
        }) => return daemon::serve(ctx, *auto_spawned, auto_connect.then(Up::default)).await,
        Some(Cmd::Up(up)) if up.foreground => {
            return daemon::serve(ctx, false, Some(up.clone())).await
        }
        _ => {}
    }
    let show = |v| {
        output::print(
            v,
            ctx.args.json,
            ctx.interactive()
                && !ctx.args.no_color
                && std::env::var_os("NO_COLOR").is_none()
                && std::env::var_os("CLICOLOR").is_none_or(|v| v != "0"),
        )
    };
    let Some(mut cmd) = cmd else {
        if ctx.interactive() {
            if let Ok(v) = ctx.request(Cmd::Status { watch: false }).await {
                show(v)
            }
            println!("常用  up · down · status · use · mode · env · tui\n节点与订阅  node ls · node import - · sub add · sub update\n诊断与服务  init · doctor · logs · service · --help")
        } else {
            show(json!(Cli::command().render_help().to_string()))
        }
        return Ok(0);
    };
    match &mut cmd {
        Cmd::Logs {
            follow: true,
            file: false,
            clear: false,
            ..
        } => return ipc::follow(ctx, &cmd).await,
        Cmd::Completion { shell } => {
            let mut buf = Vec::new();
            clap_complete::generate(
                shell
                    .parse::<clap_complete::Shell>()
                    .map_err(|_| invalid("Shell"))?,
                &mut Cli::command(),
                "novaproxy-cli",
                &mut buf,
            );
            show(json!(String::from_utf8_lossy(&buf)));
            return Ok(0);
        }
        Cmd::Node(Node::Check { force, .. }) if !*force && ctx.interactive() => {
            if ctx
                .request(Cmd::Config(Config::Get {
                    key: "exit-check".into(),
                }))
                .await?
                == false
            {
                eprintln!("出口体检将通过选定节点连接外部服务，仅本次执行？[y/N]");
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if !answer.trim().eq_ignore_ascii_case("y") {
                    return Err(cancel());
                }
                *force = true;
            }
        }
        Cmd::Env { shell, .. } if shell == "auto" => {
            let login = std::env::var("SHELL").unwrap_or_default();
            *shell = if login.ends_with("fish") {
                "fish"
            } else if cfg!(windows) || login.ends_with("pwsh") {
                "powershell"
            } else {
                "sh"
            }
            .into();
        }
        Cmd::Tun(Tun::Grant { print_only }) => {
            // Keep sudo and any password prompt on the controlling terminal.
            let installed = ctx.request(Cmd::Core(Core::Ls)).await?;
            show(commands::system::grant(&installed, *print_only)?);
            return Ok(0);
        }
        Cmd::Backup(b) => {
            show(commands::backup::execute(ctx, b).await?);
            return Ok(0);
        }
        Cmd::SelfUpdate {
            check,
            yes,
            proxy,
            no_proxy,
        } => {
            show(update::run(ctx, *check, *yes, *proxy, *no_proxy).await?);
            return Ok(0);
        }
        Cmd::Service { .. } => {
            show(commands::system::service(ctx, &cmd)?);
            return Ok(0);
        }
        Cmd::Tui
        | Cmd::Use(Pick { node: None, .. })
        | Cmd::Node(Node::Use(Pick { node: None, .. })) => {
            if !ctx.interactive() {
                return Err(invalid("交互选择需要终端，请指定节点"));
            }
            return tui::run(ctx, &cmd).await;
        }
        Cmd::Run { auto_up, command } => {
            return commands::lifecycle::child(ctx, *auto_up, command).await
        }
        Cmd::Sub(Sub::Add { url, .. }) | Cmd::Node(Node::Add { uri: url, .. }) if url == "-" => {
            *url = read_setting()?;
        }
        Cmd::Config(Config::Set { key, value })
            if value == "-"
                && matches!(
                    key.replace('-', "_").as_str(),
                    "allow_lan_password" | "clash_api_secret"
                ) =>
        {
            *value = read_setting()?;
        }
        Cmd::Node(Node::Import { file, content }) => {
            let mut data = String::new();
            if file == "-" {
                std::io::stdin()
                    .take(10 * 1024 * 1024 + 1)
                    .read_to_string(&mut data)
                    .map_err(|_| invalid("需要 UTF-8 输入"))?;
                if data.len() > 10 * 1024 * 1024 {
                    return Err(invalid("输入超过 10 MiB"));
                }
                *content = Some(data)
            } else {
                *file = std::path::absolute(&file)?.to_string_lossy().into_owned()
            }
        }
        Cmd::Ruleset(Ruleset::Clear { yes })
        | Cmd::Sub(Sub::Rm { yes, .. })
        | Cmd::Node(Node::Rm { yes, .. })
        | Cmd::Traffic {
            clear: true, yes, ..
        } if !*yes => {
            if !ctx.interactive() {
                return Err(invalid("请用 -y 确认删除"));
            }
            eprintln!("确认删除？[y/N]");
            let mut a = String::new();
            std::io::stdin().read_line(&mut a)?;
            if !a.trim().eq_ignore_ascii_case("y") {
                return Err(cancel());
            }
            *yes = true
        }
        _ => {}
    }
    let watch = matches!(
        cmd,
        Cmd::Status { watch: true } | Cmd::Logs { follow: true, .. }
    );
    let mut last = Value::Null;
    loop {
        let result = if matches!(cmd, Cmd::Node(Node::Test { .. }))
            && ctx.interactive()
            && !ctx.args.quiet
        {
            let request = ctx.request(cmd.clone());
            tokio::pin!(request);
            let started = std::time::Instant::now();
            loop {
                tokio::select! {
                    v=&mut request=>{eprintln!();break v}
                    _=tokio::time::sleep(Duration::from_millis(500))=>eprint!("\r正在测速… {} 秒",started.elapsed().as_secs())
                }
            }
        } else {
            ctx.request(cmd.clone()).await
        };
        let v = match result {
            Err(Error(2, msg)) if ctx.interactive() && msg.starts_with("多个匹配") => {
                selector::retarget(&mut cmd, tui::choose(&msg).await?)?;
                continue;
            }
            v => v?,
        };
        if !ctx.args.quiet
            || ctx.args.json
            || matches!(cmd, Cmd::Env { .. } | Cmd::Node(Node::Export { .. }))
        {
            if matches!(cmd, Cmd::Logs { follow: true, .. }) {
                if last != v {
                    show(v.clone());
                    last = v
                }
            } else {
                show(v)
            }
        }
        if !watch {
            return Ok(0);
        }
        tokio::select! {_=tokio::signal::ctrl_c()=>return Ok(130),_=tokio::time::sleep(Duration::from_secs(1))=>{}}
    }
}
