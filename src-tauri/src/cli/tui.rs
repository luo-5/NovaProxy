use super::*;
use crossterm::{
    cursor::Show,
    event::{self, Event, KeyCode as K, KeyEventKind, KeyModifiers},
    execute,
    terminal::*,
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Layout},
    style::{Modifier, Style},
    widgets::{Block, List, ListState, Paragraph, Sparkline},
    Terminal,
};
use std::sync::atomic::{AtomicBool, Ordering};
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn restore_terminal() {
    if ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = disable_raw_mode();
        let _ = execute!(std::io::stdout(), Show, LeaveAlternateScreen);
    }
}

struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        restore_terminal()
    }
}

fn enter() -> Result<Guard> {
    let guard = Guard;
    ACTIVE.store(true, Ordering::SeqCst);
    enable_raw_mode()?;
    execute!(std::io::stdout(), EnterAlternateScreen)?;
    Ok(guard)
}

fn rows_cmd(tab: usize, sort: usize, level: usize, filter: String) -> Cmd {
    match tab {
        0 => Cmd::Node(Node::Ls {
            sub: None,
            protocol: None,
            search: Some(filter),
            sort: ["order", "latency", "name"][sort].into(),
            limit: None,
        }),
        1 => Cmd::Sub(Sub::Ls),
        2 => Cmd::Conn(Conn::Ls {
            filter: Some(filter),
            sort: "time".into(),
            limit: 500,
        }),
        4 => Cmd::Scene(Scene::Ls),
        _ => Cmd::Logs {
            lines: 500,
            follow: false,
            level: ["", "debug", "info", "warn", "error"]
                .get(level)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            file: false,
            clear: false,
        },
    }
}

fn row(tab: usize, v: &Value) -> String {
    use output::text;
    match tab {
        0 => format!(
            "{} {:>3}  {}  {}  {} ms  {}",
            if v["current"] == true { "*" } else { " " },
            v["index"],
            text(&v["name"]),
            text(&v["protocol"]),
            text(&v["latency"]),
            text(&v["subscription"])
        ),
        1 => format!(
            "{}  {}  {} 个节点  {}",
            v["index"],
            text(&v["name"]),
            v["nodes"],
            text(&v["url"])
        ),
        2 => format!(
            "{}:{}  {}  ↑ {}  ↓ {}",
            text(&v["host"]),
            text(&v["port"]),
            text(&v["network"]),
            v["up"],
            v["down"]
        ),
        4 => format!(
            "{}  {}   {}  {}",
            if v["enabled"] == true { "●" } else { "○" },
            text(&v["name"]),
            text(&v["target"]),
            text(if v["group"].is_null() {
                &v["node"]
            } else {
                &v["group"]
            })
        ),
        _ => text(v),
    }
}

fn test(id: Option<String>) -> Cmd {
    Cmd::Node(Node::Test {
        all: id.is_none(),
        node: id,
        mode: "url".into(),
        sub: None,
        url: None,
        best: false,
        top: Some(1),
    })
}

async fn detail(ctx: &Context, row: &Value, items: &[Value]) -> Result<String> {
    use output::text;
    let id = row["id"].as_str().ok_or_else(|| invalid("未选中节点"))?;
    let n = ctx
        .request(Cmd::Node(Node::Show {
            node: id.to_owned(),
            reveal: false,
        }))
        .await?;
    let via = if let Some(via) = n["dialer_proxy"].as_str() {
        if let Some(up) = items.iter().find(|v| v["id"] == via) {
            text(&up["name"])
        } else {
            let upstream = ctx
                .request(Cmd::Node(Node::Show {
                    node: via.to_owned(),
                    reveal: false,
                }))
                .await?;
            output::clean(&text(&upstream["name"]))
        }
    } else {
        "–".into()
    };
    Ok(format!(
        "{}  {}\n地址  {}\nTLS  {}    传输  {}\n前置代理  {}\n延迟  {} ms    订阅  {}\n\nEsc 返回",
        text(&row["name"]),
        text(&row["protocol"]),
        output::clean(&text(&row["address"])),
        n["tls"]["enabled"] == true,
        text(&n["transport"]["type"]),
        via,
        text(&row["latency"]),
        text(&row["subscription"])
    ))
}

pub async fn run(ctx: &Context, cmd: &Cmd) -> Result<u8> {
    let picker = !matches!(cmd, Cmd::Tui);
    let start = !picker
        || matches!(
            cmd,
            Cmd::Use(Pick { up: true, .. }) | Cmd::Node(Node::Use(Pick { up: true, .. }))
        );
    let mut status = ctx.request(Cmd::Status { watch: false }).await?;
    let _guard = enter()?;
    let mut term = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    let (mut tab, mut sort, mut level, mut pos) = (0, 0, 0, 0usize);
    let (mut help, mut editing, mut follow) = (false, false, true);
    let mut query = String::new();
    let mut message = String::new();
    let mut selection = ListState::default();
    let mut details: Option<String> = None;
    let mut speeds = Vec::with_capacity(60);
    let mut sampled = std::time::Instant::now();
    loop {
        let rows = ctx
            .request(rows_cmd(tab, sort, level, query.clone()))
            .await
            .unwrap_or_else(|_| json!([]));
        let items = rows.as_array().map(Vec::as_slice).unwrap_or_default();
        if follow && tab == 3 {
            pos = items.len().saturating_sub(1)
        }
        pos = pos.min(items.len().saturating_sub(1));
        selection.select(Some(pos));
        let title = format!(
            " NovaProxy {}   [1] 节点  [2] 订阅  [3] 连接  [4] 日志  [5] 场景 ",
            env!("CARGO_PKG_VERSION")
        );
        let stats = ctx
            .request(Cmd::Traffic {
                days: "7".into(),
                clear: false,
                yes: false,
            })
            .await?;
        if speeds.is_empty() || sampled.elapsed() >= Duration::from_millis(750) {
            if speeds.len() == 60 {
                speeds.remove(0);
            }
            speeds.push(status["speed"]["down"].as_u64().unwrap_or(0));
            sampled = std::time::Instant::now();
        }
        let head = output::status(&status);
        let list = List::new(items.iter().map(|r| row(tab, r)))
            .highlight_symbol("▶ ")
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
        let info = format!(
            " {}  {} 项  /{}{}  今日 {} B ",
            if tab == 4 {
                if items.first().is_some_and(|r| r["routing"] == true) {
                    "场景 · 已开启  e 开关  Enter 切换"
                } else {
                    "场景 · 已关闭  e 开关  Enter 切换"
                }
            } else {
                ["节点", "订阅", "连接", "日志"][tab]
            },
            items.len(),
            query,
            if editing { "_" } else { "" },
            stats["today"]["total"]
        );
        let hint = format!(
            "{message}\nEnter 选择  i 详情  s 启停  m 模式  t 测速  / 搜索  ? 帮助  q 退出"
        );
        const HELP: &str = concat!(
            "Tab 切页   ↑↓ / j k 移动   / 搜索   Esc 返回\n",
            "Enter 选节点   s 启停   m 切模式   t 测速   T 测全部   o 排序\n",
            "u 刷新订阅   U 更新全部   x 关闭连接   X 关闭全部\n",
            "日志 f 跟随   c 清屏   1~4 级别   0 全部   5 场景   e 开关   i 详情\n",
            "q 退出   Q 停止并退出"
        );
        term.draw(|f| {
            let [header, plot, body, footer] = Layout::vertical([
                Constraint::Length(5),
                Constraint::Length(if f.area().height >= 20 { 2 } else { 0 }),
                Constraint::Min(1),
                Constraint::Length(2),
            ])
            .areas(f.area());
            f.render_widget(
                Paragraph::new(head).block(Block::bordered().title(title)),
                header,
            );
            if plot.height > 0 {
                f.render_widget(Sparkline::default().data(&speeds), plot);
            }
            if let Some(ref detail) = details {
                f.render_widget(
                    Paragraph::new(detail.as_str()).block(Block::bordered().title(" 节点详情 ")),
                    body,
                );
            } else if help {
                f.render_widget(
                    Paragraph::new(HELP).block(Block::bordered().title(" 帮助 ")),
                    body,
                );
            } else {
                f.render_stateful_widget(
                    list.block(Block::bordered().title(info)),
                    body,
                    &mut selection,
                )
            }
            f.render_widget(Paragraph::new(hint), footer);
        })?;
        if !event::poll(Duration::from_millis(750))? {
            status = ctx.request(Cmd::Status { watch: false }).await?;
            continue;
        }
        let Event::Key(k) = event::read()? else {
            continue;
        };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == K::Char('c') {
            return Ok(130);
        }
        if details.is_some() {
            details = None;
            if k.code != K::Char('q') {
                continue;
            }
        }
        if editing {
            match k.code {
                K::Esc | K::Enter => editing = false,
                K::Backspace => {
                    query.pop();
                }
                K::Char(c) => query.push(c),
                _ => {}
            }
            pos = 0;
            continue;
        }
        let id = items
            .get(pos)
            .and_then(|r| r["id"].as_str())
            .map(String::from);
        let active = status["running"] == true;
        let stop = Cmd::Down { keep_daemon: false };
        let action = match k.code {
            K::Char('q') | K::Esc => return Ok(if picker { 130 } else { 0 }),
            K::Char('Q') => {
                if active {
                    ctx.request(stop).await?;
                }
                return Ok(0);
            }
            K::Char('?') => {
                help = !help;
                continue;
            }
            K::Up | K::Char('k') => {
                pos = pos.saturating_sub(1);
                follow = false;
                continue;
            }
            K::Down | K::Char('j') => {
                pos = pos.saturating_add(1);
                continue;
            }
            K::Char('/') => {
                editing = true;
                query.clear();
                continue;
            }
            K::Tab | K::Char('1'..='5') if !picker => {
                if let K::Char(n) = k.code {
                    if tab == 3 && n != '5' {
                        level = n as usize - '0' as usize;
                        continue;
                    }
                    tab = n as usize - '1' as usize;
                } else {
                    tab = (tab + 1) % 5
                }
                pos = 0;
                query.clear();
                continue;
            }
            K::Char('s') => {
                if active {
                    stop
                } else {
                    Cmd::Up(Up::default())
                }
            }
            K::Char('m') => Cmd::Mode {
                mode: Some(
                    match status["mode"].as_str() {
                        Some("rule") => "global",
                        Some("global") => "direct",
                        _ => "rule",
                    }
                    .into(),
                ),
            },
            K::Char('i') if tab == 0 && id.is_some() => {
                match detail(ctx, &items[pos], items).await {
                    Ok(text) => details = Some(text),
                    Err(e) => message = e.1,
                }
                continue;
            }
            K::Char('e') if tab == 4 => {
                Cmd::Scene(if items.first().is_some_and(|r| r["routing"] == true) {
                    Scene::Disable
                } else {
                    Scene::Enable
                })
            }
            K::Enter if tab == 4 && id.is_some() => {
                let target = match items[pos]["target"].as_str() {
                    Some("auto") => "direct",
                    Some("direct") => "block",
                    Some("block") if !status["node"].is_null() => "node",
                    _ => "auto",
                };
                let node = if target == "node" {
                    let rows = ctx.request(rows_cmd(0, 0, 0, String::new())).await?;
                    rows.as_array()
                        .and_then(|a| a.iter().find(|v| v["current"] == true))
                        .and_then(|v| v["id"].as_str())
                        .map(str::to_owned)
                } else {
                    None
                };
                Cmd::Scene(Scene::Set {
                    scene_id: id.unwrap_or_default(),
                    target: target.into(),
                    node,
                    group: None,
                })
            }
            K::Enter if tab == 0 && id.is_some() => Cmd::Use(Pick {
                node: id,
                up: start,
            }),
            K::Char('t') if tab == 0 && id.is_some() => test(id),
            K::Char('T') if tab == 0 => test(None),
            K::Char('o') => {
                sort = (sort + 1) % 3;
                continue;
            }
            K::Char('u') if tab == 1 && id.is_some() => Cmd::Sub(Sub::Update {
                sub: id,
                all: false,
            }),
            K::Char('U') if tab == 1 => Cmd::Sub(Sub::Update {
                sub: None,
                all: true,
            }),
            K::Char('x') if tab == 2 && id.is_some() => Cmd::Conn(Conn::Close {
                id_prefix: id,
                all: false,
            }),
            K::Char('X') if tab == 2 => Cmd::Conn(Conn::Close {
                id_prefix: None,
                all: true,
            }),
            K::Char('f') if tab == 3 => {
                follow = !follow;
                continue;
            }
            K::Char('0') if tab == 3 => {
                level = 0;
                continue;
            }
            K::Char('c') if tab == 3 => Cmd::Logs {
                lines: 0,
                follow: false,
                file: false,
                level: None,
                clear: true,
            },
            _ => continue,
        };
        message = match ctx.request(action).await {
            Ok(_) if picker && k.code == K::Enter => return Ok(0),
            Ok(Value::Array(rows))
                if rows.first().is_some_and(|row| row.get("latency").is_some()) =>
            {
                let row = &rows[0];
                if let Some(ms) = row["latency"].as_i64() {
                    format!("{} · {ms} ms", output::text(&row["name"]))
                } else {
                    "测速超时".into()
                }
            }
            Ok(v) if v["requires_restart"] == true => "已保存，请重启核心生效".into(),
            Ok(v) if v["hot_switched"] == true => "已热切换".into(),
            Ok(_) => "已完成".to_string(),
            Err(e) => e.1,
        };
        status = ctx.request(Cmd::Status { watch: false }).await?;
    }
}

/// Resolve an ambiguous selector on the client. The daemon never reads a terminal.
pub fn choose(message: &str) -> Result<String> {
    let choices: Vec<_> = message.lines().skip(1).collect();
    if choices.is_empty() {
        return Err(cancel());
    }
    let _guard = enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    let mut state = ListState::default();
    let mut pos = 0;
    loop {
        state.select(Some(pos));
        terminal.draw(|f| {
            let list = List::new(choices.iter().copied())
                .block(Block::bordered().title(" 选择匹配项  ↑↓ / 数字 / Enter "))
                .highlight_symbol("▶ ")
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
            f.render_stateful_widget(list, f.area(), &mut state);
        })?;
        let Event::Key(k) = event::read()? else {
            continue;
        };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        match k.code {
            K::Up | K::Char('k') => pos = pos.saturating_sub(1),
            K::Down | K::Char('j') => pos = (pos + 1).min(choices.len() - 1),
            K::Char('q') | K::Esc => return Err(cancel()),
            K::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Err(cancel()),
            K::Enter => {
                return Ok(choices[pos]
                    .split_whitespace()
                    .next()
                    .ok_or_else(cancel)?
                    .to_owned())
            }
            K::Char(n @ '1'..='9') => {
                let key = n.to_string();
                if choices
                    .iter()
                    .any(|s| s.split_whitespace().next() == Some(&key))
                {
                    return Ok(key);
                }
            }
            _ => {}
        }
    }
}
