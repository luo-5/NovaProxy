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
    Frame, Terminal,
};
use std::sync::atomic::{AtomicBool, Ordering};
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub(super) fn active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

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

// Poll without blocking the executor so shutdown signals can drop the terminal guard
// even while waiting for input, an IPC response, or a long-running speed test.
async fn until_signal<T>(task: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut hangup = signal(SignalKind::hangup())?;
        tokio::select! {
            result = task => result,
            _ = terminate.recv() => Err(cancel()),
            _ = interrupt.recv() => Err(cancel()),
            _ = hangup.recv() => Err(cancel()),
        }
    }
    #[cfg(not(unix))]
    tokio::select! {
        result = task => result,
        _ = tokio::signal::ctrl_c() => Err(cancel()),
    }
}

async fn next_key() -> Result<Option<event::KeyEvent>> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(750);
    while tokio::time::Instant::now() < deadline {
        if event::poll(Duration::ZERO)? {
            return Ok(match event::read()? {
                Event::Key(k) if k.kind != KeyEventKind::Release => Some(k),
                _ => None,
            });
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
    Ok(None)
}

fn render_narrow(frame: &mut Frame<'_>) -> bool {
    let area = frame.area();
    if area.width >= 80 && area.height >= 24 {
        return false;
    }
    let message = match area.width {
        0..=6 => "q",
        7..=19 => "q 80x24",
        _ if area.height < 2 => "q 退出  需 80×24",
        _ => "终端过小，需 80×24\n请放大窗口或按 q 退出",
    };
    frame.render_widget(Paragraph::new(message), area);
    true
}

fn title(picker: bool, scenes: bool) -> String {
    let version = env!("CARGO_PKG_VERSION");
    if picker {
        return format!(" NovaProxy {version}  选择节点 ");
    }
    let scene = if scenes { " [5] 场景" } else { "" };
    format!(" NovaProxy {version}  [1] 节点 [2] 订阅 [3] 连接 [4] 日志{scene} [6] 策略组 ")
}

fn next_tab(tab: usize, scenes: bool) -> usize {
    if tab == 3 && !scenes {
        5
    } else {
        (tab + 1) % 6
    }
}

// A background refresh can reorder the rows, or remove the current one.
// Never transfer a pending Enter / close / update to the row now at that index.
fn selected_position(items: &[Value], pos: usize, id: Option<&str>) -> Option<usize> {
    if let Some(id) = id {
        items.iter().position(|v| v["id"].as_str() == Some(id))
    } else {
        items.len().checked_sub(1).map(|last| pos.min(last))
    }
}

fn item_id(items: &[Value], pos: usize) -> Option<String> {
    items.get(pos)?.get("id")?.as_str().map(String::from)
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
        5 => Cmd::Group(commands::group::Group::Ls),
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
        4 => {
            let name = match (v["id"].as_str(), v["name"].as_str()) {
                (Some("scene-ai"), Some("AI Services")) => "人工智能服务".into(),
                (Some("scene-streaming"), Some("Streaming")) => "流媒体".into(),
                (Some("scene-general"), Some("General Proxy")) => "常规代理".into(),
                _ => text(&v["name"]),
            };
            let target = match v["target"].as_str() {
                Some("auto") if !v["group"].is_null() => format!("策略组 {}", text(&v["group"])),
                Some("auto") if !v["group_id"].is_null() => "策略组失效".into(),
                Some("auto") => "自动".into(),
                Some("node") => format!("节点 {}", text(&v["node"])),
                Some("direct") => "直连".into(),
                Some("block") => "拦截".into(),
                _ => "未知".into(),
            };
            format!(
                "{}  {name}   {target}",
                if v["enabled"] == true { "●" } else { "○" }
            )
        }
        5 => format!(
            "{}  {}  {} 个节点  当前 {}  {} ms",
            text(&v["name"]),
            match v["type"].as_str() {
                Some("urltest") => "自动测速",
                Some("fallback") => "故障转移",
                Some("loadbalance") => "负载均衡",
                Some("selector") => "手动选择",
                _ => "未知",
            },
            text(&v["nodes"]),
            text(&v["now"]),
            text(&v["latency"]),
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

async fn detail(ctx: &Context, row: &Value) -> Result<String> {
    let id = row["id"].as_str().ok_or_else(|| invalid("未选中节点"))?;
    let n = snapshot(
        ctx,
        Cmd::Node(Node::Show {
            node: id.to_owned(),
            reveal: false,
        }),
    )
    .await?;
    Ok(detail_text(row, &n))
}

fn detail_text(row: &Value, n: &Value) -> String {
    // Use an allowlist even for responses from an older daemon. Never interpolate
    // the raw server, nested settings, transport headers, or a share link.
    let label = |v: &Value| v.as_str().map(output::clean).unwrap_or_else(|| "–".into());
    let via = match n["dialer_chain"].as_array() {
        Some(chain) if chain.is_empty() => "–".to_string(),
        Some(chain) => chain.iter().map(label).collect::<Vec<_>>().join(" → "),
        None => "前置链失效".to_string(),
    };
    let port = n["port"]
        .as_u64()
        .filter(|&n| (1..=65535).contains(&n))
        .map_or_else(|| "–".into(), |n| n.to_string());
    format!(
        "{}  {}\n地址  已隐藏    端口  {port}\nTLS  {}    传输  {}\n前置代理  {}\n延迟  {} ms    订阅  {}\n\nEsc 返回",
        label(&row["name"]),
        label(&row["protocol"]),
        if n["tls"]["enabled"] == true { "已开启" } else { "已关闭" },
        label(&n["transport"]["type"]),
        via,
        row["latency"].as_i64().map_or_else(|| "–".into(), |ms| ms.to_string()),
        label(&row["subscription"])
    )
}

fn change_message(v: &Value) -> &'static str {
    if v["requires_restart"] == true {
        "已保存，请重启核心生效"
    } else if v["hot_switched"] == true {
        "已热切换"
    } else if v.get("target_label").is_some() {
        "已保存，场景启用且处于规则模式时生效"
    } else {
        "已完成"
    }
}

// Only snapshots are retried. An interrupted write may already have completed.
async fn snapshot(ctx: &Context, cmd: Cmd) -> Result<Value> {
    tokio::time::timeout(Duration::from_secs(3), ctx.request(cmd))
        .await
        .map_err(|_| failed("守护进程响应超时"))?
}

pub async fn run(ctx: &Context, cmd: &Cmd) -> Result<u8> {
    let status = ctx.request(Cmd::Status { watch: false }).await?;
    until_signal(dashboard(ctx, cmd, status)).await
}

async fn dashboard(ctx: &Context, cmd: &Cmd, mut status: Value) -> Result<u8> {
    let picker = !matches!(cmd, Cmd::Tui);
    let start = !picker
        || matches!(
            cmd,
            Cmd::Use(Pick { up: true, .. }) | Cmd::Node(Node::Use(Pick { up: true, .. }))
        );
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
    let mut refresh = false;
    let mut retrying = false;
    let mut pending_scene = None;
    let mut selected_id = None;
    loop {
        if retrying || refresh || sampled.elapsed() >= Duration::from_millis(750) {
            match snapshot(ctx, Cmd::Status { watch: false }).await {
                Ok(next) => {
                    if retrying || next["daemon"] != status["daemon"] {
                        speeds.clear();
                        details = None;
                        pending_scene = None;
                        message = if next["daemon"] == true {
                            "守护进程已连接".into()
                        } else {
                            "守护进程已停止，正在等待重连".into()
                        };
                    }
                    retrying = false;
                    refresh = false;
                    status = next;
                }
                Err(err) => {
                    retrying = true;
                    term.draw(|f| {
                        if !render_narrow(f) {
                            let hint = format!(
                                "状态暂不可用，正在重试…  q 退出\n{}",
                                output::clean(&err.1)
                            );
                            f.render_widget(Paragraph::new(hint), f.area());
                        }
                    })?;
                    if let Some(k) = next_key().await? {
                        match k.code {
                            K::Char('q') | K::Esc => return Ok(if picker { 130 } else { 0 }),
                            K::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                                return Ok(130)
                            }
                            _ => {}
                        }
                    }
                    continue;
                }
            }
        }
        let scenes = !picker && status["scene_routing_enabled"] == true;
        if !scenes && (tab == 4 || pending_scene.is_some()) {
            pending_scene = None;
            selected_id = None;
            tab = 0;
            pos = 0;
        }
        let (mut rows, row_error) =
            match snapshot(ctx, rows_cmd(tab, sort, level, query.clone())).await {
                Ok(rows) => (rows, None),
                Err(e) => {
                    refresh = true;
                    (Value::Null, Some(e.1))
                }
            };
        if pending_scene.is_some() {
            if let Some(groups) = rows.as_array_mut() {
                groups.retain(|g| {
                    g["is_user_defined"] == true && g["nodes"].as_u64().is_some_and(|v| v > 0)
                });
            }
        }
        let items = rows.as_array().map(Vec::as_slice).unwrap_or_default();
        if follow && tab == 3 {
            pos = items.len().saturating_sub(1)
        }
        let selected = selected_position(items, pos, selected_id.as_deref());
        if let Some(index) = selected {
            pos = index;
            selected_id = item_id(items, index);
        } else {
            details = None;
        }
        selection.select(selected);
        let title = title(picker, scenes);
        let stats = snapshot(
            ctx,
            Cmd::Traffic {
                days: "7".into(),
                clear: false,
                yes: false,
            },
        )
        .await
        .unwrap_or(Value::Null);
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
            match tab {
                4 => "场景 · 已开启  e 关闭  Enter 切换  g 选策略组",
                5 if pending_scene.is_some() && items.is_empty() =>
                    "没有可用的自定义策略组  Esc 返回",
                5 if pending_scene.is_some() => "策略组  Enter 应用到场景  Esc 返回",
                5 => "策略组",
                _ => ["节点", "订阅", "连接", "日志"][tab],
            },
            items.len(),
            query,
            if editing { "_" } else { "" },
            output::text(&stats["today"]["total"])
        );
        let notice = if let Some(error) = &row_error {
            error.as_str()
        } else if selected.is_none() && selected_id.is_some() && rows.is_array() {
            "选中项已不存在，请用方向键重新选择"
        } else if message.is_empty() && status["config_dirty"] == true && status["running"] == true
        {
            "配置有变更，请重启核心生效"
        } else {
            &message
        };
        let hint =
            format!("{notice}\nEnter 选择  i 详情  s 启停  m 模式  t 测速  / 搜索  ? 帮助  q 退出");
        const HELP: &str = concat!(
            "Tab 切页   ↑↓ / j k 移动   / 搜索   Esc 返回\n",
            "Enter 选节点   s 启停   m 切模式   t 测速   T 测全部   o 排序\n",
            "u 刷新订阅   U 更新全部   x 关闭连接   X 关闭全部\n",
            "日志 f 跟随   c 清屏   1~4 级别   0 全部   6 策略组   i 详情\n",
            "q 退出   Q 停止并退出"
        );
        let mut narrow = false;
        term.draw(|f| {
            narrow = render_narrow(f);
            if narrow {
                return;
            }
            let [header, plot, body, footer] = Layout::vertical([
                Constraint::Length(5),
                Constraint::Length(2),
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
                    Paragraph::new(detail.as_str())
                        .wrap(ratatui::widgets::Wrap { trim: false })
                        .block(Block::bordered().title(" 节点详情 ")),
                    body,
                );
            } else if help {
                f.render_widget(
                    Paragraph::new(if scenes {
                        format!("{HELP}\n5 场景   e 关闭场景   Enter 轮换目标   g 选策略组")
                    } else {
                        HELP.into()
                    })
                    .block(Block::bordered().title(" 帮助 ")),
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
        let Some(k) = next_key().await? else {
            refresh = true;
            continue;
        };
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == K::Char('c') {
            return Ok(130);
        }
        if narrow {
            if matches!(k.code, K::Char('q') | K::Esc) {
                return Ok(if picker { 130 } else { 0 });
            }
            continue;
        }
        if details.is_some() || help {
            details = None;
            help = false;
            if k.code != K::Char('q') {
                continue;
            }
        }
        if pending_scene.is_some() && k.code == K::Esc {
            selected_id = pending_scene.take();
            tab = 4;
            pos = 0;
            continue;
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
            selected_id = None;
            continue;
        }
        let id = selected.and_then(|index| item_id(items, index));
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
                pos = selected.unwrap_or_default().saturating_sub(1);
                selected_id = item_id(items, pos);
                follow = false;
                continue;
            }
            K::Down | K::Char('j') => {
                pos = selected.map_or(0, |i| (i + 1).min(items.len().saturating_sub(1)));
                selected_id = item_id(items, pos);
                continue;
            }
            K::Char('/') if matches!(tab, 0 | 2) => {
                editing = true;
                selected_id = None;
                query.clear();
                continue;
            }
            K::Tab | K::Char('1'..='6') if !picker => {
                if let K::Char(n) = k.code {
                    if n == '5' && !scenes {
                        continue;
                    }
                    if tab == 3 && n <= '4' {
                        level = n as usize - '0' as usize;
                        continue;
                    }
                    tab = n as usize - '1' as usize;
                } else {
                    tab = next_tab(tab, scenes);
                }
                pending_scene = None;
                selected_id = None;
                message.clear();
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
                match detail(ctx, &items[pos]).await {
                    Ok(text) => details = Some(text),
                    Err(e) => message = e.1,
                }
                continue;
            }
            K::Char('e') if tab == 4 => Cmd::Scene(Scene::Disable),
            K::Char('g') if tab == 4 && id.is_some() => {
                pending_scene = id;
                selected_id = None;
                tab = 5;
                pos = 0;
                message.clear();
                continue;
            }
            K::Enter if tab == 5 && id.is_some() && pending_scene.is_some() => {
                tab = 4;
                pos = 0;
                selected_id = pending_scene.take();
                Cmd::Scene(Scene::Set {
                    scene_id: selected_id.clone().unwrap_or_default(),
                    target: "auto".into(),
                    node: None,
                    group: id,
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
                    let rows = match snapshot(ctx, rows_cmd(0, 0, 0, String::new())).await {
                        Ok(rows) => rows,
                        Err(e) => {
                            message = e.1;
                            refresh = true;
                            continue;
                        }
                    };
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
            K::Char('o') if tab == 0 => {
                sort = (sort + 1) % 3;
                continue;
            }
            K::Char('u') if tab == 1 && id.is_some() => Cmd::Sub(Sub::Update {
                preview: false,
                sub: id,
                all: false,
            }),
            K::Char('U') if tab == 1 => Cmd::Sub(Sub::Update {
                preview: false,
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
            Ok(v) => change_message(&v).into(),
            Err(e) => e.1,
        };
        refresh = true;
    }
}

/// Resolve an ambiguous selector on the client. The daemon never reads a terminal.
pub async fn choose(message: &str) -> Result<String> {
    until_signal(choose_match(message)).await
}

async fn choose_match(message: &str) -> Result<String> {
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
        let mut narrow = false;
        terminal.draw(|f| {
            narrow = render_narrow(f);
            if narrow {
                return;
            }
            let list = List::new(choices.iter().copied())
                .block(Block::bordered().title(" 选择匹配项  ↑↓ / 数字 / Enter "))
                .highlight_symbol("▶ ")
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
            f.render_stateful_widget(list, f.area(), &mut state);
        })?;
        let Some(k) = next_key().await? else {
            continue;
        };
        match k.code {
            K::Char('q') | K::Esc => return Err(cancel()),
            K::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Err(cancel()),
            _ if narrow => continue,
            K::Up | K::Char('k') => pos = pos.saturating_sub(1),
            K::Down | K::Char('j') => pos = (pos + 1).min(choices.len() - 1),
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

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn narrow_screens_render_without_splitting_chinese_text() {
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        for (width, height) in [(79, 24), (80, 23), (1, 1), (10, 2), (20, 1), (80, 24)] {
            terminal.backend_mut().resize(width, height);
            terminal
                .draw(|f| {
                    assert_eq!(render_narrow(f), width < 80 || height < 24);
                })
                .unwrap();
            let visible = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| c.symbol())
                .collect::<String>();
            if width >= 80 && height >= 24 {
                assert!(visible.trim().is_empty());
            } else {
                assert!(visible.contains('q'));
                assert!(!visible.contains('�'));
                if width >= 20 && height > 1 {
                    assert!(visible.contains("80×24"));
                }
            }
        }
    }

    #[test]
    fn scenes_are_opt_in_and_groups_fit_the_minimum_width() {
        assert!(!title(false, false).contains("场景"));
        assert!(title(false, true).contains("[5] 场景"));
        assert!(title(false, true).width() <= 78);
        assert!(!title(true, true).contains("策略组"));
        assert_eq!(next_tab(3, false), 5);
        assert_eq!(next_tab(3, true), 4);
        assert_eq!(next_tab(5, true), 0);
        assert!(matches!(
            rows_cmd(5, 0, 0, String::new()),
            Cmd::Group(commands::group::Group::Ls)
        ));
        let group = row(
            5,
            &json!({"name":"香港","type":"urltest","nodes":4,"now":"甲","latency":88}),
        );
        for part in ["香港", "自动测速", "4 个节点", "当前 甲", "88 ms"] {
            assert!(group.contains(part));
        }
        assert!(row(4, &json!({"target":"auto","group":"香港"})).contains("策略组 香港"));
        assert!(change_message(&json!({"requires_restart":true})).contains("重启"));
        assert!(change_message(&json!({"hot_switched":true})).contains("热切换"));
        assert!(!change_message(&json!({"target_label":"test"})).contains("热切换"));
    }

    #[test]
    fn selection_survives_sort_and_disconnect_but_never_falls_through_to_a_replacement() {
        let first = [json!({"id":"A"}), json!({"id":"B"})];
        let selection = item_id(&first, 0);
        let reordered = [first[1].clone(), first[0].clone()];
        assert_eq!(
            selected_position(&reordered, 0, selection.as_deref()),
            Some(1)
        );
        assert_eq!(selected_position(&[], 1, selection.as_deref()), None);
        assert_eq!(
            selected_position(&reordered[..1], 0, selection.as_deref()),
            None
        );
        assert_eq!(selected_position(&first, 1, selection.as_deref()), Some(0));
        assert_eq!(selected_position(&reordered[..1], 1, None), Some(0));
    }

    #[test]
    fn detail_only_displays_sanitized_labels_and_port() {
        let id = "98765432-1111-2222-3333-444455556666";
        let text = detail_text(
            &json!({"name":format!("香港 {id}"),"protocol":"vless","address":"real-host.example:8443","subscription":"https://secret.example/key"}),
            &json!({"server":"real-host.example","port":8443,"settings":{"uuid":id,"password":"secret"},
                "tls":{"enabled":true},"transport":{"type":"ws","path":"/secret","headers":{"authorization":"secret"}},
                "dialer_chain":["前置","password=secret", "https://a/secret"]}),
        );
        for part in ["香港", "vless", "8443", "前置", "ws", "已开启"] {
            assert!(text.contains(part));
        }
        for secret in [id, "real-host", "secret"] {
            assert!(!text.contains(secret));
        }
    }
}
