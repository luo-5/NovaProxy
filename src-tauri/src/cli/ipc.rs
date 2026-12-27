use super::*;
use crate::storage::atomic::atomic_write_private_file;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::{fs, io::ErrorKind};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(not(unix))]
use tokio::net::{TcpListener as Listener, TcpStream as Stream};
#[cfg(unix)]
use tokio::net::{UnixListener as Listener, UnixStream as Stream};
const LIMIT: usize = 4 * 1024 * 1024;
fn denied() -> Error {
    Error(3, "不安全的 IPC 路径、权限或身份".into())
}

pub fn path(args: &Cli, dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        if let Some(s) = &args.socket {
            return std::path::absolute(s).unwrap_or_else(|_| s.clone());
        }
        if args.data_dir.is_none() {
            if let Some(p) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
                if p.is_absolute()
                    && p.symlink_metadata()
                        .is_ok_and(|m| m.is_dir() && m.uid() == crate::cli::effective_uid())
                {
                    return p.join("novaproxy/cli.sock");
                }
            }
        }
        dir.join("cli.sock")
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        dir.join("cli-daemon.json")
    }
}
// Reject links in existing ancestors before creation or permission changes.
// macOS has system-owned /tmp and /var links, so check the leaf there.
pub fn verify_path(path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    if path.ancestors().any(|p| p.is_symlink()) {
        return Err(denied());
    }
    if path.is_symlink()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(denied());
    }
    Ok(())
}

pub fn directory(path: &Path) -> Result<()> {
    verify_path(path)?;
    if path.parent().is_none() || path.file_name().is_none() {
        return Err(denied());
    }
    fs::create_dir_all(path)?;
    let m = path.symlink_metadata()?;
    if !m.is_dir() {
        return Err(denied());
    }
    #[cfg(unix)]
    {
        if m.uid() != crate::cli::effective_uid() || m.mode() & 0o1000 != 0 {
            return Err(denied());
        }
        if m.mode() & 0o777 != 0o700 {
            // Never chmod an arbitrary shared system directory passed as --socket parent.
            if path.parent() == Some(Path::new("/"))
                || path == Path::new("/var/run")
                || path == Path::new("/usr/local")
                || (path.read_dir()?.next().is_some()
                    && !path.join("novaproxy.db").is_file()
                    && !path.join("cli-master.key").is_file()
                    && !path.join("cli-master.key.enc").is_file())
            {
                return Err(denied());
            }
            let mut opts = fs::OpenOptions::new();
            use std::os::unix::fs::OpenOptionsExt;
            let dir = opts
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(path)?;
            if dir.metadata()?.ino() != m.ino() {
                return Err(denied());
            }
            dir.set_permissions(fs::Permissions::from_mode(0o700))?
        }
    }
    Ok(())
}

pub fn lock(p: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let file = options.create(true).read(true).write(true).open(p)?;
    if !file.metadata()?.is_file() {
        return Err(denied());
    }
    file.try_lock()
        .map_err(|_| Error(5, "已有守护进程或数据目录正忙".into()))?;
    Ok(file)
}

fn peer(stream: &Stream) -> Result<()> {
    #[cfg(unix)]
    {
        let uid = stream.peer_cred()?.uid();
        if uid != 0 && uid != crate::cli::effective_uid() {
            return Err(denied());
        }
    }
    #[cfg(not(unix))]
    if !stream.peer_addr()?.ip().is_loopback() {
        return Err(denied());
    }
    Ok(())
}

pub struct Client {
    stream: Stream,
    token: String,
}

impl Client {
    fn authenticated(&self, provided: &str) -> bool {
        use subtle::ConstantTimeEq;
        self.token.as_bytes().ct_eq(provided.as_bytes()).into()
    }
}

pub async fn connect(ctx: &Context) -> Result<Option<Client>> {
    let p = &ctx.socket;
    verify_path(p)?;
    if !keyring::exists(p)? {
        return Ok(None);
    }
    #[cfg(unix)]
    let (connection, token) = {
        let m = p.symlink_metadata()?;
        if !m.file_type().is_socket()
            || !p.parent().ok_or_else(denied)?.symlink_metadata()?.is_dir()
        {
            return Err(denied());
        }
        (Stream::connect(p).await, String::new())
    };
    #[cfg(not(unix))]
    let (connection, token) = {
        if !p.symlink_metadata()?.is_file() {
            return Err(denied());
        }
        let info: Value = serde_json::from_slice(&fs::read(p)?).map_err(|_| denied())?;
        let port =
            u16::try_from(info["port"].as_u64().ok_or_else(denied)?).map_err(|_| denied())?;
        let token = info["token"]
            .as_str()
            .filter(|v| v.len() == 64)
            .ok_or_else(denied)?
            .to_owned();
        (Stream::connect(("127.0.0.1", port)).await, token)
    };
    match connection {
        Ok(stream) => {
            peer(&stream)?;
            Ok(Some(Client { stream, token }))
        }
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
            Ok(None)
        }
        Err(_) => Err(offline()),
    }
}

pub struct Server {
    pub listener: Listener,
    token: String,
    path: PathBuf,
    state: PathBuf,
    _lock: fs::File,
    #[cfg(unix)]
    inode: u64,
}

impl Drop for Server {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self
            .path
            .symlink_metadata()
            .is_ok_and(|m| m.ino() != self.inode)
        {
            return;
        }
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_file(&self.state);
    }
}

impl Server {
    pub async fn bind(ctx: &Context, auto: bool) -> Result<Self> {
        let p = &ctx.socket;
        verify_path(p)?;
        let parent = p.parent().ok_or_else(denied)?;
        if *p == parent.join("daemon.json") || *p == parent.join(".novaproxy-ipc.lock") {
            return Err(denied());
        }
        #[cfg(unix)]
        if parent != ctx.dir
            && parent.exists()
            && parent.symlink_metadata()?.mode() & 0o077 != 0
            && parent.read_dir()?.next().is_some()
        {
            return Err(denied());
        }
        directory(parent)?;
        let guard = lock(&parent.join(".novaproxy-ipc.lock"))?;
        if connect(ctx).await?.is_some() {
            return Err(offline());
        }
        if keyring::exists(p)? {
            fs::remove_file(p)?
        }
        let state = parent.join("daemon.json");
        let info = json!({
            "pid": std::process::id(),
            "version": env!("CARGO_PKG_VERSION"),
            "auto_spawned": auto,
            "socket_path": p,
            "data_dir": ctx.dir,
            "started_at": chrono::Utc::now().timestamp(),
            "managed_by_systemd": std::env::var_os("INVOCATION_ID").is_some(),
        });
        #[cfg(unix)]
        let (listener, token) = (Listener::bind(p)?, String::new());
        #[cfg(not(unix))]
        let (listener, token) = {
            let listener = Listener::bind(("127.0.0.1", 0)).await?;
            let mut bytes = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(bytes.as_mut()).map_err(|_| denied())?;
            let token = hex::encode(bytes.as_slice());
            let mut f = info.clone();
            f["token"] = json!(token);
            f["port"] = json!(listener.local_addr()?.port());
            atomic_write_private_file(p, f.to_string().as_bytes())?;
            (listener, token)
        };
        let server = Self {
            listener,
            token,
            path: p.clone(),
            state,
            _lock: guard,
            #[cfg(unix)]
            inode: p.symlink_metadata()?.ino(),
        };
        #[cfg(unix)]
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
        atomic_write_private_file(&server.state, info.to_string().as_bytes())?;
        Ok(server)
    }
    pub fn accept(&self, stream: Stream) -> Result<Client> {
        peer(&stream)?;
        Ok(Client {
            stream,
            token: self.token.clone(),
        })
    }
}

async fn read(stream: &mut Stream, max: usize) -> Result<Value> {
    let mut line = Vec::new();
    BufReader::new(stream.take(max as u64 + 1))
        .read_until(b'\n', &mut line)
        .await?;
    if line.len() > max || line.last() != Some(&b'\n') {
        return Err(invalid("IPC 请求过长或不完整"));
    }
    serde_json::from_slice(&line).map_err(|_| invalid("IPC 格式错误"))
}

async fn send(stream: &mut Stream, value: Value) -> Result<()> {
    let mut bytes = value.to_string().into_bytes();
    bytes.push(b'\n');
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(&bytes))
        .await
        .map_err(|_| offline())??;
    Ok(())
}

fn method(c: &Cmd) -> &'static str {
    match c {
        // An older daemon could ignore an unknown flag and write the subscription.
        // Use a distinct method so its existing method check rejects this request.
        Cmd::Sub(Sub::Update { preview: true, .. }) => "sub.preview",
        Cmd::Status { .. } => "core.status",
        Cmd::Up(_) => "core.start",
        Cmd::Down { .. } => "core.stop",
        Cmd::Node(Node::Ls { .. }) => "node.list",
        Cmd::Ping => "ping",
        Cmd::Shutdown => "shutdown",
        Cmd::Logs {
            follow: true,
            file: false,
            clear: false,
            ..
        } => "logs.follow",
        _ => "cli.execute",
    }
}

fn reply_error(reply: &Value) -> Error {
    Error(
        reply["code"]
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .filter(|code| *code != 0)
            .unwrap_or(1),
        reply["error"].as_str().unwrap_or("IPC 错误").into(),
    )
}

pub async fn call(mut c: Client, cmd: &Cmd) -> Result<Value> {
    let long = matches!(
        cmd,
        Cmd::Ruleset(_)
            | Cmd::Node(Node::Test { .. } | Node::Check { .. } | Node::Speed { .. })
            | Cmd::Sub(_)
            | Cmd::Core(_)
            | Cmd::Up(_)
            | Cmd::Restart { .. }
            | Cmd::Use(_)
            | Cmd::Node(Node::Use(_))
    );
    tokio::time::timeout(Duration::from_secs(if long { 180 } else { 15 }), async {
        let v = json!({"id":1,"token":c.token,"method":method(cmd),"params":cmd});
        if v.to_string().len() >= LIMIT {
            return Err(invalid("IPC 单次请求上限 4 MiB，较大文件请离线导入"));
        }
        send(&mut c.stream, v).await?;
        let mut r = read(&mut c.stream, 32 * 1024 * 1024).await?;
        if r["id"] != 1 || (r["ok"] == true && r.get("result").is_none()) {
            return Err(failed("守护进程响应格式或请求编号不匹配"));
        }
        if r["ok"] == true {
            Ok(r["result"].take())
        } else {
            Err(reply_error(&r))
        }
    })
    .await
    .map_err(|_| offline())?
}

fn decode(v: &mut Value) -> Result<Cmd> {
    let params = v["params"].take();
    if v["method"] == "node.test_stream" {
        #[derive(Deserialize, Default)]
        #[serde(default, deny_unknown_fields)]
        struct Probe {
            node: Option<String>,
            all: bool,
            sub: Option<String>,
            mode: Option<String>,
            url: Option<String>,
            top: Option<usize>,
        }
        let p: Probe = serde_json::from_value(params).map_err(|_| invalid("测速参数无效"))?;
        let mode = p.mode.unwrap_or_else(|| "url".into());
        if !matches!(mode.as_str(), "url" | "tcp")
            || (p.all && (p.node.is_some() || p.sub.is_some()))
            || (p.node.is_some() && p.sub.is_some())
        {
            return Err(invalid("测速参数冲突"));
        }
        return Ok(Cmd::Node(Node::Test {
            node: p.node,
            all: p.all,
            sub: p.sub,
            mode,
            url: p.url,
            best: false,
            top: p.top,
        }));
    }
    if !params.is_null() && params != json!({}) {
        let c = serde_json::from_value::<Cmd>(params).map_err(|_| invalid("IPC 参数错误"))?;
        if v["method"] != method(&c) {
            return Err(invalid("IPC 方法不匹配"));
        }
        // IPC deserialization bypasses Clap's conflicts and value parsers.
        match &c {
            Cmd::Logs {
                follow: true,
                clear: true,
                ..
            } => return Err(invalid("跟踪日志时不能清空日志")),
            Cmd::Up(Up { port: Some(0), .. })
            | Cmd::Restart { port: Some(0), .. }
            | Cmd::Rule(Rule::Test { port: 0, .. })
            | Cmd::Diagnose { port: 0, .. } => return Err(invalid("端口须为 1 到 65535")),
            Cmd::Sub(Sub::Update {
                preview: true,
                all: true,
                ..
            }) => return Err(invalid("一次只能预览一个订阅")),
            Cmd::Conn(Conn::Close {
                id_prefix: target,
                all,
            })
            | Cmd::Sub(Sub::Update {
                sub: target, all, ..
            }) if target.is_some() == *all
                || target.as_ref().is_some_and(|id| id.trim().is_empty()) =>
            {
                return Err(invalid("请指定一个目标或使用 --all"))
            }
            _ => {}
        }
        return Ok(c);
    }
    Ok(match v["method"].as_str() {
        Some("core.status") => Cmd::Status { watch: false },
        Some("ping") => Cmd::Ping,
        Some("shutdown") => Cmd::Shutdown,
        Some("core.start") => Cmd::Up(Up::default()),
        Some("core.stop") => Cmd::Down { keep_daemon: false },
        Some("node.list") => Cmd::Node(Node::Ls {
            sub: None,
            search: None,
            protocol: None,
            sort: "order".into(),
            limit: None,
        }),
        Some("logs.follow") => Cmd::Logs {
            lines: 50,
            follow: true,
            level: None,
            file: false,
            clear: false,
        },
        _ => return Err(invalid("不支持的 IPC 方法")),
    })
}

pub async fn handle(
    mut c: Client,
    rt: Arc<daemon::Runtime>,
    quit: Arc<tokio::sync::Notify>,
    auto: bool,
) -> Result<()> {
    let mut req = tokio::time::timeout(Duration::from_secs(15), read(&mut c.stream, LIMIT))
        .await
        .map_err(|_| offline())??;
    if !c.authenticated(req["token"].as_str().unwrap_or_default()) {
        return Err(denied());
    }
    let id = req["id"].take();
    let cmd = match decode(&mut req) {
        Ok(cmd) => cmd,
        Err(e) => {
            return send(
                &mut c.stream,
                json!({"id":id,"ok":false,"error":e.1,"code":e.0}),
            )
            .await
        }
    };
    let stop =
        matches!(cmd, Cmd::Shutdown) || auto && matches!(cmd, Cmd::Down { keep_daemon: false });
    if let Cmd::Logs {
        follow: true,
        file: false,
        clear: false,
        lines,
        level,
        ..
    } = &cmd
    {
        let ring = rt.state.core_manager.logs_buffer();
        let mut updates = ring.subscribe();
        let mut since = None;
        let mut limit = (*lines).min(2000);
        loop {
            let mut seq = ring.latest_seq();
            for entry in ring.list(since, Some(limit)) {
                seq = seq.max(entry.seq);
                if level.as_ref().is_some_and(|l| l != entry.level.as_str()) {
                    continue;
                }
                let msg = format!(
                    "{} [{}] {}",
                    entry.timestamp,
                    entry.level.as_str(),
                    output::clean(&entry.message)
                );
                send(&mut c.stream, json!({"id":id,"event":"log","data":msg})).await?;
            }
            since = Some(seq);
            limit = 2000;
            let mut b = [0];
            tokio::select! {
                _=updates.changed()=>{},
                _=c.stream.read(&mut b)=>return Ok(())
            }
        }
    }
    let starting = matches!(
        cmd,
        Cmd::Up(_)
            | Cmd::Restart { .. }
            | Cmd::Use(Pick { up: true, .. })
            | Cmd::Node(Node::Use(Pick { up: true, .. }))
    );
    let _guard = rt.serial.lock().await;
    // Commit the shutdown decision while serialized. Clients already accepted
    // by the listener can otherwise restart the core before the reply flushes.
    if rt.closing.load(std::sync::atomic::Ordering::Acquire) {
        drop(_guard);
        return send(
            &mut c.stream,
            json!({"id":id,"ok":false,"code":5,"error":"守护进程正在关闭"}),
        )
        .await;
    }
    let result = commands::execute(&rt, cmd).await;
    let shutdown = (stop && result.is_ok())
        || (auto && starting && result.is_err() && rt.state.core_manager.status().pid.is_none());
    if shutdown {
        rt.closing.store(true, std::sync::atomic::Ordering::Release);
    }
    drop(_guard);
    if req["method"] == "node.test_stream" {
        if let Ok(Value::Array(rows)) = &result {
            for row in rows {
                send(&mut c.stream, json!({"id":id,"event":"latency","data":row})).await?;
            }
            return send(&mut c.stream, json!({"id":id,"done":true,"ok":true})).await;
        }
    }
    let reply = match result {
        Ok(v) => json!({"id":id,"ok":true,"result":v,"error":null,"code":0}),
        Err(e) => json!({"id":id,"ok":false,"error":e.1,"code":e.0}),
    };
    let written = send(&mut c.stream, reply).await;
    if shutdown {
        quit.notify_one()
    }
    written
}

pub async fn follow(ctx: &Context, cmd: &Cmd) -> Result<u8> {
    let mut c = connect(ctx).await?.ok_or_else(offline)?;
    send(
        &mut c.stream,
        json!({"id":1,"token":c.token,"method":"logs.follow","params":cmd}),
    )
    .await?;
    let mut reader = BufReader::new(c.stream);
    loop {
        let mut buf = Vec::new();
        let mut limited = (&mut reader).take(LIMIT as u64 + 1);
        let count = tokio::select! {
        result=limited.read_until(b'\n',&mut buf)=>result?,
        _=tokio::signal::ctrl_c()=>return Ok(130)
        };
        if count == 0 {
            return Ok(0);
        }
        if count > LIMIT || buf.last() != Some(&b'\n') {
            return Err(failed("日志响应过长或不完整"));
        }
        let malformed = || failed("守护进程日志格式或请求编号不匹配");
        let v: Value = serde_json::from_slice(&buf).map_err(|_| malformed())?;
        if v["id"] != 1 {
            return Err(malformed());
        }
        if v["ok"] == false {
            return Err(reply_error(&v));
        }
        if v["done"] == true && v["ok"] == true {
            return Ok(0);
        }
        if v["event"] != "log" || !v["data"].is_string() {
            return Err(malformed());
        }
        if ctx.args.json {
            println!("{v}")
        } else {
            println!("{}", output::text(&v["data"]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn serialized_commands_keep_daemon_methods_and_arguments() {
        for (args, expected) in [
            (&["status"][..], "core.status"),
            (&["sub", "update", "id", "--preview"], "sub.preview"),
            (&["sub", "update", "id"], "cli.execute"),
            (&["node", "ls", "--limit", "3"], "node.list"),
            (&["logs", "--follow"], "logs.follow"),
            (
                &[
                    "diagnose",
                    "example.org",
                    "--port",
                    "1234",
                    "--proto",
                    "udp",
                ],
                "cli.execute",
            ),
            (&["rule", "preset", "preview", "dev"], "cli.execute"),
            (&["down", "--keep-daemon"], "core.stop"),
        ] {
            let command =
                Cli::try_parse_from(std::iter::once("novaproxy-cli").chain(args.iter().copied()))
                    .unwrap()
                    .cmd
                    .unwrap();
            assert_eq!(method(&command), expected);
            let mut request = json!({"id":42,"method":expected,"params":command});
            let received = decode(&mut request).unwrap();
            assert_eq!(json!(received), json!(command));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_local_requests_preserve_segmented_utf8_and_frame_boundaries() {
        let mut tasks = tokio::task::JoinSet::new();
        for id in 1..=20 {
            tasks.spawn(async move {
                let (mut writer, mut reader) = Stream::pair().unwrap();
                let request = json!({"id":id,"method":"core.status","label":"测试线路"});
                let frame = format!("{request}\n");
                let limit = frame.len();
                let split = frame.find('测').unwrap() + 1;
                let send = async {
                    writer.write_all(&frame.as_bytes()[..split]).await.unwrap();
                    tokio::task::yield_now().await;
                    writer.write_all(&frame.as_bytes()[split..]).await.unwrap();
                    writer.shutdown().await.unwrap();
                };
                let ((), result) = tokio::join!(send, read(&mut reader, limit));
                let mut received = result.unwrap();
                assert_eq!(received, request);
                assert!(matches!(
                    decode(&mut received),
                    Ok(Cmd::Status { watch: false })
                ));
            });
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(outcome) = tasks.join_next().await {
                outcome.unwrap();
            }
        })
        .await
        .expect("all local requests must finish");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_client_closes_without_dispatching_a_command() {
        let (mut client, mut server) = Stream::pair().unwrap();
        client
            .write_all(br#"{"id":1,"method":"ping"}"#)
            .await
            .unwrap();
        drop(client);
        let error = read(&mut server, LIMIT)
            .await
            .expect_err("no newline before disconnect");
        assert_eq!(error.0, 2);
    }

    fn fixture() -> Context {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let args = Cli::try_parse_from(["novaproxy-cli", "-d", dir.to_str().unwrap()]).unwrap();
        let socket = path(&args, &dir);
        Context {
            args,
            dir,
            socket,
            pass: None,
            backup: None,
            local: Default::default(),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn self_update_uses_the_daemon_without_initializing_a_local_database() {
        use crate::cli::update::self_update_route;
        let ctx = fixture();
        let route = self_update_route(&ctx, false, false).await.unwrap();
        assert!(route.url().is_none());
        assert!(!ctx.dir.exists());
        let server = Server::bind(&ctx, false).await.unwrap();
        let route = self_update_route(&ctx, false, true).await.unwrap();
        assert!(route.url().is_none());

        for (running, port) in [(false, 17890), (true, 17890), (true, 17891)] {
            let url = "socks5h://local%40user:secret%3A%2Ftext@127.0.0.1:17890";
            let respond = async {
                let (mut stream, _) = server.listener.accept().await.unwrap();
                let mut req = read(&mut stream, LIMIT).await.unwrap();
                assert!(matches!(decode(&mut req), Ok(Cmd::Status { .. })));
                send(
                    &mut stream,
                    json!({"id":1,"ok":true,"result":{"running":running,"port":port}}),
                )
                .await
                .unwrap();
                if running {
                    let (mut stream, _) = server.listener.accept().await.unwrap();
                    let mut req = read(&mut stream, LIMIT).await.unwrap();
                    assert!(
                        matches!(decode(&mut req), Ok(Cmd::Env { shell, unset:false }) if shell == "internal")
                    );
                    send(
                        &mut stream,
                        json!({"id":1,"ok":true,"result":[["HTTPS_PROXY", url]]}),
                    )
                    .await
                    .unwrap();
                }
            };
            let (route, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(self_update_route(&ctx, false, false), respond)
            })
            .await
            .unwrap();
            if port == 17890 {
                assert_eq!(route.unwrap().url(), running.then_some(url));
            } else {
                assert!(matches!(route, Err(Error(1, msg)) if !msg.contains("secret")));
            }
        }
        assert!(!ctx.dir.join("novaproxy.db").exists());
        drop(server);
        fs::remove_dir_all(ctx.dir).unwrap();
    }

    #[tokio::test]
    async fn malformed_or_mismatched_replies_never_report_success() {
        let ctx = fixture();
        let server = Server::bind(&ctx, false).await.unwrap();
        for reply in [
            json!({"id":2,"ok":true,"result":"wrong request"}),
            json!({"id":1,"ok":false,"code":256,"error":"failed"}),
            json!({"id":1,"ok":false,"code":0,"error":"failed"}),
            json!({"id":1,"ok":true}),
        ] {
            let client = connect(&ctx).await.unwrap().unwrap();
            let respond = async {
                let (mut stream, _) = server.listener.accept().await.unwrap();
                read(&mut stream, LIMIT).await.unwrap();
                send(&mut stream, reply).await.unwrap();
            };
            let (result, ()) = tokio::join!(call(client, &Cmd::Ping), respond);
            assert!(matches!(result, Err(Error(1, _))));
        }
        drop(server);
        fs::remove_dir_all(&ctx.dir).unwrap();
    }

    #[tokio::test]
    async fn log_follow_rejects_unterminated_mismatched_and_failed_frames() {
        let mut ctx = fixture();
        ctx.args.json = true;
        let server = Server::bind(&ctx, false).await.unwrap();
        let cmd = decode(&mut json!({"method":"logs.follow"})).unwrap();
        for (frame, expected) in [
            (b"{\"id\":1,\"done\":true,\"ok\":true}".as_slice(), 1),
            (b"{\"id\":2,\"done\":true,\"ok\":true}\n", 1),
            (b"{\"id\":1,\"ok\":false,\"code\":5,\"error\":\"closing\"}\n", 5),
            (b"{\"id\":1,\"event\":\"log\"}\n", 1),
            (b"{\"id\":1,\"event\":\"log\",\"data\":\"bad\xff\"}\n", 1),
            (b"{\"id\":1,\"event\":\"log\",\"data\":\"line\"}\n{\"id\":1,\"done\":true,\"ok\":true}\n", 0),
        ] {
            let respond = async {
                let (mut stream, _) = server.listener.accept().await.unwrap();
                read(&mut stream, LIMIT).await.unwrap();
                stream.write_all(frame).await.unwrap();
                stream.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(follow(&ctx, &cmd), respond);
            assert_eq!(result.unwrap_or_else(|err| err.0), expected);
        }
        drop(server);
        fs::remove_dir_all(ctx.dir).unwrap();
    }

    #[test]
    fn daemon_rejects_incompatible_log_actions() {
        let cmd = Cmd::Logs {
            follow: true,
            clear: true,
            file: true,
            lines: 1,
            level: None,
        };
        let mut request = json!({"id":1,"method":"cli.execute","params":cmd});
        assert!(matches!(decode(&mut request), Err(Error(2, _))));
    }

    #[tokio::test]
    async fn queued_clients_cannot_execute_after_shutdown_is_accepted() {
        let ctx = fixture();
        let server = Server::bind(&ctx, false).await.unwrap();
        let rt = Arc::new(daemon::Runtime::for_test(&ctx.dir));
        let quit = Arc::new(tokio::sync::Notify::new());
        let first = connect(&ctx).await.unwrap().unwrap();
        let second = connect(&ctx).await.unwrap().unwrap();
        for (client, cmd, code) in [(first, Cmd::Shutdown, 0), (second, Cmd::Ping, 5)] {
            let (stream, _) = server.listener.accept().await.unwrap();
            let incoming = server.accept(stream).unwrap();
            let (result, written) = tokio::join!(
                call(client, &cmd),
                handle(incoming, rt.clone(), quit.clone(), false)
            );
            written.unwrap();
            assert_eq!(result.err().map_or(0, |e| e.0), code);
        }
        tokio::time::timeout(Duration::from_secs(1), quit.notified())
            .await
            .unwrap();
        drop(rt);
        drop(server);
        fs::remove_dir_all(&ctx.dir).unwrap();
    }

    #[tokio::test]
    async fn handles_live_and_stale_endpoints() {
        let ctx = fixture();
        directory(&ctx.dir).unwrap();
        #[cfg(unix)]
        {
            let _stale = Listener::bind(&ctx.socket).unwrap();
        }
        let server = Server::bind(&ctx, false).await.unwrap();
        assert!(Server::bind(&ctx, false).await.is_err());
        #[cfg(unix)]
        assert_eq!(ctx.socket.symlink_metadata().unwrap().mode() & 0o777, 0o600);
        let mut client = connect(&ctx).await.unwrap().unwrap();
        let (stream, _) = server.listener.accept().await.unwrap();
        let mut other = server.accept(stream).unwrap();
        assert_eq!(other.token, client.token);
        #[cfg(not(unix))]
        assert_eq!(other.token.len(), 64);
        send(
            &mut client.stream,
            json!({"id":1,"method":"ping","token":client.token}),
        )
        .await
        .unwrap();
        let mut req = read(&mut other.stream, LIMIT).await.unwrap();
        assert!(matches!(decode(&mut req), Ok(Cmd::Ping)));
        send(&mut other.stream, json!({"result":"pong"}))
            .await
            .unwrap();
        assert_eq!(
            read(&mut client.stream, LIMIT).await.unwrap()["result"],
            "pong"
        );
        drop(server);
        assert!(!ctx.socket.exists());
        std::fs::remove_dir_all(ctx.dir).unwrap()
    }

    #[tokio::test]
    async fn bounded_read_and_invalid_token() {
        let ctx = fixture();
        let server = Server::bind(&ctx, true).await.unwrap();
        let mut client = connect(&ctx).await.unwrap().unwrap();
        let (stream, _) = server.listener.accept().await.unwrap();
        let mut other = server.accept(stream).unwrap();
        assert!(!other.authenticated("incorrect"));
        client
            .stream
            .write_all(b"more than four bytes")
            .await
            .unwrap();
        assert!(read(&mut other.stream, 4).await.is_err());
        drop(server);
        std::fs::remove_dir_all(ctx.dir).unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn never_unlink_regular_files_or_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let ctx = fixture();
        directory(&ctx.dir).unwrap();
        fs::write(&ctx.socket, b"keep").unwrap();
        assert!(Server::bind(&ctx, false).await.is_err());
        assert_eq!(fs::read(&ctx.socket).unwrap(), b"keep");
        let link = ctx.dir.join("link");
        symlink(&ctx.dir, &link).unwrap();
        assert!(directory(&link).is_err());
        fs::remove_dir_all(ctx.dir).unwrap()
    }
}
