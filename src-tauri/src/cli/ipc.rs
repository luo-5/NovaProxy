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
                        .is_ok_and(|m| m.is_dir() && m.uid() == unsafe { libc::geteuid() })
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
pub fn directory(path: &Path) -> Result<()> {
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
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o1000 != 0 {
            return Err(denied());
        }
        if m.mode() & 0o777 != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?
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
        if uid != 0 && uid != unsafe { libc::geteuid() } {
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
pub async fn connect(ctx: &Context) -> Result<Option<Client>> {
    let p = &ctx.socket;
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
        let parent = p.parent().ok_or_else(denied)?;
        directory(parent)?;
        let guard = lock(&parent.join(".novaproxy-ipc.lock"))?;
        if connect(ctx).await?.is_some() {
            return Err(offline());
        }
        if keyring::exists(p)? {
            fs::remove_file(p)?
        }
        let state = parent.join("daemon.json");
        let info = json!({"pid":std::process::id(),"version":env!("CARGO_PKG_VERSION"),"auto_spawned":auto,"socket_path":p,"data_dir":ctx.dir,"started_at":chrono::Utc::now().timestamp(),"managed_by_systemd":std::env::var_os("INVOCATION_ID").is_some()});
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
    stream.write_all(&bytes).await?;
    Ok(())
}
fn method(c: &Cmd) -> &'static str {
    match c {
        Cmd::Status { .. } => "core.status",
        Cmd::Up(_) => "core.start",
        Cmd::Down { .. } => "core.stop",
        Cmd::Node(Node::Ls { .. }) => "node.list",
        Cmd::Ping => "ping",
        Cmd::Shutdown => "shutdown",
        Cmd::Logs { follow: true, .. } => "logs.follow",
        _ => "cli.execute",
    }
}
pub async fn call(mut c: Client, cmd: &Cmd) -> Result<Value> {
    let long = matches!(
        cmd,
        Cmd::Node(Node::Test { .. } | Node::Check { .. })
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
        if r["ok"] == true {
            Ok(r["result"].take())
        } else {
            Err(Error(
                r["code"].as_u64().unwrap_or(1) as u8,
                r["error"].as_str().unwrap_or("IPC 错误").into(),
            ))
        }
    })
    .await
    .map_err(|_| offline())?
}
fn decode(v: &mut Value) -> Result<Cmd> {
    let params = v["params"].take();
    if let Ok(c) = serde_json::from_value::<Cmd>(params.clone()) {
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
    use subtle::ConstantTimeEq;
    let mut req = tokio::time::timeout(Duration::from_secs(15), read(&mut c.stream, LIMIT))
        .await
        .map_err(|_| offline())??;
    if !bool::from(
        c.token
            .as_bytes()
            .ct_eq(req["token"].as_str().unwrap_or_default().as_bytes()),
    ) {
        return Err(denied());
    }
    let id = req["id"].take();
    let cmd = decode(&mut req)?;
    let stop =
        matches!(cmd, Cmd::Shutdown) || auto && matches!(cmd, Cmd::Down { keep_daemon: false });
    if matches!(cmd, Cmd::Logs { follow: true, .. }) {
        let mut since = None;
        loop {
            for entry in rt.state.core_manager.logs(since, Some(2000)) {
                since = Some(entry.seq);
                send(&mut c.stream,json!({"id":id,"event":"log","data":crate::monitor::sanitize_log_message(&entry.message)})).await?;
            }
            let mut b = [0];
            tokio::select! {_=tokio::time::sleep(Duration::from_millis(400))=>{},_=c.stream.read(&mut b)=>return Ok(())}
        }
    }
    let _guard = rt.serial.lock().await;
    let result = commands::execute(&rt, cmd).await;
    let shutdown = stop && result.is_ok();
    let reply = match result {
        Ok(v) => json!({"id":id,"ok":true,"result":v,"error":null,"code":0}),
        Err(e) => json!({"id":id,"ok":false,"error":e.1,"code":e.0}),
    };
    let written = tokio::time::timeout(Duration::from_secs(5), send(&mut c.stream, reply)).await;
    if shutdown {
        quit.notify_one()
    }
    written.map_err(|_| offline())?
}
