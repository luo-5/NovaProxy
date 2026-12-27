use super::*;
use crate::system::{check_wintun_status_with_context, WintunStatus};
use std::process::Command;
fn prereq(msg: &str) -> Error {
    Error(3, msg.into())
}

pub fn tun_status(s: &AppState) -> WintunStatus {
    let cm = &s.core_manager;
    check_wintun_status_with_context(
        &cm.cores_dir(),
        Some(&cm.effective_updater_cores_dir()),
        Some(cm.work_dir()),
    )
}

fn cap(p: &Path) -> bool {
    cfg!(target_os = "linux")
        && Command::new("getcap").arg(p).output().is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains("cap_net_admin")
        })
}

pub async fn core(s: &AppState, c: Core) -> Result<Value> {
    let updater = runtime::build_core_updater(s);
    match c {
        Core::Ls => {
            let mut rows = Vec::new();
            for st in updater.get_installed_statuses().await {
                let path = s.core_manager.binary_path(st.core);
                rows.push(json!({
                    "core": st.core,
                    "installed": st.installed,
                    "version": st.installed_version,
                    "path": path,
                    "cap_net_admin": cap(&path),
                }))
            }
            Ok(json!(rows))
        }
        Core::Update {
            core,
            all,
            check,
            proxy,
            no_proxy,
        } => {
            let list = if all {
                vec![CoreType::SingBox, CoreType::Mihomo, CoreType::Xray]
            } else {
                vec![parse(json!(core.as_deref().unwrap_or("sing-box")))?]
            };
            let mut rows = Vec::new();
            for kind in list {
                // A preceding core restart can reassign the proxy port.
                let route = update::Route::resolve(s, proxy, no_proxy)?;
                if check {
                    let r = updater
                        .check_for_update(kind, route.url())
                        .await
                        .map_err(|e| route.core_error(e, "版本检查失败"))?;
                    rows.push(json!({
                        "core": kind,
                        "installed": r.current_version,
                        "latest": r.latest_version,
                        "update": r.has_update,
                    }))
                } else {
                    let installed = runtime::upgrade::install((), s, &updater, kind, route.url())
                        .await
                        .map_err(|error| match error {
                            runtime::upgrade::UpgradeError::Download(cause) => {
                                route.core_error(cause, "下载或完整性验证失败")
                            }
                            other => failed(&other.to_string()),
                        })?;
                    rows.push(json!(installed));
                }
            }
            Ok(json!(rows))
        }
    }
}

pub async fn tun(rt: &Runtime, c: Tun) -> Result<Value> {
    let s = &rt.state;
    match c {
        Tun::Status => Ok(json!(tun_status(s))),
        Tun::On | Tun::Off => {
            let enable = matches!(c, Tun::On);
            if enable && !tun_status(s).ready {
                return Err(prereq(
                    "TUN 不可用，请检查 /dev/net/tun 和 tun grant --print-only",
                ));
            }
            if running(s) {
                return lifecycle::start(
                    rt,
                    Up {
                        tun: enable,
                        no_tun: !enable,
                        ..Default::default()
                    },
                    true,
                )
                .await;
            }
            patch(s, json!({"tun_mode":enable}))?;
            Ok(json!({"tun":enable}))
        }
        Tun::Grant { .. } => Err(invalid("授权仅支持本地执行")),
    }
}
#[cfg(not(target_os = "linux"))]
pub fn grant(_s: &Value, _print: bool) -> Result<Value> {
    Err(prereq("仅 Linux 支持 setcap"))
}
#[cfg(target_os = "linux")]
pub fn grant(installed: &Value, print: bool) -> Result<Value> {
    use std::os::unix::fs::MetadataExt;
    let caps = "cap_net_admin,cap_net_raw,cap_net_bind_service=+eip";
    let root = crate::cli::effective_uid() == 0;
    let mut out = Vec::new();
    for row in installed.as_array().ok_or_else(offline)? {
        if !matches!(row["core"].as_str(), Some("sing-box" | "mihomo")) {
            continue;
        }
        let p = Path::new(row["path"].as_str().ok_or_else(offline)?);
        ipc::verify_path(p)?;
        if !p.exists() {
            continue;
        }
        let m = p.symlink_metadata()?;
        if !m.is_file() || m.mode() & 0o022 != 0 {
            return Err(prereq("拒绝对不安全的核心文件授权"));
        }
        let path = p.canonicalize()?;
        let sudo = if root { "" } else { "sudo " };
        out.push(format!(
            "{sudo}setcap {caps} '{}'",
            path.display().to_string().replace('\'', "'\"'\"'")
        ));
        if !print {
            let mut cmd = if root {
                Command::new("setcap")
            } else {
                if !std::io::stdin().is_terminal() {
                    return Err(prereq("请用 tun grant --print-only 查看命令"));
                }
                let mut c = Command::new("sudo");
                c.arg("setcap");
                c
            };
            if !cmd
                .arg(caps)
                .arg(&path)
                .stdout(std::process::Stdio::null())
                .status()?
                .success()
            {
                return Err(prereq("setcap 失败"));
            }
        }
    }
    if out.is_empty() {
        return Err(prereq("未安装 sing-box 或 mihomo"));
    }
    Ok(json!(out.join("\n")))
}

pub async fn doctor(rt: &Runtime, online: bool) -> Result<Value> {
    let s = &rt.state;
    let app = s.db.get_app_settings()?;
    let tun = tun_status(s);
    let os = crate::system::detect_platform_info();
    let work = s.core_manager.work_dir().to_path_buf();
    let mut cache = tokio::task::spawn_blocking(move || super::ruleset::cache_report(&work))
        .await
        .safe("规则集检查未完成")?
        .unwrap_or_else(|_| json!({"unavailable": true}));
    let status = s.core_manager.status();
    let port = status.actual_mixed_port.unwrap_or(app.mixed_port);
    // Keep the legacy doctor.rulesets.ruleset_warning path alongside status keys.
    lifecycle::ruleset_fields(&mut cache, &status);
    let mut v = json!({
        "platform": format!("{} {} {}",os.os,os.arch,os.distro.unwrap_or_default()),
        "directory": s.app_data_dir,
        "key": rt.mode,
        "integrity": s.db.check_integrity()?,
        "rulesets": cache,
        "cores": core(s,Core::Ls).await?,
        "tun_ready": tun.ready,
        "elevated": tun.elevated,
        "tun_device": Path::new("/dev/net/tun").exists(),
        "daemon": rt.online,
        "port": port,
        "port_free": crate::core::is_port_available(port,app.allow_lan),
    });
    lifecycle::runtime_fields(&mut v, &status);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        v["private"] = json!(s.app_data_dir.metadata()?.mode() & 0o777 == 0o700);
    }
    if online {
        let proxy = runtime::resolve_updater_proxy_url(s, Some(true)).ok_or_else(offline)?;
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(proxy).safe("代理地址无效")?)
            .timeout(Duration::from_secs(8))
            .build()
            .safe("客户端错误")?;
        v["online"] = json!(client
            .get(monitor::DEFAULT_LATENCY_TEST_URL)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success()));
    }
    Ok(v)
}

fn escape(raw: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        return Err(invalid("unit 字段包含控制字符"));
    }
    Ok(raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$"))
}

fn unit(exe: &str, data: &str, user: Option<&str>, auto: bool, socket: &str) -> Result<String> {
    let exe = escape(exe)?;
    let path = escape(data)?;
    let socket = escape(socket)?;
    let writable = path.replace("$$", "$");
    let mut options = String::new();
    let target = if let Some(user) = user {
        if user.is_empty()
            || user.len() > 32
            || !user.as_bytes()[0].is_ascii_alphabetic()
            || !user
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        {
            return Err(invalid("用户名无效"));
        }
        options = format!(
            r#"User={user}
StateDirectory=novaproxy
StateDirectoryMode=0700
RuntimeDirectory=novaproxy
RuntimeDirectoryMode=0700
Environment="NOVAPROXY_DATA_DIR={writable}"
Environment=NOVAPROXY_CLI_SOCKET=/run/novaproxy/cli.sock
# LoadCredentialEncrypted=novaproxy-master-key:/etc/credstore.encrypted/novaproxy-master-key.cred
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome={}
PrivateTmp=true
NoNewPrivileges=yes
ReadWritePaths="{writable}" /run/novaproxy
LimitNOFILE=65535"#,
            if data.starts_with("/home/") || exe.starts_with("/home/") {
                "read-only"
            } else {
                "true"
            }
        );
        "multi-user.target"
    } else {
        "default.target"
    };
    if user.is_none() {
        options = "NoNewPrivileges=no".into()
    }
    let connect = if auto { " --auto-connect" } else { "" };
    Ok(format!(
        r#"[Unit]
Description=NovaProxy CLI Daemon
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
UMask=0077
ExecStart="{exe}" daemon{connect} --data-dir "{path}" --socket "{socket}"
Restart=on-failure
RestartSec=3
{options}

[Install]
WantedBy={target}
"#
    ))
}

pub fn service(ctx: &Context, cmd: &Cmd) -> Result<Value> {
    let Cmd::Service {
        action,
        system,
        auto_connect,
        enable,
        user_name,
        ..
    } = cmd
    else {
        return Err(invalid("服务参数错误"));
    };
    if !cfg!(target_os = "linux") {
        return Err(prereq("需要 Linux systemd"));
    }
    let dir = if *system {
        PathBuf::from("/etc/systemd/system")
    } else {
        dirs::config_dir().ok_or_else(offline)?.join("systemd/user")
    };
    let path = dir.join("novaproxy.service");
    let run = |tool: &str, args: &[&str]| -> Result<String> {
        let mut c = Command::new(tool);
        if !system {
            c.arg("--user");
        }
        c.args(args);
        if tool == "journalctl" && !ctx.args.json {
            c.arg("-f");
            use std::io::{BufRead, BufReader};
            let mut child = c.stdout(std::process::Stdio::piped()).spawn()?;
            for line in BufReader::new(child.stdout.take().ok_or_else(offline)?).lines() {
                println!("{}", output::clean(&line?));
            }
            child.wait()?;
            return Ok(String::new());
        }
        let o = c.output()?;
        if !o.status.success() && action != "status" {
            return Err(prereq("systemd 操作失败，请检查权限与服务状态"));
        }
        Ok(String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(output::clean)
            .collect::<Vec<_>>()
            .join("\n"))
    };
    let name = "novaproxy.service";
    match action.as_str() {
        "install" => {
            if *system && !crate::system::is_elevated() {
                return Err(prereq("系统服务安装需要 root"));
            }
            let user = system.then_some(user_name.as_deref().unwrap_or("novaproxy"));
            let data = if *system && ctx.args.data_dir.is_none() {
                PathBuf::from("/var/lib/novaproxy")
            } else {
                ctx.dir.clone()
            };
            ipc::verify_path(&data)?;
            let mut text = unit(
                std::env::current_exe()?.to_str().ok_or_else(offline)?,
                data.to_str().ok_or_else(offline)?,
                user,
                *auto_connect,
                if *system {
                    "/run/novaproxy/cli.sock"
                } else {
                    ctx.socket.to_str().ok_or_else(offline)?
                },
            )?;
            if let Some(user) = user {
                let uid = Command::new("id").args(["-u", user]).output()?;
                if !uid.status.success() || uid.stdout.trim_ascii() == b"0" {
                    return Err(prereq("请先创建服务用户"));
                }
                #[cfg(unix)]
                if data.exists() {
                    use std::os::unix::fs::MetadataExt;
                    if data.symlink_metadata()?.uid().to_string()
                        != String::from_utf8_lossy(&uid.stdout).trim()
                    {
                        return Err(prereq("数据目录属主必须是服务用户"));
                    }
                }
            }
            if *system && Path::new("/etc/credstore.encrypted/novaproxy-master-key.cred").is_file()
            {
                text = text.replace("# LoadCredentialEncrypted=", "LoadCredentialEncrypted=");
            } else if let Some(key_file) = &ctx.args.key_file {
                let key = std::path::absolute(key_file)?;
                ipc::verify_path(&key)?;
                if !key.is_file() {
                    return Err(prereq("请检查主密钥文件"));
                }
                let key = escape(key.to_str().ok_or_else(offline)?)?;
                text = text.replace(
                    "\nRestart=on-failure",
                    &format!(" --key-file \"{key}\"\nRestart=on-failure"),
                );
            } else if !data.join("cli-master.key").is_file()
                && (*system
                    || data.join("cli-master.key.enc").exists()
                    || !keyring::desktop()
                    || !data.join("novaproxy.db").is_file())
            {
                return Err(prereq("请先以服务用户执行 init 或配置 systemd-creds"));
            }
            std::fs::create_dir_all(dir)?;
            crate::storage::atomic::atomic_write_file(path, text.as_bytes())?;
            run("systemctl", &["daemon-reload"])?;
            if *enable {
                run("systemctl", &["enable", "--now", name])?;
            }
            Ok(json!(text))
        }
        "uninstall" => {
            run("systemctl", &["disable", "--now", name])?;
            std::fs::remove_file(path)?;
            run("systemctl", &["daemon-reload"])?;
            Ok(json!("服务已卸载"))
        }
        "logs" => Ok(json!(run(
            "journalctl",
            &["-u", name, "-n", "50", "--no-pager"]
        )?)),
        _ => Ok(json!(run("systemctl", &[action, name, "--no-pager"])?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn units() {
        let u = unit("/opt/a b", "/a%b", None, true, "/run/user/123/a b.sock").unwrap();
        assert!(
            u.contains("--socket \"/run/user/123/a b.sock\"")
                && u.contains("NoNewPrivileges=no")
                && u.contains("/a%%b")
                && u.contains("--auto-connect")
        );
        let s = unit(
            "/a",
            "/var/lib/novaproxy",
            Some("novaproxy"),
            false,
            "/run/novaproxy/cli.sock",
        )
        .unwrap();
        assert!(
            s.contains("AmbientCapabilities=CAP_NET_ADMIN")
                && s.contains("ReadWritePaths=")
                && s.contains("UMask=0077")
        );
        assert!(unit("/a", "/a", Some("bad\nExecStart=x"), true, "/a").is_err());
        assert!(unit("/a", "/a\nb", None, true, "/run/user/123/a b.sock").is_err());
    }
}
