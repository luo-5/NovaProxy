//! Only the authenticated manifest decides what can be executed. Never unpack archive paths.
use super::*;
#[cfg(target_os = "linux")]
use crate::core::updater::release::{
    verify_signed_checksums_for_asset, UPDATER_MINISIGN_PUBLIC_KEY,
};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

pub(super) enum Route {
    Proxy(String),
    Direct,
    AutoDirect,
}

impl Route {
    fn choose(proxy: bool, no_proxy: bool, running: Option<String>) -> Result<Self> {
        match (proxy, no_proxy, running) {
            (true, true, _) => Err(invalid("--proxy 与 --no-proxy 不能同时指定")),
            (_, true, _) => Ok(Self::Direct),
            (_, _, Some(url)) => Ok(Self::Proxy(url)),
            (true, _, None) => Err(offline()),
            _ => Ok(Self::AutoDirect),
        }
    }

    pub(super) fn resolve(s: &AppState, proxy: bool, no_proxy: bool) -> Result<Self> {
        let running = if no_proxy {
            None
        } else {
            runtime::resolve_running_updater_proxy_url(s)
        };
        Self::choose(proxy, no_proxy, running)
    }

    pub(super) fn url(&self) -> Option<&str> {
        match self {
            Self::Proxy(url) => Some(url),
            _ => None,
        }
    }

    pub(super) fn download_error(&self, message: &str) -> Error {
        match self {
            Self::AutoDirect => failed(&format!(
                "{message}。本地代理未启动，本次使用直连。请检查网络，或先执行 novaproxy-cli up 再重试"
            )),
            Self::Direct => failed(&format!("{message}。已指定直连，请检查网络或去掉 --no-proxy 重试")),
            Self::Proxy(_) => failed(message),
        }
    }

    pub(super) fn core_error(&self, error: crate::core::UpdaterError, message: &str) -> Error {
        if matches!(error, crate::core::UpdaterError::Http(_)) {
            self.download_error(message)
        } else {
            failed(message)
        }
    }
}

// Self-update must work before init, without opening SQLite or creating a master key.
// Only query a live daemon. Never substitute local settings if it exits mid-request.
#[cfg(target_os = "linux")]
pub(super) async fn self_update_route(ctx: &Context, proxy: bool, no_proxy: bool) -> Result<Route> {
    if no_proxy {
        return Route::choose(proxy, no_proxy, None);
    }
    let Some(client) = ipc::connect(ctx).await? else {
        return Route::choose(proxy, no_proxy, None);
    };
    let status = ipc::call(client, &Cmd::Status { watch: false }).await?;
    if status["running"] != true {
        return Route::choose(proxy, no_proxy, None);
    }
    let client = ipc::connect(ctx).await?.ok_or_else(offline)?;
    let variables: Vec<(String, String)> = commands::parse(
        ipc::call(
            client,
            &Cmd::Env {
                unset: false,
                shell: "internal".into(),
            },
        )
        .await?,
    )?;
    let (_, url) = variables
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("https_proxy"))
        .ok_or_else(offline)?;
    let parsed = url::Url::parse(&url).safe("代理配置无效")?;
    if parsed.host_str() != Some("127.0.0.1")
        || !matches!(parsed.scheme(), "http" | "socks5h")
        || parsed
            .port_or_known_default()
            .is_none_or(|port| port == 0 || status["port"] != port)
    {
        return Err(failed("本地代理配置已变化，请重试"));
    }
    Route::choose(proxy, no_proxy, Some(url))
}

#[cfg(not(target_os = "linux"))]
pub(super) async fn run(_: &Context, _: bool, _: bool, _: bool, _: bool) -> Result<Value> {
    Err(invalid("CLI 自更新仅支持 Linux"))
}

#[cfg(target_os = "linux")]
async fn get(client: &reqwest::Client, route: &Route, url: &str, limit: usize) -> Result<Vec<u8>> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|_| route.download_error("无法访问发布服务"))?
        .error_for_status()
        .map_err(|_| route.download_error("缺少发布文件或下载失败"))?;
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| route.download_error("下载中断"))?
    {
        if data.len().saturating_add(chunk.len()) > limit {
            return Err(failed("发布文件过大"));
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

#[cfg(target_os = "linux")]
async fn manifest(
    client: &reqwest::Client,
    route: &Route,
    base: &str,
    key: &str,
    name: &str,
) -> Result<String> {
    let sums = get(
        client,
        route,
        &format!("{base}/SHA256SUMS.txt"),
        1024 * 1024,
    )
    .await?;
    let sig = get(
        client,
        route,
        &format!("{base}/SHA256SUMS.txt.minisig"),
        8192,
    )
    .await?;
    let hash = verify_signed_checksums_for_asset(
        &sums,
        std::str::from_utf8(&sig).safe("签名格式错误")?,
        key,
        name,
    )
    .safe("发布清单验签失败或缺少对应的 CLI 包")?;
    let exact = std::str::from_utf8(&sums)
        .safe("清单格式错误")?
        .lines()
        .filter_map(|line| line.split_once(char::is_whitespace))
        .filter(|(_, f)| f.trim_start().trim_start_matches('*') == name)
        .map(|(h, _)| h.to_ascii_uppercase())
        .collect::<Vec<_>>();
    if exact != [hash.clone()] {
        return Err(failed("发布清单条目不唯一或名称不符"));
    }
    Ok(hash)
}

#[cfg(target_os = "linux")]
fn binary(data: &[u8], hash: &str) -> Result<Vec<u8>> {
    use std::path::Component;
    if !hex::encode(Sha256::digest(data)).eq_ignore_ascii_case(hash) {
        return Err(failed("CLI 包校验失败"));
    }
    let reader = flate2::read::GzDecoder::new(data).take(256 * 1024 * 1024);
    let mut archive = tar::Archive::new(reader);
    let mut bin = None;
    for entry in archive.entries()? {
        let f = entry?;
        let ty = f.header().entry_type();
        let path = f.path()?;
        if !(ty.is_dir() || ty.is_file())
            || path
                .components()
                .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(failed("拒绝不安全的归档条目"));
        }
        if path
            .components()
            .filter(|c| *c != Component::CurDir)
            .eq([Component::Normal("novaproxy-cli".as_ref())])
        {
            if bin.is_some() || !ty.is_file() || f.size() == 0 || f.size() > 96 * 1024 * 1024 {
                return Err(failed("CLI 文件无效"));
            }
            let mut bytes = Vec::new();
            let size = f.size();
            f.take(size).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size {
                return Err(failed("归档不完整"));
            }
            bin = Some(bytes)
        }
    }
    bin.ok_or_else(|| failed("归档缺少 CLI"))
}

#[cfg(target_os = "linux")]
async fn probe(path: &Path, version: &str) -> Result<()> {
    let out = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(path)
            .env_clear()
            .arg("--version")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .safe("版本验证超时")??;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || !text.starts_with(&format!("novaproxy-cli {version} ")) {
        return Err(failed("新程序版本验证失败"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn install(
    path: &Path,
    bytes: &[u8],
    version: &str,
    original: &std::fs::Metadata,
) -> Result<()> {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let dir = path.parent().ok_or_else(|| failed("安装目录无效"))?;
    let _guard = fs::File::open(dir)?;
    _guard.try_lock().safe("已有更新任务")?;
    let check_original = || -> Result<()> {
        let file = path.symlink_metadata()?;
        if !file.is_file() || (file.dev(), file.ino()) != (original.dev(), original.ino()) {
            return Err(failed("程序位置已变化"));
        }
        Ok(())
    };
    check_original()?;
    let tmp = dir.join(format!(".nvp-{}", uuid::Uuid::new_v4()));
    let bak = path.with_extension("bak");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&tmp)?;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _tmp = Temp(tmp.clone());
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    probe(&tmp, version).await?;
    check_original()?;
    let old = dir.join(format!(".old-{}", uuid::Uuid::new_v4()));
    fs::hard_link(path, &old)?;
    let _old = Temp(old.clone());
    fs::rename(&old, &bak)?;
    fs::rename(&tmp, path)?;
    if let Err(e) = probe(path, version).await {
        fs::rename(&bak, path).safe("更新失败，请用 .bak 手动还原")?;
        return Err(e);
    }
    _guard.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) async fn run(
    ctx: &Context,
    check: bool,
    yes: bool,
    proxy: bool,
    no_proxy: bool,
) -> Result<Value> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Err(invalid("不支持当前架构")),
    };
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .user_agent("NovaProxy-CLI")
        .timeout(Duration::from_secs(120));
    let route = self_update_route(ctx, proxy, no_proxy).await?;
    if let Some(url) = route.url() {
        builder = builder.proxy(reqwest::Proxy::all(url).safe("代理配置无效")?);
    }
    let client = builder.build().safe("下载器初始化失败")?;
    let metadata = get(
        &client,
        &route,
        "https://api.github.com/repos/luo-5/NovaProxy/releases/latest",
        2 * 1024 * 1024,
    )
    .await?;
    let release: Value = serde_json::from_slice(&metadata).safe("版本信息无效")?;
    let tag = release["tag_name"]
        .as_str()
        .ok_or_else(|| failed("缺少版本信息"))?;
    let version = tag.strip_prefix('v').unwrap_or(tag);
    let latest = semver::Version::parse(version).safe("版本号无效")?;
    let current = env!("CARGO_PKG_VERSION");
    let base = format!("https://github.com/luo-5/NovaProxy/releases/download/{tag}");
    let name = format!("NovaProxy-{version}-linux-{arch}-cli.tar.gz");
    let hash = manifest(&client, &route, &base, UPDATER_MINISIGN_PUBLIC_KEY, &name).await?;
    let newer = latest > semver::Version::parse(current).safe("当前版本无效")?;
    let mut report = json!({"current":current,"latest":version,"verified":true,"update":newer,"installed":false});
    if newer && !check {
        if !yes {
            if !ctx.interactive() {
                return Err(invalid("需要 -y 确认更新"));
            }
            eprintln!("安装 {version}？[y/N]");
            let mut reply = String::new();
            std::io::stdin().read_line(&mut reply)?;
            if !reply.trim().eq_ignore_ascii_case("y") {
                return Err(cancel());
            }
        }
        let data = get(
            &client,
            &route,
            &format!("{base}/{name}"),
            128 * 1024 * 1024,
        )
        .await?;
        let bytes = binary(&data, &hash)?;
        install(
            &std::env::current_exe()?,
            &bytes,
            version,
            &std::fs::metadata("/proc/self/exe")?,
        )
        .await?;
        report["installed"] = json!(true);
    }
    Ok(report)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::io::Write;
    const NAME: &str = "NovaProxy-1.2.3-linux-amd64-cli.tar.gz";
    const KEY: &str = "RWT6NMQYZE0yxpRi7XcblblPuKpaCHtQve2awSTPU+jstVKrNH6eAEWv";
    const SIG: &str = r#"
untrusted comment: signature from minisign secret key
RUT6NMQYZE0yxrQNKtU4PiITzYUDmCWp7EBxBb1Wm5az+2LYpXLg42Op6y0QPpZ9zlRyiwt0yZ+cbwNoJodoMYzs0xIs0Mw9gAM=
trusted comment: timestamp:1798307989	file:sums	hashed
UDY9BXaLqX1cOinDZUWJGrb209tAoBtj3IS/UoewiVhOMVCueB+4Bv/G7P+oBzSuLSaBD1pu/mFTMdoh/JnOCw==
"#;
    #[test]
    fn updater_route_honors_explicit_options_and_keeps_verification_errors_separate() {
        use crate::core::{CoreLifecycleState, CoreStatusInfo, UpdaterError};
        use crate::model::{AppSettings, CoreType};
        let mut status = CoreStatusInfo {
            lifecycle: CoreLifecycleState::Running,
            active_core: Some(CoreType::Xray),
            actual_mixed_port: Some(18080),
            requested_port: Some(7890),
            ..Default::default()
        };
        let app = AppSettings {
            system_proxy: false,
            allow_lan: true,
            allow_lan_username: "local@user".into(),
            allow_lan_password: "secret:/text".into(),
            ..Default::default()
        };
        let url = runtime::build_updater_proxy_url(&status, Some(&app));
        for force in [false, true] {
            let route = Route::choose(force, false, url.clone()).unwrap();
            assert_eq!(
                route.url(),
                Some("socks5h://local%40user:secret%3A%2Ftext@127.0.0.1:18080")
            );
            assert!(!route.download_error("下载失败").1.contains("secret"));
        }
        status.local_sysproxy_port = Some(18888);
        assert_eq!(
            runtime::build_updater_proxy_url(&status, Some(&app)).as_deref(),
            Some("http://127.0.0.1:18888")
        );
        let direct = Route::choose(false, true, url).unwrap();
        assert!(direct.url().is_none());
        assert!(direct.download_error("下载失败").1.contains("--no-proxy"));
        assert!(matches!(Route::choose(true, true, None), Err(Error(2, _))));
        assert!(matches!(Route::choose(true, false, None), Err(Error(5, _))));
        let auto = Route::choose(false, false, None).unwrap();
        assert!(auto
            .download_error("下载失败")
            .1
            .contains("novaproxy-cli up"));
        assert_eq!(
            auto.core_error(
                UpdaterError::ChecksumUnavailable("private".into()),
                "校验失败"
            )
            .1,
            "校验失败"
        );
    }

    #[tokio::test]
    async fn signed_mock_release() {
        for case in 0..4 {
            use tokio::io::AsyncWriteExt;
            let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", server.local_addr().unwrap());
            let worker = tokio::spawn(async move {
                let sums = format!("{}  {NAME}\n", if case == 1 { "1" } else { "0" }.repeat(64));
                for body in [&sums[..], if case == 2 { "fake" } else { SIG.trim_start() }] {
                    let (mut socket, _) = server.accept().await.unwrap();
                    crate::http_request::read(&mut socket).await.unwrap();
                    let code = if case == 3 && body.starts_with("untrusted") {
                        "404 Missing"
                    } else {
                        "200 OK"
                    };
                    let reply = format!(
                        "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(reply.as_bytes()).await.unwrap();
                    socket.shutdown().await.unwrap();
                }
            });
            let r = manifest(
                &reqwest::Client::builder().no_proxy().build().unwrap(),
                &Route::Direct,
                &base,
                KEY,
                NAME,
            )
            .await;
            tokio::time::timeout(std::time::Duration::from_secs(10), worker)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r.is_ok(), case == 0);
        }
    }
    #[tokio::test]
    async fn install_probes_before_replacing_and_rolls_back_failed_activation() {
        use std::fs;
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("novaproxy-cli");
        fs::write(&path, b"original").unwrap();
        let original = path.metadata().unwrap();
        let good = b"#!/bin/sh\necho 'novaproxy-cli 1.2.3 linux-amd64 headless'\n";
        let fail_live = br#"#!/bin/sh
case "$0" in */novaproxy-cli) exit 1;; esac
echo "novaproxy-cli 1.2.3 linux-amd64 headless"
"#;
        for candidate in [&b"invalid"[..], fail_live] {
            assert!(install(&path, candidate, "1.2.3", &original).await.is_err());
            assert_eq!(fs::read(&path).unwrap(), b"original");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        }
        install(&path, good, "1.2.3", &original).await.unwrap();
        assert_eq!(fs::read(&path).unwrap(), good);
        assert_eq!(fs::read(path.with_extension("bak")).unwrap(), b"original");
        assert!(install(&path, good, "1.2.3", &original).await.is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn archive_rejects_paths_links_and_wrong_digest() {
        for (path, kind, ok) in [
            ("novaproxy-cli", tar::EntryType::Regular, true),
            ("../novaproxy-cli", tar::EntryType::Regular, false),
            ("/novaproxy-cli", tar::EntryType::Regular, false),
            ("novaproxy-cli", tar::EntryType::Symlink, false),
        ] {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
            h.set_size(3);
            h.set_entry_type(kind);
            h.set_cksum();
            tar.append(&h, &b"bin"[..]).unwrap();
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(&tar.into_inner().unwrap()).unwrap();
            let data = gz.finish().unwrap();
            assert!(binary(&data, "bad").is_err());
            assert_eq!(
                binary(&data, &hex::encode(Sha256::digest(&data))).is_ok(),
                ok
            );
        }
    }
}
