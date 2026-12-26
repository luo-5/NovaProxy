//! Local-only backup commands. Passphrases never enter command serialization or IPC.
use super::*;
use crate::service::backup::*;
use subtle::ConstantTimeEq;

#[derive(Clone, clap::Subcommand, Serialize, Deserialize)]
pub enum Backup {
    /// 导出加密备份
    Export { file: PathBuf },
    /// 核对备份内容摘要，不访问本机数据库
    Inspect { file: PathBuf },
    /// 停止守护进程后导入，默认保留本机配置并合并
    Import {
        file: PathBuf,
        #[arg(long,default_value="merge",value_parser=["merge","replace"])]
        mode: String,
        #[arg(short, long)]
        yes: bool,
    },
}

fn passphrase(ctx: &Context, export: bool) -> Result<Zeroizing<String>> {
    let pass = if let Some(pass) = &ctx.backup {
        pass.clone()
    } else if ctx.interactive() {
        let first = keyring::prompt("备份口令")?;
        if export {
            let second = keyring::prompt("请再次输入备份口令")?;
            if !bool::from(first.as_bytes().ct_eq(second.as_bytes())) {
                return Err(Error(4, "两次口令不一致".into()));
            }
        }
        first
    } else {
        return Err(Error(4, "请设置 NOVAPROXY_BACKUP_PASSPHRASE".into()));
    };
    if pass.chars().count() < 8 || pass.len() > 4096 {
        return Err(Error(4, "备份口令至少需要 8 个字符，上限 4096 字节".into()));
    }
    Ok(pass)
}

fn error(msg: String) -> Error {
    if msg == INVALID {
        Error(4, "备份口令有误或备份无效".into())
    } else if msg == BUSY {
        Error(5, "请先停止代理".into())
    } else {
        failed("备份读写失败，请检查路径、权限、文件大小和配置")
    }
}

pub async fn execute(ctx: &Context, cmd: &Backup) -> Result<Value> {
    let pass = passphrase(ctx, matches!(cmd, Backup::Export { .. }))?;
    if let Backup::Inspect { file } = cmd {
        let bytes = read_backup_file(file).map_err(error)?;
        return Ok(json!(inspect_backup(&bytes, &pass).map_err(error)?));
    }
    if let Backup::Import {
        mode, yes: false, ..
    } = cmd
    {
        if mode == "replace" {
            return Err(invalid("覆盖导入需使用 -y 确认"));
        }
    }
    // Coordinate with daemon startup through the same process lock. Read-only
    // exports remain available while the proxy is running.
    let _guard = if matches!(cmd, Backup::Import { .. }) {
        ipc::directory(&ctx.dir)?;
        Some(
            ipc::lock(&ctx.dir.join(".daemon.lock"))
                .map_err(|_| Error(5, "请先停止守护进程再导入".into()))?,
        )
    } else {
        None
    };
    let rt = daemon::open(ctx, &Cmd::Backup(cmd.clone()), false)?;
    let s = rt.state;
    match cmd {
        Backup::Export { file } => {
            let bytes = export_backup(&s.db, &pass).map_err(error)?;
            write_backup_file(file, &bytes).map_err(error)?;
            Ok(json!({"exported":true,"bytes":bytes.len()}))
        }
        Backup::Import { file, mode, .. } => {
            let mode = if mode == "merge" {
                BackupRestoreMode::Merge
            } else {
                BackupRestoreMode::Replace
            };
            let bytes = read_backup_file(file).map_err(error)?;
            Ok(json!(restore_backup(
                &s.db,
                &s.core_manager,
                &bytes,
                &pass,
                mode
            )
            .map_err(error)?))
        }
        Backup::Inspect { .. } => unreachable!(),
    }
}
