//! CLI-only key sources. A malformed higher-priority source is always fatal.
use super::*;
use crate::storage::{atomic::atomic_write_private_file, secrets::install_platform_key};
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
const ROUNDS: u32 = 600_000;
const HELP:&str="无可用主密钥。请运行 novaproxy-cli init --key-mode file 或 novaproxy-cli init --key-mode passphrase，或配置 NOVAPROXY_MASTER_KEY_FILE / LoadCredentialEncrypted=novaproxy-master-key";
fn auth() -> Error {
    Error(
        4,
        "主密钥或口令无效，请检查文件属主、非符号链接及 chmod 600".into(),
    )
}

pub fn exists(p: &Path) -> Result<bool> {
    match p.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(auth()),
    }
}

fn private(p: &Path) -> Result<Zeroizing<Vec<u8>>> {
    ipc::verify_path(p).map_err(|_| auth())?;
    if !p.symlink_metadata().map_err(|_| auth())?.is_file() {
        return Err(auth());
    }
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.read(true).open(p).map_err(|_| auth())?;
    let m = f.metadata().map_err(|_| auth())?;
    if !m.is_file() || m.len() > 4096 {
        return Err(auth());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.nlink() != 1
            || !matches!(m.mode() & 0o7777, 0o400 | 0o600)
            || (m.uid() != 0 && m.uid() != crate::cli::effective_uid())
        {
            return Err(auth());
        }
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(4097));
    f.take(4097).read_to_end(&mut buf).map_err(|_| auth())?;
    if buf.len() > 4096 {
        return Err(auth());
    }
    Ok(buf)
}

fn read_key(p: &Path) -> Result<Key> {
    let buf = private(p)?;
    let mut key = Key::default();
    if buf.len() == 32 {
        key.copy_from_slice(&buf)
    } else {
        hex::decode_to_slice(buf.trim_ascii(), key.as_mut()).map_err(|_| auth())?
    }
    Ok(key)
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0; N]);
    getrandom::getrandom(b.as_mut()).map_err(|_| auth())?;
    Ok(b)
}

fn derive(pass: &[u8], salt: &[u8], rounds: u32) -> Key {
    let mut k = Key::default();
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pass, salt, rounds, k.as_mut());
    k
}
#[derive(Serialize, Deserialize)]
struct Envelope {
    version: u8,
    kdf: String,
    iterations: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

impl Envelope {
    fn seal(pass: &[u8], key: &Key) -> Result<Self> {
        let salt = random::<16>()?;
        let nonce = random::<12>()?;
        let kek = derive(pass, salt.as_ref(), ROUNDS);
        let encrypted = Aes256Gcm::new_from_slice(kek.as_ref())
            .map_err(|_| auth())?
            .encrypt(Nonce::from_slice(nonce.as_ref()), key.as_slice())
            .map_err(|_| auth())?;
        Ok(Self {
            version: 1,
            kdf: "pbkdf2-hmac-sha256".into(),
            iterations: ROUNDS,
            salt_b64: B64.encode(salt.as_slice()),
            nonce_b64: B64.encode(nonce.as_slice()),
            ciphertext_b64: B64.encode(encrypted),
        })
    }
    fn open(&self, pass: &[u8]) -> Result<Key> {
        if self.version != 1 || self.kdf != "pbkdf2-hmac-sha256" || self.iterations != ROUNDS {
            return Err(auth());
        }
        let decode = |v: &str| B64.decode(v).map_err(|_| auth());
        let (salt, nonce, ct) = (
            decode(&self.salt_b64)?,
            decode(&self.nonce_b64)?,
            decode(&self.ciphertext_b64)?,
        );
        if salt.len() != 16 || nonce.len() != 12 || ct.len() != 48 {
            return Err(auth());
        }
        let kek = derive(pass, &salt, ROUNDS);
        let raw = Zeroizing::new(
            Aes256Gcm::new_from_slice(kek.as_ref())
                .map_err(|_| auth())?
                .decrypt(Nonce::from_slice(&nonce), ct.as_slice())
                .map_err(|_| auth())?,
        );
        let mut key = Key::default();
        key.copy_from_slice(&raw);
        Ok(key)
    }
}

pub(super) fn prompt(label: &str) -> Result<Zeroizing<String>> {
    use crossterm::{
        event::{read, Event, KeyCode, KeyEventKind, KeyModifiers},
        terminal,
    };
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = terminal::disable_raw_mode();
            eprintln!()
        }
    }
    eprint!("{label} > ");
    terminal::enable_raw_mode()?;
    let _guard = Guard;
    let mut s = Zeroizing::new(String::with_capacity(4096));
    loop {
        if let Event::Key(k) = read()? {
            if k.kind != KeyEventKind::Press {
                continue;
            }
            match k.code {
                KeyCode::Esc => return Err(cancel()),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Err(cancel())
                }
                KeyCode::Char(c) if s.len() < 4092 => s.push(c),
                KeyCode::Backspace => {
                    s.pop();
                }
                KeyCode::Enter => return Ok(s),
                _ => {}
            }
        }
    }
}

fn password(ctx: &Context, new: bool) -> Result<Zeroizing<String>> {
    let pass = if let Some(v) = &ctx.pass {
        v.clone()
    } else if ctx.interactive() {
        let p = prompt("主口令")?;
        if new {
            eprintln!("请再次输入");
            if !bool::from(p.as_bytes().ct_eq(prompt("主口令")?.as_bytes())) {
                return Err(auth());
            }
        }
        p
    } else {
        return Err(Error(4, "请设置 NOVAPROXY_PASSPHRASE".into()));
    };
    if pass.is_empty() {
        return Err(auth());
    }
    Ok(pass)
}

fn secret_tool(op: &str) -> std::process::Command {
    let mut c = std::process::Command::new("secret-tool");
    c.arg(op);
    if op == "store" {
        c.arg("--label=NovaProxy DB Master Key");
    }
    c.args([
        "service",
        "com.novaproxy.client",
        "account",
        "db-master-key",
    ]);
    c
}

pub fn desktop() -> bool {
    if cfg!(target_os = "linux") {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none_or(|v| v.is_empty()) {
            return false;
        }
        if let Ok(o) = secret_tool("lookup").output() {
            let _secret = Zeroizing::new(o.stdout);
            return o.status.success() || (o.status.code() == Some(1) && o.stderr.is_empty());
        }
        false
    } else {
        cfg!(any(windows, target_os = "macos"))
    }
}

fn migrate(key: &Key) -> Result<()> {
    use std::process::Stdio;
    if !cfg!(target_os = "linux") || !desktop() {
        return Err(auth());
    }
    let encoded = Zeroizing::new(hex::encode(key.as_slice()));
    let lookup = || secret_tool("lookup").output().map_err(|_| auth());
    let o = lookup()?;
    let previous = Zeroizing::new(o.stdout);
    if !o.status.success()
        && o.status.code() == Some(1)
        && o.stderr.is_empty()
        && previous.is_empty()
    {
        let mut child = secret_tool("store")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| auth())?;
        let written = child
            .stdin
            .take()
            .ok_or_else(auth)?
            .write_all(encoded.as_bytes());
        if !child.wait().map_err(|_| auth())?.success() || written.is_err() {
            return Err(auth());
        }
    }
    let o = lookup()?;
    let found = Zeroizing::new(o.stdout);
    if !o.status.success() || !bool::from(found.trim_ascii().ct_eq(encoded.as_bytes())) {
        return Err(auth());
    }
    Ok(())
}

pub struct Source {
    pub mode: String,
    pub path: Option<PathBuf>,
    pub key: Option<Key>,
}

impl Source {
    pub fn install(&self) {
        if let Some(k) = &self.key {
            install_platform_key(**k);
        }
    }
}

pub fn prepare_cli_master_key(ctx: &Context, requested: &str, migration: bool) -> Result<Source> {
    let d = &ctx.dir;
    let file = d.join("cli-master.key");
    let enc = d.join("cli-master.key.enc");
    let policy = d.join("cli-key-policy.json");
    let mut mode = requested;
    let source = |name: &str, path: PathBuf, key: Key| {
        Ok(Source {
            mode: name.into(),
            path: Some(path),
            key: Some(key),
        })
    };
    if let Some(p) = &ctx.args.key_file {
        if migration {
            return Err(auth());
        }
        return source("external", p.clone(), read_key(p)?);
    }
    if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
        let p = PathBuf::from(dir).join("novaproxy-master-key");
        if exists(&p)? {
            if migration {
                return Err(auth());
            }
            return source("systemd", p.clone(), read_key(&p)?);
        }
    }
    if mode == "systemd" {
        return Err(Error(4, HELP.into()));
    }
    let has_file = exists(&file)?;
    let has_enc = exists(&enc)?;
    let use_desktop = || {
        Ok(Source {
            mode: "keyring".into(),
            path: None,
            key: None,
        })
    };
    if migration {
        if !has_file || has_enc {
            return Err(auth());
        }
        let record: Value = serde_json::from_slice(&private(&policy)?).map_err(|_| auth())?;
        if record["mode"] != "file" {
            return Err(auth());
        }
        let key = read_key(&file)?;
        // Validate the source against the actual database before deleting the only local copy.
        let db = crate::storage::Database::open_with_secrets(
            d.join("novaproxy.db"),
            Arc::new(crate::storage::secrets::SecretBox::from_bytes(*key)),
        )
        .map_err(|_| auth())?;
        db.get_app_settings_strict().map_err(|_| auth())?;
        db.list_nodes().map_err(|_| auth())?;
        db.list_subscriptions().map_err(|_| auth())?;
        drop(db);
        migrate(&key)?;
        fs::remove_file(file)?;
        fs::remove_file(policy)?;
        return use_desktop();
    }
    if mode == "auto" && desktop() {
        return use_desktop();
    }
    if mode == "keyring" {
        return if !has_file && !has_enc && desktop() {
            use_desktop()
        } else {
            Err(auth())
        };
    }
    if has_enc {
        if matches!(
            ctx.args.cmd,
            Some(Cmd::Daemon {
                auto_spawned: true,
                ..
            })
        ) {
            if std::io::stdin().is_terminal() {
                return Err(auth());
            }
            let mut key = Key::default();
            std::io::stdin()
                .read_exact(key.as_mut())
                .map_err(|_| auth())?;
            return source("passphrase", enc, key);
        }
        if mode == "file" {
            return Err(auth());
        }
        let e: Envelope = serde_json::from_slice(&private(&enc)?).map_err(|_| auth())?;
        return source("passphrase", enc, e.open(password(ctx, false)?.as_bytes())?);
    }
    if has_file {
        let p: Value = serde_json::from_slice(&private(&policy)?).map_err(|_| auth())?;
        if mode == "passphrase" || p["mode"] != "file" {
            return Err(auth());
        }
        return source("file", file.clone(), read_key(&file)?);
    }
    if mode == "auto" && ctx.interactive() {
        eprintln!("未检测到桌面密钥环。1 本机 0600 密钥文件   2 口令加密密钥文件   3 取消");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        mode = match line.trim() {
            "1" => "file",
            "2" => "passphrase",
            _ => return Err(cancel()),
        }
    }
    if mode == "auto" || exists(&d.join("novaproxy.db"))? {
        return Err(Error(4, HELP.into()));
    }
    let key = random::<32>()?;
    if mode == "file" {
        atomic_write_private_file(&policy, br#"{"mode":"file"}"#)?;
        atomic_write_private_file(&file, key.as_slice())?;
        source("file", file, key)
    } else {
        let e = Envelope::seal(password(ctx, true)?.as_bytes(), &key)?;
        atomic_write_private_file(&enc, &serde_json::to_vec(&e).map_err(|_| auth())?)?;
        source("passphrase", enc, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pbkdf_vectors() {
        // RFC 6070 specifies HMAC-SHA1. Check the same inputs with SHA256 independently.
        let mut buf = [0; 20];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(b"password", b"salt", 4096, &mut buf);
        assert_eq!(hex::encode(buf), "4b007901b765489abead49d926f721d065a429c1");
        assert_eq!(
            hex::encode(derive(b"password", b"salt", 2).as_slice()),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }
    #[test]
    fn envelope() {
        let k = random().unwrap();
        let mut e = Envelope::seal(b"abc", &k).unwrap();
        assert_eq!(*e.open(b"abc").unwrap(), *k);
        assert!(e.open(b"xyz").is_err());
        e.ciphertext_b64 = B64.encode([1; 48]);
        assert!(e.open(b"abc").is_err());
    }
    #[cfg(unix)]
    #[test]
    fn permission_and_symlink() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        // The private writer also hardens its parent. Never pass the shared temp dir.
        let temp = std::env::temp_dir();
        let mode = fs::metadata(&temp).unwrap().permissions().mode();
        let dir = crate::test_support::WorkDir::new();
        let path = dir.0.join("key");
        atomic_write_private_file(&path, &[32; 32]).unwrap();
        assert_eq!(*read_key(&path).unwrap(), [32; 32]);
        let alias = path.with_extension("hardlink");
        fs::hard_link(&path, &alias).unwrap();
        assert!(read_key(&path).is_err());
        assert!(read_key(&alias).is_err());
        fs::remove_file(alias).unwrap();
        let link = path.with_extension("link");
        symlink(&path, &link).unwrap();
        assert!(read_key(&link).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_key(&path).is_err());
        fs::remove_file(link).unwrap();
        fs::remove_file(path).unwrap();
        drop(dir);
        assert_eq!(fs::metadata(temp).unwrap().permissions().mode(), mode)
    }
}
