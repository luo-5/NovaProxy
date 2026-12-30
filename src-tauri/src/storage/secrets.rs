//! AES-256-GCM field-level encryption for SQLite secrets (`nodes.node_json` and `subscriptions.url`).
//!
//! Master key storage per platform:
//! - Windows: Win32 DPAPI (`crypt32.dll`, `CRYPTPROTECT_UI_FORBIDDEN`) in `<app_data_dir>/master.key.dpapi`
//! - macOS: Keychain via `security` CLI (`security -i` stdin so the key never appears in argv);
//!   fails closed when unavailable unless `NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1` is set in debug/test builds
//! - Linux: Secret Service via `secret-tool` when `DBUS_SESSION_BUS_ADDRESS` is set;
//!   fails closed when unavailable unless `NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1` is set in debug/test builds
//! - Android: `AndroidKeyStore`-wrapped key installed via [`install_platform_key_base64`] before opening DB
//! - iOS: iOS Keychain key installed via [`install_platform_key_base64`] before opening DB

use super::db::{StorageError, StorageResult};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use std::path::Path;
use std::sync::{Arc, OnceLock};

pub const ENCRYPTED_PREFIX: &str = "enc:v1:";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

#[cfg(any(target_os = "macos", target_os = "linux", test))]
const KEYRING_SERVICE: &str = "com.novaproxy.client";
#[cfg(any(target_os = "macos", target_os = "linux", test))]
const KEYRING_ACCOUNT: &str = "db-master-key";
#[cfg(any(target_os = "macos", target_os = "linux", test))]
const FALLBACK_KEY_FILENAME: &str = "master.key";
#[cfg(all(
    any(target_os = "macos", target_os = "linux"),
    any(test, debug_assertions)
))]
const ALLOW_INSECURE_FILE_KEY_ENV: &str = "NOVAPROXY_ALLOW_INSECURE_FILE_KEY";
#[cfg(target_os = "windows")]
const DPAPI_KEY_FILENAME: &str = "master.key.dpapi";

static PLATFORM_MASTER_KEY: OnceLock<Arc<SecretBox>> = OnceLock::new();

/// Returns `true` when `stored` carries the versioned authenticated-encryption prefix.
pub fn is_encrypted(stored: &str) -> bool {
    stored.starts_with(ENCRYPTED_PREFIX)
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: `b` is a valid, aligned mutable reference within the owned slice.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Holds a 256-bit AES-GCM master key in memory and wipes it on drop.
#[derive(Clone)]
pub struct SecretBox {
    key: [u8; KEY_LEN],
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBox([REDACTED])")
    }
}

impl Drop for SecretBox {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
    }
}

impl SecretBox {
    /// Constructs a `SecretBox` from a 32-byte key.
    pub fn from_bytes(key: [u8; KEY_LEN]) -> Self {
        Self { key }
    }

    /// Generates a fresh cryptographically random 256-bit key using the OS CSPRNG.
    pub fn generate() -> StorageResult<Self> {
        let mut key = [0u8; KEY_LEN];
        getrandom::getrandom(&mut key)
            .map_err(|e| StorageError::Crypto(format!("OS CSPRNG failed: {e}")))?;
        Ok(Self { key })
    }

    /// Convenience constructor for deterministic unit tests.
    #[cfg(test)]
    pub fn from_test_key(key: [u8; KEY_LEN]) -> Self {
        Self::from_bytes(key)
    }

    /// Encrypts `plaintext` with a fresh random 96-bit nonce and returns
    /// `"enc:v1:" + base64(nonce_12 || ciphertext || gcm_tag_16)`.
    pub fn encrypt_secret(&self, plaintext: &str) -> StorageResult<String> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|e| StorageError::Crypto(format!("OS CSPRNG nonce failed: {e}")))?;

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| StorageError::Crypto(format!("Invalid AES-256-GCM key: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| StorageError::Crypto("AES-256-GCM encryption failed".to_string()))?;

        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!(
            "{ENCRYPTED_PREFIX}{}",
            BASE64_STANDARD.encode(&combined)
        ))
    }

    /// Decrypts a `"enc:v1:..."` secret and fails closed on missing prefix, malformed base64,
    /// truncated payload, wrong key, tampered tag, or non-UTF-8 plaintext.
    pub fn decrypt_secret(&self, stored: &str) -> StorageResult<String> {
        let Some(b64) = stored.strip_prefix(ENCRYPTED_PREFIX) else {
            return Err(StorageError::Crypto(
                "Secret is missing required enc:v1: encryption prefix".to_string(),
            ));
        };
        let raw = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|e| StorageError::Crypto(format!("Invalid base64 secret payload: {e}")))?;
        if raw.len() < NONCE_LEN + TAG_LEN {
            return Err(StorageError::Crypto(
                "Encrypted secret payload is truncated".to_string(),
            ));
        }

        let (nonce_bytes, ciphertext) = raw.split_at(NONCE_LEN);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| StorageError::Crypto(format!("Invalid AES-256-GCM key: {e}")))?;
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|_| {
            StorageError::Crypto(
                "Failed to decrypt secret (wrong master key or tampered ciphertext)".to_string(),
            )
        })?;
        String::from_utf8(plaintext)
            .map_err(|_| StorageError::Crypto("Decrypted secret is not valid UTF-8".to_string()))
    }
}

/// Installs an externally managed 32-byte master key (used by Android `AndroidKeyStore`).
pub fn install_platform_key(key: [u8; KEY_LEN]) -> Arc<SecretBox> {
    let mut owned = key;
    let candidate = Arc::new(SecretBox::from_bytes(owned));
    zeroize_bytes(&mut owned);
    let _ = PLATFORM_MASTER_KEY.set(candidate.clone());
    PLATFORM_MASTER_KEY.get().cloned().unwrap_or(candidate)
}

/// Decodes a Base64-encoded 32-byte master key and installs it via [`install_platform_key`].
pub fn install_platform_key_base64(key_b64: &str) -> StorageResult<Arc<SecretBox>> {
    let mut decoded = BASE64_STANDARD
        .decode(key_b64.trim())
        .map_err(|e| StorageError::Crypto(format!("Invalid base64 platform key: {e}")))?;
    if decoded.len() != KEY_LEN {
        zeroize_bytes(&mut decoded);
        return Err(StorageError::Crypto(
            "Platform master key must be exactly 32 bytes".to_string(),
        ));
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&decoded);
    zeroize_bytes(&mut decoded);
    let installed = install_platform_key(key);
    zeroize_bytes(&mut key);
    Ok(installed)
}

/// Loads or creates the OS-backed database master key for `app_data_dir`.
pub fn init_or_load_master_key(app_data_dir: &Path) -> StorageResult<Arc<SecretBox>> {
    if let Some(existing) = PLATFORM_MASTER_KEY.get() {
        return Ok(existing.clone());
    }
    std::fs::create_dir_all(app_data_dir)?;
    crate::storage::atomic::set_owner_only_dir_perms(app_data_dir);

    #[cfg(target_os = "windows")]
    {
        load_or_create_windows_dpapi_key(app_data_dir)
    }
    #[cfg(target_os = "macos")]
    {
        load_or_create_macos_key(app_data_dir)
    }
    #[cfg(target_os = "linux")]
    {
        load_or_create_linux_key(app_data_dir)
    }
    #[cfg(target_os = "android")]
    {
        Err(StorageError::Crypto(
            "AndroidKeyStore master key was not installed before opening database".to_string(),
        ))
    }
    #[cfg(target_os = "ios")]
    {
        Err(StorageError::Crypto(
            "iOS Keychain master key was not installed before opening database".to_string(),
        ))
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        Err(StorageError::Crypto(
            "No OS master key backend available on this platform".to_string(),
        ))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn allow_insecure_file_key_fallback() -> bool {
    #[cfg(any(test, debug_assertions))]
    {
        std::env::var(ALLOW_INSECURE_FILE_KEY_ENV).is_ok_and(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
    }
    #[cfg(not(any(test, debug_assertions)))]
    {
        false
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
enum KeyringLookup {
    Found(Vec<u8>),
    NotFound,
    Unavailable(String),
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
trait OsKeyringBackend {
    fn lookup(&self) -> KeyringLookup;
    fn store(&self, key_hex: &str) -> Result<(), String>;
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[cfg(any(target_os = "macos", test))]
fn constant_time_eq_hex(stored: &[u8], expected_hex: &str) -> bool {
    let Ok(stored_str) = std::str::from_utf8(stored) else {
        return false;
    };
    let a = stored_str.trim().as_bytes();
    let b = expected_hex.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| {
        acc | (x.to_ascii_lowercase() ^ y.to_ascii_lowercase())
    }) == 0
}

#[cfg(any(target_os = "macos", test))]
fn format_macos_security_add_command(key_hex: &str) -> Result<Vec<u8>, String> {
    if key_hex.len() != KEY_LEN * 2 || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Refusing to pass non-hex master key to macOS security CLI".to_string());
    }
    Ok(
        format!("add-generic-password -U -s {KEYRING_SERVICE} -a {KEYRING_ACCOUNT} -w {key_hex}\n")
            .into_bytes(),
    )
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn parse_hex_key(raw: &[u8]) -> StorageResult<[u8; KEY_LEN]> {
    let raw_str = std::str::from_utf8(raw)
        .map_err(|_| StorageError::Crypto("Master key is not valid UTF-8".to_string()))?;
    let mut bytes = hex::decode(raw_str.trim())
        .map_err(|e| StorageError::Crypto(format!("Invalid hex master key: {e}")))?;
    if bytes.len() != KEY_LEN {
        zeroize_bytes(&mut bytes);
        return Err(StorageError::Crypto(
            "Stored master key must be exactly 32 bytes".to_string(),
        ));
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&bytes);
    zeroize_bytes(&mut bytes);
    Ok(key)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn generate_raw_key() -> StorageResult<[u8; KEY_LEN]> {
    let mut raw_key = [0u8; KEY_LEN];
    getrandom::getrandom(&mut raw_key)
        .map_err(|e| StorageError::Crypto(format!("OS CSPRNG failed: {e}")))?;
    Ok(raw_key)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn encode_hex_key(raw_key: &[u8; KEY_LEN]) -> Vec<u8> {
    hex::encode(raw_key).into_bytes()
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn read_legacy_key_bytes(path: &Path) -> StorageResult<[u8; KEY_LEN]> {
    let mut raw = std::fs::read(path)?;
    let parsed = parse_hex_key(&raw);
    zeroize_bytes(&mut raw);
    parsed
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn read_fallback_key_file(path: &Path) -> StorageResult<Arc<SecretBox>> {
    let mut key = read_legacy_key_bytes(path)?;
    let sb = Arc::new(SecretBox::from_bytes(key));
    zeroize_bytes(&mut key);
    Ok(sb)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn write_fallback_key_file(path: &Path, key_hex: &[u8]) -> StorageResult<()> {
    crate::storage::atomic::atomic_write_private_file(path, key_hex)?;
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn remove_legacy_key_file(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {
            tracing::info!(
                target: "novaproxy::storage",
                "Removed migrated legacy plaintext key file at {}",
                path.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::warn!(
                target: "novaproxy::storage",
                error = %err,
                "Failed to remove migrated legacy plaintext key file at {}",
                path.display()
            );
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn load_or_create_keyring_key(
    app_data_dir: &Path,
    backend: &dyn OsKeyringBackend,
    backend_name: &str,
    allow_file_fallback: bool,
) -> StorageResult<Arc<SecretBox>> {
    let legacy_path = app_data_dir.join(FALLBACK_KEY_FILENAME);

    match backend.lookup() {
        KeyringLookup::Found(mut stored_bytes) => {
            let parsed = parse_hex_key(&stored_bytes);
            zeroize_bytes(&mut stored_bytes);
            let mut key = parsed?;
            if legacy_path.is_file() {
                match read_legacy_key_bytes(&legacy_path) {
                    Ok(mut legacy_key) => {
                        let matches = constant_time_eq_bytes(&legacy_key, &key);
                        zeroize_bytes(&mut legacy_key);
                        if matches {
                            remove_legacy_key_file(&legacy_path);
                        } else {
                            tracing::warn!(
                                target: "novaproxy::storage",
                                "Deleting leftover legacy key file at {} because {} already holds a different master key",
                                legacy_path.display(),
                                backend_name
                            );
                            remove_legacy_key_file(&legacy_path);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            target: "novaproxy::storage",
                            error = %err,
                            "Deleting unreadable leftover legacy key file at {} because {} already holds a master key",
                            legacy_path.display(),
                            backend_name
                        );
                        remove_legacy_key_file(&legacy_path);
                    }
                }
            }
            let sb = Arc::new(SecretBox::from_bytes(key));
            zeroize_bytes(&mut key);
            Ok(sb)
        }
        KeyringLookup::NotFound => {
            let migrating = legacy_path.is_file();
            let mut raw_key = if migrating {
                read_legacy_key_bytes(&legacy_path)?
            } else {
                generate_raw_key()?
            };
            let mut key_hex = encode_hex_key(&raw_key);
            let store_res = match std::str::from_utf8(&key_hex) {
                Ok(hex_str) => backend.store(hex_str),
                Err(_) => Err("Master key hex encoding is not valid UTF-8".to_string()),
            };

            match store_res {
                Ok(()) => {
                    zeroize_bytes(&mut key_hex);
                    if migrating {
                        remove_legacy_key_file(&legacy_path);
                        tracing::info!(
                            target: "novaproxy::storage",
                            "Migrated legacy master.key into {} and removed plaintext key file",
                            backend_name
                        );
                    }
                    let sb = Arc::new(SecretBox::from_bytes(raw_key));
                    zeroize_bytes(&mut raw_key);
                    Ok(sb)
                }
                Err(err) => {
                    if allow_file_fallback {
                        if migrating {
                            tracing::warn!(
                                target: "novaproxy::storage",
                                "{} unavailable ({}); keeping dev/test plaintext key file at {}",
                                backend_name,
                                err,
                                legacy_path.display()
                            );
                        } else {
                            tracing::warn!(
                                target: "novaproxy::storage",
                                "{} unavailable ({}); falling back to 0600 dev/test key file at {}",
                                backend_name,
                                err,
                                legacy_path.display()
                            );
                            if let Err(write_err) = write_fallback_key_file(&legacy_path, &key_hex)
                            {
                                zeroize_bytes(&mut key_hex);
                                zeroize_bytes(&mut raw_key);
                                return Err(write_err);
                            }
                        }
                        zeroize_bytes(&mut key_hex);
                        let sb = Arc::new(SecretBox::from_bytes(raw_key));
                        zeroize_bytes(&mut raw_key);
                        Ok(sb)
                    } else {
                        zeroize_bytes(&mut key_hex);
                        zeroize_bytes(&mut raw_key);
                        Err(StorageError::Crypto(format!(
                            "{backend_name} is unavailable ({err}); refusing to use or create an insecure plaintext master key file. Enable or unlock the OS keyring to start NovaProxy."
                        )))
                    }
                }
            }
        }
        KeyringLookup::Unavailable(reason) => {
            if !allow_file_fallback {
                return Err(StorageError::Crypto(format!(
                    "{backend_name} is unavailable ({reason}); refusing to use or create an insecure plaintext master key file. Enable or unlock the OS keyring to start NovaProxy."
                )));
            }
            if legacy_path.is_file() {
                tracing::warn!(
                    target: "novaproxy::storage",
                    "{} unavailable ({}); using dev/test plaintext key file at {}",
                    backend_name,
                    reason,
                    legacy_path.display()
                );
                return read_fallback_key_file(&legacy_path);
            }
            let mut raw_key = generate_raw_key()?;
            let mut key_hex = encode_hex_key(&raw_key);
            tracing::warn!(
                target: "novaproxy::storage",
                "{} unavailable ({}); falling back to 0600 dev/test key file at {}",
                backend_name,
                reason,
                legacy_path.display()
            );
            if let Err(write_err) = write_fallback_key_file(&legacy_path, &key_hex) {
                zeroize_bytes(&mut key_hex);
                zeroize_bytes(&mut raw_key);
                return Err(write_err);
            }
            zeroize_bytes(&mut key_hex);
            let sb = Arc::new(SecretBox::from_bytes(raw_key));
            zeroize_bytes(&mut raw_key);
            Ok(sb)
        }
    }
}

#[cfg(target_os = "macos")]
struct MacOsKeyringBackend;

#[cfg(target_os = "macos")]
impl OsKeyringBackend for MacOsKeyringBackend {
    fn lookup(&self) -> KeyringLookup {
        let output = match std::process::Command::new("security")
            .args([
                "find-generic-password",
                "-s",
                KEYRING_SERVICE,
                "-a",
                KEYRING_ACCOUNT,
                "-w",
            ])
            .output()
        {
            Ok(o) => o,
            Err(err) => {
                return KeyringLookup::Unavailable(format!("failed to run security CLI: {err}"));
            }
        };
        if output.status.success() {
            return KeyringLookup::Found(output.stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.code() == Some(44)
            || stderr.to_ascii_lowercase().contains("could not be found")
        {
            KeyringLookup::NotFound
        } else {
            KeyringLookup::Unavailable(format!(
                "security find-generic-password failed ({}): {}",
                output.status,
                stderr.trim()
            ))
        }
    }

    fn store(&self, key_hex: &str) -> Result<(), String> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut cmd_bytes = format_macos_security_add_command(key_hex)?;
        let mut child = match Command::new("security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(err) => {
                zeroize_bytes(&mut cmd_bytes);
                return Err(format!("failed to spawn security -i: {err}"));
            }
        };
        let write_res = match child.stdin.take() {
            Some(mut stdin) => stdin.write_all(&cmd_bytes),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "missing stdin pipe for security -i",
            )),
        };
        zeroize_bytes(&mut cmd_bytes);
        if let Err(err) = write_res {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "failed to write command to security -i stdin: {err}"
            ));
        }
        let output = child
            .wait_with_output()
            .map_err(|err| format!("failed to wait for security -i: {err}"))?;
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !output.status.success() {
            return Err(format!(
                "security -i exited with {}: {stderr}",
                output.status
            ));
        }
        // Verify persistence because `security -i` may exit 0 even on command errors.
        match self.lookup() {
            KeyringLookup::Found(mut stored) => {
                let matches = constant_time_eq_hex(&stored, key_hex);
                zeroize_bytes(&mut stored);
                if matches {
                    Ok(())
                } else {
                    Err(format!(
                        "macOS Keychain verification mismatch after store ({stderr})"
                    ))
                }
            }
            KeyringLookup::NotFound => Err(format!(
                "macOS Keychain item missing after security -i store ({stderr})"
            )),
            KeyringLookup::Unavailable(reason) => Err(format!(
                "macOS Keychain verification failed: {reason} ({stderr})"
            )),
        }
    }
}

#[cfg(target_os = "macos")]
fn load_or_create_macos_key(app_data_dir: &Path) -> StorageResult<Arc<SecretBox>> {
    load_or_create_keyring_key(
        app_data_dir,
        &MacOsKeyringBackend,
        "macOS Keychain",
        allow_insecure_file_key_fallback(),
    )
}

#[cfg(target_os = "linux")]
struct LinuxKeyringBackend;

#[cfg(target_os = "linux")]
impl OsKeyringBackend for LinuxKeyringBackend {
    fn lookup(&self) -> KeyringLookup {
        let has_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        if !has_dbus {
            return KeyringLookup::Unavailable("DBUS_SESSION_BUS_ADDRESS is not set".to_string());
        }
        let output = match std::process::Command::new("secret-tool")
            .args([
                "lookup",
                "service",
                KEYRING_SERVICE,
                "account",
                KEYRING_ACCOUNT,
            ])
            .output()
        {
            Ok(o) => o,
            Err(err) => {
                return KeyringLookup::Unavailable(format!("failed to run secret-tool: {err}"));
            }
        };
        if output.status.success() {
            if output.stdout.iter().all(u8::is_ascii_whitespace) {
                return KeyringLookup::NotFound;
            }
            return KeyringLookup::Found(output.stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr_trimmed = stderr.trim();
        if output.status.code() == Some(1) && stderr_trimmed.is_empty() {
            KeyringLookup::NotFound
        } else {
            KeyringLookup::Unavailable(format!(
                "secret-tool lookup failed ({}): {}",
                output.status, stderr_trimmed
            ))
        }
    }

    fn store(&self, key_hex: &str) -> Result<(), String> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let has_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        if !has_dbus {
            return Err("DBUS_SESSION_BUS_ADDRESS is not set".to_string());
        }
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label=NovaProxy DB Master Key",
                "service",
                KEYRING_SERVICE,
                "account",
                KEYRING_ACCOUNT,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| format!("failed to spawn secret-tool store: {err}"))?;
        let write_res = match child.stdin.take() {
            Some(mut stdin) => stdin.write_all(key_hex.as_bytes()),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "missing stdin pipe for secret-tool store",
            )),
        };
        if let Err(err) = write_res {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed to write key to secret-tool stdin: {err}"));
        }
        let output = child
            .wait_with_output()
            .map_err(|err| format!("failed to wait for secret-tool store: {err}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "secret-tool store exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }
}

#[cfg(target_os = "linux")]
fn load_or_create_linux_key(app_data_dir: &Path) -> StorageResult<Arc<SecretBox>> {
    load_or_create_keyring_key(
        app_data_dir,
        &LinuxKeyringBackend,
        "Linux Secret Service",
        allow_insecure_file_key_fallback(),
    )
}

#[cfg(target_os = "windows")]
fn load_or_create_windows_dpapi_key(app_data_dir: &Path) -> StorageResult<Arc<SecretBox>> {
    let key_path = app_data_dir.join(DPAPI_KEY_FILENAME);
    if key_path.is_file() {
        let wrapped = std::fs::read(&key_path)?;
        let mut unwrapped = dpapi_unprotect(&wrapped)?;
        if unwrapped.len() != KEY_LEN {
            zeroize_bytes(&mut unwrapped);
            return Err(StorageError::Crypto(
                "DPAPI-protected master key must be exactly 32 bytes".to_string(),
            ));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&unwrapped);
        zeroize_bytes(&mut unwrapped);
        let sb = Arc::new(SecretBox::from_bytes(key));
        zeroize_bytes(&mut key);
        return Ok(sb);
    }

    let mut raw_key = [0u8; KEY_LEN];
    getrandom::getrandom(&mut raw_key)
        .map_err(|e| StorageError::Crypto(format!("OS CSPRNG failed: {e}")))?;
    let wrapped = match dpapi_protect(&raw_key) {
        Ok(bytes) => bytes,
        Err(err) => {
            zeroize_bytes(&mut raw_key);
            return Err(err);
        }
    };
    if let Err(err) = crate::storage::atomic::atomic_write_private_file(&key_path, &wrapped) {
        zeroize_bytes(&mut raw_key);
        return Err(err.into());
    }
    let sb = Arc::new(SecretBox::from_bytes(raw_key));
    zeroize_bytes(&mut raw_key);
    Ok(sb)
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[cfg(target_os = "windows")]
struct DpapiOutBlob(DataBlob);

#[cfg(target_os = "windows")]
impl Drop for DpapiOutBlob {
    fn drop(&mut self) {
        if !self.0.pb_data.is_null() {
            // SAFETY: `pb_data` was allocated by Win32 DPAPI using `LocalAlloc`.
            unsafe {
                windows_dpapi_ffi::LocalFree(self.0.pb_data.cast());
            }
            self.0.pb_data = std::ptr::null_mut();
            self.0.cb_data = 0;
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_dpapi_ffi {
    use super::DataBlob;
    use std::ffi::c_void;

    pub(super) const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    extern "system" {
        pub(super) fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        pub(super) fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub(super) fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }
}

#[cfg(target_os = "windows")]
fn dpapi_protect(plaintext: &[u8]) -> StorageResult<Vec<u8>> {
    let cb_data = u32::try_from(plaintext.len())
        .map_err(|_| StorageError::Crypto("DPAPI input too large".to_string()))?;
    let input = DataBlob {
        cb_data,
        pb_data: plaintext.as_ptr().cast_mut(),
    };
    let mut out = DpapiOutBlob(DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    });
    // SAFETY: `input` points to valid memory for the duration of the call and `out` is freed via `LocalFree` on drop.
    let ok = unsafe {
        windows_dpapi_ffi::CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            windows_dpapi_ffi::CRYPTPROTECT_UI_FORBIDDEN,
            &mut out.0,
        )
    };
    if ok == 0 || out.0.pb_data.is_null() {
        return Err(StorageError::Crypto(format!(
            "CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `CryptProtectData` succeeded and guarantees `cb_data` readable bytes at `pb_data`.
    let slice = unsafe { std::slice::from_raw_parts(out.0.pb_data, out.0.cb_data as usize) };
    Ok(slice.to_vec())
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(wrapped: &[u8]) -> StorageResult<Vec<u8>> {
    let cb_data = u32::try_from(wrapped.len())
        .map_err(|_| StorageError::Crypto("DPAPI input too large".to_string()))?;
    let input = DataBlob {
        cb_data,
        pb_data: wrapped.as_ptr().cast_mut(),
    };
    let mut out = DpapiOutBlob(DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    });
    // SAFETY: `input` points to valid memory for the duration of the call and `out` is freed via `LocalFree` on drop.
    let ok = unsafe {
        windows_dpapi_ffi::CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            windows_dpapi_ffi::CRYPTPROTECT_UI_FORBIDDEN,
            &mut out.0,
        )
    };
    if ok == 0 || out.0.pb_data.is_null() {
        return Err(StorageError::Crypto(format!(
            "CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `CryptUnprotectData` succeeded and guarantees `cb_data` readable bytes at `pb_data`.
    let slice = unsafe { std::slice::from_raw_parts(out.0.pb_data, out.0.cb_data as usize) };
    Ok(slice.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_box_roundtrip_random_nonce_and_fail_closed() {
        let key1 = SecretBox::from_test_key([0x11u8; KEY_LEN]);
        let key2 = SecretBox::from_test_key([0x22u8; KEY_LEN]);

        let ct1 = key1.encrypt_secret("super-secret-token").unwrap();
        let ct2 = key1.encrypt_secret("super-secret-token").unwrap();
        assert!(is_encrypted(&ct1));
        assert!(is_encrypted(&ct2));
        assert_ne!(ct1, ct2, "each encryption must use a fresh random nonce");
        assert!(!ct1.contains("super-secret-token"));
        assert_eq!(key1.decrypt_secret(&ct1).unwrap(), "super-secret-token");
        assert_eq!(key1.decrypt_secret(&ct2).unwrap(), "super-secret-token");

        // Wrong key must fail closed
        assert!(key2.decrypt_secret(&ct1).is_err());
        // Missing prefix must fail closed
        assert!(key1.decrypt_secret("{\"plain\":true}").is_err());
        // Invalid base64 / truncated payload must fail closed
        assert!(key1.decrypt_secret("enc:v1:!!!not-base64!!!").is_err());
        assert!(key1.decrypt_secret("enc:v1:AAAA").is_err());
        // Tampered ciphertext must fail closed
        let mut raw = BASE64_STANDARD
            .decode(ct1.strip_prefix(ENCRYPTED_PREFIX).unwrap())
            .unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        let tampered = format!("{ENCRYPTED_PREFIX}{}", BASE64_STANDARD.encode(&raw));
        assert!(key1.decrypt_secret(&tampered).is_err());
        // Debug formatting must never leak key material
        assert_eq!(format!("{key1:?}"), "SecretBox([REDACTED])");
    }

    struct MockKeyring {
        stored: std::sync::Mutex<Option<Vec<u8>>>,
        unavailable: Option<String>,
        fail_store: Option<String>,
        store_calls: std::sync::atomic::AtomicUsize,
    }

    impl MockKeyring {
        fn new(
            stored: Option<Vec<u8>>,
            unavailable: Option<&str>,
            fail_store: Option<&str>,
        ) -> Self {
            Self {
                stored: std::sync::Mutex::new(stored),
                unavailable: unavailable.map(ToString::to_string),
                fail_store: fail_store.map(ToString::to_string),
                store_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl OsKeyringBackend for MockKeyring {
        fn lookup(&self) -> KeyringLookup {
            if let Some(ref reason) = self.unavailable {
                return KeyringLookup::Unavailable(reason.clone());
            }
            match self.stored.lock().unwrap().clone() {
                Some(bytes) => KeyringLookup::Found(bytes),
                None => KeyringLookup::NotFound,
            }
        }

        fn store(&self, key_hex: &str) -> Result<(), String> {
            self.store_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(ref err) = self.fail_store {
                return Err(err.clone());
            }
            *self.stored.lock().unwrap() = Some(key_hex.as_bytes().to_vec());
            Ok(())
        }
    }

    #[test]
    fn test_keyring_unavailable_fails_closed_without_creating_master_key() {
        let dir =
            std::env::temp_dir().join(format!("novaproxy_wp03_closed_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let master_key_path = dir.join(FALLBACK_KEY_FILENAME);

        let unavailable = MockKeyring::new(None, Some("service offline"), None);
        let err = load_or_create_keyring_key(&dir, &unavailable, "Mock Keyring", false)
            .expect_err("must fail closed when keyring is unavailable");
        assert!(err.to_string().contains("Mock Keyring is unavailable"));
        assert!(!master_key_path.exists());

        let locked = MockKeyring::new(None, None, Some("keyring locked"));
        let err = load_or_create_keyring_key(&dir, &locked, "Mock Keyring", false)
            .expect_err("must fail closed when keyring store fails");
        assert!(err.to_string().contains("keyring locked"));
        assert!(!master_key_path.exists());

        // Even with a pre-existing legacy master.key, fail closed when keyring is unavailable
        let legacy_hex = hex::encode([0x33u8; KEY_LEN]);
        std::fs::write(&master_key_path, &legacy_hex).unwrap();
        let err = load_or_create_keyring_key(&dir, &unavailable, "Mock Keyring", false)
            .expect_err("must refuse plaintext master.key when keyring is unavailable");
        assert!(err.to_string().contains("refusing to use or create"));
        assert!(master_key_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_master_key_migrated_to_keyring_and_deleted() {
        let dir =
            std::env::temp_dir().join(format!("novaproxy_wp03_migrate_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let master_key_path = dir.join(FALLBACK_KEY_FILENAME);
        let legacy_bytes = [0x42u8; KEY_LEN];
        let legacy_hex = hex::encode(legacy_bytes);
        let expected = SecretBox::from_test_key(legacy_bytes);

        std::fs::write(&master_key_path, &legacy_hex).unwrap();
        let keyring = MockKeyring::new(None, None, None);
        let loaded = load_or_create_keyring_key(&dir, &keyring, "Mock Keyring", false)
            .expect("legacy master.key must migrate into keyring");
        let ct = loaded.encrypt_secret("migrated-secret").unwrap();
        assert_eq!(expected.decrypt_secret(&ct).unwrap(), "migrated-secret");
        assert_eq!(
            keyring
                .store_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            keyring.stored.lock().unwrap().as_deref(),
            Some(legacy_hex.as_bytes())
        );
        assert!(!master_key_path.exists());

        // Leftover matching master.key from an interrupted migration is deleted without re-storing
        std::fs::write(&master_key_path, &legacy_hex).unwrap();
        let loaded_again = load_or_create_keyring_key(&dir, &keyring, "Mock Keyring", false)
            .expect("keyring hit cleans matching leftover master.key");
        let ct2 = loaded_again.encrypt_secret("still-matches").unwrap();
        assert_eq!(expected.decrypt_secret(&ct2).unwrap(), "still-matches");
        assert_eq!(
            keyring
                .store_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(!master_key_path.exists());

        // Mismatched leftover master.key is deleted; keyring remains authoritative
        let other_hex = hex::encode([0x77u8; KEY_LEN]);
        std::fs::write(&master_key_path, &other_hex).unwrap();
        let loaded_mismatch = load_or_create_keyring_key(&dir, &keyring, "Mock Keyring", false)
            .expect("keyring key remains authoritative");
        let ct3 = loaded_mismatch.encrypt_secret("keyring-wins").unwrap();
        assert_eq!(expected.decrypt_secret(&ct3).unwrap(), "keyring-wins");
        assert!(!master_key_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_keyring_file_fallback_only_when_explicitly_enabled() {
        let dir =
            std::env::temp_dir().join(format!("novaproxy_wp03_optin_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let master_key_path = dir.join(FALLBACK_KEY_FILENAME);

        let unavailable = MockKeyring::new(None, Some("headless CI"), None);
        let first = load_or_create_keyring_key(&dir, &unavailable, "Mock Keyring", true)
            .expect("explicit opt-in fallback should succeed");
        assert!(master_key_path.exists());
        let ct = first.encrypt_secret("dev-fallback-secret").unwrap();

        let second = load_or_create_keyring_key(&dir, &unavailable, "Mock Keyring", true)
            .expect("reopen opt-in fallback should reuse key");
        assert_eq!(second.decrypt_secret(&ct).unwrap(), "dev-fallback-secret");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_macos_security_add_command_uses_stdin_and_validates_hex() {
        let key_hex = hex::encode([0xABu8; KEY_LEN]);
        let cmd = format_macos_security_add_command(&key_hex).expect("valid hex key");
        let cmd_str = std::str::from_utf8(&cmd).unwrap();
        let expected_cmd = format!(
            "add-generic-password -U -s {KEYRING_SERVICE} -a {KEYRING_ACCOUNT} -w {key_hex}\n"
        );
        assert_eq!(cmd_str, expected_cmd);
        assert!(constant_time_eq_hex(
            format!("{}\n", key_hex.to_ascii_uppercase()).as_bytes(),
            &key_hex
        ));
        assert!(!constant_time_eq_hex(b"0000", &key_hex));

        assert!(format_macos_security_add_command("short").is_err());
        assert!(format_macos_security_add_command(&format!("{}z", &key_hex[..63])).is_err());
        assert!(format_macos_security_add_command(&format!("{key_hex}\nextra")).is_err());
    }
}
