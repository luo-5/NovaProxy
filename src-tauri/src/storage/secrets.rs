//! AES-256-GCM field-level encryption for SQLite secrets (`nodes.node_json` and `subscriptions.url`).
//!
//! Master key storage per platform:
//! - Windows: Win32 DPAPI (`crypt32.dll`, `CRYPTPROTECT_UI_FORBIDDEN`) in `<app_data_dir>/master.key.dpapi`
//! - macOS: Keychain via `security` CLI (with warned `0600` file fallback for headless CI)
//! - Linux: Secret Service via `secret-tool` when `DBUS_SESSION_BUS_ADDRESS` is set (with warned `0600` file fallback)
//! - Android: `AndroidKeyStore`-wrapped key installed via [`install_platform_key_base64`] before opening DB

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

#[cfg(any(target_os = "macos", target_os = "linux"))]
const KEYRING_SERVICE: &str = "com.novaproxy.client";
#[cfg(any(target_os = "macos", target_os = "linux"))]
const KEYRING_ACCOUNT: &str = "db-master-key";
#[cfg(any(target_os = "macos", target_os = "linux"))]
const FALLBACK_KEY_FILENAME: &str = "master.key";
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
    PLATFORM_MASTER_KEY
        .get()
        .cloned()
        .unwrap_or(candidate)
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
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        Err(StorageError::Crypto(
            "No OS master key backend available on this platform".to_string(),
        ))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn parse_hex_key(raw: &str) -> StorageResult<[u8; KEY_LEN]> {
    let mut bytes = hex::decode(raw.trim())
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_fallback_key_file(path: &Path) -> StorageResult<Arc<SecretBox>> {
    let raw = std::fs::read_to_string(path)?;
    let mut key = parse_hex_key(&raw)?;
    let sb = Arc::new(SecretBox::from_bytes(key));
    zeroize_bytes(&mut key);
    Ok(sb)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_fallback_key_file(path: &Path, key_hex: &str) -> StorageResult<()> {
    crate::storage::atomic::atomic_write_private_file(path, key_hex.as_bytes())?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn load_or_create_macos_key(app_data_dir: &Path) -> StorageResult<Arc<SecretBox>> {
    use std::process::Command;

    if let Ok(output) = Command::new("security")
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
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut key = parse_hex_key(&stdout)?;
            let sb = Arc::new(SecretBox::from_bytes(key));
            zeroize_bytes(&mut key);
            return Ok(sb);
        }
    }

    let fallback_path = app_data_dir.join(FALLBACK_KEY_FILENAME);
    if fallback_path.is_file() {
        return read_fallback_key_file(&fallback_path);
    }

    let mut raw_key = [0u8; KEY_LEN];
    getrandom::getrandom(&mut raw_key)
        .map_err(|e| StorageError::Crypto(format!("OS CSPRNG failed: {e}")))?;
    let key_hex = hex::encode(raw_key);

    let stored_in_keychain = Command::new("security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            KEYRING_SERVICE,
            "-a",
            KEYRING_ACCOUNT,
            "-w",
            &key_hex,
        ])
        .output()
        .is_ok_and(|o| o.status.success());

    if !stored_in_keychain {
        tracing::warn!(
            target: "novaproxy::storage",
            "macOS Keychain unavailable; falling back to 0600 key file at {}",
            fallback_path.display()
        );
        write_fallback_key_file(&fallback_path, &key_hex)?;
    }

    let sb = Arc::new(SecretBox::from_bytes(raw_key));
    zeroize_bytes(&mut raw_key);
    Ok(sb)
}

#[cfg(target_os = "linux")]
fn load_or_create_linux_key(app_data_dir: &Path) -> StorageResult<Arc<SecretBox>> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let has_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());

    if has_dbus {
        if let Ok(output) = Command::new("secret-tool")
            .args([
                "lookup",
                "service",
                KEYRING_SERVICE,
                "account",
                KEYRING_ACCOUNT,
            ])
            .output()
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let mut key = parse_hex_key(&stdout)?;
                let sb = Arc::new(SecretBox::from_bytes(key));
                zeroize_bytes(&mut key);
                return Ok(sb);
            }
        }
    }

    let fallback_path = app_data_dir.join(FALLBACK_KEY_FILENAME);
    if fallback_path.is_file() {
        return read_fallback_key_file(&fallback_path);
    }

    let mut raw_key = [0u8; KEY_LEN];
    getrandom::getrandom(&mut raw_key)
        .map_err(|e| StorageError::Crypto(format!("OS CSPRNG failed: {e}")))?;
    let key_hex = hex::encode(raw_key);

    let mut stored_in_keyring = false;
    if has_dbus {
        if let Ok(mut child) = Command::new("secret-tool")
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
            .stderr(Stdio::null())
            .spawn()
        {
            let write_ok = child
                .stdin
                .take()
                .is_some_and(|mut stdin| stdin.write_all(key_hex.as_bytes()).is_ok());
            if write_ok && child.wait().is_ok_and(|s| s.success()) {
                stored_in_keyring = true;
            }
        }
    }

    if !stored_in_keyring {
        tracing::warn!(
            target: "novaproxy::storage",
            "Linux Secret Service unavailable; falling back to 0600 key file at {}",
            fallback_path.display()
        );
        write_fallback_key_file(&fallback_path, &key_hex)?;
    }

    let sb = Arc::new(SecretBox::from_bytes(raw_key));
    zeroize_bytes(&mut raw_key);
    Ok(sb)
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
}
