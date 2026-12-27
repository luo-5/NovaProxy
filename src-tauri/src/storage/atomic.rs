//! Atomic file writing utilities with temporary file staging and fsync

use std::fs::File;
use std::io::Write;
use std::path::Path;

/// Enforces owner-only permissions on directories containing sensitive state:
/// `0700` on Unix, or a protected current-user + SYSTEM DACL on Windows.
pub fn set_owner_only_dir_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(target_os = "windows")]
    {
        restrict_to_owner(path, true);
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = path;
    }
}

/// Enforces owner-only permissions on files containing sensitive credentials or keys:
/// `0600` on Unix, or a protected current-user + SYSTEM DACL on Windows.
pub fn set_owner_only_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(target_os = "windows")]
    {
        restrict_to_owner(path, false);
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = path;
    }
}

/// Returns the current process user's Windows SID (`S-1-...`) on Windows.
#[cfg(target_os = "windows")]
pub fn current_windows_user_sid() -> Option<String> {
    windows_acl::current_user_sid_string()
}

/// Applies an explicit protected SDDL DACL to `path` on Windows.
#[cfg(target_os = "windows")]
pub fn apply_windows_sddl_dacl(path: &Path, sddl: &str) -> std::io::Result<()> {
    windows_acl::apply_sddl_dacl(path, sddl)
}

#[cfg(windows)]
pub(crate) fn enforce_private_file_acl(path: &Path) -> std::io::Result<()> {
    windows_acl::apply_owner_only_dacl(path, false)
}

/// Best-effort Windows ACL restriction: replaces the DACL of `path` with a protected one granting
/// Full Access to the current user and LOCAL_SYSTEM only. Missing paths are skipped silently and
/// failures are logged instead of aborting the caller (mirrors the lenient Unix behaviour).
#[cfg(target_os = "windows")]
fn restrict_to_owner(path: &Path, container: bool) {
    if !path.exists() {
        return;
    }
    if let Err(e) = windows_acl::apply_owner_only_dacl(path, container) {
        tracing::warn!(
            target: "novaproxy::storage",
            "Failed to apply owner-only ACL to {}: {}",
            path.display(),
            e
        );
    }
}

/// Atomically writes `content` to `path` with owner-only (`0600` on Unix) permissions set before publish.
pub fn atomic_write_private_file(path: impl AsRef<Path>, content: &[u8]) -> std::io::Result<()> {
    atomic_write_file_impl(path.as_ref(), content, true)
}

/// Atomically writes `content` to `path` using temporary file staging and fsync:
/// 1. Writes to a unique temporary sibling of the target
/// 2. Flushes and calls `sync_all()` on the file descriptor
/// 3. Safely renames the temporary file to `target`
/// 4. Cleans up temporary file if any step fails
pub fn atomic_write_file(path: impl AsRef<Path>, content: &[u8]) -> std::io::Result<()> {
    atomic_write_file_impl(path.as_ref(), content, false)
}

fn atomic_write_file_impl(target: &Path, content: &[u8], owner_only: bool) -> std::io::Result<()> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            if owner_only {
                set_owner_only_dir_perms(parent);
            }
        }
    }

    // Preserve the runtime-config prefix for orphan cleanup. A valid export
    // name can already consume most of a filesystem's 255-byte component.
    let suffix = format!(".tmp.{}", uuid::Uuid::new_v4());
    let prefix = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|name| name.len() + suffix.len() <= 255)
        .unwrap_or("novaproxy");
    let temp_name = format!("{prefix}{suffix}");
    let temp_path = target.with_file_name(temp_name);

    // Never follow or clean up a pre-existing temporary path. Apply private
    // permissions before writing data, without chmod on the published path.
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        if owner_only {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            #[cfg(windows)]
            enforce_private_file_acl(&temp_path)?;
        }
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&temp_path);
        return Err(e);
    }

    // Atomically replace target without ever deleting the existing target first.
    // On Windows, transient antivirus/reader handles may cause `rename` to fail briefly,
    // so retry with `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` and short backoff.
    let replace_res = replace_file_safely(&temp_path, target);
    if let Err(e) = replace_res {
        let _ = std::fs::remove_file(&temp_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn replace_file_safely(temp_path: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    let src_wide: Vec<u16> = temp_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    if src_wide[..src_wide.len() - 1].contains(&0) || dst_wide[..dst_wide.len() - 1].contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "NUL in file path",
        ));
    }
    let mut last_err = None;
    for attempt in 0..6u32 {
        // SAFETY: both vectors contain one trailing NUL and are held for the synchronous call.
        let ok = unsafe {
            MoveFileExW(
                src_wide.as_ptr(),
                dst_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        last_err = Some(std::io::Error::last_os_error());
        std::thread::sleep(std::time::Duration::from_millis(
            10 * (1u64 << attempt.min(4)),
        ));
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("MoveFileExW failed")))
}

#[cfg(not(target_os = "windows"))]
pub fn replace_file_safely(temp_path: &Path, target: &Path) -> std::io::Result<()> {
    std::fs::rename(temp_path, target)
}

/// Owner-only ACL enforcement on Windows through raw Win32 FFI (no additional crates).
///
/// Directories and files holding node credentials get a *protected* DACL that grants Full Access
/// to the current user and to LOCAL_SYSTEM (services, backup tooling) only. Other local accounts
/// are denied even when a permissive parent ACL would otherwise be inherited, which is the
/// Windows counterpart of the Unix `0700` / `0600` modes applied above.
#[cfg(target_os = "windows")]
mod windows_acl {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    // Win32 ABI types (Windows SDK names are quoted so the declarations below can be checked
    // against the corresponding API signatures).
    /// Win32 `HANDLE` (opaque kernel object handle).
    type Handle = *mut c_void;
    /// Win32 `HLOCAL` (pointer allocated by `LocalAlloc`).
    type LocalPtr = *mut c_void;
    /// Win32 `PACL`.
    type AclPtr = *mut c_void;
    /// Win32 `PSECURITY_DESCRIPTOR` (self-relative security descriptor).
    type SecurityDescriptorPtr = *mut c_void;
    /// Win32 `PSID`.
    type SidPtr = *mut c_void;
    /// Win32 `BOOL` (`0` = failure).
    type WinBool = i32;
    /// Win32 `DWORD` (unsigned 32-bit).
    type Dword = u32;
    /// Win32 `LPCWSTR` (NUL-terminated UTF-16 input string).
    type WideStrPtr = *const u16;
    /// Win32 `LPWSTR` (NUL-terminated UTF-16 output string).
    type WideStringPtr = *mut u16;

    /// `TOKEN_QUERY` access right for the process token.
    const TOKEN_QUERY: Dword = 0x0008;
    /// `TOKEN_INFORMATION_CLASS::TokenUser`.
    const TOKEN_INFORMATION_CLASS_TOKEN_USER: i32 = 1;
    /// `SDDL_REVISION_1`.
    const SDDL_REVISION_1: Dword = 1;
    /// `SE_OBJECT_TYPE::SE_FILE_OBJECT` for file system paths.
    const SE_FILE_OBJECT: i32 = 1;
    /// `SECURITY_INFORMATION::DACL_SECURITY_INFORMATION`.
    const DACL_SECURITY_INFORMATION: Dword = 0x0000_0004;
    /// `SECURITY_INFORMATION::PROTECTED_DACL_SECURITY_INFORMATION`.
    const PROTECTED_DACL_SECURITY_INFORMATION: Dword = 0x8000_0000;
    /// `ERROR_SUCCESS`.
    const ERROR_SUCCESS: Dword = 0;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h_object: Handle) -> WinBool;
        fn LocalFree(h_mem: LocalPtr) -> LocalPtr;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: Dword,
            token_handle: *mut Handle,
        ) -> WinBool;
        fn GetTokenInformation(
            token_handle: Handle,
            token_information_class: i32,
            token_information: *mut c_void,
            token_information_length: Dword,
            return_length: *mut Dword,
        ) -> WinBool;
        fn ConvertSidToStringSidW(sid: SidPtr, string_sid: *mut WideStringPtr) -> WinBool;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: WideStrPtr,
            string_sd_revision: Dword,
            security_descriptor: *mut SecurityDescriptorPtr,
            security_descriptor_size: *mut Dword,
        ) -> WinBool;
        fn GetSecurityDescriptorDacl(
            security_descriptor: SecurityDescriptorPtr,
            dacl_present: *mut WinBool,
            dacl: *mut AclPtr,
            dacl_defaulted: *mut WinBool,
        ) -> WinBool;
        fn SetNamedSecurityInfoW(
            object_name: WideStrPtr,
            object_type: i32,
            security_info: Dword,
            psid_owner: SidPtr,
            psid_group: SidPtr,
            p_dacl: AclPtr,
            p_sacl: AclPtr,
        ) -> Dword;
    }

    /// Closes a Win32 `Handle` on drop so every early return still releases it.
    struct WinHandle(Handle);

    impl Drop for WinHandle {
        fn drop(&mut self) {
            // SAFETY: the handle was returned by a successful `OpenProcessToken` and is closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// Releases a `LocalAlloc` buffer (SID text or self-relative security descriptor) on drop.
    struct LocalMem(LocalPtr);

    impl Drop for LocalMem {
        fn drop(&mut self) {
            // SAFETY: `LocalFree` is the deallocator documented for the Win32 APIs that produced
            // both kinds of wrapped pointer.
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    /// Returns the current process user's SID as an `S-1-...` string.
    pub(super) fn current_user_sid_string() -> Option<String> {
        // SAFETY: every return value is checked before its output is used. `token` is closed by
        // `WinHandle` and the `LocalAlloc`ated SID text is released by `LocalMem`, so neither
        // resource leaks on any path below.
        unsafe {
            let mut token: Handle = std::ptr::null_mut();
            let opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token);
            if opened == 0 || token.is_null() {
                return None;
            }
            let _token_guard = WinHandle(token);

            // `TOKEN_USER` starts with `SID_AND_ATTRIBUTES`, so the first pointer-sized word of
            // the returned buffer is the user's `SidPtr`; the SID bytes follow inline behind it.
            // 32 machine words cover the largest possible SID on 32-bit and 64-bit targets.
            let mut buffer = [0usize; 32];
            let mut returned: Dword = 0;
            let buffer_len = std::mem::size_of::<[usize; 32]>() as Dword;
            let queried = GetTokenInformation(
                token,
                TOKEN_INFORMATION_CLASS_TOKEN_USER,
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer_len,
                &mut returned,
            );
            if queried == 0
                || returned < std::mem::size_of::<SidPtr>() as Dword
                || returned > buffer_len
            {
                return None;
            }
            let sid: SidPtr = buffer[0] as SidPtr;
            if sid.is_null() {
                return None;
            }

            let mut sid_text: WideStringPtr = std::ptr::null_mut();
            let converted = ConvertSidToStringSidW(sid, &mut sid_text);
            if converted == 0 || sid_text.is_null() {
                return None;
            }
            let _sid_text_guard = LocalMem(sid_text.cast::<c_void>());
            Some(read_wide_string(sid_text))
        }
    }

    /// Copies a NUL-terminated UTF-16 string owned by a Win32 API into an owned `String`.
    ///
    /// # Safety
    ///
    /// `ptr` must be non-null and address a valid, NUL-terminated UTF-16 buffer.
    // SAFETY: only called with a live ConvertSidToStringSidW allocation.
    unsafe fn read_wide_string(ptr: WideStringPtr) -> String {
        // SAFETY: the caller guarantees a valid NUL-terminated buffer; the scan stops at the
        // terminator, so every read stays inside that buffer.
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    fn wide_null_terminated(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Applies a protected DACL granting Full Access to the current user and LOCAL_SYSTEM only.
    /// `container` adds object/container inheritance so items created inside a directory inherit
    /// the same restriction. Never panics; every failure is reported as an `io::Error`.
    pub(super) fn apply_owner_only_dacl(path: &Path, container: bool) -> std::io::Result<()> {
        let Some(sid) = current_user_sid_string() else {
            return Err(std::io::Error::other("failed to resolve current user SID"));
        };
        let inherit = if container { "OICI" } else { "" };
        let sddl = format!("D:P(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)");
        apply_sddl_dacl(path, &sddl)
    }

    pub(super) fn apply_sddl_dacl(path: &Path, sddl: &str) -> std::io::Result<()> {
        let sddl_wide = wide_null_terminated(sddl);
        let path_wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        if sddl.contains('\0') || path_wide[..path_wide.len() - 1].contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "NUL in ACL input",
            ));
        }
        // SAFETY: `sddl_wide` and `path_wide` are valid NUL-terminated UTF-16 buffers that stay
        // alive for every call. Each return value is checked; `sd` (allocated with `LocalAlloc`)
        // is released by `LocalMem`, and the DACL handed to `SetNamedSecurityInfoW` points inside
        // `sd`, which is still alive at that point.
        unsafe {
            let mut sd: SecurityDescriptorPtr = std::ptr::null_mut();
            let converted = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            );
            if converted == 0 || sd.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let _sd_guard = LocalMem(sd);

            let mut dacl_present: WinBool = 0;
            let mut dacl: AclPtr = std::ptr::null_mut();
            let mut dacl_defaulted: WinBool = 0;
            let extracted =
                GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted);
            if extracted == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if dacl_present == 0 || dacl.is_null() {
                return Err(std::io::Error::other("security descriptor has no DACL"));
            }

            let status = SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            if status != ERROR_SUCCESS {
                return Err(std::io::Error::from_raw_os_error(status as i32));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_accepts_a_valid_long_name_and_rolls_back_failed_replacement() {
        let root = crate::test_support::WorkDir::new();
        let path = root.0.join(format!("{}.json", "界".repeat(75)));
        std::fs::write(&path, b"initial").unwrap();
        atomic_write_file(&path, b"changed").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"changed");
        let dir = root.0.join("existing");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("sentinel"), b"old").unwrap();
        assert!(atomic_write_file(&dir, b"rejected").is_err());
        assert_eq!(std::fs::read(dir.join("sentinel")).unwrap(), b"old");
        assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 2);
    }

    #[test]
    fn test_atomic_write_file_creation_and_overwrite() {
        let temp_dir = std::env::temp_dir().join("novaproxy_atomic_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let test_file = temp_dir.join("test_file.txt");

        let data1 = b"Hello NovaProxy Phase P6!";
        atomic_write_file(&test_file, data1).expect("write file 1");
        assert_eq!(std::fs::read(&test_file).unwrap(), data1);

        let data2 = b"Overwritten atomically with new data!";
        atomic_write_file(&test_file, data2).expect("overwrite file 2");
        assert_eq!(std::fs::read(&test_file).unwrap(), data2);

        let _ = std::fs::remove_file(&test_file);
    }

    #[cfg(unix)]
    #[test]
    fn test_private_write_sets_owner_only_dir_and_file_modes() {
        use std::os::unix::fs::PermissionsExt;

        fn mode_of(path: &Path) -> u32 {
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777
        }

        let temp_dir =
            std::env::temp_dir().join(format!("novaproxy_private_perms_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let runtime_dir = temp_dir.join("runtime");
        let config = runtime_dir.join("runtime_sing-box.json");

        atomic_write_private_file(&config, b"{}").expect("private atomic write");
        assert_eq!(std::fs::read(&config).unwrap(), b"{}");
        assert_eq!(mode_of(&runtime_dir), 0o700);
        assert_eq!(mode_of(&config), 0o600);

        set_owner_only_dir_perms(&temp_dir);
        set_owner_only_file_perms(&config);
        assert_eq!(mode_of(&temp_dir), 0o700);
        assert_eq!(mode_of(&config), 0o600);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(target_os = "windows")]
    fn icacls_report(path: &Path) -> Option<String> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_owner_only_perms_restrict_acl_to_current_user() {
        let base =
            std::env::temp_dir().join(format!("novaproxy_owner_only_acl_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).expect("create temp dir");
        let file = base.join("runtime_sing-box.json");
        std::fs::write(&file, b"{}").expect("write temp file");

        set_owner_only_dir_perms(&base);
        set_owner_only_file_perms(&file);
        windows_acl::apply_owner_only_dacl(&base, true).expect("apply directory DACL");
        windows_acl::apply_owner_only_dacl(&file, false).expect("apply file DACL");

        // `icacls` prints account names, which are localized on non-English Windows; compare
        // against the well-known names/SIDs we can recognize and skip the check if it is missing.
        for path in [&base, &file] {
            let Some(report) = icacls_report(path) else {
                continue;
            };
            let report = report.to_ascii_lowercase();
            let grants_broad_group = report.contains("builtin\\users")
                || report.contains("everyone")
                || report.contains("s-1-1-0");
            assert!(
                !grants_broad_group,
                "unexpected broad group grant in icacls output: {report}"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
