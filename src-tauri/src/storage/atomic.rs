//! Atomic file writing utilities with temporary file staging and fsync

use std::fs::File;
use std::io::Write;
use std::path::Path;

/// Enforces owner-only (`0700`) permissions on Unix directories containing sensitive state.
pub fn set_owner_only_dir_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Enforces owner-only (`0600`) permissions on Unix files containing sensitive credentials or keys.
pub fn set_owner_only_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Atomically writes `content` to `path` with owner-only (`0600` on Unix) permissions set before publish.
pub fn atomic_write_private_file(path: impl AsRef<Path>, content: &[u8]) -> std::io::Result<()> {
    atomic_write_file_impl(path.as_ref(), content, true)
}

/// Atomically writes `content` to `path` using temporary file staging and fsync:
/// 1. Writes to `{path}.tmp.{uuid}`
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

    let temp_name = format!(
        "{}.tmp.{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        uuid::Uuid::new_v4()
    );
    let temp_path = target.with_file_name(temp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&temp_path)?;
        if owner_only {
            set_owner_only_file_perms(&temp_path);
        }
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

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
    if owner_only {
        set_owner_only_file_perms(target);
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

    let mut last_err = None;
    for attempt in 0..6u32 {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
