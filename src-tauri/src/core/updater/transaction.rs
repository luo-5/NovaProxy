//! Same-directory staging and a single, transaction-scoped rollback slot.
//! The trusted digest lives in this transaction, never in a sidecar that
//! could be substituted along with the backup.
use super::{
    compute_file_sha256, core_update::invalidate_version_cache, verify_core_binary_exec,
    UpdaterError,
};
use crate::{model::CoreType, storage::atomic::replace_file_safely};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct Download(PathBuf);
impl Drop for Download {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        // Only remove the now-empty directory created for this download.
        if let Some(dir) = self.0.parent().filter(|dir| {
            dir.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with("novaproxy_updater_"))
        }) {
            let _ = fs::remove_dir(dir);
        }
    }
}

fn copy_private(from: &Path, to: PathBuf) -> io::Result<Scratch> {
    let mut source = File::open(from)?;
    let mut options = File::options();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o700);
    }
    let mut dest = options.open(&to)?;
    let guard = Scratch(to);
    io::copy(&mut source, &mut dest)?;
    dest.sync_all()?;
    Ok(guard)
}

fn verify(path: &Path, expected: &str) -> Result<(), UpdaterError> {
    verify_regular(path)?;
    let actual = compute_file_sha256(path)?;
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(UpdaterError::ChecksumMismatch {
            expected: expected.to_owned(),
            actual,
        })
    }
}

pub(crate) struct StagedBinary {
    target: PathBuf,
    staging: Scratch,
    digest: String,
}

impl StagedBinary {
    pub(crate) async fn prepare(
        core: CoreType,
        target: &Path,
        candidate: &Path,
        expected: Option<&str>,
    ) -> Result<Self, UpdaterError> {
        if candidate == target {
            return Err(io::Error::other("候选路径与安装路径重复").into());
        }
        let source = Download(candidate.to_owned());
        let target = target.to_owned();
        // Move ownership into the worker so cancellation cannot leave a late copy behind.
        let staged = tokio::task::spawn_blocking(move || -> Result<_, UpdaterError> {
            let dir = target.parent().unwrap_or(Path::new("."));
            fs::create_dir_all(dir)?;
            let path = dir.join(format!(
                ".{}.{}.staging{}",
                core,
                uuid::Uuid::new_v4(),
                std::env::consts::EXE_SUFFIX
            ));
            let staging = copy_private(&source.0, path)?;
            let digest = compute_file_sha256(&staging.0)?;
            Ok(Self {
                target,
                staging,
                digest,
            })
        })
        .await
        .map_err(io::Error::other)??;
        if let Some(expected) = expected.map(str::trim).filter(|s| !s.is_empty()) {
            if !staged.digest.eq_ignore_ascii_case(expected) {
                return Err(UpdaterError::ChecksumMismatch {
                    expected: expected.to_owned(),
                    actual: staged.digest,
                });
            }
        }
        verify_core_binary_exec(core, staged.path())
            .await
            .map_err(|reason| UpdaterError::VerificationFailedRolledBack { core, reason })?;
        Ok(staged)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.staging.0
    }

    // Do the potentially large reads while the old instance is still serving.
    pub(crate) async fn protect_previous(
        self,
        installed: Option<PathBuf>,
    ) -> Result<BinarySwap, UpdaterError> {
        tokio::task::spawn_blocking(move || {
            let parent = self.target.parent().unwrap_or(Path::new("."));
            // Serialize updates across processes and across cores sharing cores.lock.json.
            let lock = File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .open(parent.join(".update.lock"))?;
            lock.try_lock().map_err(io::Error::other)?;
            let previous = if self.target.try_exists()? {
                verify_regular(&self.target)?;
                let digest = compute_file_sha256(&self.target)?;
                let name = self.target.file_name().unwrap().to_string_lossy();
                let slot = parent.join(format!(".{name}.rollback"));
                // A crash before publication releases the lock but leaves a copy of
                // the installed binary. Reclaim only that verified duplicate. After
                // publication a different slot may be the only working version.
                match verify(&slot, &digest) {
                    Ok(()) => fs::remove_file(&slot)?,
                    Err(UpdaterError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                // A hard link preserves file capabilities on Linux. Copy on
                // filesystems without hard links, never follow an occupied slot.
                let file = match fs::hard_link(&self.target, &slot) {
                    Ok(()) => Scratch(slot),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(e.into()),
                    Err(_) => copy_private(&self.target, slot)?,
                };
                verify(&file.0, &digest)?;
                Previous::Override { file, digest }
            } else if let Some(path) = installed.filter(|p| p.is_file()) {
                // First user override. Removing it reveals the read-only bundled binary.
                verify_regular(&path)?;
                let digest = compute_file_sha256(&path)?;
                Previous::Bundled { path, digest }
            } else {
                Previous::Absent
            };
            verify(self.path(), &self.digest)?;
            Ok(BinarySwap {
                staged: self,
                previous,
                _lock: lock,
            })
        })
        .await
        .map_err(io::Error::other)?
    }
}

fn verify_regular(path: &Path) -> io::Result<()> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::other("更新文件不是常规文件"));
    }
    Ok(())
}

enum Previous {
    Absent,
    Bundled { path: PathBuf, digest: String },
    Override { file: Scratch, digest: String },
}

pub(crate) struct BinarySwap {
    staged: StagedBinary,
    previous: Previous,
    _lock: File,
}

impl BinarySwap {
    pub(crate) fn digest(&self) -> &str {
        &self.staged.digest
    }

    pub(crate) fn publish(&mut self) -> Result<(), UpdaterError> {
        replace_file_safely(self.staged.path(), &self.staged.target)?;
        invalidate_version_cache(&self.staged.target);
        Ok(())
    }

    pub(crate) fn has_previous(&self) -> bool {
        !matches!(self.previous, Previous::Absent)
    }

    pub(crate) async fn restore(self) -> Result<(), UpdaterError> {
        tokio::task::spawn_blocking(move || self.restore_blocking())
            .await
            .map_err(io::Error::other)?
    }

    fn restore_blocking(&self) -> Result<(), UpdaterError> {
        let target = &self.staged.target;
        match &self.previous {
            Previous::Override { file, digest } => {
                verify(&file.0, digest)?;
                replace_file_safely(&file.0, target)?;
            }
            Previous::Bundled { path, digest } => {
                verify(path, digest)?;
                fs::remove_file(target)?;
            }
            Previous::Absent => fs::remove_file(target)?,
        }
        invalidate_version_cache(target);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(root: &Path) -> StagedBinary {
        let staging = Scratch(root.join("stage"));
        fs::write(&staging.0, b"new").unwrap();
        StagedBinary {
            digest: compute_file_sha256(&staging.0).unwrap(),
            target: root.join("core"),
            staging,
        }
    }

    #[tokio::test]
    async fn interrupted_swap_reclaims_only_a_verified_duplicate_under_lock() {
        let root = crate::test_support::WorkDir::new();
        let target = root.0.join("core");
        let slot = root.0.join(".core.rollback");
        fs::write(&target, b"installed").unwrap();
        fs::write(&slot, b"installed").unwrap();
        let lock = File::create(root.0.join(".update.lock")).unwrap();
        lock.try_lock().unwrap();
        assert!(candidate(&root.0).protect_previous(None).await.is_err());
        assert_eq!(fs::read(&slot).unwrap(), b"installed");
        drop(lock);

        let mut swap = candidate(&root.0).protect_previous(None).await.unwrap();
        assert_eq!(fs::read(&slot).unwrap(), b"installed");
        swap.publish().unwrap();
        swap.restore().await.unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"installed");
        assert!(!slot.exists());

        fs::write(&slot, b"previous session").unwrap();
        assert!(matches!(
            candidate(&root.0).protect_previous(None).await,
            Err(UpdaterError::ChecksumMismatch { .. })
        ));
        assert_eq!(fs::read(&slot).unwrap(), b"previous session");
        fs::remove_file(&slot).unwrap();
        fs::create_dir(&slot).unwrap();
        assert!(candidate(&root.0).protect_previous(None).await.is_err());
        assert!(slot.is_dir());
        assert_eq!(fs::read(&target).unwrap(), b"installed");
    }

    #[tokio::test]
    async fn modified_backup_is_never_restored_or_kept_as_a_version() {
        let root = crate::test_support::WorkDir::new();
        let target = root.0.join("core");
        let slot = root.0.join(".core.rollback");
        fs::write(&target, b"old").unwrap();
        let mut swap = candidate(&root.0).protect_previous(None).await.unwrap();
        swap.publish().unwrap();
        assert_eq!(fs::read(&slot).unwrap(), b"old");
        fs::write(&slot, b"bad").unwrap();
        assert!(matches!(
            swap.restore().await,
            Err(UpdaterError::ChecksumMismatch { .. })
        ));
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert!(!slot.exists());
    }

    #[tokio::test]
    async fn first_override_reveals_only_the_verified_bundle_on_rollback() {
        let root = crate::test_support::WorkDir::new();
        let bundled = root.0.join("bundled");
        fs::write(&bundled, b"old").unwrap();
        let mut swap = candidate(&root.0)
            .protect_previous(Some(bundled.clone()))
            .await
            .unwrap();
        swap.publish().unwrap();
        swap.restore().await.unwrap();
        assert!(!root.0.join("core").exists());
        assert_eq!(fs::read(&bundled).unwrap(), b"old");
        let mut swap = candidate(&root.0)
            .protect_previous(Some(bundled.clone()))
            .await
            .unwrap();
        swap.publish().unwrap();
        fs::write(&bundled, b"bad").unwrap();
        assert!(swap.restore().await.is_err());
        assert_eq!(fs::read(root.0.join("core")).unwrap(), b"new");
    }

    #[tokio::test]
    async fn candidate_modified_by_check_cannot_replace_target() {
        let root = crate::test_support::WorkDir::new();
        let staged = candidate(&root.0);
        fs::write(&staged.target, b"old").unwrap();
        fs::write(staged.path(), b"bad").unwrap();
        assert!(matches!(
            staged.protect_previous(None).await,
            Err(UpdaterError::ChecksumMismatch { .. })
        ));
        assert_eq!(fs::read(root.0.join("core")).unwrap(), b"old");
        assert!(!root.0.join(".core.rollback").exists());
        assert!(!root.0.join("stage").exists());
    }
}
