//! GUI and CLI have separate process locks but may share one WAL database.
//! Only empty datagrams cross this boundary. The database remains authoritative.
use super::Database;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

// Linux sockaddr_un has only 108 bytes including the trailing NUL. Use the
// original private directory through its fd and keep it open for the syscall.
fn with_socket_address<T>(path: &Path, op: impl FnOnce(&Path) -> Option<T>) -> Option<T> {
    #[cfg(target_os = "linux")]
    if path.as_os_str().len() >= 108 {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let dir = fs::File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path.parent()?)
            .ok()?;
        let short =
            PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(path.file_name()?);
        return op(&short);
    }
    op(path)
}

pub(crate) struct SubscriptionPeer {
    task: tokio::task::JoinHandle<()>,
    path: PathBuf,
    inode: u64,
}

impl Drop for SubscriptionPeer {
    fn drop(&mut self) {
        self.task.abort();
        if self
            .path
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_socket() && m.ino() == self.inode)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Database {
    fn subscription_socket(&self, daemon: bool) -> Option<PathBuf> {
        let path = self.db_path.as_ref()?;
        let dir = path.parent()?.symlink_metadata().ok()?;
        let file = path.symlink_metadata().ok()?;
        if !dir.is_dir() || dir.mode() & 0o077 != 0 || !file.is_file() || file.uid() != dir.uid() {
            return None;
        }
        let mut name = path.as_os_str().to_owned();
        name.push(if daemon { ".sub-cli" } else { ".sub-gui" });
        Some(name.into())
    }

    pub(crate) fn listen_for_subscription_changes(&self, daemon: bool) -> Option<SubscriptionPeer> {
        let path = self.subscription_socket(daemon)?;
        // Never replace a regular file, symlink or a live scheduler's socket.
        if let Ok(meta) = path.symlink_metadata() {
            if !meta.file_type().is_socket() {
                return None;
            }
            let probe = UnixDatagram::unbound().ok()?;
            probe.set_nonblocking(true).ok()?;
            let err = with_socket_address(&path, |addr| probe.connect(addr).err())?;
            if err.kind() != ErrorKind::ConnectionRefused {
                return None;
            }
            fs::remove_file(&path).ok()?;
        }
        let socket = with_socket_address(&path, |addr| tokio::net::UnixDatagram::bind(addr).ok())?;
        let inode = path.symlink_metadata().ok()?.ino();
        let _ = self.subscription_daemon.set(daemon);
        let changed = self.subscriptions_tx.clone();
        let task = tokio::spawn(async move {
            while let Ok(size) = socket.recv(&mut [0]).await {
                if size == 0 {
                    changed.send_replace(());
                }
            }
        });
        Some(SubscriptionPeer { task, path, inode })
    }

    pub(super) fn wake_subscription_peer(&self) {
        if self.db_path.is_none() {
            return;
        }
        // An offline CLI operation has no listener and must notify both roles.
        for daemon in [false, true] {
            if self.subscription_daemon.get() == Some(&daemon) {
                continue;
            }
            let Some(path) = self.subscription_socket(daemon) else {
                continue;
            };
            if !path
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_socket())
            {
                continue;
            }
            if let Ok(sender) = UnixDatagram::unbound() {
                if sender.set_nonblocking(true).is_ok() {
                    // A full queue already has a wakeup pending.
                    let _ = with_socket_address(&path, |addr| sender.send_to(&[], addr).ok());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::secrets::SecretBox;
    use std::sync::Arc;
    use tokio::time::{timeout, Duration};

    #[tokio::test]
    async fn independent_connections_wake_idle_schedulers_after_commit() {
        let dir =
            std::env::temp_dir().join(format!("nv-{:016x}", uuid::Uuid::new_v4().as_u128() as u64));
        check_scheduler_wakeups(dir).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn long_private_directory_supports_scheduler_wakeups() {
        let dir =
            std::env::temp_dir().join(format!("nv-{}-{}", "x".repeat(108), uuid::Uuid::new_v4()));
        assert!(dir.as_os_str().len() >= 108);
        check_scheduler_wakeups(dir).await;
    }

    async fn check_scheduler_wakeups(dir: PathBuf) {
        let db_path = dir.join("n.db");
        let key = Arc::new(SecretBox::generate().unwrap());
        let open = || Database::open_with_secrets(&db_path, key.clone()).unwrap();
        let gui = open();
        let cli = open();
        let offline = open();
        let mut gui_changes = gui.subscription_changes();
        let mut cli_changes = cli.subscription_changes();
        let gui_path = gui.subscription_socket(false).unwrap();
        fs::write(&gui_path, b"other").unwrap();
        assert!(gui.listen_for_subscription_changes(false).is_none());
        assert_eq!(fs::read(&gui_path).unwrap(), b"other");
        fs::remove_file(&gui_path).unwrap();
        drop(with_socket_address(&gui_path, |addr| UnixDatagram::bind(addr).ok()).unwrap());
        let gui_peer = gui.listen_for_subscription_changes(false).unwrap();
        assert!(offline.listen_for_subscription_changes(false).is_none());
        let cli_peer = cli.listen_for_subscription_changes(true).unwrap();
        assert!(gui.refresh_schedule().unwrap().is_empty());
        let sub = serde_json::from_value(serde_json::json!({
            "id":"s","name":"example","url":"https://example.invalid","update_interval_mins":10
        }))
        .unwrap();
        let limit = Duration::from_secs(3);
        cli.upsert_subscription(&sub).unwrap();
        timeout(limit, gui_changes.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            gui.refresh_schedule().unwrap(),
            vec![("s".to_owned(), 10, 0)]
        );
        cli_changes.borrow_and_update();
        gui.delete_subscription("s").unwrap();
        timeout(limit, cli_changes.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(cli.refresh_schedule().unwrap().is_empty());
        gui_changes.borrow_and_update();
        offline.upsert_subscription(&sub).unwrap();
        timeout(limit, gui_changes.changed())
            .await
            .unwrap()
            .unwrap();
        timeout(limit, cli_changes.changed())
            .await
            .unwrap()
            .unwrap();
        drop((gui_peer, cli_peer, gui, cli, offline));
        assert!(!gui_path.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
