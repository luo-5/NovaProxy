mod groups;
mod latency;
mod migrations;
mod nodes;
mod routing;
mod settings;
mod subscriptions;
#[cfg(test)]
mod tests;

use parking_lot::Mutex;
use rusqlite::{params, Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Entity not found: {0}")]
    NotFound(String),
}

pub type StorageResult<T> = Result<T, StorageError>;

struct TempFileCleanupGuard(Option<PathBuf>);
impl TempFileCleanupGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn cleanup_stale_backup_temps(target: &Path) {
    let Some(parent) = target.parent() else {
        return;
    };
    let Some(base_name) = target.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix = format!("{base_name}.tmp.");
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(s) = name.to_str() {
            if s.starts_with(&prefix) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

fn run_integrity_check_on_conn(conn: &Connection) -> StorageResult<bool> {
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut messages = Vec::new();
    for r in rows {
        messages.push(r?);
    }
    Ok(messages.len() == 1 && messages[0].eq_ignore_ascii_case("ok"))
}

/// Thread-safe SQLite storage manager
#[derive(Clone)]
pub struct Database {
    pub(super) conn: Arc<Mutex<Connection>>,
    db_path: Option<PathBuf>,
}

impl Database {
    /// Opens or creates the SQLite database at the given file path and applies pending migrations
    pub fn open(path: impl AsRef<Path>) -> StorageResult<Self> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
                crate::storage::atomic::set_owner_only_dir_perms(parent);
            }
        }
        let conn = Connection::open(path_ref)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: Some(path_ref.to_path_buf()),
        };
        db.initialize(true)?;
        crate::storage::atomic::set_owner_only_file_perms(path_ref);
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{}", path_ref.display(), suffix));
            if sidecar.exists() {
                crate::storage::atomic::set_owner_only_file_perms(&sidecar);
            }
        }
        Ok(db)
    }

    /// Opens an in-memory SQLite database (useful for testing)
    pub fn open_in_memory() -> StorageResult<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: None,
        };
        db.initialize(false)?;
        Ok(db)
    }

    fn initialize(&self, persistent: bool) -> StorageResult<()> {
        let mut conn = self.conn.lock();
        if persistent {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -4000;
                 PRAGMA foreign_keys = ON;
                 PRAGMA busy_timeout = 5000;",
            )?;
        } else {
            conn.execute_batch(
                "PRAGMA temp_store = MEMORY;
                 PRAGMA foreign_keys = ON;
                 PRAGMA busy_timeout = 5000;",
            )?;
        }

        migrations::run_migrations(&mut conn)
    }

    fn open_readonly_connection(&self) -> Option<Connection> {
        let path = self.db_path.as_ref()?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        let _ = conn.execute_batch("PRAGMA busy_timeout = 5000;");
        Some(conn)
    }

    /// Returns the list of applied migration versions
    pub fn applied_migrations(&self) -> StorageResult<Vec<i32>> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare("SELECT version FROM schema_migrations ORDER BY version ASC")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        let mut versions = Vec::new();
        for v in rows {
            versions.push(v?);
        }
        Ok(versions)
    }

    /// Runs SQLite `PRAGMA integrity_check` (using a detached read-only WAL connection when
    /// available so foreground IPC calls are never stalled by full-database scanning).
    pub fn check_integrity(&self) -> StorageResult<bool> {
        if let Some(ro_conn) = self.open_readonly_connection() {
            return run_integrity_check_on_conn(&ro_conn);
        }
        let conn = self.conn.lock();
        run_integrity_check_on_conn(&conn)
    }

    /// Backs up the SQLite database to a snapshot file using `VACUUM INTO` via a staged temp file
    /// with owner-only (`0600` on Unix) permissions and zero-copy atomic replacement.
    pub fn backup_database(&self, backup_path: impl AsRef<Path>) -> StorageResult<()> {
        let target = backup_path.as_ref();
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        cleanup_stale_backup_temps(target);

        let temp_name = format!(
            "{}.tmp.{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("backup.db"),
            uuid::Uuid::new_v4()
        );
        let temp_path = target.with_file_name(temp_name);
        let temp_str = temp_path.to_str().ok_or_else(|| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Backup path must be valid UTF-8 for SQLite VACUUM INTO",
            ))
        })?;
        let mut temp_guard = TempFileCleanupGuard(Some(temp_path.clone()));

        // Prefer a detached read-only WAL connection so VACUUM INTO does not hold self.conn
        if let Some(ro_conn) = self.open_readonly_connection() {
            ro_conn.execute("VACUUM INTO ?1", params![temp_str])?;
        } else {
            let conn = self.conn.lock();
            conn.execute("VACUUM INTO ?1", params![temp_str])?;
        }

        // Enforce owner-only permissions before publishing the snapshot
        crate::storage::atomic::set_owner_only_file_perms(&temp_path);
        crate::storage::atomic::replace_file_safely(&temp_path, target)?;
        temp_guard.disarm();
        crate::storage::atomic::set_owner_only_file_perms(target);
        Ok(())
    }
}
