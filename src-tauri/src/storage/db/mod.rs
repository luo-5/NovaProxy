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
use rusqlite::{params, Connection};
use std::path::Path;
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

pub(super) fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Thread-safe SQLite storage manager
#[derive(Clone)]
pub struct Database {
    pub(super) conn: Arc<Mutex<Connection>>,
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
        };
        db.initialize(true)?;
        crate::storage::atomic::set_owner_only_file_perms(path_ref);
        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{}", path_ref.display(), suffix));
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

    /// Runs SQLite PRAGMA integrity_check to detect database corruption
    pub fn check_integrity(&self) -> StorageResult<bool> {
        let conn = self.conn.lock();
        let result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        Ok(result.eq_ignore_ascii_case("ok"))
    }

    /// Backs up the SQLite database to a snapshot file using VACUUM INTO via a staged temp file
    /// so an existing known-good backup is never destroyed if backup creation fails.
    pub fn backup_database(&self, backup_path: impl AsRef<Path>) -> StorageResult<()> {
        let target = backup_path.as_ref();
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let temp_name = format!(
            "{}.tmp.{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("backup.db"),
            uuid::Uuid::new_v4()
        );
        let temp_path = target.with_file_name(temp_name);
        let temp_str = temp_path.to_string_lossy().to_string();

        let vacuum_res = {
            let conn = self.conn.lock();
            conn.execute("VACUUM INTO ?1", params![temp_str])
        };
        if let Err(err) = vacuum_res {
            let _ = std::fs::remove_file(&temp_path);
            return Err(StorageError::from(err));
        }

        let replace_res = if target.exists() {
            #[cfg(target_os = "windows")]
            {
                // Read-through via MoveFileExW by renaming temp over target
                let content = std::fs::read(&temp_path)?;
                let r = crate::storage::atomic_write_file(target, &content);
                let _ = std::fs::remove_file(&temp_path);
                r
            }
            #[cfg(not(target_os = "windows"))]
            {
                std::fs::rename(&temp_path, target)
            }
        } else {
            std::fs::rename(&temp_path, target)
        };
        if let Err(err) = replace_res {
            let _ = std::fs::remove_file(&temp_path);
            return Err(StorageError::from(err));
        }
        Ok(())
    }
}
