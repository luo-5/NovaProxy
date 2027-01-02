mod backup;
mod expectations;
pub(crate) use expectations::SimulationInputs;
mod groups;
mod latency;
mod migrations;
mod nodes;
mod routing;
mod settings;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod subscription_peer;
mod subscriptions;
#[cfg(test)]
mod tests;
mod traffic;

pub use subscriptions::SubscriptionRefreshPlan;
#[cfg(feature = "gui")]
pub(crate) use subscriptions::STALE_PREVIEW;
pub use traffic::{TrafficDailyRecord, TrafficDelta, TrafficStatsSummary};

use crate::storage::secrets::{init_or_load_master_key, is_encrypted, SecretBox};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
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
    #[error("Secret encryption error: {0}")]
    Crypto(String),
    #[error("Entity not found: {0}")]
    NotFound(String),
}

pub type StorageResult<T> = Result<T, StorageError>;

const PRE_ENCRYPT_BACKUP_FILENAME: &str = "novaproxy.pre-encrypt.backup.db";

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

fn cleanup_stale_backup_temps(target: &Path, prefix: &str) {
    let Some(parent) = target.parent() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        // A user backup can itself be named "copy.db.tmp.other.db".
        // Another process may also be writing its own VACUUM snapshot.
        let Some(suffix) = name.to_str().and_then(|n| n.strip_prefix(prefix)) else {
            continue;
        };
        if suffix.len() != 36 || uuid::Uuid::parse_str(suffix).is_err() {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .filter(|meta| meta.is_file())
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| time.elapsed().ok())
            .is_some_and(|age| age >= std::time::Duration::from_secs(24 * 60 * 60));
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn has_settings_table(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'settings')",
        [],
        |r| r.get::<_, i64>(0),
    )
    .is_ok_and(|v| v != 0)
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

fn open_integrity_connection(path: &Path) -> StorageResult<Connection> {
    // SQLite can skip CHECK constraints on a file opened SQLITE_OPEN_READ_ONLY.
    // Open an existing file without CREATE, then forbid SQL mutations before
    // inspecting it. This connection is private to this call.
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    // SQLite may silently fall back to read-only access on read-only media.
    if conn.is_readonly(rusqlite::DatabaseName::Main)? {
        return Err(StorageError::Io(
            std::io::ErrorKind::PermissionDenied.into(),
        ));
    }
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")?;
    Ok(conn)
}

/// Thread-safe SQLite storage manager
#[derive(Clone)]
pub struct Database {
    pub(super) conn: Arc<Mutex<Connection>>,
    /// Dedicated read-only WAL connection for persistent databases so foreground reads
    /// (`list_nodes`, `get_app_settings`, `get_traffic_stats_summary`, etc.) never stall
    /// behind background write transactions. Shares `conn` for in-memory test databases.
    pub(super) read_conn: Arc<Mutex<Connection>>,
    settings_tx: tokio::sync::watch::Sender<()>,
    subscriptions_tx: tokio::sync::watch::Sender<()>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    subscription_daemon: Arc<std::sync::OnceLock<bool>>,
    node_edits_tx: tokio::sync::watch::Sender<()>,
    db_path: Option<PathBuf>,
    secrets: Arc<SecretBox>,
}

impl Database {
    pub fn settings_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.settings_tx.subscribe()
    }
    pub fn subscription_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.subscriptions_tx.subscribe()
    }
    /// Direct node edits only. Subscription transactions and backup restores
    /// publish through subscription_changes after committing their full snapshot.
    pub fn node_edits(&self) -> tokio::sync::watch::Receiver<()> {
        self.node_edits_tx.subscribe()
    }
    pub fn inventory_counts(&self) -> StorageResult<(usize, usize)> {
        Ok(self.read_conn.lock().query_row(
            "SELECT (SELECT COUNT(*) FROM nodes), (SELECT COUNT(*) FROM subscriptions)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    /// Opens or creates the SQLite database at the given file path, loads/creates the OS-backed
    /// master key, applies pending migrations, and encrypts any legacy plaintext secrets.
    pub fn open(path: impl AsRef<Path>) -> StorageResult<Self> {
        let path_ref = path.as_ref();
        let key_dir = path_ref
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(key_dir)?;
        crate::storage::atomic::set_owner_only_dir_perms(key_dir);
        let secrets = init_or_load_master_key(key_dir)?;
        Self::open_with_secrets(path_ref, secrets)
    }

    /// Opens or creates the SQLite database using an explicitly supplied [`SecretBox`].
    pub fn open_with_secrets(
        path: impl AsRef<Path>,
        secrets: Arc<SecretBox>,
    ) -> StorageResult<Self> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
                crate::storage::atomic::set_owner_only_dir_perms(parent);
            }
        }
        let conn = Arc::new(Mutex::new(Connection::open(path_ref)?));
        let mut db = Self {
            read_conn: conn.clone(),
            conn,
            settings_tx: tokio::sync::watch::channel(()).0,
            subscriptions_tx: tokio::sync::watch::channel(()).0,
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            subscription_daemon: Default::default(),
            node_edits_tx: tokio::sync::watch::channel(()).0,
            db_path: Some(path_ref.to_path_buf()),
            secrets,
        };
        db.initialize(true)?;
        if let Some(ro_conn) = db.open_readonly_connection() {
            let _ = ro_conn.execute_batch(
                "PRAGMA query_only = ON;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -2000;",
            );
            db.read_conn = Arc::new(Mutex::new(ro_conn));
        }
        crate::storage::atomic::set_owner_only_file_perms(path_ref);
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{}", path_ref.display(), suffix));
            if sidecar.exists() {
                crate::storage::atomic::set_owner_only_file_perms(&sidecar);
            }
        }
        Ok(db)
    }

    /// Opens an in-memory SQLite database with a fresh ephemeral encryption key (useful for testing).
    pub fn open_in_memory() -> StorageResult<Self> {
        let secrets = Arc::new(SecretBox::generate()?);
        Self::open_in_memory_with_secrets(secrets)
    }

    /// Opens an in-memory SQLite database with an explicitly supplied [`SecretBox`].
    pub fn open_in_memory_with_secrets(secrets: Arc<SecretBox>) -> StorageResult<Self> {
        let conn = Arc::new(Mutex::new(Connection::open_in_memory()?));
        let db = Self {
            read_conn: conn.clone(),
            conn,
            settings_tx: tokio::sync::watch::channel(()).0,
            subscriptions_tx: tokio::sync::watch::channel(()).0,
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            subscription_daemon: Default::default(),
            node_edits_tx: tokio::sync::watch::channel(()).0,
            db_path: None,
            secrets,
        };
        db.initialize(false)?;
        Ok(db)
    }

    pub(super) fn encrypt_secret(&self, plaintext: &str) -> StorageResult<String> {
        self.secrets.encrypt_secret(plaintext)
    }

    pub(super) fn decrypt_secret(&self, stored: &str) -> StorageResult<String> {
        self.secrets.decrypt_secret(stored)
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

        migrations::run_migrations(&mut conn)?;
        self.migrate_encrypt_plaintext_secrets_locked(&mut conn)
    }

    fn pre_encrypt_backup_path(&self) -> Option<PathBuf> {
        let db_path = self.db_path.as_ref()?;
        let backup_dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Some(backup_dir.join(PRE_ENCRYPT_BACKUP_FILENAME))
    }

    fn cleanup_pre_encrypt_backup(&self) {
        let Some(backup_path) = self.pre_encrypt_backup_path() else {
            return;
        };
        match std::fs::remove_file(&backup_path) {
            Ok(()) => {
                tracing::info!(
                    target: "novaproxy::storage",
                    "Removed plaintext pre-encryption backup at {}",
                    backup_path.display()
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(
                    target: "novaproxy::storage",
                    error = %err,
                    "Failed to remove plaintext pre-encryption backup at {}",
                    backup_path.display()
                );
            }
        }
    }

    fn verify_secrets_readable_locked(&self, conn: &Connection) -> StorageResult<()> {
        {
            let mut stmt = conn.prepare("SELECT id, node_json FROM nodes")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (id, stored) = row?;
                if !is_encrypted(&stored) {
                    return Err(StorageError::Crypto(format!(
                        "Node '{id}' remained unencrypted after migration"
                    )));
                }
                self.secrets.decrypt_secret(&stored).map_err(|err| {
                    StorageError::Crypto(format!(
                        "Failed to verify migrated node '{id}' readability: {err}"
                    ))
                })?;
            }
        }
        {
            let mut stmt = conn.prepare("SELECT id, url FROM subscriptions")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (id, stored) = row?;
                if !is_encrypted(&stored) {
                    return Err(StorageError::Crypto(format!(
                        "Subscription '{id}' remained unencrypted after migration"
                    )));
                }
                self.secrets.decrypt_secret(&stored).map_err(|err| {
                    StorageError::Crypto(format!(
                        "Failed to verify migrated subscription '{id}' readability: {err}"
                    ))
                })?;
            }
        }
        if has_settings_table(conn) {
            let raw_settings: Option<String> = conn
                .query_row(
                    "SELECT value_json FROM settings WHERE key = ?1",
                    params![settings::APP_SETTINGS_KEY],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(raw) = raw_settings {
                if let Ok(serde_json::Value::Object(map)) =
                    serde_json::from_str::<serde_json::Value>(&raw)
                {
                    for field in ["allow_lan_password", "clash_api_secret"] {
                        if let Some(serde_json::Value::String(stored)) = map.get(field) {
                            if !stored.is_empty() {
                                if !is_encrypted(stored) {
                                    return Err(StorageError::Crypto(format!(
                                        "Setting '{field}' remained unencrypted after migration"
                                    )));
                                }
                                self.secrets.decrypt_secret(stored).map_err(|err| {
                                    StorageError::Crypto(format!(
                                        "Failed to verify migrated setting '{field}' readability: {err}"
                                    ))
                                })?;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Encrypts any legacy plaintext `nodes.node_json`, `subscriptions.url`, and `app_settings`
    /// secret fields (`allow_lan_password`, `clash_api_secret`) inside a single `BEGIN IMMEDIATE`
    /// transaction. When persistent and plaintext rows exist, writes a private
    /// `novaproxy.pre-encrypt.backup.db` snapshot before modifying the live database, then removes
    /// the snapshot once commit and readability verification succeed. Any leftover snapshot found
    /// when all secrets are already encrypted is also removed.
    fn migrate_encrypt_plaintext_secrets_locked(&self, conn: &mut Connection) -> StorageResult<()> {
        let plain_nodes: Vec<(String, String)> = {
            let mut stmt = conn.prepare("SELECT id, node_json FROM nodes")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut pending = Vec::new();
            for row in rows {
                let (id, raw) = row?;
                if !is_encrypted(&raw) {
                    pending.push((id, raw));
                }
            }
            pending
        };

        let plain_subs: Vec<(String, String)> = {
            let mut stmt = conn.prepare("SELECT id, url FROM subscriptions")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut pending = Vec::new();
            for row in rows {
                let (id, raw) = row?;
                if !is_encrypted(&raw) {
                    pending.push((id, raw));
                }
            }
            pending
        };

        let plain_settings: Option<String> = if has_settings_table(conn) {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT value_json FROM settings WHERE key = ?1",
                    params![settings::APP_SETTINGS_KEY],
                    |r| r.get(0),
                )
                .optional()?;
            match raw {
                Some(ref json_str) => {
                    settings::encrypt_plaintext_secrets_in_settings_json(json_str, &self.secrets)?
                }
                None => None,
            }
        } else {
            None
        };

        if plain_nodes.is_empty() && plain_subs.is_empty() && plain_settings.is_none() {
            self.cleanup_pre_encrypt_backup();
            return Ok(());
        }

        if let Some(ref db_path) = self.db_path {
            if db_path.exists() {
                if let Some(backup_path) = self.pre_encrypt_backup_path() {
                    let backup_str = backup_path.to_str().ok_or_else(|| {
                        StorageError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "Pre-encryption backup path must be valid UTF-8",
                        ))
                    })?;
                    if backup_path.exists() {
                        let _ = std::fs::remove_file(&backup_path);
                    }
                    conn.execute("VACUUM INTO ?1", params![backup_str])?;
                    crate::storage::atomic::set_owner_only_file_perms(&backup_path);
                }
            }
        }

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, raw_json) in plain_nodes {
            let encrypted = self.secrets.encrypt_secret(&raw_json)?;
            tx.execute(
                "UPDATE nodes SET node_json = ?1 WHERE id = ?2",
                params![encrypted, id],
            )?;
        }
        for (id, raw_url) in plain_subs {
            let encrypted = self.secrets.encrypt_secret(&raw_url)?;
            tx.execute(
                "UPDATE subscriptions SET url = ?1 WHERE id = ?2",
                params![encrypted, id],
            )?;
        }
        if let Some(encrypted_settings_json) = plain_settings {
            tx.execute(
                "UPDATE settings SET value_json = ?1 WHERE key = ?2",
                params![encrypted_settings_json, settings::APP_SETTINGS_KEY],
            )?;
        }
        tx.commit()?;
        self.verify_secrets_readable_locked(conn)?;
        self.cleanup_pre_encrypt_backup();
        tracing::info!(
            target: "novaproxy::storage",
            "Migrated legacy plaintext SQLite secrets to AES-256-GCM encryption"
        );
        Ok(())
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

    /// Uses a detached query-only WAL connection for the on-disk integrity check.
    pub fn check_integrity(&self) -> StorageResult<bool> {
        if let Some(path) = &self.db_path {
            if let Ok(conn) = open_integrity_connection(path) {
                return run_integrity_check_on_conn(&conn);
            }
        }
        // Use the already-open handle for in-memory or now read-only profiles.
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
        // Leave space for the UUID and SQLite's own journal suffix.
        let base = target
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| s.len() <= 200)
            .unwrap_or(".novaproxy-snapshot");
        let prefix = format!("{base}.tmp.");
        cleanup_stale_backup_temps(target, &prefix);
        let temp_path = target.with_file_name(format!("{prefix}{}", uuid::Uuid::new_v4()));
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

        // Always verify the exact file about to be published, including manual
        // backups and writes made after an earlier source integrity check.
        crate::storage::atomic::set_owner_only_file_perms(&temp_path);
        let snapshot = open_integrity_connection(&temp_path)?;
        if !has_settings_table(&snapshot) || !run_integrity_check_on_conn(&snapshot)? {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SQLite snapshot failed integrity check",
            )));
        }
        drop(snapshot);
        crate::storage::atomic::replace_file_safely(&temp_path, target)?;
        temp_guard.disarm();
        crate::storage::atomic::set_owner_only_file_perms(target);
        Ok(())
    }
}
