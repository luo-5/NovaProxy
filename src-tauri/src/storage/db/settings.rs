use crate::model::{AppSettings, DnsSettings, DnsStrategy, RoutingSettings};
use crate::storage::secrets::{is_encrypted, SecretBox};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{de::DeserializeOwned, Serialize};

use super::{Database, StorageResult};

pub(super) const APP_SETTINGS_KEY: &str = "app_settings";
pub(super) const ROUTING_SETTINGS_KEY: &str = "routing_settings";
pub(super) const DNS_SETTINGS_KEY: &str = "dns_settings";

fn node_id_exists(tx: &Transaction<'_>, id: &str) -> Result<bool, String> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=?1)",
        [id],
        |r| r.get(0),
    )
    .map_err(|e| e.to_string())
}

fn encrypt_secret_field(secrets: &SecretBox, value: &str) -> StorageResult<String> {
    if value.is_empty() || is_encrypted(value) {
        return Ok(value.to_string());
    }
    secrets.encrypt_secret(value)
}

fn decrypt_secret_field(secrets: &SecretBox, stored: &str) -> StorageResult<String> {
    if stored.is_empty() || !is_encrypted(stored) {
        return Ok(stored.to_string());
    }
    secrets.decrypt_secret(stored)
}

pub(super) fn encrypt_app_settings_for_storage(
    secrets: &SecretBox,
    settings: &AppSettings,
) -> StorageResult<AppSettings> {
    let mut stored = settings.clone();
    stored.allow_lan_password = encrypt_secret_field(secrets, &stored.allow_lan_password)?;
    stored.clash_api_secret = stored
        .clash_api_secret
        .as_deref()
        .map(|secret| encrypt_secret_field(secrets, secret))
        .transpose()?;
    Ok(stored)
}

pub(super) fn decrypt_app_settings_from_storage(
    secrets: &SecretBox,
    settings: &mut AppSettings,
) -> StorageResult<()> {
    settings.allow_lan_password = decrypt_secret_field(secrets, &settings.allow_lan_password)?;
    settings.clash_api_secret = settings
        .clash_api_secret
        .as_deref()
        .map(|secret| decrypt_secret_field(secrets, secret))
        .transpose()?;
    Ok(())
}

pub(super) fn encrypt_plaintext_secrets_in_settings_json(
    raw_json: &str,
    secrets: &SecretBox,
) -> StorageResult<Option<String>> {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return Ok(None);
    };
    let Some(obj) = value.as_object_mut() else {
        return Ok(None);
    };
    let mut changed = false;
    for field in ["allow_lan_password", "clash_api_secret"] {
        if let Some(serde_json::Value::String(s)) = obj.get_mut(field) {
            if !s.is_empty() && !is_encrypted(s) {
                *s = secrets.encrypt_secret(s)?;
                changed = true;
            }
        }
    }
    if !changed {
        return Ok(None);
    }
    Ok(Some(serde_json::to_string(&value)?))
}

fn quarantine_corrupt_setting(conn: &Connection, key: &str, raw_json: &str) {
    let backup_key = format!("{key}__corrupt_backup");
    let now = Utc::now().timestamp();
    let sanitized = crate::monitor::sanitize_config_text(raw_json);
    let _ = conn.execute(
        "INSERT OR IGNORE INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)",
        params![backup_key, sanitized, now],
    );
}

pub(super) fn read_json_setting_conn<T>(
    conn: &Connection,
    key: &str,
    strict: bool,
) -> StorageResult<T>
where
    T: DeserializeOwned + Default,
{
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        Some(json_str) => match serde_json::from_str::<T>(&json_str) {
            Ok(parsed) => Ok(parsed),
            Err(err) => {
                // Serde's display text can quote the offending value verbatim.
                tracing::error!(
                    target: "novaproxy::storage",
                    setting_key = key,
                    category = ?err.classify(),
                    line = err.line(),
                    column = err.column(),
                    "Corrupted JSON detected in settings row; quarantining raw payload"
                );
                quarantine_corrupt_setting(conn, key, &json_str);
                if strict {
                    Err(err.into())
                } else {
                    Ok(T::default())
                }
            }
        },
        None => Ok(T::default()),
    }
}

pub(super) fn write_json_setting_tx<T>(
    tx: &Transaction<'_>,
    key: &str,
    value: &T,
) -> StorageResult<()>
where
    T: Serialize,
{
    let json_str = serde_json::to_string(value)?;
    let now = Utc::now().timestamp();
    tx.execute(
        "INSERT INTO settings (key, value_json, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET
            value_json = excluded.value_json,
            updated_at = excluded.updated_at",
        params![key, json_str, now],
    )?;
    Ok(())
}

fn sync_routing_mode_in_tx(
    tx: &Transaction<'_>,
    routing_mode: crate::model::RoutingMode,
) -> StorageResult<()> {
    let mut routing_settings =
        read_json_setting_conn::<RoutingSettings>(tx, ROUTING_SETTINGS_KEY, true)?;
    if routing_settings.mode != routing_mode {
        routing_settings.mode = routing_mode;
        routing_settings.custom_rules.clear();
        write_json_setting_tx(tx, ROUTING_SETTINGS_KEY, &routing_settings)?;
    }
    Ok(())
}

fn sync_dns_ipv6_in_tx(tx: &Transaction<'_>, ipv6: bool) -> StorageResult<()> {
    let mut dns_settings = read_json_setting_conn::<DnsSettings>(tx, DNS_SETTINGS_KEY, true)?;
    let mut changed = false;
    if ipv6 {
        if dns_settings.disable_ipv6 {
            dns_settings.disable_ipv6 = false;
            changed = true;
        }
        if dns_settings.strategy == DnsStrategy::Ipv4Only {
            dns_settings.strategy = DnsStrategy::PreferIpv4;
            changed = true;
        }
    } else {
        if !dns_settings.disable_ipv6 {
            dns_settings.disable_ipv6 = true;
            changed = true;
        }
        if dns_settings.strategy != DnsStrategy::Ipv4Only {
            dns_settings.strategy = DnsStrategy::Ipv4Only;
            changed = true;
        }
    }
    if changed {
        write_json_setting_tx(tx, DNS_SETTINGS_KEY, &dns_settings)?;
    }
    Ok(())
}

impl Database {
    fn get_json_setting<T>(&self, key: &str) -> StorageResult<T>
    where
        T: DeserializeOwned + Default,
    {
        let raw: Option<String> = {
            let conn = self.read_conn.lock();
            conn.query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?
        };
        match raw {
            Some(json_str) => match serde_json::from_str::<T>(&json_str) {
                Ok(parsed) => Ok(parsed),
                // Only acquire the writer connection when a corrupted JSON row needs quarantine.
                Err(_) => read_json_setting_conn(&self.conn.lock(), key, false),
            },
            None => Ok(T::default()),
        }
    }

    fn save_json_setting<T>(&self, key: &str, value: &T) -> StorageResult<()>
    where
        T: Serialize,
    {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        write_json_setting_tx(&tx, key, value)?;
        tx.commit()?;
        Ok(())
    }

    /// Reads `AppSettings`, decrypts encrypted secret fields, and quarantines any corrupted JSON
    /// row (with secrets redacted) while falling back to defaults so startup stays recoverable.
    pub fn get_app_settings(&self) -> StorageResult<AppSettings> {
        let mut settings: AppSettings = self.get_json_setting(APP_SETTINGS_KEY)?;
        decrypt_app_settings_from_storage(&self.secrets, &mut settings)?;
        settings.ui_theme =
            crate::model::settings::normalize_ui_theme_for_platform(&settings.ui_theme);
        Ok(settings)
    }

    /// Strict read used by startup flag overrides so a corrupted settings row is quarantined
    /// (with secrets redacted) and never silently overwritten with defaults on boot.
    pub fn get_app_settings_strict(&self) -> StorageResult<AppSettings> {
        let conn = self.conn.lock();
        let mut settings: AppSettings = read_json_setting_conn(&conn, APP_SETTINGS_KEY, true)?;
        decrypt_app_settings_from_storage(&self.secrets, &mut settings)?;
        Ok(settings)
    }

    pub fn save_app_settings(&self, settings: &AppSettings) -> StorageResult<()> {
        let stored = encrypt_app_settings_for_storage(&self.secrets, settings)?;
        self.save_json_setting(APP_SETTINGS_KEY, &stored)?;
        self.settings_tx.send_replace(());
        Ok(())
    }

    /// Atomically saves `AppSettings` (with secret fields encrypted at rest) and synchronizes
    /// dependent `routing_settings.mode` and `dns_settings` IPv6 flags in one SQLite transaction.
    pub fn save_app_settings_with_sync(&self, settings: &AppSettings) -> StorageResult<()> {
        let stored = encrypt_app_settings_for_storage(&self.secrets, settings)?;
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        write_json_setting_tx(&tx, APP_SETTINGS_KEY, &stored)?;
        sync_routing_mode_in_tx(&tx, settings.routing_mode)?;
        sync_dns_ipv6_in_tx(&tx, settings.ipv6)?;
        tx.commit()?;
        self.settings_tx.send_replace(());
        Ok(())
    }

    /// Atomically reads, decrypts, transforms, re-encrypts, and persists `AppSettings` (with
    /// optional routing/DNS sync) inside a single SQLite write transaction, eliminating concurrent
    /// read-modify-write lost updates.
    pub fn modify_app_settings_atomic<F, R>(
        &self,
        sync_routing: bool,
        sync_ipv6: bool,
        f: F,
    ) -> Result<R, String>
    where
        F: FnOnce(&mut AppSettings) -> Result<(bool, R), String>,
    {
        self.update_settings_in_tx(sync_routing, sync_ipv6, |_, current| f(current))
    }

    // Transaction-local queries must use the provided handle. Calling a Database
    // method here would re-enter the connection mutex.
    fn update_settings_in_tx<F, R>(
        &self,
        sync_routing: bool,
        sync_ipv6: bool,
        f: F,
    ) -> Result<R, String>
    where
        F: FnOnce(&Transaction<'_>, &mut AppSettings) -> Result<(bool, R), String>,
    {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let mut current: AppSettings =
            read_json_setting_conn(&tx, APP_SETTINGS_KEY, true).map_err(|e| e.to_string())?;
        decrypt_app_settings_from_storage(&self.secrets, &mut current)
            .map_err(|e| e.to_string())?;
        let (should_save, result) = f(&tx, &mut current)?;
        if should_save {
            let stored = encrypt_app_settings_for_storage(&self.secrets, &current)
                .map_err(|e| e.to_string())?;
            write_json_setting_tx(&tx, APP_SETTINGS_KEY, &stored).map_err(|e| e.to_string())?;
            if sync_routing {
                sync_routing_mode_in_tx(&tx, current.routing_mode).map_err(|e| e.to_string())?;
            }
            if sync_ipv6 {
                sync_dns_ipv6_in_tx(&tx, current.ipv6).map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        if should_save {
            self.settings_tx.send_replace(());
        }
        Ok(result)
    }

    /// Recheck the selected ID in the same transaction as the settings write.
    /// A concurrent refresh may already have reintroduced a deleted ID.
    pub(crate) fn clear_deleted_selection(&self, deleted: Option<&str>) -> Result<(), String> {
        let Some(deleted) = deleted else {
            // Subscription deletion has no single known ID. Apply the same
            // legacy display-name resolution as startup in one transaction.
            return self.reconcile_start_selection(None, true).map(|_| ());
        };
        self.update_settings_in_tx(false, false, |tx, settings| {
            let Some(id) = settings.active_node_id.as_deref() else {
                return Ok((false, ()));
            };
            if deleted != id || node_id_exists(tx, id)? {
                return Ok((false, ()));
            }
            settings.active_node_id = None;
            Ok((true, ()))
        })
    }

    /// A queued selection may outlive a deletion or subscription refresh.
    pub(crate) fn save_node_selection(&self, id: &str) -> Result<(), String> {
        self.update_settings_in_tx(false, false, |tx, settings| {
            if !node_id_exists(tx, id)? {
                return Err("节点已不存在，请刷新列表后重新选择".into());
            }
            settings.active_node_id = Some(id.to_owned());
            Ok((true, ()))
        })
    }

    /// The fallback was ranked outside this transaction. Recheck the user's
    /// preference, the original node and the candidate before committing it.
    pub(crate) fn reconcile_refresh_selection(
        &self,
        previous: &str,
        replacement: Option<&str>,
    ) -> Result<(), String> {
        self.reconcile_selection(Some(previous), replacement, true)
            .map(|_| ())
    }

    /// Keep valid IDs and legacy display names. Before launch, clear an obsolete
    /// selection. After launch, persist the chosen ID only if it is still available.
    /// Returns false when a fallback still needs to be selected.
    pub(crate) fn reconcile_start_selection(
        &self,
        candidate: Option<&str>,
        clear_stale: bool,
    ) -> Result<bool, String> {
        self.reconcile_selection(None, candidate, clear_stale)
    }

    fn reconcile_selection(
        &self,
        expected: Option<&str>,
        candidate: Option<&str>,
        clear_stale: bool,
    ) -> Result<bool, String> {
        self.update_settings_in_tx(false, false, |tx, settings| {
            if expected.is_some() && settings.active_node_id.as_deref() != expected {
                return Ok((false, false));
            }
            let stored = settings
                .active_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(id) = stored {
                if node_id_exists(tx, id)? {
                    return Ok((false, true));
                }
                // Legacy names are infrequent and Rust trim handles Unicode spaces.
                let mut stmt = tx
                    .prepare_cached("SELECT name FROM nodes")
                    .map_err(|e| e.to_string())?;
                let names = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(|e| e.to_string())?;
                for name in names {
                    if name.map_err(|e| e.to_string())?.trim() == id {
                        return Ok((false, true));
                    }
                }
            }
            if let Some(id) = candidate.map(str::trim).filter(|v| !v.is_empty()) {
                if node_id_exists(tx, id)? {
                    settings.active_node_id = Some(id.to_owned());
                    return Ok((true, true));
                }
            }
            if clear_stale && stored.is_some() {
                settings.active_node_id = None;
                return Ok((true, false));
            }
            Ok((false, false))
        })
    }

    /// TUI status refreshes need the switch only, never the custom rule table.
    #[cfg(feature = "cli")]
    pub(crate) fn scene_routing_enabled(&self) -> StorageResult<bool> {
        #[derive(Default, serde::Deserialize)]
        struct Switch {
            #[serde(default)]
            scene_routing_enabled: bool,
        }
        Ok(self
            .get_json_setting::<Switch>(ROUTING_SETTINGS_KEY)?
            .scene_routing_enabled)
    }

    pub fn get_routing_settings(&self) -> StorageResult<RoutingSettings> {
        let mut settings: RoutingSettings = self.get_json_setting(ROUTING_SETTINGS_KEY)?;
        // Attach custom rules from dedicated table
        settings.custom_rules = self.list_routing_rules()?;
        Ok(settings)
    }

    pub fn save_routing_settings(&self, settings: &RoutingSettings) -> StorageResult<()> {
        // Authoritative custom rules live in `routing_rules`; strip them from the JSON blob
        // so read and write paths remain symmetrical.
        let mut without_rules = settings.clone();
        without_rules.custom_rules.clear();
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        Self::write_routing_settings_tx(&tx, &without_rules)?;
        tx.commit()?;
        Ok(())
    }

    /// Update the GUI routing selection and its app-level mirror in one transaction.
    pub fn save_routing_settings_with_mode(&self, settings: &RoutingSettings) -> StorageResult<()> {
        let mut routing = settings.clone();
        routing.custom_rules.clear();
        self.save_with_app_mirror(|app, tx| {
            app.routing_mode = routing.mode;
            Self::write_routing_settings_tx(tx, &routing)
        })
    }

    fn save_with_app_mirror(
        &self,
        update: impl FnOnce(&mut AppSettings, &Transaction<'_>) -> StorageResult<()>,
    ) -> StorageResult<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut app: AppSettings = read_json_setting_conn(&tx, APP_SETTINGS_KEY, true)?;
        decrypt_app_settings_from_storage(&self.secrets, &mut app)?;
        let before = app.clone();
        update(&mut app, &tx)?;
        if before != app {
            let stored = encrypt_app_settings_for_storage(&self.secrets, &app)?;
            write_json_setting_tx(&tx, APP_SETTINGS_KEY, &stored)?;
        }
        tx.commit()?;
        if before != app {
            self.settings_tx.send_replace(());
        }
        Ok(())
    }

    pub fn get_dns_settings(&self) -> StorageResult<DnsSettings> {
        self.get_json_setting(DNS_SETTINGS_KEY)
    }

    pub fn save_dns_settings(&self, settings: &DnsSettings) -> StorageResult<()> {
        self.save_with_app_mirror(|app, tx| {
            app.ipv6 = !(settings.disable_ipv6 || settings.strategy == DnsStrategy::Ipv4Only);
            write_json_setting_tx(tx, DNS_SETTINGS_KEY, settings)
        })
    }
}
