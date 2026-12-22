use crate::model::{AppSettings, DnsSettings, DnsStrategy, RoutingSettings};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{de::DeserializeOwned, Serialize};

use super::{Database, StorageResult};

const APP_SETTINGS_KEY: &str = "app_settings";
const ROUTING_SETTINGS_KEY: &str = "routing_settings";
const DNS_SETTINGS_KEY: &str = "dns_settings";

fn quarantine_corrupt_setting(conn: &Connection, key: &str, raw_json: &str) {
    let backup_key = format!("{key}__corrupt_backup");
    let now = Utc::now().timestamp();
    let _ = conn.execute(
        "INSERT OR IGNORE INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)",
        params![backup_key, raw_json, now],
    );
}

fn read_json_setting_conn<T>(conn: &Connection, key: &str, strict: bool) -> StorageResult<T>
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
                tracing::error!(
                    target: "novaproxy::storage",
                    setting_key = key,
                    error = %err,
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

fn write_json_setting_tx<T>(tx: &Transaction<'_>, key: &str, value: &T) -> StorageResult<()>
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
    if let Ok(mut routing_settings) =
        read_json_setting_conn::<RoutingSettings>(tx, ROUTING_SETTINGS_KEY, false)
    {
        if routing_settings.mode != routing_mode {
            routing_settings.mode = routing_mode;
            routing_settings.custom_rules.clear();
            write_json_setting_tx(tx, ROUTING_SETTINGS_KEY, &routing_settings)?;
        }
    }
    Ok(())
}

fn sync_dns_ipv6_in_tx(tx: &Transaction<'_>, ipv6: bool) -> StorageResult<()> {
    if let Ok(mut dns_settings) = read_json_setting_conn::<DnsSettings>(tx, DNS_SETTINGS_KEY, false)
    {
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
    }
    Ok(())
}

impl Database {
    fn get_json_setting<T>(&self, key: &str) -> StorageResult<T>
    where
        T: DeserializeOwned + Default,
    {
        let conn = self.conn.lock();
        read_json_setting_conn(&conn, key, false)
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

    /// Reads `AppSettings`, quarantining any corrupted JSON row and falling back to defaults so
    /// the application remains recoverable without silently erasing the raw corrupted payload.
    pub fn get_app_settings(&self) -> StorageResult<AppSettings> {
        self.get_json_setting(APP_SETTINGS_KEY)
    }

    /// Strict read used by startup flag overrides so a corrupted settings row is quarantined and
    /// never silently overwritten with defaults on boot.
    pub fn get_app_settings_strict(&self) -> StorageResult<AppSettings> {
        let conn = self.conn.lock();
        read_json_setting_conn(&conn, APP_SETTINGS_KEY, true)
    }

    pub fn save_app_settings(&self, settings: &AppSettings) -> StorageResult<()> {
        self.save_json_setting(APP_SETTINGS_KEY, settings)
    }

    /// Atomically saves `AppSettings` and synchronizes dependent `routing_settings.mode` and
    /// `dns_settings` IPv6 flags inside a single SQLite transaction.
    pub fn save_app_settings_with_sync(&self, settings: &AppSettings) -> StorageResult<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        write_json_setting_tx(&tx, APP_SETTINGS_KEY, settings)?;
        sync_routing_mode_in_tx(&tx, settings.routing_mode)?;
        sync_dns_ipv6_in_tx(&tx, settings.ipv6)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically reads, transforms, and persists `AppSettings` (with optional routing/DNS sync)
    /// inside a single SQLite write transaction, eliminating concurrent read-modify-write lost updates.
    pub fn modify_app_settings_atomic<F, R>(
        &self,
        sync_routing: bool,
        sync_ipv6: bool,
        f: F,
    ) -> Result<R, String>
    where
        F: FnOnce(&mut AppSettings) -> Result<(bool, R), String>,
    {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let mut current: AppSettings =
            read_json_setting_conn(&tx, APP_SETTINGS_KEY, false).map_err(|e| e.to_string())?;
        let (should_save, result) = f(&mut current)?;
        if should_save {
            write_json_setting_tx(&tx, APP_SETTINGS_KEY, &current).map_err(|e| e.to_string())?;
            if sync_routing {
                sync_routing_mode_in_tx(&tx, current.routing_mode).map_err(|e| e.to_string())?;
            }
            if sync_ipv6 {
                sync_dns_ipv6_in_tx(&tx, current.ipv6).map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(result)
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
        self.save_json_setting(ROUTING_SETTINGS_KEY, &without_rules)
    }

    pub fn get_dns_settings(&self) -> StorageResult<DnsSettings> {
        self.get_json_setting(DNS_SETTINGS_KEY)
    }

    pub fn save_dns_settings(&self, settings: &DnsSettings) -> StorageResult<()> {
        self.save_json_setting(DNS_SETTINGS_KEY, settings)
    }
}
