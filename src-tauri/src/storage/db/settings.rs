use crate::model::{AppSettings, DnsSettings, RoutingSettings};
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};

use super::{Database, StorageResult};

const APP_SETTINGS_KEY: &str = "app_settings";
const ROUTING_SETTINGS_KEY: &str = "routing_settings";
const DNS_SETTINGS_KEY: &str = "dns_settings";

impl Database {
    fn get_json_setting<T>(&self, key: &str) -> StorageResult<T>
    where
        T: DeserializeOwned + Default,
    {
        let raw: Option<String> = {
            let conn = self.conn.lock();
            conn.query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?
        };
        match raw {
            Some(json_str) => Ok(serde_json::from_str(&json_str)?),
            None => Ok(T::default()),
        }
    }

    fn save_json_setting<T>(&self, key: &str, value: &T) -> StorageResult<()>
    where
        T: Serialize,
    {
        let json_str = serde_json::to_string(value)?;
        let now = Utc::now().timestamp();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO settings (key, value_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at = excluded.updated_at",
            params![key, json_str, now],
        )?;
        Ok(())
    }

    pub fn get_app_settings(&self) -> StorageResult<AppSettings> {
        self.get_json_setting(APP_SETTINGS_KEY)
    }

    pub fn save_app_settings(&self, settings: &AppSettings) -> StorageResult<()> {
        self.save_json_setting(APP_SETTINGS_KEY, settings)
    }

    pub fn get_routing_settings(&self) -> StorageResult<RoutingSettings> {
        let mut settings: RoutingSettings = self.get_json_setting(ROUTING_SETTINGS_KEY)?;
        // Attach custom rules from dedicated table
        settings.custom_rules = self.list_routing_rules()?;
        Ok(settings)
    }

    pub fn save_routing_settings(&self, settings: &RoutingSettings) -> StorageResult<()> {
        self.save_json_setting(ROUTING_SETTINGS_KEY, settings)
    }

    pub fn get_dns_settings(&self) -> StorageResult<DnsSettings> {
        self.get_json_setting(DNS_SETTINGS_KEY)
    }

    pub fn save_dns_settings(&self, settings: &DnsSettings) -> StorageResult<()> {
        self.save_json_setting(DNS_SETTINGS_KEY, settings)
    }
}
