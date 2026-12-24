use crate::model::Subscription;
use rusqlite::{params, OptionalExtension};

use super::{Database, StorageError, StorageResult};

impl Database {
    // ==================== Subscriptions CRUD ====================

    pub fn upsert_subscription(&self, sub: &Subscription) -> StorageResult<()> {
        let encrypted_url = self.encrypt_secret(&sub.url)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO subscriptions (
                id, name, url, enabled, user_agent, update_interval_mins,
                use_proxy, updated_at, upload_bytes, download_bytes, total_bytes,
                expire_at, home_url, sort_order, allow_insecure_http
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                url = excluded.url,
                enabled = excluded.enabled,
                user_agent = excluded.user_agent,
                update_interval_mins = excluded.update_interval_mins,
                use_proxy = excluded.use_proxy,
                updated_at = excluded.updated_at,
                upload_bytes = excluded.upload_bytes,
                download_bytes = excluded.download_bytes,
                total_bytes = excluded.total_bytes,
                expire_at = excluded.expire_at,
                home_url = excluded.home_url,
                sort_order = excluded.sort_order,
                allow_insecure_http = excluded.allow_insecure_http",
            params![
                sub.id,
                sub.name,
                encrypted_url,
                sub.enabled as i32,
                sub.user_agent,
                sub.update_interval_mins,
                sub.use_proxy as i32,
                sub.updated_at,
                sub.upload.map(|v| v as i64),
                sub.download.map(|v| v as i64),
                sub.total.map(|v| v as i64),
                sub.expire,
                sub.home_url,
                sub.sort_order,
                sub.allow_insecure_http as i32,
            ],
        )?;
        Ok(())
    }

    pub fn get_subscription(&self, id: &str) -> StorageResult<Option<Subscription>> {
        let raw_opt = {
            let conn = self.conn.lock();
            conn.query_row(
                "SELECT id, name, url, enabled, user_agent, update_interval_mins,
                        use_proxy, updated_at, upload_bytes, download_bytes, total_bytes,
                        expire_at, home_url, sort_order, allow_insecure_http
                 FROM subscriptions WHERE id = ?1",
                params![id],
                Self::map_subscription_row,
            )
            .optional()
            .map_err(StorageError::from)?
        };
        match raw_opt {
            Some(mut sub) => {
                sub.url = self.decrypt_secret(&sub.url)?;
                Ok(Some(sub))
            }
            None => Ok(None),
        }
    }

    pub fn list_subscriptions(&self) -> StorageResult<Vec<Subscription>> {
        let raw_list = {
            let conn = self.conn.lock();
            let mut stmt = conn.prepare(
                "SELECT id, name, url, enabled, user_agent, update_interval_mins,
                        use_proxy, updated_at, upload_bytes, download_bytes, total_bytes,
                        expire_at, home_url, sort_order, allow_insecure_http
                 FROM subscriptions ORDER BY sort_order ASC, created_at ASC",
            )?;
            let rows = stmt.query_map([], Self::map_subscription_row)?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row?);
            }
            list
        };
        let mut decrypted = Vec::with_capacity(raw_list.len());
        for mut sub in raw_list {
            sub.url = self.decrypt_secret(&sub.url)?;
            decrypted.push(sub);
        }
        Ok(decrypted)
    }

    pub fn delete_subscription(&self, id: &str) -> StorageResult<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let exact_prefix = format!("sub:{id}:");
        tx.execute(
            "DELETE FROM groups WHERE substr(id, 1, length(?1)) = ?1",
            params![exact_prefix],
        )?;
        let affected = tx.execute("DELETE FROM subscriptions WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(affected > 0)
    }

    fn map_subscription_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Subscription> {
        let enabled_int: i32 = row.get(3)?;
        let use_proxy_int: i32 = row.get(6)?;
        let upload_i64: Option<i64> = row.get(8)?;
        let download_i64: Option<i64> = row.get(9)?;
        let total_i64: Option<i64> = row.get(10)?;
        let allow_insecure_http_int: i32 = row.get(14)?;

        Ok(Subscription {
            id: row.get(0)?,
            name: row.get(1)?,
            url: row.get(2)?,
            enabled: enabled_int != 0,
            user_agent: row.get(4)?,
            update_interval_mins: row.get(5)?,
            use_proxy: use_proxy_int != 0,
            updated_at: row.get(7)?,
            upload: upload_i64.map(|v| v.max(0) as u64),
            download: download_i64.map(|v| v.max(0) as u64),
            total: total_i64.map(|v| v.max(0) as u64),
            expire: row.get(11)?,
            home_url: row.get(12)?,
            sort_order: row.get(13)?,
            allow_insecure_http: allow_insecure_http_int != 0,
        })
    }
}
