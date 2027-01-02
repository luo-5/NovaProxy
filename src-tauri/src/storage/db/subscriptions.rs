mod plan;
use crate::model::Subscription;
use crate::parser::{
    apply_userinfo_to_subscription, SubscriptionParseReport, SubscriptionUserInfo,
};
pub use plan::SubscriptionRefreshPlan;
pub(crate) use plan::STALE_PREVIEW;
use rusqlite::{params, OptionalExtension};

use super::settings::{read_json_setting_conn, write_json_setting_tx};
use super::{Database, StorageError, StorageResult};

fn refresh_key(id: &str) -> String {
    format!("subscription_refresh:{id}")
}

fn next_refresh_revision(tx: &rusqlite::Transaction<'_>, id: &str) -> StorageResult<String> {
    let revision = uuid::Uuid::new_v4().to_string();
    write_json_setting_tx(tx, &refresh_key(id), &revision)?;
    Ok(revision)
}

impl Database {
    pub(super) fn notify_subscription_change(&self) {
        self.subscriptions_tx.send_replace(());
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        self.wake_subscription_peer();
    }

    pub fn upsert_subscription(&self, sub: &Subscription) -> StorageResult<()> {
        self.upsert_subscription_conn(&self.conn.lock(), sub)?;
        self.notify_subscription_change();
        Ok(())
    }

    /// Serialize lookup and insert across windows and other database handles.
    /// URL parsing normalizes host names but preserves path and token case.
    #[cfg(feature = "gui")]
    pub(crate) fn save_link_subscription(
        &self,
        incoming: Subscription,
        url: &url::Url,
        rename: bool,
    ) -> StorageResult<Subscription> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let saved =
            if let Some(mut sub) = self.list_subscriptions_conn(&tx)?.into_iter().find(|sub| {
                url::Url::parse(sub.url.trim()).is_ok_and(|candidate| candidate == *url)
            }) {
                if rename {
                    sub.name = incoming.name;
                }
                sub.enabled = true;
                sub.allow_insecure_http = incoming.allow_insecure_http;
                sub
            } else {
                incoming
            };
        self.upsert_subscription_conn(&tx, &saved)?;
        tx.commit()?;
        drop(conn);
        self.notify_subscription_change();
        Ok(saved)
    }

    #[cfg(feature = "cli")]
    pub(crate) fn edit_subscription(
        &self,
        id: &str,
        edit: impl FnOnce(&mut Subscription) -> Result<(), String>,
    ) -> Result<Subscription, String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| "Database busy")?;
        let mut sub = self
            .subscription_conn(&tx, id)
            .map_err(|_| "Read failed")?
            .ok_or("Unknown subscription")?;
        edit(&mut sub)?;
        self.upsert_subscription_conn(&tx, &sub)
            .map_err(|_| "Write failed")?;
        tx.commit().map_err(|_| "Commit failed")?;
        drop(conn);
        self.notify_subscription_change();
        Ok(sub)
    }

    pub(super) fn upsert_subscription_conn(
        &self,
        conn: &rusqlite::Connection,
        sub: &Subscription,
    ) -> StorageResult<()> {
        let encrypted_url = self.encrypt_secret(&sub.url)?;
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
        self.subscription_conn(&self.read_conn.lock(), id)
    }

    pub(super) fn subscription_conn(
        &self,
        conn: &rusqlite::Connection,
        id: &str,
    ) -> StorageResult<Option<Subscription>> {
        let raw_opt = {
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

    /// Capture source and generation together before network I/O. Seed old
    /// databases here so a delete/restore cannot reuse an absent generation.
    /// This internal marker never alters the seconds displayed in the UI.
    pub(crate) fn subscription_refresh_snapshot(
        &self,
        id: &str,
    ) -> StorageResult<Option<(Subscription, String)>> {
        self.read_refresh_source(id, true)
    }

    /// CLI preview must not seed the generation of a never-refreshed legacy source.
    pub(crate) fn read_refresh_source(
        &self,
        id: &str,
        seed: bool,
    ) -> StorageResult<Option<(Subscription, String)>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(if seed {
            rusqlite::TransactionBehavior::Immediate
        } else {
            rusqlite::TransactionBehavior::Deferred
        })?;
        let Some(sub) = self.subscription_conn(&tx, id)? else {
            return Ok(None);
        };
        let mut revision: String = read_json_setting_conn(&tx, &refresh_key(id), true)?;
        if seed && revision.is_empty() {
            revision = next_refresh_revision(&tx, id)?;
        }
        tx.commit()?;
        Ok(Some((sub, revision)))
    }

    /// Commit metadata, nodes and groups as one unit. A completed network request may
    /// belong to a subscription that has since been edited or removed in another client.
    pub(crate) fn commit_subscription_report(
        &self,
        source: &Subscription,
        remote: Option<(&SubscriptionUserInfo, &str)>,
        report: SubscriptionParseReport,
    ) -> StorageResult<SubscriptionParseReport> {
        self.commit_subscription_guarded(source, remote, report, None)
    }

    fn commit_subscription_guarded(
        &self,
        source: &Subscription,
        remote: Option<(&SubscriptionUserInfo, &str)>,
        mut report: SubscriptionParseReport,
        guard: Option<(&plan::Guard, Option<&str>)>,
    ) -> StorageResult<SubscriptionParseReport> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some((info, revision)) = remote {
            // Error pages can be valid empty YAML/JSON documents. Only explicit
            // deletion may remove the entire cached inventory.
            if report.nodes.is_empty() {
                return Err(StorageError::NotFound(
                    "订阅没有可用节点，已保留原有节点".into(),
                ));
            }
            let mut current = self.subscription_conn(&tx, &source.id)?.ok_or_else(|| {
                StorageError::NotFound(
                    if guard.is_some() {
                        STALE_PREVIEW
                    } else {
                        "刷新期间订阅已删除"
                    }
                    .into(),
                )
            })?;
            let version = read_json_setting_conn::<String>(&tx, &refresh_key(&source.id), true)?;
            if let Some((guard, running)) = guard {
                if current != *source || revision.is_empty() || version != revision {
                    return Err(StorageError::NotFound(STALE_PREVIEW.into()));
                }
                guard.check(&tx, running)?;
            } else if current.url != source.url
                || current.user_agent != source.user_agent
                || current.use_proxy != source.use_proxy
                || current.allow_insecure_http != source.allow_insecure_http
                || current.enabled != source.enabled
                || current.updated_at != source.updated_at
                || revision.is_empty()
                || version != revision
            {
                return Err(StorageError::NotFound(
                    "订阅已被修改或刷新，已忽略过期结果".into(),
                ));
            }
            apply_userinfo_to_subscription(&mut current, info);
            self.upsert_subscription_conn(&tx, &current)?;
            next_refresh_revision(&tx, &source.id)?;
        } else {
            // A local import explicitly creates or replaces its source.
            self.upsert_subscription_conn(&tx, source)?;
        }
        let keys = Self::group_keys(&report.nodes, &report.groups);
        report.nodes = self.sync_subscription_nodes_tx(&tx, &source.id, report.nodes)?;
        let (groups, removed) =
            Self::sync_groups_tx(&tx, Some(&source.id), keys, &report.nodes, report.groups)?;
        report.groups = groups;
        if !removed.is_empty() {
            for node in &mut report.nodes {
                if node
                    .group_id
                    .as_ref()
                    .is_some_and(|id| removed.contains(id))
                {
                    node.group_id = None;
                }
            }
        }
        tx.commit()?;
        drop(conn);
        if guard.is_some_and(|(guard, _)| guard.selection.is_some()) {
            self.settings_tx.send_replace(());
        }
        self.notify_subscription_change();
        Ok(report)
    }

    /// Fetch scheduling metadata only. In particular, never load the encrypted URL column.
    pub(crate) fn refresh_schedule(&self) -> StorageResult<Vec<(String, u32, i64)>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id, update_interval_mins, COALESCE(updated_at,0)
          FROM subscriptions WHERE enabled != 0 AND update_interval_mins > 0
          ORDER BY sort_order, created_at",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn list_subscriptions(&self) -> StorageResult<Vec<Subscription>> {
        self.list_subscriptions_conn(&self.read_conn.lock())
    }

    pub(super) fn list_subscriptions_conn(
        &self,
        conn: &rusqlite::Connection,
    ) -> StorageResult<Vec<Subscription>> {
        let raw_list = {
            let mut stmt = conn.prepare_cached(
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
            "DELETE FROM groups WHERE is_user_defined = 0 AND substr(id, 1, length(?1)) = ?1",
            params![exact_prefix],
        )?;
        let affected = tx.execute("DELETE FROM subscriptions WHERE id = ?1", params![id])?;
        tx.execute("DELETE FROM settings WHERE key = ?1", [refresh_key(id)])?;
        tx.commit()?;
        drop(conn);
        self.notify_subscription_change();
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

impl Database {
    #[cfg(feature = "gui")]
    pub(crate) fn subscription_quota(&self, id: &str) -> StorageResult<Option<serde_json::Value>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT name,upload_bytes,download_bytes,total_bytes FROM subscriptions WHERE id=?1",
        )?;
        Ok(stmt
            .query_row([id], |row| {
                let bytes = |i: usize| row.get::<_, Option<i64>>(i).map(|n| n.map(|v| v.max(0)));
                Ok(serde_json::json!({
                    "name":row.get::<_,String>(0)?,
                    "upload":bytes(1)?, "download":bytes(2)?, "total":bytes(3)?
                }))
            })
            .optional()?)
    }
}
