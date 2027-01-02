use crate::model::{RuleAction, RuleItem, RuleType};
use rusqlite::params;

use super::{Database, StorageError, StorageResult};

impl Database {
    // ==================== Routing Rules CRUD ====================

    pub fn upsert_routing_rule(&self, rule: &RuleItem) -> StorageResult<()> {
        let tag = match &rule.action {
            RuleAction::Tag(tag) if crate::service::groups::is_tag(tag) => tag,
            _ => return Self::upsert_routing_rule_conn(&self.conn.lock(), rule),
        };
        // Serialize the editor's policy choice with group deletion.
        // Backup restore uses the connection helper with its own ID mapping.
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare_cached("SELECT id FROM groups")?;
            let mut rows = stmt.query([])?;
            loop {
                let row = rows
                    .next()?
                    .ok_or_else(|| StorageError::NotFound("Missing routing rule group".into()))?;
                if crate::service::groups::tag(&row.get::<_, String>(0)?) == *tag {
                    break;
                }
            }
        }
        Self::upsert_routing_rule_conn(&tx, rule)?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn upsert_routing_rule_conn(
        conn: &rusqlite::Connection,
        rule: &RuleItem,
    ) -> StorageResult<()> {
        let (action_str, action_target) = match &rule.action {
            RuleAction::Proxy => ("proxy", None),
            RuleAction::Direct => ("direct", None),
            RuleAction::Block => ("block", None),
            RuleAction::Tag(t) => ("tag", Some(t.clone())),
        };

        conn.execute(
            "INSERT INTO routing_rules (
                id, enabled, rule_type, pattern, action, action_target, description, sort_order
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(id) DO UPDATE SET
                enabled = excluded.enabled,
                rule_type = excluded.rule_type,
                pattern = excluded.pattern,
                action = excluded.action,
                action_target = excluded.action_target,
                description = excluded.description,
                sort_order = excluded.sort_order",
            params![
                rule.id,
                rule.enabled as i32,
                rule.rule_type.as_str(),
                rule.pattern,
                action_str,
                action_target,
                rule.description,
                rule.sort_order,
            ],
        )?;
        Ok(())
    }

    pub fn list_routing_rules(&self) -> StorageResult<Vec<RuleItem>> {
        Self::read_routing_rules(&self.read_conn.lock(), false)
    }

    pub(super) fn list_routing_rules_conn(
        conn: &rusqlite::Connection,
    ) -> StorageResult<Vec<RuleItem>> {
        Self::read_routing_rules(conn, true)
    }

    fn read_routing_rules(
        conn: &rusqlite::Connection,
        strict: bool,
    ) -> StorageResult<Vec<RuleItem>> {
        let mut stmt = conn.prepare(
            "SELECT id, enabled, rule_type, pattern, action, action_target, description, sort_order
             FROM routing_rules ORDER BY sort_order ASC, created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let enabled_int: i32 = row.get(1)?;
            let rule_type_str: String = row.get(2)?;
            let action_str: String = row.get(4)?;
            let action_target: Option<String> = row.get(5)?;

            // An older client must not reinterpret a future rule as an
            // enabled suffix match, or change its destination to Proxy.
            let Some(rule_type) = RuleType::from_stored_name(&rule_type_str) else {
                return Ok(None);
            };
            let action = match action_str.as_str() {
                "direct" => RuleAction::Direct,
                "block" | "reject" => RuleAction::Block,
                "tag" => match action_target {
                    Some(tag) if !tag.trim().is_empty() => RuleAction::Tag(tag),
                    _ => return Ok(None),
                },
                "proxy" => RuleAction::Proxy,
                _ => return Ok(None),
            };

            Ok(Some(RuleItem {
                id: row.get(0)?,
                enabled: enabled_int != 0,
                rule_type,
                pattern: row.get(3)?,
                action,
                description: row.get(6)?,
                sort_order: row.get(7)?,
            }))
        })?;

        let mut list = Vec::new();
        for r in rows {
            match r? {
                Some(rule) => list.push(rule),
                None if strict => {
                    return Err(StorageError::NotFound(
                        "存在无法识别的分流规则，已停止写入或备份".into(),
                    ))
                }
                None => tracing::warn!("已跳过无法识别的分流规则，保留数据库原始记录"),
            }
        }
        Ok(list)
    }

    /// Append in candidate order without replacing an existing ID or match,
    /// even when the user has disabled a rule or chosen another action.
    pub(crate) fn append_missing_routing_rules(
        &self,
        candidates: Vec<RuleItem>,
        dry_run: bool,
    ) -> StorageResult<Vec<RuleItem>> {
        use rusqlite::TransactionBehavior;
        use std::collections::HashSet;

        fn match_key(rule: &RuleItem) -> (RuleType, String) {
            let pattern = match rule.rule_type {
                RuleType::DomainSuffix => {
                    rule.pattern.trim().trim_matches('.').to_ascii_lowercase()
                }
                _ => rule.pattern.clone(),
            };
            (rule.rule_type, pattern)
        }

        let mut conn = self.conn.lock();
        let behavior = if dry_run {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        };
        let tx = conn.transaction_with_behavior(behavior)?;
        let existing = Self::list_routing_rules_conn(&tx)?;
        let mut ids: HashSet<_> = existing.iter().map(|r| r.id.clone()).collect();
        let mut matches: HashSet<_> = existing.iter().map(match_key).collect();
        let mut next = existing.last().map_or(0, |r| i64::from(r.sort_order) + 1);
        let mut additions = Vec::with_capacity(candidates.len());
        for mut rule in candidates {
            if ids.contains(&rule.id) || !matches.insert(match_key(&rule)) {
                continue;
            }
            ids.insert(rule.id.clone());
            rule.sort_order = i32::try_from(next)
                .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(7, next))?;
            next += 1;
            if !dry_run {
                Self::upsert_routing_rule_conn(&tx, &rule)?;
            }
            additions.push(rule);
        }
        tx.commit()?;
        Ok(additions)
    }

    pub fn delete_routing_rule(&self, id: &str) -> StorageResult<bool> {
        let conn = self.conn.lock();
        let affected = conn.execute("DELETE FROM routing_rules WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    pub fn reorder_routing_rules(&self, ids: &[String]) -> StorageResult<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // The editor sends the entire list. A stale partial order after a
        // concurrent add/delete would leave duplicate priorities.
        let count: usize = tx.query_row("SELECT COUNT(*) FROM routing_rules", [], |r| r.get(0))?;
        let mut seen = std::collections::HashSet::new();
        if count != ids.len() {
            return Err(StorageError::NotFound("Routing rule list changed".into()));
        }
        for (idx, id) in ids.iter().enumerate() {
            if !seen.insert(id)
                || tx.execute(
                    "UPDATE routing_rules SET sort_order = ?1 WHERE id = ?2",
                    params![idx as i32, id],
                )? != 1
            {
                return Err(StorageError::NotFound("Routing rule list changed".into()));
            }
        }
        tx.commit()?;
        Ok(())
    }
}
