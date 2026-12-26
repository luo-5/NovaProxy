use crate::model::{RuleAction, RuleItem, RuleType};
use rusqlite::params;

use super::{Database, StorageResult};

impl Database {
    // ==================== Routing Rules CRUD ====================

    pub fn upsert_routing_rule(&self, rule: &RuleItem) -> StorageResult<()> {
        Self::upsert_routing_rule_conn(&self.conn.lock(), rule)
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
        Self::list_routing_rules_conn(&self.conn.lock())
    }

    pub(super) fn list_routing_rules_conn(
        conn: &rusqlite::Connection,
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

            let action = match action_str.as_str() {
                "direct" => RuleAction::Direct,
                "block" | "reject" => RuleAction::Block,
                "tag" => RuleAction::Tag(action_target.unwrap_or_default()),
                _ => RuleAction::Proxy,
            };

            Ok(RuleItem {
                id: row.get(0)?,
                enabled: enabled_int != 0,
                rule_type: RuleType::from_str_lossy(&rule_type_str),
                pattern: row.get(3)?,
                action,
                description: row.get(6)?,
                sort_order: row.get(7)?,
            })
        })?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    pub fn delete_routing_rule(&self, id: &str) -> StorageResult<bool> {
        let conn = self.conn.lock();
        let affected = conn.execute("DELETE FROM routing_rules WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    pub fn reorder_routing_rules(&self, ids: &[String]) -> StorageResult<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        for (idx, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE routing_rules SET sort_order = ?1 WHERE id = ?2",
                params![idx as i32, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}
