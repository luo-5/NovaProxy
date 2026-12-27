//! Only the newly fetched response lives in a confirmation ticket. Never serialize
//! the plan, store historical profiles, or accept a replacement report from IPC.

use super::*;
use crate::model::{AppSettings, NodeGroup, ProxyNode, SubscriptionRefreshPreview};
use crate::service::{
    groups::resolve_group_member_node_ids, nodes::affected_relay_chains,
    runtime::pick_fallback_node,
};
use crate::storage::db::settings::APP_SETTINGS_KEY;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub(crate) const STALE_PREVIEW: &str = "订阅或关联设置已更改，请重新预览";

pub struct SubscriptionRefreshPlan {
    pub preview: SubscriptionRefreshPreview,
    pub(crate) source: Subscription,
    report: SubscriptionParseReport,
    info: SubscriptionUserInfo,
    guard: Guard,
}

pub(super) struct Guard {
    graph: [u8; 32],
    // Some(None) clears the removed preference when no safe replacement exists.
    pub(super) selection: Option<Option<String>>,
}

fn stale() -> StorageError {
    StorageError::NotFound(STALE_PREVIEW.into())
}

// Recheck the encrypted inventory without decoding the whole graph a second time.
// Latency probes update latency_ms independently; the merge retains fresh samples.
fn graph_version(
    tx: &rusqlite::Transaction<'_>,
    groups: &[NodeGroup],
    active: Option<&str>,
    running: Option<&str>,
) -> StorageResult<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(serde_json::to_vec(&(active, running, groups))?);
    let mut stmt =
        tx.prepare_cached("SELECT node_json, group_id, sort_order FROM nodes ORDER BY id")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let payload = row.get_ref(0)?.as_bytes().map_err(|_| stale())?;
        hash.update(payload.len().to_le_bytes());
        hash.update(payload);
        hash.update(serde_json::to_vec(&(
            row.get::<_, Option<String>>(1)?,
            row.get::<_, i32>(2)?,
        ))?);
    }
    Ok(hash.finalize().into())
}

fn resolve_selection<'a>(nodes: &'a [ProxyNode], id: Option<&str>) -> Option<&'a ProxyNode> {
    let key = id?.trim();
    nodes
        .iter()
        .find(|node| node.id == key)
        .or_else(|| nodes.iter().find(|node| node.name.trim() == key))
}

fn safe_name(name: &str) -> String {
    crate::monitor::logs::terminal::clean(name)
}

impl SubscriptionRefreshPlan {
    pub fn commit(
        self,
        db: &Database,
        running: Option<&str>,
    ) -> StorageResult<SubscriptionParseReport> {
        db.commit_subscription_guarded(
            &self.source,
            Some((&self.info, &self.preview.source_revision)),
            self.report,
            Some((&self.guard, running)),
        )
    }
}

impl Guard {
    pub(super) fn check(
        &self,
        tx: &rusqlite::Transaction<'_>,
        running: Option<&str>,
    ) -> StorageResult<()> {
        let mut stored: AppSettings = read_json_setting_conn(tx, APP_SETTINGS_KEY, true)?;
        if self.graph
            != graph_version(
                tx,
                &Database::list_groups_conn(tx)?,
                stored.active_node_id.as_deref(),
                running,
            )?
        {
            return Err(stale());
        }
        if let Some(replacement) = &self.selection {
            // Only edit the ID. Sensitive settings remain in their stored encrypted form.
            stored.active_node_id.clone_from(replacement);
            write_json_setting_tx(tx, APP_SETTINGS_KEY, &stored)?;
        }
        Ok(())
    }
}

impl Database {
    pub(crate) fn plan_subscription_refresh(
        &self,
        source: Subscription,
        revision: String,
        report: SubscriptionParseReport,
        info: SubscriptionUserInfo,
        running: Option<&str>,
    ) -> StorageResult<SubscriptionRefreshPlan> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        if self.subscription_conn(&tx, &source.id)?.as_ref() != Some(&source)
            || read_json_setting_conn::<String>(&tx, &refresh_key(&source.id), true)? != revision
        {
            return Err(stale());
        }
        let app: AppSettings = read_json_setting_conn(&tx, APP_SETTINGS_KEY, true)?;
        let all = self.list_nodes_conn(&tx, true)?;
        let groups = Self::list_groups_conn(&tx)?;
        let graph = graph_version(&tx, &groups, app.active_node_id.as_deref(), running)?;
        let belongs = |n: &ProxyNode| n.subscription_id.as_deref() == Some(&source.id);
        let existing: Vec<_> = all.iter().filter(|n| belongs(n)).cloned().collect();
        let old: HashMap<_, _> = existing.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut merged =
            Self::plan_subscription_nodes(&tx, &source.id, &existing, &old, report.nodes.clone())?;
        // Release the read transaction before regex evaluation and relay traversal.
        drop(tx);
        drop(conn);
        let mapped_groups = Self::map_subscription_groups(
            Some(&source.id),
            Self::group_keys(&report.nodes, &report.groups),
            &merged,
            report.groups.clone(),
        );
        let by_group: HashMap<_, _> = mapped_groups.iter().map(|g| (&g.id, g)).collect();
        let prefix = format!("sub:{}:", source.id);
        let removed_groups: HashSet<_> = groups
            .iter()
            .filter(|g| {
                !g.is_user_defined && g.id.starts_with(&prefix) && !by_group.contains_key(&g.id)
            })
            .map(|g| &g.id)
            .collect();
        let mut added_count = 0;
        let mut updated_count = 0;
        for n in &mut merged {
            if n.group_id
                .as_ref()
                .is_some_and(|id| removed_groups.contains(id))
            {
                n.group_id = None;
            }
            match old.get(n.id.as_str()) {
                None => added_count += 1,
                Some(prev) if *prev != n => updated_count += 1,
                _ => {}
            }
        }
        let unchanged_count = merged.len() - added_count - updated_count;
        let duplicate = || StorageError::NotFound("订阅中存在重复节点标识，请检查订阅内容".into());
        let removed_count = existing
            .len()
            .checked_sub(merged.len() - added_count)
            .ok_or_else(duplicate)?;
        let wiped = !existing.is_empty() && merged.is_empty();
        let mut after: Vec<_> = all.iter().filter(|n| !belongs(n)).cloned().collect();
        after.extend(merged);
        after.sort_by_key(|n| n.sort_order);

        let mut affected_policy_groups = Vec::new();
        for group in &groups {
            let next = by_group.get(&group.id).copied().unwrap_or(group);
            if removed_groups.contains(&group.id)
                || resolve_group_member_node_ids(group, &all)
                    != resolve_group_member_node_ids(next, &after)
            {
                affected_policy_groups.push(safe_name(&group.name));
            }
        }
        let affected_relay_chains = affected_relay_chains(&all, &after).map_err(|_| duplicate())?;
        let preferred = resolve_selection(&all, app.active_node_id.as_deref());
        let active = all.iter().find(|n| Some(n.id.as_str()) == running);
        let lost = |node: &&ProxyNode| !after.iter().any(|n| n.id == node.id);
        let removed = preferred.filter(lost);
        let selected = removed.or_else(|| active.filter(lost));
        let replacement = if let Some(previous) = removed {
            let region = crate::generator::dns::detect_node_region(&previous.server, &[]);
            pick_fallback_node(&after, Some(&source.id), Some(region))
        } else if selected.is_some() {
            preferred
        } else {
            None
        };
        let selection = removed.map(|_| replacement.map(|n| n.id.clone()));
        // A read-only CLI preview on an old database must not seed a write token.
        // GUI confirmations always have a persisted, nonempty revision.
        let source_revision = if revision.is_empty() {
            "unversioned".to_string()
        } else {
            revision
        };
        let preview = SubscriptionRefreshPreview {
            added_count,
            removed_count,
            updated_count,
            unchanged_count,
            active_node_removed: selected.is_some(),
            active_node_name: selected.map(|n| safe_name(&n.name)),
            replacement_node_name: replacement.map(|n| safe_name(&n.name)),
            high_impact: wiped
                || selected.is_some()
                || !affected_policy_groups.is_empty()
                || affected_relay_chains > 0,
            affected_policy_groups,
            affected_relay_chains,
            source_revision,
        };
        Ok(SubscriptionRefreshPlan {
            source,
            report,
            info,
            preview,
            guard: Guard { graph, selection },
        })
    }
}
