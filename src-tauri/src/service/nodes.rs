//! Edits read, validate and write the same graph under an immediate transaction.
use crate::{model::ProxyNode, storage::Database};
use std::collections::{HashMap, HashSet};

pub fn validate_chains(nodes: &[ProxyNode]) -> Result<(), String> {
    let graph: HashMap<_, _> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.dialer_proxy.as_deref()))
        .collect();
    if graph.len() != nodes.len() {
        return Err("Duplicate node ID".into());
    }
    let mut done = HashSet::new();
    for start in graph.keys().copied() {
        let mut path = HashSet::new();
        let mut cursor = Some(start);
        while let Some(id) = cursor {
            if done.contains(id) {
                break;
            }
            if !path.insert(id) {
                return Err("Circular dialer proxy chain".into());
            }
            cursor = *graph.get(id).ok_or("Unknown upstream node")?;
        }
        done.extend(path);
    }
    Ok(())
}

// Imported Clash and sing-box profiles may reference a proxy by name. Resolve
// IDs first, and never choose arbitrarily among duplicate display names.
struct Links<'a> {
    ids: HashMap<&'a str, usize>,
    names: HashMap<&'a str, Option<usize>>,
}

impl<'a> Links<'a> {
    fn new(nodes: &'a [ProxyNode]) -> Result<Self, String> {
        let mut ids = HashMap::new();
        let mut names = HashMap::new();
        for (i, node) in nodes.iter().enumerate() {
            if ids.insert(node.id.as_str(), i).is_some() {
                return Err("Duplicate node ID".into());
            }
            names
                .entry(node.name.trim())
                .and_modify(|v| *v = None)
                .or_insert(Some(i));
        }
        Ok(Self { ids, names })
    }

    fn next(&self, node: &ProxyNode) -> Result<Option<usize>, String> {
        let Some(raw) = node
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return Ok(None);
        };
        if let Some(&index) = self.ids.get(raw) {
            return Ok(Some(index));
        }
        if raw.eq_ignore_ascii_case("direct") && !self.names.contains_key(raw) {
            return Ok(None);
        }
        self.names
            .get(raw)
            .copied()
            .flatten()
            .map(Some)
            .ok_or_else(|| "Unknown or ambiguous upstream node".into())
    }
}

/// Count surviving chains that lose an upstream, including indirect dependents.
/// A pre-existing unresolved reference does not make a later refresh high impact.
pub(crate) fn affected_relay_chains(
    before: &[ProxyNode],
    after: &[ProxyNode],
) -> Result<usize, String> {
    let old = Links::new(before)?;
    let new = Links::new(after)?;
    let mut dependents = vec![Vec::new(); before.len()];
    let mut lost = Vec::new();
    for (i, node) in before.iter().enumerate() {
        let Some(&remaining) = new.ids.get(node.id.as_str()) else {
            continue;
        };
        let Ok(Some(target)) = old.next(node) else {
            continue;
        };
        if !new.ids.contains_key(before[target].id.as_str()) || new.next(&after[remaining]).is_err()
        {
            lost.push(i);
        } else {
            dependents[target].push(i);
        }
    }
    let mut affected = HashSet::new();
    while let Some(index) = lost.pop() {
        if affected.insert(index) {
            lost.extend(&dependents[index]);
        }
    }
    Ok(affected.len())
}

#[cfg(feature = "cli")]
pub(crate) fn upstream_names<'a>(
    nodes: &'a [ProxyNode],
    node: &'a ProxyNode,
) -> Result<Vec<&'a str>, String> {
    let links = Links::new(nodes)?;
    let mut seen = HashSet::from([node.id.as_str()]);
    let mut names = Vec::new();
    let mut current = node;
    while let Some(i) = links.next(current)? {
        current = &nodes[i];
        if !seen.insert(&current.id) {
            return Err("Circular dialer proxy chain".into());
        }
        names.push(current.name.as_str());
    }
    Ok(names)
}

pub fn normalize_chains(nodes: &mut [ProxyNode]) -> Result<(), String> {
    let links = Links::new(nodes)?;
    let targets = nodes
        .iter()
        .map(|n| links.next(n))
        .collect::<Result<Vec<_>, _>>()?;
    for (i, target) in targets.into_iter().enumerate() {
        nodes[i].dialer_proxy = target.map(|idx| nodes[idx].id.clone());
    }
    validate_chains(nodes)
}

/// Pins valid `dialer_proxy` names (preferring unique same-subscription matches before global
/// unique matches) and clears dangling, ambiguous, or cyclic references on local snapshots so a
/// single deleted upstream node never locks out backup export or local backup merge.
pub(crate) fn sanitize_chains_best_effort(nodes: &mut [ProxyNode]) {
    let mut ids = HashMap::with_capacity(nodes.len());
    let mut global_names: HashMap<&str, Option<usize>> = HashMap::with_capacity(nodes.len());
    let mut sub_names: HashMap<(&str, &str), Option<usize>> = HashMap::new();
    for (i, node) in nodes.iter().enumerate() {
        if ids.insert(node.id.as_str(), i).is_some() {
            return;
        }
        let trimmed = node.name.trim();
        if !trimmed.is_empty() {
            global_names
                .entry(trimmed)
                .and_modify(|v| *v = None)
                .or_insert(Some(i));
            if let Some(sub_id) = node.subscription_id.as_deref() {
                sub_names
                    .entry((sub_id, trimmed))
                    .and_modify(|v| *v = None)
                    .or_insert(Some(i));
            }
        }
    }

    let mut targets: Vec<Option<usize>> = nodes
        .iter()
        .enumerate()
        .map(|(self_idx, node)| {
            let raw = node
                .dialer_proxy
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())?;
            if let Some(&idx) = ids.get(raw) {
                return (idx != self_idx).then_some(idx);
            }
            if raw.eq_ignore_ascii_case("direct") && !global_names.contains_key(raw) {
                return None;
            }
            if let Some(sub_id) = node.subscription_id.as_deref() {
                if let Some(Some(idx)) = sub_names.get(&(sub_id, raw)) {
                    return (*idx != self_idx).then_some(*idx);
                }
            }
            global_names
                .get(raw)
                .copied()
                .flatten()
                .filter(|&idx| idx != self_idx)
        })
        .collect();

    for start in 0..targets.len() {
        let mut seen = HashSet::from([start]);
        let mut cur = start;
        while let Some(next) = targets[cur] {
            if !seen.insert(next) {
                targets[cur] = None;
                break;
            }
            cur = next;
        }
    }

    for (i, target) in targets.into_iter().enumerate() {
        nodes[i].dialer_proxy = target.map(|idx| nodes[idx].id.clone());
    }
}

fn change_node(
    nodes: &mut [ProxyNode],
    index: usize,
    change: impl FnOnce(&mut ProxyNode),
) -> Result<Vec<usize>, String> {
    let old = nodes[index].name.clone();
    let links = Links::new(nodes)?;
    let dependents: Vec<_> = nodes
        .iter()
        .enumerate()
        .filter(|(i, n)| {
            *i != index
                && n.dialer_proxy.as_deref().map(str::trim) == Some(old.trim())
                && links.next(n) == Ok(Some(index))
        })
        .map(|(i, _)| i)
        .collect();
    change(&mut nodes[index]);
    let mut dirty = vec![index];
    if nodes[index].name != old {
        for i in dependents {
            nodes[i].dialer_proxy = Some(nodes[index].id.clone());
            dirty.push(i);
        }
    }

    // A deleted subscription can leave broken links elsewhere. Check the
    // edited path so each broken link can be repaired independently.
    let links = Links::new(nodes)?;
    let mut seen = HashSet::new();
    let mut cursor = Some(index);
    while let Some(i) = cursor {
        if !seen.insert(i) {
            return Err("Circular dialer proxy chain".into());
        }
        cursor = links.next(&nodes[i])?;
    }
    nodes[index].dialer_proxy = links.next(&nodes[index])?.map(|i| nodes[i].id.clone());
    Ok(dirty)
}

pub fn save(db: &Database, node: &ProxyNode) -> Result<(), String> {
    db.edit_nodes_checked(|nodes| {
        if let Some(i) = nodes.iter().position(|n| n.id == node.id) {
            change_node(nodes, i, |n| n.clone_from(node))
        } else {
            let i = nodes.len();
            nodes.push(node.clone());
            change_node(nodes, i, |_| {})
        }
    })
}

pub fn edit(db: &Database, id: &str, change: impl FnOnce(&mut ProxyNode)) -> Result<(), String> {
    db.edit_nodes_checked(|nodes| {
        let i = nodes
            .iter()
            .position(|n| n.id == id)
            .ok_or("Unknown node")?;
        change_node(nodes, i, change)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn graph_edit_is_atomic() {
        let db = Database::open_in_memory().unwrap();
        for (id, via) in [("a", None), ("b", Some("a")), ("c", Some("b"))] {
            let mut n = crate::parser::parse_share_link("socks5://127.0.0.1:1080#test").unwrap();
            n.id = id.into();
            n.port += id.as_bytes()[0] as u16;
            n.dialer_proxy = via.map(str::to_owned);
            save(&db, &n).unwrap();
        }
        for via in ["a", "c", "missing"] {
            assert!(edit(&db, "a", |n| n.dialer_proxy = Some(via.into())).is_err());
            assert!(db.get_node("a").unwrap().unwrap().dialer_proxy.is_none());
        }
    }

    #[test]
    fn renaming_legacy_upstream_preserves_chain_and_allows_independent_repairs() {
        let db = Database::open_in_memory().unwrap();
        let mut n = crate::parser::parse_share_link("socks5://127.0.0.1:1080#old").unwrap();
        let id = n.id.clone();
        db.upsert_node(&n).unwrap();
        n.dialer_proxy = Some("old".into());
        for name in ["first", "second"] {
            n.id = name.into();
            n.name = name.into();
            n.port += 1;
            db.upsert_node(&n).unwrap();
        }
        edit(&db, &id, |n| n.name = "new".into()).unwrap();
        assert_eq!(
            db.get_node("first").unwrap().unwrap().dialer_proxy,
            Some(id.clone())
        );
        db.delete_node(&id).unwrap();
        for name in ["first", "second"] {
            edit(&db, name, |n| n.dialer_proxy = None).unwrap();
        }
        let mut nodes = db.list_nodes().unwrap();
        nodes[0].dialer_proxy = Some(nodes[1].name.clone());
        nodes[1].dialer_proxy = Some("DIRECT".into());
        normalize_chains(&mut nodes).unwrap();
        assert_eq!(nodes[0].dialer_proxy.as_ref(), Some(&nodes[1].id));
        assert!(nodes[1].dialer_proxy.is_none());
    }
}
