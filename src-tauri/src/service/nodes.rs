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

pub fn save(db: &Database, node: &ProxyNode) -> Result<(), String> {
    db.edit_nodes_checked(|nodes| {
        let i = nodes
            .iter()
            .position(|n| n.id == node.id)
            .unwrap_or(nodes.len());
        if i == nodes.len() {
            nodes.push(node.clone())
        } else {
            nodes[i] = node.clone()
        }
        validate_chains(nodes)?;
        Ok(i)
    })
}

pub fn edit(db: &Database, id: &str, change: impl FnOnce(&mut ProxyNode)) -> Result<(), String> {
    db.edit_nodes_checked(|nodes| {
        let i = nodes
            .iter()
            .position(|n| n.id == id)
            .ok_or("Unknown node")?;
        change(&mut nodes[i]);
        validate_chains(nodes)?;
        Ok(i)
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
}
