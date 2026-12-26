use super::*;

/// Deduplicates nodes by their deterministic SHA-256 fingerprint (`compute_fingerprint()`),
pub(super) fn deduplicate_nodes_with_id_map(
    nodes: Vec<ProxyNode>,
) -> (Vec<ProxyNode>, HashMap<String, String>) {
    let mut fp_to_kept_id: HashMap<String, String> = HashMap::new();
    let mut orig_to_kept_id: HashMap<String, String> = HashMap::with_capacity(nodes.len());
    let mut unique = Vec::with_capacity(nodes.len());

    for mut node in nodes {
        let fp = node.compute_fingerprint();
        if let Some(kept_id) = fp_to_kept_id.get(&fp) {
            orig_to_kept_id.insert(node.id.clone(), kept_id.clone());
        } else {
            let kept_id = node.id.clone();
            fp_to_kept_id.insert(fp, kept_id.clone());
            orig_to_kept_id.insert(kept_id.clone(), kept_id);
            node.sort_order = unique.len() as i32;
            unique.push(node);
        }
    }

    (unique, orig_to_kept_id)
}

pub(super) fn remap_groups_after_dedup(
    groups: Vec<NodeGroup>,
    id_map: &HashMap<String, String>,
) -> Vec<NodeGroup> {
    let mut out = Vec::with_capacity(groups.len());
    for mut g in groups {
        let mut seen = HashSet::new();
        let mut mapped = Vec::with_capacity(g.node_ids.len());
        for orig_id in g.node_ids {
            if let Some(kept_id) = id_map.get(&orig_id) {
                if seen.insert(kept_id.clone()) {
                    mapped.push(kept_id.clone());
                }
            }
        }
        if !mapped.is_empty() {
            g.node_ids = mapped;
            g.sort_order = out.len() as i32;
            out.push(g);
        }
    }
    out
}

pub(super) fn build_clash_yaml_report(
    nodes: Vec<ProxyNode>,
    groups: Vec<NodeGroup>,
    warnings: Vec<String>,
) -> SubscriptionParseReport {
    let (deduped_nodes, id_map) = deduplicate_nodes_with_id_map(nodes);
    let mapped_groups = remap_groups_after_dedup(groups, &id_map);
    SubscriptionParseReport {
        format: SubscriptionFormat::ClashYaml,
        nodes: deduped_nodes,
        groups: mapped_groups,
        warnings,
    }
}

/// Deduplicates nodes based on `compute_fingerprint()`, keeping the first occurrence and
/// preserving the first occurrence's order.
pub fn deduplicate_nodes(nodes: Vec<ProxyNode>) -> Vec<ProxyNode> {
    let mut seen = HashSet::with_capacity(nodes.len());
    let mut unique = Vec::with_capacity(nodes.len());
    for mut node in nodes {
        if seen.insert(node.compute_fingerprint()) {
            node.sort_order = unique.len() as i32;
            unique.push(node);
        }
    }
    unique
}

/// Incrementally merges newly parsed subscription nodes with the subscription's existing nodes:
/// - Matches by 4-tier greedy 1-to-1 matching (`fingerprint` -> `(protocol, server, port)` ->
///   `(protocol, name)` -> exact `name`) so node `id` stays stable across parameter/IP/port refreshes
/// - Preserves existing `id`, user-customized `name`, `sort_order`, `latency`, `group_id`,
///   `dialer_proxy`, and `preferred_core` while updating server/port/tls/transport/settings in place
/// - Assigns `subscription_id` to all resulting nodes
pub fn merge_subscription_nodes(
    subscription_id: &str,
    existing_nodes: &[ProxyNode],
    incoming_nodes: Vec<ProxyNode>,
) -> Vec<ProxyNode> {
    let mut seen = HashSet::with_capacity(incoming_nodes.len());

    let mut max_sort_order = existing_nodes
        .iter()
        .map(|n| n.sort_order)
        .max()
        .unwrap_or(-1);

    // NP-P2-02: O(n) HashMap-indexed 4-tier matching (replaces O(n^2) linear scans).
    let mut fp_index: HashMap<String, Vec<usize>> = HashMap::with_capacity(existing_nodes.len());
    let mut host_index: HashMap<(crate::model::ProtocolType, String, u16), Vec<usize>> =
        HashMap::with_capacity(existing_nodes.len());
    let mut proto_name_index: HashMap<(crate::model::ProtocolType, &str), Vec<usize>> =
        HashMap::with_capacity(existing_nodes.len());
    let mut name_index: HashMap<&str, Vec<usize>> = HashMap::with_capacity(existing_nodes.len());

    for (idx, prev) in existing_nodes.iter().enumerate() {
        fp_index
            .entry(prev.compute_fingerprint())
            .or_default()
            .push(idx);
        host_index
            .entry((
                prev.protocol,
                prev.server.trim().to_ascii_lowercase(),
                prev.port,
            ))
            .or_default()
            .push(idx);
        let pname = prev.name.trim();
        if !pname.is_empty() {
            proto_name_index
                .entry((prev.protocol, pname))
                .or_default()
                .push(idx);
            name_index.entry(pname).or_default().push(idx);
        }
    }

    let mut claimed_existing_ids: HashSet<&str> = HashSet::with_capacity(existing_nodes.len());
    let mut merged = Vec::with_capacity(incoming_nodes.len());

    for mut incoming in incoming_nodes {
        let incoming_fp = incoming.compute_fingerprint();
        if !seen.insert(incoming_fp.clone()) {
            continue;
        }
        let incoming_server = incoming.server.trim().to_ascii_lowercase();
        let incoming_name = incoming.name.trim();
        incoming.subscription_id = Some(subscription_id.to_string());

        // Tier 1: Exact SHA-256 fingerprint match
        let matched_idx = fp_index
            .get(&incoming_fp)
            .and_then(|idxs| {
                idxs.iter()
                    .copied()
                    .find(|&idx| !claimed_existing_ids.contains(existing_nodes[idx].id.as_str()))
            })
            // Tier 2: Stable business key `(protocol, server, port)`, preferring identical name
            .or_else(|| {
                let idxs = host_index.get(&(incoming.protocol, incoming_server, incoming.port))?;
                let mut best: Option<usize> = None;
                for &idx in idxs {
                    let prev = &existing_nodes[idx];
                    if claimed_existing_ids.contains(prev.id.as_str()) {
                        continue;
                    }
                    if !incoming_name.is_empty() && prev.name.trim() == incoming_name {
                        return Some(idx);
                    }
                    if best.is_none() {
                        best = Some(idx);
                    }
                }
                best
            })
            // Tier 3: `(protocol, exact name)` when provider rotates server IP/port/credentials
            .or_else(|| {
                if incoming_name.is_empty() {
                    return None;
                }
                proto_name_index
                    .get(&(incoming.protocol, incoming_name))
                    .and_then(|idxs| {
                        idxs.iter().copied().find(|&idx| {
                            !claimed_existing_ids.contains(existing_nodes[idx].id.as_str())
                        })
                    })
            })
            // Tier 4: exact `name` within the same subscription when protocol changes in place
            .or_else(|| {
                if incoming_name.is_empty() {
                    return None;
                }
                name_index.get(incoming_name).and_then(|idxs| {
                    idxs.iter().copied().find(|&idx| {
                        !claimed_existing_ids.contains(existing_nodes[idx].id.as_str())
                    })
                })
            });

        if let Some(idx) = matched_idx {
            let prev = &existing_nodes[idx];
            claimed_existing_ids.insert(&prev.id);
            incoming.id = prev.id.clone();
            if !prev.name.trim().is_empty() {
                incoming.name = prev.name.clone();
            }
            incoming.sort_order = prev.sort_order;
            let same_endpoint = prev.server.eq_ignore_ascii_case(&incoming.server)
                && prev.port == incoming.port
                && prev.protocol == incoming.protocol;
            incoming.latency = if same_endpoint { prev.latency } else { None };
            if same_endpoint && incoming.ipv4_only_egress.is_none() {
                incoming.ipv4_only_egress = prev.ipv4_only_egress;
            }
            incoming.group_id = prev.group_id.clone();
            if prev.dialer_proxy.is_some() {
                incoming.dialer_proxy = prev.dialer_proxy.clone();
            }
            if prev.preferred_core.is_some() {
                incoming.preferred_core = prev.preferred_core;
            }
        } else {
            max_sort_order = max_sort_order.saturating_add(1);
            incoming.sort_order = max_sort_order;
        }

        merged.push(incoming);
    }

    merged.sort_by_key(|n| n.sort_order);
    merged
}
