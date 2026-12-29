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
/// - Matches by 4-tier 1-to-1 matching (`fingerprint` -> `(protocol, server, port)` ->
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

    // Reserve exact matches across the whole response before trying weaker
    // keys. Otherwise an inserted account on the same host can take an
    // unchanged account's ID, selection, personal settings and latency.
    let mut claimed = vec![false; existing_nodes.len()];
    let mut exact = HashMap::with_capacity(existing_nodes.len());
    for (idx, prev) in existing_nodes.iter().enumerate() {
        exact.entry(prev.compute_fingerprint()).or_insert(idx);
    }
    let mut merged = Vec::with_capacity(incoming_nodes.len());
    let mut matches = Vec::with_capacity(incoming_nodes.len());
    for node in incoming_nodes {
        let fp = node.compute_fingerprint();
        let previous = exact.get(&fp).copied();
        if !seen.insert(fp) {
            continue;
        }
        if let Some(idx) = previous {
            claimed[idx] = true;
        }
        matches.push(previous);
        merged.push(node);
    }

    let endpoint = |n: &ProxyNode| (n.protocol, n.server.trim().to_ascii_lowercase(), n.port);
    match_remaining(existing_nodes, &merged, &mut claimed, &mut matches, |n| {
        let name = n.name.trim();
        (!name.is_empty()).then(|| (endpoint(n), name))
    });
    match_remaining(existing_nodes, &merged, &mut claimed, &mut matches, |n| {
        Some(endpoint(n))
    });
    match_remaining(existing_nodes, &merged, &mut claimed, &mut matches, |n| {
        let name = n.name.trim();
        (!name.is_empty()).then_some((n.protocol, name))
    });
    match_remaining(existing_nodes, &merged, &mut claimed, &mut matches, |n| {
        let name = n.name.trim();
        (!name.is_empty()).then_some(name)
    });

    let raw_names: Vec<String> = merged.iter().map(|n| n.name.clone()).collect();
    let existing_sub_ids: HashSet<&str> = existing_nodes.iter().map(|n| n.id.as_str()).collect();
    let surviving_ids: HashSet<String> = merged
        .iter()
        .zip(&matches)
        .map(|(inc, m)| {
            m.map(|idx| existing_nodes[idx].id.clone())
                .unwrap_or_else(|| inc.id.clone())
        })
        .collect();

    for (incoming, matched_idx) in merged.iter_mut().zip(matches) {
        incoming.subscription_id = Some(subscription_id.to_string());
        if let Some(idx) = matched_idx {
            let prev = &existing_nodes[idx];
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
            if let Some(ref prev_dp) = prev.dialer_proxy {
                let prev_trimmed = prev_dp.trim();
                let stale_removed_relay = incoming.dialer_proxy.is_some()
                    && existing_sub_ids.contains(prev_trimmed)
                    && !surviving_ids.contains(prev_trimmed);
                if !stale_removed_relay {
                    incoming.dialer_proxy = Some(prev_dp.clone());
                }
            }
            if prev.preferred_core.is_some() {
                incoming.preferred_core = prev.preferred_core;
            }
        } else {
            max_sort_order = max_sort_order.saturating_add(1);
            incoming.sort_order = max_sort_order;
        }
    }

    pin_batch_dialer_proxies(&mut merged, Some(&raw_names));
    merged.sort_by_key(|n| n.sort_order);
    merged
}

/// Resolves unambiguous intra-subscription / intra-batch `dialer_proxy` display names to stable
/// node IDs so importing multiple subscriptions with common relay names (e.g. `"Relay"` or
/// `"香港 01"`) never cross-routes traffic or fails chain normalization due to name collisions.
pub(crate) fn pin_batch_dialer_proxies(nodes: &mut [ProxyNode], raw_names: Option<&[String]>) {
    if nodes.iter().all(|n| n.dialer_proxy.is_none()) {
        return;
    }
    let ids: HashSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let mut raw_unique: HashMap<String, Option<String>> = HashMap::new();
    if let Some(names) = raw_names {
        for (node, raw_name) in nodes.iter().zip(names) {
            let key = raw_name.trim();
            if !key.is_empty() {
                raw_unique
                    .entry(key.to_string())
                    .and_modify(|slot| {
                        if slot.as_deref() != Some(node.id.as_str()) {
                            *slot = None;
                        }
                    })
                    .or_insert_with(|| Some(node.id.clone()));
            }
        }
    }
    let mut cur_unique: HashMap<String, Option<String>> = HashMap::new();
    for node in nodes.iter() {
        let key = node.name.trim();
        if !key.is_empty() {
            cur_unique
                .entry(key.to_string())
                .and_modify(|slot| {
                    if slot.as_deref() != Some(node.id.as_str()) {
                        *slot = None;
                    }
                })
                .or_insert_with(|| Some(node.id.clone()));
        }
    }

    let resolved: Vec<Option<String>> = nodes
        .iter()
        .map(|node| {
            let raw = node.dialer_proxy.as_deref()?.trim();
            if raw.is_empty() {
                return None;
            }
            if ids.contains(raw) {
                return Some(raw.to_string());
            }
            if raw.eq_ignore_ascii_case("direct")
                && !raw_unique.contains_key(raw)
                && !cur_unique.contains_key(raw)
            {
                return None;
            }
            if let Some(target_id) = raw_unique
                .get(raw)
                .and_then(|v| v.as_ref())
                .or_else(|| cur_unique.get(raw).and_then(|v| v.as_ref()))
            {
                return Some(target_id.clone());
            }
            node.dialer_proxy.clone()
        })
        .collect();

    let safe_flags: Vec<bool> = {
        let graph: HashMap<&str, Option<&str>> = nodes
            .iter()
            .zip(&resolved)
            .map(|(n, r)| (n.id.as_str(), r.as_deref()))
            .collect();
        let creates_cycle = |start_id: &str| -> bool {
            let mut seen = HashSet::from([start_id]);
            let mut cur = graph.get(start_id).copied().flatten();
            while let Some(next) = cur {
                if !seen.insert(next) {
                    return true;
                }
                cur = graph.get(next).copied().flatten();
            }
            false
        };
        nodes.iter().map(|n| !creates_cycle(&n.id)).collect()
    };

    for ((node, candidate), safe) in nodes.iter_mut().zip(resolved).zip(safe_flags) {
        if safe {
            node.dialer_proxy = candidate;
        }
    }
}

/// Consume each old row at most once per pass, in its original order.
fn match_remaining<'a, K: std::hash::Hash + Eq>(
    existing: &'a [ProxyNode],
    incoming: &'a [ProxyNode],
    claimed: &mut [bool],
    matches: &mut [Option<usize>],
    key: impl Fn(&'a ProxyNode) -> Option<K>,
) {
    if matches.iter().all(Option::is_some) || claimed.iter().all(|used| *used) {
        return;
    }
    let mut available: HashMap<K, Vec<usize>> = HashMap::new();
    for (idx, row) in existing.iter().enumerate().rev() {
        if !claimed[idx] {
            if let Some(k) = key(row) {
                available.entry(k).or_default().push(idx);
            }
        }
    }
    for (row, slot) in incoming.iter().zip(matches) {
        if slot.is_none() {
            if let Some(idx) = key(row).and_then(|k| available.get_mut(&k)?.pop()) {
                *slot = Some(idx);
                claimed[idx] = true;
            }
        }
    }
}
