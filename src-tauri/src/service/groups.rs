//! Policy groups share matching, editing and runtime lookup across CLI and Tauri.
use super::AppState;
use crate::model::{CoreType, NodeGroup, ProxyNode};
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

fn compile(pattern: Option<&str>) -> Result<Option<Arc<Regex>>, String> {
    pattern
        .map(|p| {
            if p.trim().is_empty() || p.chars().count() > 256 || p.chars().any(char::is_control) {
                return Err("Invalid group filter length".into());
            }
            type Cache = std::collections::VecDeque<(String, Arc<Regex>)>;
            static FILTERS: OnceLock<parking_lot::Mutex<Cache>> = OnceLock::new();
            let cache = FILTERS.get_or_init(Default::default);
            if let Some((_, re)) = cache.lock().iter().find(|(k, _)| k == p) {
                return Ok(re.clone());
            }
            let re = RegexBuilder::new(p)
                .size_limit(1024 * 1024)
                .nest_limit(32)
                .build()
                .map(Arc::new)
                .map_err(|_| "Invalid group filter".to_owned())?;
            let mut entries = cache.lock();
            if entries.len() >= 16 {
                entries.pop_front();
            }
            entries.push_back((p.to_owned(), re.clone()));
            Ok(re)
        })
        .transpose()
}

pub fn validate_group(g: &NodeGroup) -> Result<(), String> {
    compile(g.filter_regex.as_deref())?;
    compile(g.exclude_regex.as_deref())?;
    if g.name.trim().is_empty()
        || g.name.chars().any(char::is_control)
        || g.name.chars().count() > 128
        || g.id.len() > 512
        || g.id.chars().any(char::is_control)
    {
        return Err("Invalid group name or ID".into());
    }
    if g.is_user_defined {
        if g.interval_secs.is_some_and(|x| x < 10) || g.tolerance_ms.is_some_and(|x| x > 65535) {
            return Err("Invalid group interval or tolerance".into());
        }
        if g.node_ids.is_empty()
            && g.filter_regex.is_none()
            && g.exclude_regex.is_none()
            && g.subscription_id.is_none()
        {
            return Err("Specify members or a filter".into());
        }
        if let Some(url) = &g.test_url {
            crate::parser::validate_public_http_url(url, false)
                .map_err(|_| "Invalid group test URL")?;
        }
    }
    Ok(())
}

/// Explicit IDs preserve priority and constrain the candidate pool. Without
/// explicit IDs, any supplied filter creates a live view of the current nodes.
pub fn resolve_group_member_node_ids(g: &NodeGroup, nodes: &[ProxyNode]) -> Vec<String> {
    let (Ok(include), Ok(exclude)) = (
        compile(g.filter_regex.as_deref()),
        compile(g.exclude_regex.as_deref()),
    ) else {
        return Vec::new();
    };
    let eligible = |n: &&ProxyNode| {
        g.subscription_id
            .as_ref()
            .is_none_or(|id| n.subscription_id.as_ref() == Some(id))
            && include.as_ref().is_none_or(|r| r.is_match(&n.name))
            && !exclude.as_ref().is_some_and(|r| r.is_match(&n.name))
    };
    let mut seen = HashSet::new();
    if !g.node_ids.is_empty() {
        let by_id: HashMap<_, _> = nodes.iter().map(|n| (&n.id, n)).collect();
        return g
            .node_ids
            .iter()
            .filter_map(|id| by_id.get(id).copied())
            .filter(eligible)
            .filter(|n| seen.insert(&n.id))
            .map(|n| n.id.clone())
            .collect();
    }
    if include.is_none() && exclude.is_none() && g.subscription_id.is_none() {
        return Vec::new();
    }
    nodes
        .iter()
        .filter(eligible)
        .filter(|n| seen.insert(&n.id))
        .map(|n| n.id.clone())
        .collect()
}

/// Count only the node IDs that can actually appear in a selector. A
/// cooperative relay represents the active node by its local SOCKS outbound.
pub(crate) fn runnable_member_count(
    group: &NodeGroup,
    nodes: &[ProxyNode],
    primary: Option<CoreType>,
    active: Option<&str>,
) -> usize {
    let members = resolve_group_member_node_ids(group, nodes);
    let Some(core) = primary else {
        return members.len();
    };
    let mut remaining: HashSet<_> = members.iter().map(String::as_str).collect();
    nodes
        .iter()
        .filter(|n| {
            remaining.remove(n.id.as_str())
                && (Some(n.id.as_str()) == active
                    || match core {
                        CoreType::SingBox => crate::generator::singbox::is_runnable(n, active),
                        CoreType::Mihomo => crate::generator::mihomo::is_runnable(n),
                        CoreType::Xray => false,
                    })
        })
        .count()
}

/// Fixed, engine-independent namespace. Imported names never determine a user group's tag.
pub fn tag(id: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(id.as_bytes());
    format!("grp-{:x}", digest)
}

pub(crate) fn is_tag(name: &str) -> bool {
    name.strip_prefix("grp-")
        .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn save(state: &AppState, mut group: NodeGroup) -> Result<NodeGroup, String> {
    group.is_user_defined = true;
    group.name = group.name.trim().to_owned();
    validate_group(&group)?;
    let creating = group.id.is_empty();
    if creating {
        group.id = uuid::Uuid::new_v4().to_string();
    }
    state
        .db
        .save_user_group(&group, creating)
        .map_err(|_| "Could not save group")?;
    state.core_manager.mark_config_dirty();
    Ok(group)
}

pub fn remove(state: &AppState, id: &str) -> Result<(), String> {
    state
        .db
        .delete_user_group(id)
        .map_err(|_| "Could not remove group")?;
    state.core_manager.mark_config_dirty();
    Ok(())
}

#[derive(Serialize)]
pub struct Selection {
    pub now: String,
    pub delay: Option<u64>,
}

/// Query all proxies once, even with many groups. Map engine-specific keys
/// back to known node names and never forward an arbitrary controller payload.
pub async fn selections(
    state: &AppState,
    groups: &[NodeGroup],
    nodes: &[ProxyNode],
) -> HashMap<String, Selection> {
    let mut result = HashMap::new();
    if !groups.iter().any(|g| g.is_user_defined) {
        return result;
    }
    let Some((port, key)) = super::runtime::resolve_running_clash_api(state) else {
        return result;
    };
    let core = state.core_manager.status().active_core;
    if !matches!(core, Some(CoreType::Mihomo | CoreType::SingBox)) {
        return result;
    }
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(2))
        .build()
    else {
        return result;
    };
    let mut req = client.get(format!("http://127.0.0.1:{port}/proxies"));
    if let Some(key) = key.filter(|k| !k.is_empty()) {
        req = req.bearer_auth(key);
    }
    let Ok(resp) = req.send().await else {
        return result;
    };
    if !resp.status().is_success() {
        return result;
    }
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return result;
    };
    let names = if core == Some(CoreType::Mihomo) {
        let Ok(r) = state.db.get_routing_settings() else {
            return result;
        };
        crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(nodes, &r)
    } else {
        HashMap::new()
    };
    let lookup: HashMap<_, _> = nodes
        .iter()
        .map(|n| (names.get(&n.id).unwrap_or(&n.id).as_str(), n))
        .collect();
    let proxies = &body["proxies"];
    for g in groups.iter().filter(|g| g.is_user_defined) {
        let Some(now) = proxies[tag(&g.id)]["now"].as_str() else {
            continue;
        };
        let Some(node) = lookup.get(now) else {
            continue;
        };
        let delay = proxies[now]["history"]
            .as_array()
            .and_then(|h| h.last())
            .and_then(|v| v["delay"].as_u64())
            .or_else(|| proxies[now]["delay"].as_u64());
        result.insert(
            g.id.clone(),
            Selection {
                now: node.name.clone(),
                delay,
            },
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::generate_core_config;
    use crate::model::{default_scene_groups, GroupType, RoutingSettings};

    fn fixture() -> (NodeGroup, Vec<ProxyNode>) {
        let g = NodeGroup {
            id: "auto".into(),
            name: "DIRECT".into(),
            group_type: GroupType::UrlTest,
            filter_regex: Some("HK|香港".into()),
            exclude_regex: Some("过期".into()),
            subscription_id: Some("s".into()),
            tolerance_ms: Some(36),
            is_user_defined: true,
            ..Default::default()
        };
        let nodes = ["HK", "香港", "HK过期", "Tokyo", "HK2"]
            .into_iter()
            .enumerate()
            .map(|(i, name)| {
                let mut n = crate::parser::parse_share_link("socks5://example.org:1080").unwrap();
                n.id = format!("n{i}");
                n.name = name.into();
                n.subscription_id = Some(if i == 4 { "other" } else { "s" }.into());
                n
            })
            .collect();
        (g, nodes)
    }

    #[test]
    fn ordered_intersection_and_bounded_filters() {
        let (mut g, nodes) = fixture();
        assert_eq!(resolve_group_member_node_ids(&g, &nodes), vec!["n0", "n1"]);
        g.node_ids = ["n1", "missing", "n2", "n1", "n3", "n4", "n0"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(resolve_group_member_node_ids(&g, &nodes), vec!["n1", "n0"]);
        for pattern in ["(".to_owned(), "a".repeat(257), "a{999999999}".to_owned()] {
            g.filter_regex = Some(pattern);
            assert!(validate_group(&g).is_err());
            assert!(resolve_group_member_node_ids(&g, &nodes).is_empty());
        }
        g.filter_regex = None;
        g.exclude_regex = Some("[".into());
        assert!(validate_group(&g).is_err());
    }

    #[test]
    fn policy_tags_and_scene_targets_are_shared_between_engines() {
        let (mut g, mut nodes) = fixture();
        g.interval_secs = Some(3600);
        let expected = tag(&g.id);
        nodes[4].name = expected.clone();
        let mut routing = RoutingSettings {
            scene_groups: default_scene_groups(),
            scene_routing_enabled: true,
            ..Default::default()
        };
        routing.scene_groups[0].target_group_id = Some(g.id.clone());
        for (kind, mh_type, sb_type) in [
            (GroupType::UrlTest, "url-test", "urltest"),
            (GroupType::Selector, "select", "selector"),
            (GroupType::LoadBalance, "load-balance", "urltest"),
            (GroupType::Fallback, "fallback", "urltest"),
        ] {
            g.group_type = kind;
            let generate = |core| {
                generate_core_config(
                    core,
                    &nodes,
                    std::slice::from_ref(&g),
                    &Default::default(),
                    &Default::default(),
                    &routing,
                    Some("n0"),
                )
                .unwrap()
            };
            let sb: serde_json::Value = serde_json::from_str(&generate(CoreType::SingBox)).unwrap();
            let mh: serde_json::Value = serde_yaml::from_str(&generate(CoreType::Mihomo)).unwrap();
            let sb_groups = sb["outbounds"].as_array().unwrap();
            let mh_groups = mh["proxy-groups"].as_array().unwrap();
            let sb_g = sb_groups.iter().find(|v| v["tag"] == expected).unwrap();
            let mh_g = mh_groups.iter().find(|v| v["name"] == expected).unwrap();
            assert_eq!(sb_g["type"], sb_type);
            assert_eq!(mh_g["type"], mh_type);
            assert_eq!(sb_g["outbounds"], serde_json::json!(["n0", "n1"]));
            assert_eq!(mh_g["proxies"], serde_json::json!(["HK", "香港"]));
            if kind == GroupType::UrlTest {
                assert_eq!(sb_g["tolerance"], 36);
                assert_eq!(sb_g["idle_timeout"], "3600s");
                assert_eq!(mh_g["tolerance"], 36);
            }
            assert_eq!(
                sb_groups.iter().find(|v| v["tag"] == "scene-ai").unwrap()["default"],
                expected
            );
            assert_eq!(
                mh_groups.iter().find(|v| v["name"] == "scene-ai").unwrap()["proxies"][0],
                expected
            );
            assert!(!mh["proxies"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["name"] == expected));
        }
        g.filter_regex = Some("absent".into());
        for core in [CoreType::SingBox, CoreType::Mihomo] {
            assert!(generate_core_config(
                core,
                &nodes,
                std::slice::from_ref(&g),
                &Default::default(),
                &Default::default(),
                &routing,
                Some("n0")
            )
            .is_err());
        }
    }
}
