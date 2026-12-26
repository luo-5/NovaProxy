use super::*;

/// Parses a Clash / Mihomo YAML subscription document (`proxies:` and optional `proxy-groups:`)
pub fn parse_clash_yaml_with_groups(
    yaml_text: &str,
) -> ParseResult<(Vec<ProxyNode>, Vec<NodeGroup>, Vec<String>)> {
    let doc: Value = serde_yaml::from_str(yaml_text)?;
    let mapping = doc
        .as_mapping()
        .ok_or_else(|| ParseError::InvalidUri("YAML root is not a mapping".to_string()))?;

    let proxies_val = mapping
        .get(Value::String("proxies".to_string()))
        .or_else(|| mapping.get(Value::String("Proxy".to_string())))
        .ok_or(ParseError::MissingField("proxies"))?;

    let seq = proxies_val
        .as_sequence()
        .ok_or_else(|| ParseError::InvalidUri("'proxies' is not a list".to_string()))?;

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    for (idx, item) in seq.iter().enumerate() {
        let Some(proxy_map) = item.as_mapping() else {
            warnings.push(format!("proxy[{idx}] is not a YAML mapping, skipped"));
            continue;
        };
        match parse_clash_proxy_map(proxy_map, idx as i32) {
            Ok(node) => nodes.push(node),
            Err(err) => {
                let name = get_string(proxy_map, "name").unwrap_or_else(|| format!("#{idx}"));
                warnings.push(format!("skipped Clash proxy '{name}': {err}"));
            }
        }
    }

    let groups = parse_clash_proxy_groups(mapping, &nodes);

    Ok((nodes, groups, warnings))
}

fn parse_clash_proxy_groups(mapping: &serde_yaml::Mapping, nodes: &[ProxyNode]) -> Vec<NodeGroup> {
    let Some(pg_val) = mapping
        .get(Value::String("proxy-groups".to_string()))
        .or_else(|| mapping.get(Value::String("Proxy Group".to_string())))
    else {
        return Vec::new();
    };
    let Some(pg_seq) = pg_val.as_sequence() else {
        return Vec::new();
    };

    let mut name_to_ids: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    for n in nodes {
        name_to_ids
            .entry(n.name.trim())
            .or_default()
            .push(n.id.as_str());
    }

    // First pass: capture raw group member names for nested group resolution
    struct RawGroup {
        name: String,
        group_type: GroupType,
        members: Vec<String>,
        test_url: Option<String>,
        interval_secs: Option<u32>,
    }

    let mut raw_groups = Vec::new();
    for item in pg_seq {
        let Some(g_map) = item.as_mapping() else {
            continue;
        };
        let Some(name) = get_string(g_map, "name") else {
            continue;
        };
        let g_type_str = get_string(g_map, "type").unwrap_or_else(|| "select".to_string());
        if g_type_str.trim().eq_ignore_ascii_case("relay") {
            tracing::warn!(
                target: "novaproxy::parser",
                group = %name,
                "Clash 'relay' proxy-group is not natively supported; falling back to Selector group"
            );
        }
        let group_type = GroupType::from_str_lossy(&g_type_str);
        let members = get_string_vec(g_map, "proxies");
        let test_url = get_string(g_map, "url");
        let interval_secs = get_u32_mbps(g_map, "interval");
        raw_groups.push(RawGroup {
            name,
            group_type,
            members,
            test_url,
            interval_secs,
        });
    }

    let members_by_group: std::collections::HashMap<&str, &[String]> = raw_groups
        .iter()
        .map(|g| (g.name.trim(), g.members.as_slice()))
        .collect();
    const IGNORED_TAGS: &[&str] = &["DIRECT", "REJECT", "PASS", "COMPATIBLE"];
    let mut memo = std::collections::HashMap::new();

    let mut result = Vec::new();
    for (idx, rg) in raw_groups.iter().enumerate() {
        // Always recursively expand both direct nodes and referenced sub-groups in order
        let node_ids = crate::parser::uri_common::collect_group_node_ids(
            &rg.name,
            &members_by_group,
            &name_to_ids,
            IGNORED_TAGS,
            &mut memo,
        );
        if node_ids.is_empty() {
            continue;
        }
        let deterministic_id = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(b"clash-group:");
            hasher.update(rg.name.as_bytes());
            let digest = hasher.finalize();
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&digest[..16]);
            bytes[6] = (bytes[6] & 0x0f) | 0x50;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            Uuid::from_bytes(bytes).to_string()
        };
        result.push(NodeGroup {
            id: deterministic_id,
            name: rg.name.clone(),
            group_type: rg.group_type,
            node_ids,
            test_url: rg.test_url.clone(),
            interval_secs: rg.interval_secs,
            sort_order: idx as i32,
            ..Default::default()
        });
    }

    result
}

/// Parses a Clash / Mihomo YAML subscription document (`proxies:` list)
pub fn parse_clash_yaml(yaml_text: &str) -> ParseResult<(Vec<ProxyNode>, Vec<String>)> {
    let (nodes, _groups, warnings) = parse_clash_yaml_with_groups(yaml_text)?;
    Ok((nodes, warnings))
}
