use super::*;

#[test]
fn test_collect_group_node_ids_diamond_dag_and_multi_id_trim() {
    // 24-layer diamond DAG would take 2^24 > 16M visits without memoization (M-17).
    let mut owned_members: Vec<(String, Vec<String>)> = Vec::new();
    for i in 0..24 {
        let child = format!("G{}", i + 1);
        owned_members.push((format!("G{i}"), vec![child.clone(), child]));
    }
    owned_members.push((
        "G24".to_string(),
        vec![" Leaf ".to_string(), "DIRECT".to_string()],
    ));
    let members: std::collections::HashMap<&str, &[String]> = owned_members
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();

    let mut name_to_ids: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    name_to_ids.insert("Leaf", vec!["id-1", "id-2"]);
    let ignored = ["DIRECT"];
    let mut memo = std::collections::HashMap::new();

    let started = std::time::Instant::now();
    let ids = collect_group_node_ids("G0", &members, &name_to_ids, &ignored, &mut memo);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "memoized 24-layer diamond DAG must finish in milliseconds, took {:?}",
        started.elapsed()
    );
    assert_eq!(ids, vec!["id-1".to_string(), "id-2".to_string()]);
}

#[test]
fn test_encode_and_parse_query_pairs_rfc3986_plus_space_roundtrip() {
    let encoded = encode_query_pairs(&[
        ("sni", "a+b c.example.com".to_string()),
        ("pbk", "abc+def/ghi=".to_string()),
    ]);
    assert!(encoded.contains("%20"), "spaces must use %20, not '+'");
    assert!(!encoded.contains('+'), "'+' must be percent-encoded");

    let parsed = parse_raw_query_map(&encoded);
    assert_eq!(
        parsed.get("sni").map(String::as_str),
        Some("a+b c.example.com")
    );
    assert_eq!(parsed.get("pbk").map(String::as_str), Some("abc+def/ghi="));
}
