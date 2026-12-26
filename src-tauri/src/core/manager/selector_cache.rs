//! Isolate sing-box cache generations when the selected outbound changes.

use super::*;
const SINGBOX_SELECTOR_STATE_FILE: &str = "singbox_selector_state.json";
const SINGBOX_CACHE_DB_COMPACT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SingBoxCacheState {
    generation: u64,
    cache_id: String,
    #[serde(default)]
    cached_selected: Option<String>,
    #[serde(default)]
    dirty_or_unverified: bool,
}

impl Default for SingBoxCacheState {
    fn default() -> Self {
        Self {
            generation: 1,
            cache_id: "novaproxy-1".to_string(),
            cached_selected: None,
            dirty_or_unverified: false,
        }
    }
}

fn load_singbox_cache_state(work_dir: &Path) -> Option<SingBoxCacheState> {
    let path = work_dir.join(SINGBOX_SELECTOR_STATE_FILE);
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<SingBoxCacheState>(&raw).ok()
}

fn save_singbox_cache_state(work_dir: &Path, state: &SingBoxCacheState) {
    let path = work_dir.join(SINGBOX_SELECTOR_STATE_FILE);
    if let Ok(bytes) = serde_json::to_vec_pretty(state) {
        let _ = crate::storage::atomic_write_file(&path, &bytes);
    }
}

/// Extracts the configured default outbound tag from sing-box's top-level `"proxy"` selector.
pub fn extract_singbox_default_selector_tag(config_json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(config_json).ok()?;
    let outbounds = val.get("outbounds")?.as_array()?;
    for ob in outbounds {
        let is_proxy_selector = ob.get("tag").and_then(|v| v.as_str()) == Some("proxy")
            && ob.get("type").and_then(|v| v.as_str()) == Some("selector");
        if is_proxy_selector {
            if let Some(def) = ob
                .get("default")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(def.to_string());
            }
            if let Some(first) = ob
                .get("outbounds")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(first.to_string());
            }
        }
    }
    None
}

/// Patches `experimental.cache_file.cache_id` inside a sing-box JSON config when `cache_file` is enabled.
pub fn patch_singbox_cache_id(config_json: &str, cache_id: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(config_json) else {
        return config_json.to_string();
    };
    let Some(cache_file) = val
        .get_mut("experimental")
        .and_then(|e| e.get_mut("cache_file"))
        .and_then(|c| c.as_object_mut())
    else {
        return config_json.to_string();
    };
    if cache_file.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
        return config_json.to_string();
    }
    cache_file.insert(
        "cache_id".to_string(),
        serde_json::Value::String(cache_id.to_string()),
    );
    serde_json::to_string_pretty(&val).unwrap_or_else(|_| config_json.to_string())
}

/// Ensures `sing-box`'s `cache.db` cannot override `"default"` with a stale selector choice from
/// a prior session (or legacy v0.0.7 root bucket), while preserving root `fakeip_*` mappings and
/// reusing the active `cache_id` (and rule_set cache) whenever the target node matches cleanly.
pub fn prepare_singbox_cache_before_start(work_dir: &Path, expected_tag: Option<&str>) -> String {
    let cache_db_path = work_dir.join("cache.db");
    let cache_db_exists = cache_db_path.is_file();

    let mut state = match load_singbox_cache_state(work_dir) {
        Some(existing) => existing,
        None => SingBoxCacheState {
            generation: 1,
            cache_id: "novaproxy-1".to_string(),
            cached_selected: None,
            // If a cache.db already exists without our state file (e.g. upgrade from v0.0.7 or
            // external tampering), start with a fresh namespace (`novaproxy-2`) so no stale
            // selector entry under root or `novaproxy-1` can ever override `default`.
            dirty_or_unverified: cache_db_exists,
        },
    };

    let clean_for_target = !state.dirty_or_unverified
        && match (state.cached_selected.as_deref(), expected_tag) {
            (None, _) => true,
            (Some(cached), Some(target)) => cached == target,
            (Some(_), None) => false,
        };

    if !clean_for_target {
        state.generation = state.generation.saturating_add(1).max(2);
        state.cache_id = format!("novaproxy-{}", state.generation);
        state.cached_selected = None;

        // Compact cache.db if repeated namespace bumps pushed it past 16 MiB.
        if let Ok(meta) = std::fs::metadata(&cache_db_path) {
            if meta.len() > SINGBOX_CACHE_DB_COMPACT_BYTES {
                let _ = std::fs::remove_file(&cache_db_path);
            }
        }
    }

    // Mark dirty before spawning so an abrupt crash/kill forces isolation on the next launch.
    state.dirty_or_unverified = true;
    save_singbox_cache_state(work_dir, &state);
    state.cache_id
}

pub(super) fn record_singbox_selector_state(
    work_dir: &Path,
    selected_tag: Option<String>,
    clean_stop: bool,
) {
    let mut state = load_singbox_cache_state(work_dir).unwrap_or_default();
    if let Some(tag) = selected_tag.filter(|s| !s.trim().is_empty()) {
        state.cached_selected = Some(tag);
    }
    if clean_stop {
        state.dirty_or_unverified = false;
    }
    save_singbox_cache_state(work_dir, &state);
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_singbox_cache_id_isolation_and_state_transitions() {
        let work_dir =
            std::env::temp_dir().join(format!("novaproxy_cache_iso_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&work_dir).unwrap();

        // 1. Legacy v0.0.7 upgrade: cache.db already exists without selector state file -> must bump cache_id
        std::fs::write(work_dir.join("cache.db"), b"legacy-v007-cache").unwrap();
        let id1 = prepare_singbox_cache_before_start(&work_dir, Some("node-us"));
        assert_eq!(id1, "novaproxy-2");

        // 2. Clean stop on node-us -> same-node restart reuses exact same cache_id (preserves FakeIP + RuleSet)
        record_singbox_selector_state(&work_dir, Some("node-us".to_string()), true);
        let id2 = prepare_singbox_cache_before_start(&work_dir, Some("node-us"));
        assert_eq!(id2, "novaproxy-2");

        // 3. Hot-switched to node-jp, then stopped cleanly, then user switched offline to node-us -> must bump!
        record_singbox_selector_state(&work_dir, Some("node-jp".to_string()), true);
        let id3 = prepare_singbox_cache_before_start(&work_dir, Some("node-us"));
        assert_eq!(id3, "novaproxy-3");

        // 4. Abrupt crash (dirty_or_unverified left true) -> next start must bump cache_id
        let id4 = prepare_singbox_cache_before_start(&work_dir, Some("node-us"));
        assert_eq!(id4, "novaproxy-4");

        // 5. Patch + extract helper check
        let sample = serde_json::json!({
        "experimental": { "cache_file": { "enabled": true, "store_fakeip": true } },
        "outbounds": [{ "type": "selector", "tag": "proxy", "default": "node-us", "outbounds": ["node-us", "node-jp"] }]
    })
    .to_string();
        assert_eq!(
            extract_singbox_default_selector_tag(&sample).as_deref(),
            Some("node-us")
        );
        let patched = patch_singbox_cache_id(&sample, &id4);
        assert!(patched.contains("\"cache_id\": \"novaproxy-4\""));

        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[tokio::test]
    async fn test_singbox_live_cache_db_cannot_override_active_node_on_restart() {
        let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("cores");
        if !cores_dir.join(CoreType::SingBox.binary_name()).exists() {
            return;
        }

        let work_dir =
            std::env::temp_dir().join(format!("novaproxy_sb_drift_{}", uuid::Uuid::new_v4()));
        let mgr = CoreManager::new(&cores_dir, &work_dir);

        let make_node = |id: &str, name: &str, server: &str| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: server.to_string(),
            port: 1080,
            protocol: crate::model::ProtocolType::Socks5,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::Socks5(crate::model::Socks5Config {
                username: None,
                password: None,
                udp: true,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: Some(CoreType::SingBox),
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let nodes = vec![
            make_node("node-us", "US Node", "198.51.100.1"),
            make_node("node-jp", "JP Node", "198.51.100.2"),
        ];
        let mixed_port = find_available_port(36100, false).expect("mixed port");
        let clash_port = find_available_port(36200, false).expect("clash port");
        let settings = AppSettings {
            mixed_port,
            clash_api_port: clash_port,
            tun_mode: false,
            system_proxy: false,
            auto_port_fallback: true,
            preferred_core: Some(CoreType::SingBox),
            ..Default::default()
        };
        let dns = DnsSettings {
            fake_ip: false,
            ..Default::default()
        };
        let routing = RoutingSettings {
            ads_block: false,
            cn_direct: false,
            ..Default::default()
        };

        // Step 1: Start sing-box with node-us, then hot-switch to node-jp so real cache.db persists selected[proxy]=node-jp
        let req1 = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(mixed_port),
                Some(false),
                Some(true),
                &nodes,
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-us"),
            )
            .expect("plan start 1");
        let st1 = mgr.start(req1).await.expect("start 1");
        let api_port1 = st1.actual_clash_api_port.expect("clash api port 1");
        let secret1 = mgr.active_clash_api_secret();
        let now1 = crate::core::fetch_clash_group_selected(api_port1, secret1.as_deref(), "proxy")
            .await
            .expect("fetch proxy 1");
        assert_eq!(now1, "node-us");

        crate::core::try_hot_switch_proxy(api_port1, secret1.as_deref(), "proxy", "node-jp")
            .await
            .expect("hot switch to node-jp");
        let now1_after =
            crate::core::fetch_clash_group_selected(api_port1, secret1.as_deref(), "proxy")
                .await
                .expect("fetch proxy after hot switch");
        assert_eq!(now1_after, "node-jp");
        assert!(
            work_dir.join("cache.db").is_file(),
            "sing-box must have persisted cache.db"
        );

        // Stop cleanly (captures node-jp in singbox_selector_state.json)
        mgr.stop().await.expect("stop 1");

        // Step 2: Offline switch back to node-us and restart in the SAME work_dir (with poisoned cache.db!)
        let req2 = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(mixed_port),
                Some(false),
                Some(true),
                &nodes,
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-us"),
            )
            .expect("plan start 2");
        let st2 = mgr.start(req2).await.expect("start 2");
        let api_port2 = st2.actual_clash_api_port.expect("clash api port 2");
        let secret2 = mgr.active_clash_api_secret();
        let now2 = crate::core::fetch_clash_group_selected(api_port2, secret2.as_deref(), "proxy")
            .await
            .expect("fetch proxy 2");
        assert_eq!(
            now2, "node-us",
            "stale cache.db entry (node-jp) MUST NOT override configured active node (node-us)"
        );

        // Clean stop on node-us, record cache_id before step 3
        mgr.stop().await.expect("stop 2");
        let state_after_stop2 = load_singbox_cache_state(&work_dir).expect("state after stop 2");
        assert_eq!(
            state_after_stop2.cached_selected.as_deref(),
            Some("node-us")
        );
        assert!(!state_after_stop2.dirty_or_unverified);

        // Step 3: Same-node restart on node-us must REUSE the exact same cache_id
        let req3 = mgr
            .plan_start_request(
                Some(CoreType::SingBox),
                Some(mixed_port),
                Some(false),
                Some(true),
                &nodes,
                &[],
                &settings,
                &dns,
                &routing,
                Some("node-us"),
            )
            .expect("plan start 3");
        let st3 = mgr.start(req3).await.expect("start 3");
        let api_port3 = st3.actual_clash_api_port.expect("clash api port 3");
        let secret3 = mgr.active_clash_api_secret();
        let state_after_start3 = load_singbox_cache_state(&work_dir).expect("state after start 3");
        assert_eq!(
            state_after_start3.cache_id, state_after_stop2.cache_id,
            "same-node clean restart should reuse cache_id to keep FakeIP & RuleSet cache warm"
        );
        let now3 = crate::core::fetch_clash_group_selected(api_port3, secret3.as_deref(), "proxy")
            .await
            .expect("fetch proxy 3");
        assert_eq!(now3, "node-us");

        mgr.stop().await.expect("stop 3");
        let _ = std::fs::remove_dir_all(&work_dir);
    }
}
