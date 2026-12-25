//! Clash API dynamic switching and hot-reload client
//! Provides zero-downtime proxy node switching without restarting core processes.

use crate::model::{CoreType, RoutingMode};
use reqwest::Client;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn shared_clash_client() -> Result<&'static Client, String> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(2000))
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Result of startup Clash API selector verification & reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupReconcileOutcome {
    pub verified_group: String,
    pub selected: String,
    pub reconciled: bool,
    pub previous: Option<String>,
}

/// Desired initial selection for an opt-in scene policy group after core startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneReconcileTarget {
    pub group_tag: String,
    pub expected_candidates: Vec<String>,
}

/// Reconciles enabled non-Block scene policy groups after core startup so stale `cache.db`
/// selections never override user-configured targets. Returns `(group_tag, previous, selected)`
/// for every group that was actively switched.
pub async fn reconcile_scene_group_selectors(
    core: CoreType,
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    targets: &[SceneReconcileTarget],
    per_group_timeout: Duration,
) -> Vec<(String, String, String)> {
    if core == CoreType::Xray || targets.is_empty() {
        return Vec::new();
    }
    let mut reconciled = Vec::new();
    for target in targets {
        let mut unique: Vec<&str> = Vec::new();
        for c in &target.expected_candidates {
            let trimmed = c.trim();
            if !trimmed.is_empty() && !unique.contains(&trimmed) {
                unique.push(trimmed);
            }
        }
        if unique.is_empty() {
            continue;
        }
        let Ok(actual) = fetch_clash_group_selected_timeout(
            clash_api_port,
            clash_api_secret,
            &target.group_tag,
            per_group_timeout,
        )
        .await
        else {
            continue;
        };
        if unique.iter().any(|c| *c == actual) {
            continue;
        }
        for candidate in &unique {
            if try_hot_switch_proxy(
                clash_api_port,
                clash_api_secret,
                &target.group_tag,
                candidate,
            )
            .await
            .is_ok()
            {
                reconciled.push((
                    target.group_tag.clone(),
                    actual.clone(),
                    (*candidate).to_string(),
                ));
                break;
            }
        }
    }
    reconciled
}

/// Queries the currently active proxy tag (`"now"`) of a Clash API selector group.
pub async fn fetch_clash_group_selected_timeout(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    group_name: &str,
    timeout: Duration,
) -> Result<String, String> {
    let client = shared_clash_client()?;
    let encoded_group = urlencoding::encode(group_name);
    let url = format!(
        "http://127.0.0.1:{}/proxies/{}",
        clash_api_port, encoded_group
    );

    let mut req = client.get(&url).timeout(timeout);
    if let Some(secret) = clash_api_secret {
        if !secret.is_empty() {
            req = req.bearer_auth(secret);
        }
    }

    let resp = req.send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!(
            "Clash API GET /proxies/{} returned status {}: {}",
            group_name,
            resp.status(),
            resp.text().await.unwrap_or_default()
        ));
    }

    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    body.get("now")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("Clash API group '{}' missing 'now' field", group_name))
}

/// Queries the currently active proxy tag (`"now"`) using the default Clash API timeout.
pub async fn fetch_clash_group_selected(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    group_name: &str,
) -> Result<String, String> {
    fetch_clash_group_selected_timeout(
        clash_api_port,
        clash_api_secret,
        group_name,
        Duration::from_millis(800),
    )
    .await
}

/// Verifies after core startup that the active selector group actually points to one of
/// `expected_candidates`. If cache drift is detected, immediately hot-switches via Clash API
/// and re-verifies before returning.
///
/// Crucially, when the selector already matches `expected_candidates`, NO `PUT` is issued
/// (keeping `sing-box` `cache.db` `selected` bucket untouched).
pub async fn reconcile_startup_selector(
    core: CoreType,
    routing_mode: RoutingMode,
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    expected_candidates: &[&str],
    wait_budget: Duration,
) -> Result<Option<StartupReconcileOutcome>, String> {
    let mut unique_candidates: Vec<&str> = Vec::with_capacity(expected_candidates.len());
    for candidate in expected_candidates {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && !unique_candidates.contains(&trimmed) {
            unique_candidates.push(trimmed);
        }
    }
    if unique_candidates.is_empty() {
        return Ok(None);
    }

    let groups: &[&str] = match (core, routing_mode) {
        (CoreType::Xray, _) | (_, RoutingMode::Direct) => return Ok(None),
        (CoreType::SingBox, _) => &["proxy"],
        (CoreType::Mihomo, RoutingMode::Global) => &["GLOBAL", "PROXY"],
        (CoreType::Mihomo, RoutingMode::Rule) => &["PROXY"],
    };

    let primary_group = groups[0];
    let deadline = Instant::now() + wait_budget;
    let mut initial_selected: Option<String> = None;
    let mut last_err = String::new();

    loop {
        match fetch_clash_group_selected_timeout(
            clash_api_port,
            clash_api_secret,
            primary_group,
            Duration::from_millis(350),
        )
        .await
        {
            Ok(now) => {
                initial_selected = Some(now);
                break;
            }
            Err(e) => {
                last_err = e;
                if Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }

    let primary_now = initial_selected.ok_or_else(|| {
        format!(
            "Clash API selector '{}' did not respond within {}ms: {}",
            primary_group,
            wait_budget.as_millis(),
            last_err
        )
    })?;

    let mut any_reconciled = false;
    let mut first_drift_previous: Option<String> = None;
    let mut primary_final = primary_now.clone();

    for (idx, &group) in groups.iter().enumerate() {
        let actual = if idx == 0 {
            primary_now.clone()
        } else {
            match fetch_clash_group_selected_timeout(
                clash_api_port,
                clash_api_secret,
                group,
                Duration::from_millis(350),
            )
            .await
            {
                Ok(now) => now,
                Err(_) => continue,
            }
        };

        if unique_candidates.iter().any(|c| *c == actual) {
            if idx == 0 {
                primary_final = actual;
            }
            continue;
        }

        // Drift detected on this selector group — reconcile immediately
        let mut switch_err = format!("No candidate accepted by group '{group}'");
        let mut switched_to: Option<String> = None;
        for &candidate in &unique_candidates {
            match try_hot_switch_proxy(clash_api_port, clash_api_secret, group, candidate).await {
                Ok(()) => {
                    switched_to = Some(candidate.to_string());
                    break;
                }
                Err(e) => switch_err = e,
            }
        }

        let Some(target) = switched_to else {
            if idx == 0 {
                return Err(format!(
                    "Startup selector drift on '{}' (actual '{}', expected {:?}) could not be reconciled: {}",
                    group, actual, unique_candidates, switch_err
                ));
            }
            continue;
        };

        any_reconciled = true;
        if first_drift_previous.is_none() {
            first_drift_previous = Some(actual);
        }

        let confirmed = fetch_clash_group_selected_timeout(
            clash_api_port,
            clash_api_secret,
            group,
            Duration::from_millis(350),
        )
        .await
        .unwrap_or(target);

        if idx == 0 {
            primary_final = confirmed;
        }
    }

    Ok(Some(StartupReconcileOutcome {
        verified_group: primary_group.to_string(),
        selected: primary_final,
        reconciled: any_reconciled,
        previous: first_drift_previous,
    }))
}

/// Attempts to switch the active proxy node dynamically via Clash API `PUT /proxies/{group}`.
/// Returns Ok(()) if the group was switched without restarting the core process.
pub async fn try_hot_switch_proxy(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    group_name: &str,
    node_name: &str,
) -> Result<(), String> {
    let client = shared_clash_client()?;

    let encoded_group = urlencoding::encode(group_name);
    let url = format!(
        "http://127.0.0.1:{}/proxies/{}",
        clash_api_port, encoded_group
    );

    let mut req = client.put(&url).json(&serde_json::json!({
        "name": node_name
    }));

    if let Some(secret) = clash_api_secret {
        if !secret.is_empty() {
            req = req.bearer_auth(secret);
        }
    }

    let resp = req.send().await.map_err(|e| e.to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!(
            "Clash API returned status {}: {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        ))
    }
}

/// Attempts to reload the configuration dynamically via Clash API `PUT /configs`.
pub async fn try_hot_reload_config(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    config_path: impl AsRef<Path>,
) -> Result<(), String> {
    let client = shared_clash_client()?;

    let url = format!("http://127.0.0.1:{}/configs", clash_api_port);
    let path_str = config_path.as_ref().to_string_lossy().to_string();

    let mut req = client.put(&url).json(&serde_json::json!({
        "path": path_str
    }));

    if let Some(secret) = clash_api_secret {
        if !secret.is_empty() {
            req = req.bearer_auth(secret);
        }
    }

    let resp = req.send().await.map_err(|e| e.to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!(
            "Clash API config reload returned status {}: {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        ))
    }
}

/// Core- and routing-mode-aware hot switcher (fixes D-14):
/// - Mihomo + Global: MUST update `GLOBAL` (and best-effort sync `PROXY`)
/// - Mihomo + Rule: updates `PROXY` (fallback `GLOBAL`)
/// - sing-box: updates `proxy` (fallback `PROXY`)
/// - Xray / Direct: returns Err (Xray lacks Clash API; Direct does not route via proxy selector)
pub async fn try_hot_switch_for_core(
    core: CoreType,
    routing_mode: RoutingMode,
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    candidates: &[&str],
) -> Result<(), String> {
    let mut unique_candidates: Vec<&str> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && !unique_candidates.contains(&trimmed) {
            unique_candidates.push(trimmed);
        }
    }
    if unique_candidates.is_empty() {
        return Err("No valid proxy candidates supplied".to_string());
    }

    match (core, routing_mode) {
        (CoreType::Xray, _) => Err("Xray does not expose Clash API for hot switching".to_string()),
        (_, RoutingMode::Direct) => {
            Err("Direct routing mode does not require proxy hot switch".to_string())
        }
        (CoreType::Mihomo, RoutingMode::Global) => {
            let mut last_err = String::from("Failed to switch Mihomo GLOBAL group");
            for candidate in &unique_candidates {
                match try_hot_switch_proxy(clash_api_port, clash_api_secret, "GLOBAL", candidate)
                    .await
                {
                    Ok(()) => {
                        // Best-effort keep PROXY group in sync too
                        let _ = try_hot_switch_proxy(
                            clash_api_port,
                            clash_api_secret,
                            "PROXY",
                            candidate,
                        )
                        .await;
                        return Ok(());
                    }
                    Err(e) => last_err = e,
                }
            }
            Err(last_err)
        }
        (CoreType::Mihomo, RoutingMode::Rule) => {
            let mut last_err = String::from("Failed to switch Mihomo PROXY group");
            for group in ["PROXY", "GLOBAL"] {
                for candidate in &unique_candidates {
                    match try_hot_switch_proxy(clash_api_port, clash_api_secret, group, candidate)
                        .await
                    {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = e,
                    }
                }
            }
            Err(last_err)
        }
        (CoreType::SingBox, _) => {
            let mut last_err = String::from("Failed to switch sing-box proxy group");
            for group in ["proxy", "PROXY"] {
                for candidate in &unique_candidates {
                    match try_hot_switch_proxy(clash_api_port, clash_api_secret, group, candidate)
                        .await
                    {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = e,
                    }
                }
            }
            Err(last_err)
        }
    }
}

/// Smart proxy switcher that attempts common group names (`proxy`, `PROXY`, `GLOBAL`)
/// against an ordered list of candidate proxy tags/names (ignoring empty or duplicate entries).
pub async fn try_smart_hot_switch_candidates(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    candidates: &[&str],
) -> Result<(), String> {
    let groups = ["proxy", "PROXY", "GLOBAL"];
    let mut unique_candidates: Vec<&str> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && !unique_candidates.contains(&trimmed) {
            unique_candidates.push(trimmed);
        }
    }

    if unique_candidates.is_empty() {
        return Err("No valid proxy candidates supplied".to_string());
    }

    let mut last_err = String::from("No candidate groups responded");

    for group in groups {
        for candidate in &unique_candidates {
            match try_hot_switch_proxy(clash_api_port, clash_api_secret, group, candidate).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e;
                }
            }
        }
    }

    Err(last_err)
}

/// Smart proxy switcher that attempts common group names (`proxy`, `PROXY`, `GLOBAL`)
/// with both node ID and node display name.
pub async fn try_smart_hot_switch(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    node_id: &str,
    node_name: &str,
) -> Result<(), String> {
    try_smart_hot_switch_candidates(clash_api_port, clash_api_secret, &[node_id, node_name]).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_hot_switch_proxy_handles_offline_gracefully() {
        // When core is offline, it returns an error instead of panicking
        let res = try_hot_switch_proxy(39191, None, "GLOBAL", "NodeA").await;
        assert!(res.is_err());
    }

    async fn spawn_mock_clash_api(
        initial_groups: Vec<(&'static str, &'static str)>,
    ) -> (
        u16,
        std::sync::Arc<parking_lot::Mutex<std::collections::HashMap<String, String>>>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let groups = Arc::new(parking_lot::Mutex::new(
            initial_groups
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<String, String>>(),
        ));
        let put_count = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock clash api");
        let port = listener.local_addr().unwrap().port();
        let groups_bg = groups.clone();
        let put_bg = put_count.clone();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let groups_req = groups_bg.clone();
                let put_req = put_bg.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_text.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let group = path.strip_prefix("/proxies/").unwrap_or("").to_string();

                    let (status, body) = if method == "GET" {
                        let now = groups_req.lock().get(&group).cloned();
                        match now {
                            Some(cur) => (
                                "200 OK",
                                serde_json::json!({ "name": group, "now": cur }).to_string(),
                            ),
                            None => ("404 Not Found", "{\"message\":\"not found\"}".to_string()),
                        }
                    } else if method == "PUT" {
                        put_req.fetch_add(1, Ordering::SeqCst);
                        let body_raw = req_text.split("\r\n\r\n").nth(1).unwrap_or("");
                        let target = serde_json::from_str::<serde_json::Value>(body_raw)
                            .ok()
                            .and_then(|v| v.get("name").and_then(|s| s.as_str()).map(String::from));
                        if let Some(t) = target {
                            let mut map = groups_req.lock();
                            if let std::collections::hash_map::Entry::Occupied(mut e) =
                                map.entry(group)
                            {
                                e.insert(t);
                                ("204 No Content", String::new())
                            } else {
                                ("404 Not Found", "{\"message\":\"not found\"}".to_string())
                            }
                        } else {
                            ("400 Bad Request", "{\"message\":\"bad body\"}".to_string())
                        }
                    } else {
                        ("405 Method Not Allowed", String::new())
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        (port, groups, put_count)
    }

    #[tokio::test]
    async fn test_reconcile_startup_selector_heals_drift_and_skips_put_when_matched() {
        use std::sync::atomic::Ordering;

        // Case 1: Already matched -> NO PUT request issued (keeps sing-box cache.db clean)
        let (port_ok, _, puts_ok) = spawn_mock_clash_api(vec![("proxy", "node-us")]).await;
        let out_ok = reconcile_startup_selector(
            CoreType::SingBox,
            RoutingMode::Rule,
            port_ok,
            None,
            &["node-us"],
            Duration::from_millis(500),
        )
        .await
        .expect("reconcile clean")
        .expect("outcome");
        assert!(!out_ok.reconciled);
        assert_eq!(out_ok.selected, "node-us");
        assert_eq!(puts_ok.load(Ordering::SeqCst), 0);

        // Case 2: Drift on sing-box (cached node-jp, expected node-us) -> reconciles via PUT
        let (port_sb, groups_sb, puts_sb) = spawn_mock_clash_api(vec![("proxy", "node-jp")]).await;
        let out_sb = reconcile_startup_selector(
            CoreType::SingBox,
            RoutingMode::Rule,
            port_sb,
            None,
            &["node-us"],
            Duration::from_millis(500),
        )
        .await
        .expect("reconcile drifted sing-box")
        .expect("outcome");
        assert!(out_sb.reconciled);
        assert_eq!(out_sb.previous.as_deref(), Some("node-jp"));
        assert_eq!(out_sb.selected, "node-us");
        assert_eq!(
            groups_sb.lock().get("proxy").map(String::as_str),
            Some("node-us")
        );
        assert_eq!(puts_sb.load(Ordering::SeqCst), 1);

        // Case 3: Drift on Mihomo Global mode -> reconciles BOTH GLOBAL and PROXY
        let (port_mh, groups_mh, puts_mh) =
            spawn_mock_clash_api(vec![("GLOBAL", "JP Node"), ("PROXY", "JP Node")]).await;
        let out_mh = reconcile_startup_selector(
            CoreType::Mihomo,
            RoutingMode::Global,
            port_mh,
            None,
            &["US Node", "node-us"],
            Duration::from_millis(500),
        )
        .await
        .expect("reconcile drifted mihomo global")
        .expect("outcome");
        assert!(out_mh.reconciled);
        assert_eq!(out_mh.verified_group, "GLOBAL");
        assert_eq!(out_mh.selected, "US Node");
        assert_eq!(
            groups_mh.lock().get("GLOBAL").map(String::as_str),
            Some("US Node")
        );
        assert_eq!(
            groups_mh.lock().get("PROXY").map(String::as_str),
            Some("US Node")
        );
        assert_eq!(puts_mh.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_reconcile_scene_group_selectors_heals_drift() {
        use std::sync::atomic::Ordering;

        let (port, groups, puts) =
            spawn_mock_clash_api(vec![("scene-ai", "node-jp"), ("scene-streaming", "auto")]).await;
        let targets = vec![
            SceneReconcileTarget {
                group_tag: "scene-ai".to_string(),
                expected_candidates: vec!["node-us".to_string()],
            },
            SceneReconcileTarget {
                group_tag: "scene-streaming".to_string(),
                expected_candidates: vec!["auto".to_string(), "AUTO".to_string()],
            },
        ];
        let healed = reconcile_scene_group_selectors(
            CoreType::SingBox,
            port,
            None,
            &targets,
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(healed.len(), 1);
        assert_eq!(healed[0].0, "scene-ai");
        assert_eq!(healed[0].1, "node-jp");
        assert_eq!(healed[0].2, "node-us");
        assert_eq!(
            groups.lock().get("scene-ai").map(String::as_str),
            Some("node-us")
        );
        assert_eq!(puts.load(Ordering::SeqCst), 1);
    }
}
