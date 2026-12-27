//! Batched measurements grouped by engine and bounded by probe concurrency.

use super::*;

/// Keep only a bounded number of jobs alive. Dropping a batch aborts every
/// owned task (including any temporary core) instead of detaching JoinHandles.
struct ProbeQueue<T> {
    active: tokio::task::JoinSet<T>,
    results: Vec<T>,
    limit: usize,
}

impl<T: Send + 'static> ProbeQueue<T> {
    fn new(limit: usize) -> Self {
        Self {
            active: tokio::task::JoinSet::new(),
            results: Vec::new(),
            limit: limit.max(1),
        }
    }

    async fn push(&mut self, job: impl std::future::Future<Output = T> + Send + 'static) {
        if self.active.len() >= self.limit {
            self.collect_one().await;
        }
        self.active.spawn(job);
    }

    async fn collect_one(&mut self) {
        if let Some(item) = self.active.join_next().await {
            match item {
                Ok(result) => self.results.push(result),
                Err(_) => tracing::warn!("Latency probe task did not complete"),
            }
        }
    }

    async fn finish(mut self) -> Vec<T> {
        while !self.active.is_empty() {
            self.collect_one().await;
        }
        self.results
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn batch_probe_with_clash_api(
    engine: CoreType,
    nodes: &[ProxyNode],
    mihomo_names: &HashMap<String, String>,
    clash_port: u16,
    secret: Option<&str>,
    test_url: &str,
    timeout_duration: Duration,
    concurrency: usize,
) -> HashMap<String, Result<i64, String>> {
    let mut jobs = ProbeQueue::new(concurrency);
    for node in nodes {
        let id = node.id.clone();
        let candidates = build_clash_delay_candidates(
            engine,
            node,
            mihomo_names.get(&node.id).map(String::as_str),
        );
        let secret_owned = secret.map(|s| s.to_string());
        let url_owned = test_url.to_string();
        jobs.push(async move {
            let candidate_refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
            let res = probe_clash_api_delay(
                clash_port,
                secret_owned.as_deref(),
                &candidate_refs,
                &url_owned,
                timeout_duration,
            )
            .await;
            (id, res)
        })
        .await;
    }
    jobs.finish().await.into_iter().collect()
}

/// Tests all provided nodes concurrently and persists results to `Database`.
pub async fn test_nodes_batch(
    db: &Database,
    core_manager: &CoreManager,
    nodes: Vec<ProxyNode>,
    settings: &AppSettings,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
) -> Vec<(String, Option<i64>)> {
    test_nodes_batch_with_dns(
        db,
        core_manager,
        nodes,
        settings,
        None,
        mode,
        test_url,
        timeout_duration,
    )
    .await
}

/// Tests all provided nodes concurrently using user DNS settings and region-aware probe adaptation.
#[allow(clippy::too_many_arguments)]
pub async fn test_nodes_batch_with_dns(
    db: &Database,
    core_manager: &CoreManager,
    nodes: Vec<ProxyNode>,
    settings: &AppSettings,
    base_dns: Option<&DnsSettings>,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
) -> Vec<(String, Option<i64>)> {
    if nodes.is_empty() {
        return Vec::new();
    }

    let mut watch = ProbeWatch::new(db, core_manager);
    let mut result_map = tokio::select! {
        biased;
        _ = watch.changed() => return Vec::new(),
        results = measure_batch(db, core_manager, &nodes, settings, base_dns, mode, test_url, timeout_duration) => results,
    };

    let test_type = match mode {
        LatencyTestMode::Tcp => "tcp",
        LatencyTestMode::Url => "url",
    };

    let mut db_batch = Vec::with_capacity(nodes.len());
    for node in &nodes {
        let (lat, err) = result_map
            .remove(&node.id)
            .unwrap_or((None, Some("测速未完成".to_string())));
        let effective_type = if mode == LatencyTestMode::Tcp && is_udp_only_node(node) {
            "url".to_string()
        } else {
            test_type.to_string()
        };
        db_batch.push((node.id.clone(), lat, effective_type, err));
    }
    let db = db.clone();
    let manager = core_manager.clone();
    tokio::task::spawn_blocking(move || {
        if watch.invalid() {
            return Vec::new();
        }
        let accepted = match db.record_probe_results(&nodes, &db_batch) {
            Ok(indices) => indices,
            Err(err) => {
                tracing::warn!(target: "novaproxy::latency", error = %err, "Failed to persist probe results");
                return Vec::new();
            }
        };
        let mut results = Vec::with_capacity(accepted.len());
        for index in accepted {
            let (id, lat, _, err) = &db_batch[index];
            manager.telemetry().record_latency_probe(nodes[index].protocol, *lat, err.as_deref());
            results.push((id.clone(), *lat));
        }
        manager.telemetry().persist_snapshot();
        results
    }).await.unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
async fn measure_batch(
    db: &Database,
    core_manager: &CoreManager,
    nodes: &[ProxyNode],
    settings: &AppSettings,
    base_dns: Option<&DnsSettings>,
    mode: LatencyTestMode,
    test_url: &str,
    timeout_duration: Duration,
) -> HashMap<String, (Option<i64>, Option<String>)> {
    let fallback_dns = DnsSettings::default();
    let effective_base_dns = base_dns.unwrap_or(&fallback_dns);

    let mut result_map: HashMap<String, (Option<i64>, Option<String>)> =
        HashMap::with_capacity(nodes.len());

    let mut url_probe_nodes: Vec<ProxyNode> = Vec::new();
    if mode == LatencyTestMode::Tcp {
        let mut jobs = ProbeQueue::new(32);
        for node in nodes {
            if is_udp_only_node(node) {
                url_probe_nodes.push(node.clone());
                continue;
            }
            let id = node.id.clone();
            let server = node.server.clone();
            let port = node.port;
            jobs.push(async move { (id, tcp_ping(&server, port, timeout_duration).await) })
                .await;
        }
        for (id, res) in jobs.finish().await {
            let (lat, err) = match res {
                Ok(ms) => (Some(ms), None),
                Err(e) => (None, Some(e)),
            };
            result_map.insert(id, (lat, err));
        }
    } else {
        url_probe_nodes = nodes.to_vec();
    }

    if !url_probe_nodes.is_empty() {
        let available = core_manager.available_cores();
        // A CLI subscription filter need not include a node's relay or all duplicate names.
        let status = core_manager.status();
        let mihomo = status.active_core == Some(CoreType::Mihomo);
        let inventory = if mihomo || url_probe_nodes.iter().any(|n| n.dialer_proxy.is_some()) {
            db.list_nodes().ok()
        } else {
            None
        };
        let all_nodes = inventory.as_deref().unwrap_or(nodes);
        let live_mihomo_names = if mihomo {
            let routing = db.get_routing_settings().unwrap_or_default();
            let mut inventory = std::borrow::Cow::Borrowed(all_nodes);
            if let (Some(upstream), Some(id)) =
                (status.upstream_core, &status.runtime_active_node_id)
            {
                if let Some(active) = inventory.to_mut().iter_mut().find(|n| &n.id == id) {
                    active.name = crate::generator::relay_name(&active.name, upstream);
                }
            }
            crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(&inventory, &routing)
        } else {
            HashMap::new()
        };
        let mut singbox_nodes = Vec::new();
        let mut mihomo_nodes = Vec::new();
        let mut direct_single_probe_nodes = Vec::new();

        for node in &url_probe_nodes {
            if status.upstream_core.is_some()
                && status.runtime_active_node_id.as_ref() == Some(&node.id)
            {
                direct_single_probe_nodes.push(node.clone());
                continue;
            }
            match core_manager
                .capabilities()
                .select_core_for_node(
                    node,
                    node.preferred_core.or(settings.preferred_core),
                    &available,
                )
                .map(|s| s.core)
            {
                Ok(CoreType::SingBox) => singbox_nodes.push(node.clone()),
                Ok(CoreType::Mihomo) => mihomo_nodes.push(node.clone()),
                Ok(CoreType::Xray) => direct_single_probe_nodes.push(node.clone()),
                Err(e) => {
                    result_map.insert(node.id.clone(), (None, Some(e.to_string())));
                }
            }
        }

        let mut node_resolved_ips: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let mut node_regions: HashMap<String, NodeRegion> = HashMap::new();
        if !singbox_nodes.is_empty() || !mihomo_nodes.is_empty() {
            let mut jobs = ProbeQueue::new(32);
            for node in singbox_nodes.iter().chain(mihomo_nodes.iter()) {
                let n = node.clone();
                jobs.push(async move {
                    let ips = resolve_node_ips_for_probe(&n).await;
                    let region = detect_node_region(&n.server, &ips);
                    (n.id, ips, region)
                })
                .await;
            }
            for (id, ips, region) in jobs.finish().await {
                node_resolved_ips.insert(id.clone(), ips);
                node_regions.insert(id, region);
            }
        }

        let (mut cn_probe_dns, _) =
            adapt_dns_for_node_region(effective_base_dns, NodeRegion::ChinaMainland);
        cn_probe_dns.fake_ip = false;
        let (mut overseas_probe_dns, _) =
            adapt_dns_for_node_region(effective_base_dns, NodeRegion::Overseas);
        overseas_probe_dns.fake_ip = false;
        let cn_probe_url = resolve_latency_probe_url(
            NodeRegion::ChinaMainland,
            test_url,
            DEFAULT_LATENCY_TEST_URL,
        )
        .to_string();

        // Batch-probe bucket using one ephemeral instance per (engine, region) so mixed CN/overseas
        // nodes each use reachable DNS & probe endpoints without spawning per-node processes.
        for (engine, bucket) in [
            (CoreType::SingBox, singbox_nodes),
            (CoreType::Mihomo, mihomo_nodes),
        ] {
            if bucket.is_empty() {
                continue;
            }
            let running = core_manager.status();
            let active_remote_dns = core_manager.active_effective_remote_dns();
            if !core_manager.is_config_dirty()
                && matches!(running.lifecycle, CoreLifecycleState::Running)
                && running.active_core == Some(engine)
            {
                if let Some(clash_port) = running.actual_clash_api_port {
                    let runtime_secret = core_manager.active_clash_api_secret();
                    let mut live_cn = Vec::new();
                    let mut live_other = Vec::new();
                    for n in &bucket {
                        let reg = node_regions
                            .get(&n.id)
                            .copied()
                            .unwrap_or(NodeRegion::Unknown);
                        let needed_dns = if reg == NodeRegion::ChinaMainland {
                            &cn_probe_dns.remote_dns
                        } else {
                            &overseas_probe_dns.remote_dns
                        };
                        let compatible = active_remote_dns
                            .as_ref()
                            .map(|a| a == needed_dns)
                            .unwrap_or(true);
                        if compatible {
                            if reg == NodeRegion::ChinaMainland {
                                live_cn.push(n.clone());
                            } else {
                                live_other.push(n.clone());
                            }
                        }
                    }

                    for (group_nodes, group_url) in
                        [(live_cn, cn_probe_url.as_str()), (live_other, test_url)]
                    {
                        if group_nodes.is_empty()
                            || !clash_api_supports_probe_url(engine, group_url)
                        {
                            continue;
                        }
                        let live_results = batch_probe_with_clash_api(
                            engine,
                            &group_nodes,
                            &live_mihomo_names,
                            clash_port,
                            runtime_secret.as_deref(),
                            group_url,
                            timeout_duration,
                            12,
                        )
                        .await;
                        for (id, res) in live_results {
                            match res {
                                Ok(ms) => {
                                    result_map.insert(id, (Some(ms), None));
                                }
                                Err(e) if !e.contains("404") => {
                                    result_map.insert(id, (None, Some(e)));
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
            }

            let remaining: Vec<ProxyNode> = bucket
                .into_iter()
                .filter(|n| !result_map.contains_key(&n.id))
                .collect();
            if remaining.is_empty() {
                continue;
            }

            let (cn_rem, other_rem): (Vec<ProxyNode>, Vec<ProxyNode>) = remaining
                .iter()
                .cloned()
                .partition(|n| node_regions.get(&n.id).copied() == Some(NodeRegion::ChinaMainland));

            for (sub_targets, sub_dns, sub_url) in [
                (cn_rem, &cn_probe_dns, cn_probe_url.as_str()),
                (other_rem, &overseas_probe_dns, test_url),
            ] {
                if sub_targets.is_empty() {
                    continue;
                }
                if !clash_api_supports_probe_url(engine, sub_url) {
                    direct_single_probe_nodes.extend(sub_targets);
                    continue;
                }
                // F-05 / M-16: Preserve cross-region relay chains using unified trimmed matching
                // and fail-closed on broken/cyclic dialer_proxy chains (never clear to direct).
                let (sub_nodes, broken_targets) =
                    collect_dialer_closure_fail_closed(&sub_targets, all_nodes);
                let broken_ids: std::collections::HashSet<String> =
                    broken_targets.iter().map(|(id, _)| id.clone()).collect();
                for (broken_id, reason) in broken_targets {
                    result_map.insert(broken_id, (None, Some(reason)));
                }
                let sub_targets: Vec<ProxyNode> = sub_targets
                    .into_iter()
                    .filter(|n| !broken_ids.contains(&n.id))
                    .collect();
                if sub_targets.is_empty() || sub_nodes.is_empty() {
                    continue;
                }

                let sub_mihomo_names =
                    crate::generator::mihomo::resolve_mihomo_proxy_names(&sub_nodes);
                let mut sub_ips = Vec::new();
                for n in &sub_nodes {
                    if let Some(ips) = node_resolved_ips.get(&n.id) {
                        sub_ips.extend(ips.iter().copied());
                    }
                }

                match ProbePortLease::acquire_pair() {
                    Ok((mixed_port, api_port, port_lease)) => {
                        let (probe_settings, _probe_dns, probe_routing) =
                            build_ephemeral_probe_settings(
                                settings,
                                Some(sub_dns),
                                mixed_port,
                                api_port,
                            );
                        match generate_core_config_with_resolved_ips(
                            engine,
                            &sub_nodes,
                            &[],
                            &probe_settings,
                            sub_dns,
                            &probe_routing,
                            sub_nodes.first().map(|n| n.id.as_str()),
                            &sub_ips,
                        ) {
                            Ok(mut cfg) => {
                                // F-05: In sing-box batch probes, avoid routing dns-remote solely
                                // through `proxy` (first node); use `auto` so a dead first node
                                // cannot cascade DNS timeouts to every WireGuard node in the batch.
                                if engine == CoreType::SingBox {
                                    cfg = prepare_ephemeral_singbox_probe_config(cfg, true);
                                }
                                match spawn_ephemeral_probe_core(
                                    core_manager,
                                    engine,
                                    &cfg,
                                    mixed_port,
                                    api_port,
                                    port_lease,
                                    None,
                                )
                                .await
                                {
                                    Ok(proc) => {
                                        let probes = batch_probe_with_clash_api(
                                            engine,
                                            &sub_targets,
                                            &sub_mihomo_names,
                                            proc.clash_api_port,
                                            None,
                                            sub_url,
                                            timeout_duration,
                                            12,
                                        )
                                        .await;
                                        proc.shutdown().await;
                                        for (id, res) in probes {
                                            let (lat, err) = match res {
                                                Ok(ms) => (Some(ms), None),
                                                Err(e) => (None, Some(e)),
                                            };
                                            result_map.insert(id, (lat, err));
                                        }
                                    }
                                    Err(e) => {
                                        for node in sub_targets {
                                            result_map.insert(node.id, (None, Some(e.clone())));
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                for node in sub_targets {
                                    result_map.insert(node.id, (None, Some(e.to_string())));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        for node in sub_targets {
                            result_map.insert(node.id, (None, Some(e.clone())));
                        }
                    }
                }
            }
        }

        // Xray-exclusive nodes (XHTTP / mKCP) and `sing-box` custom `http://` probes:
        // bounded ephemeral warmed SOCKS probes
        if !direct_single_probe_nodes.is_empty() {
            let all_nodes_arc = Arc::new(all_nodes.to_vec());
            let mut jobs = ProbeQueue::new(4);
            for node in direct_single_probe_nodes {
                let cm = core_manager.clone();
                let s = settings.clone();
                let dns_clone = effective_base_dns.clone();
                let url = test_url.to_string();
                let all_ref = all_nodes_arc.clone();
                let live_name = live_mihomo_names.get(&node.id).cloned();
                jobs.push(async move {
                    let res = test_single_node_latency_with_context(
                        &cm,
                        &node,
                        &all_ref,
                        &s,
                        Some(&dns_clone),
                        LatencyTestMode::Url,
                        &url,
                        timeout_duration,
                        live_name.as_deref(),
                    )
                    .await;
                    (node.id, res)
                })
                .await;
            }
            for (id, res) in jobs.finish().await {
                let (lat, err) = match res {
                    Ok(ms) => (Some(ms), None),
                    Err(e) => (None, Some(e)),
                };
                result_map.insert(id, (lat, err));
            }
        }
    }

    result_map
}
