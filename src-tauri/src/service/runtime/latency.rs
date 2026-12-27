use super::*;

pub async fn test_node_latency(
    state: &AppState,
    id: String,
    mode: Option<LatencyTestMode>,
    test_url: Option<String>,
) -> Result<Option<i64>, String> {
    const STALE: &str = "节点或内核已更改，请重新测速";
    let mut watch = crate::monitor::latency::ProbeWatch::new(&state.db, &state.core_manager);
    let db_read = state.db.clone();
    let id_for_read = id.clone();
    let eff_mode = mode.unwrap_or(LatencyTestMode::Tcp);
    let mihomo = state.core_manager.status().active_core == Some(CoreType::Mihomo);
    let (node, all_nodes, settings, dns_settings) = run_blocking(move || {
        let node = db_read
            .get_node(&id_for_read)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "节点不存在".to_owned())?;
        let need_proxy =
            eff_mode == LatencyTestMode::Url || crate::monitor::latency::is_udp_only_node(&node);
        let all_nodes = if need_proxy && (mihomo || node.dialer_proxy.is_some()) {
            db_read.list_nodes().map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };
        let settings = db_read.get_app_settings().map_err(|e| e.to_string())?;
        let dns_settings = db_read.get_dns_settings().ok();
        Ok((node, all_nodes, settings, dns_settings))
    })
    .await?;

    let url = test_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_LATENCY_TEST_URL);
    if eff_mode == LatencyTestMode::Url {
        crate::parser::validate_public_http_url(url, false)?;
    }
    let timeout = match eff_mode {
        LatencyTestMode::Tcp => Duration::from_millis(DEFAULT_TCP_TIMEOUT_MS),
        LatencyTestMode::Url => Duration::from_millis(DEFAULT_URL_TIMEOUT_MS),
    };

    let mihomo_proxy_name = if mihomo && !all_nodes.is_empty() {
        let routing = state.db.get_routing_settings().unwrap_or_default();
        crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(&all_nodes, &routing)
            .remove(&node.id)
    } else {
        None
    };

    let measure = test_single_node_latency_with_context(
        &state.core_manager,
        &node,
        &all_nodes,
        &settings,
        dns_settings.as_ref(),
        eff_mode,
        url,
        timeout,
        mihomo_proxy_name.as_deref(),
    );
    let res = tokio::select! {
        biased;
        _ = watch.changed() => return Err(STALE.into()),
        result = measure => result,
    };
    let (lat, err) = match res {
        Ok(ms) => (Some(ms), None),
        Err(e) => (None, Some(e)),
    };
    let test_type =
        if eff_mode == LatencyTestMode::Url || crate::monitor::latency::is_udp_only_node(&node) {
            "url"
        } else {
            "tcp"
        };
    let db_write = state.db.clone();
    let protocol = node.protocol;
    let error = err.clone();
    run_blocking(move || {
        if watch.invalid()
            || db_write
                .record_probe_results(&[node], &[(id, lat, test_type.to_owned(), error)])
                .map_err(|e| e.to_string())?
                .is_empty()
        {
            return Err(STALE.to_string());
        }
        Ok(())
    })
    .await?;
    state
        .core_manager
        .telemetry()
        .record_latency_probe(protocol, lat, err.as_deref());
    Ok(lat)
}
