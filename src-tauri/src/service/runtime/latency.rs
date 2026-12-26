use super::*;

pub async fn test_node_latency(
    state: &AppState,
    id: String,
    mode: Option<LatencyTestMode>,
    test_url: Option<String>,
) -> Result<Option<i64>, String> {
    let db_read = state.db.clone();
    let id_for_read = id.clone();
    let eff_mode = mode.unwrap_or(LatencyTestMode::Tcp);
    let mihomo = state.core_manager.status().active_core == Some(CoreType::Mihomo);
    let (node, all_nodes, settings, dns_settings) = run_blocking(move || {
        let node = db_read
            .get_node(&id_for_read)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Node not found".to_owned())?;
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

    let res = test_single_node_latency_with_context(
        &state.core_manager,
        &node,
        &all_nodes,
        &settings,
        dns_settings.as_ref(),
        eff_mode,
        url,
        timeout,
        mihomo_proxy_name.as_deref(),
    )
    .await;
    let (lat, err) = match res {
        Ok(ms) => (Some(ms), None),
        Err(e) => (None, Some(e)),
    };
    state
        .core_manager
        .telemetry()
        .record_latency_probe(node.protocol, lat, err.as_deref());
    let test_type =
        if eff_mode == LatencyTestMode::Url || crate::monitor::latency::is_udp_only_node(&node) {
            "url"
        } else {
            "tcp"
        };
    let db_write = state.db.clone();
    let id_for_write = id.clone();
    let err_for_write = err.clone();
    run_blocking(move || {
        db_write
            .record_latency(&id_for_write, lat, test_type, err_for_write.as_deref())
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .await?;
    Ok(lat)
}
