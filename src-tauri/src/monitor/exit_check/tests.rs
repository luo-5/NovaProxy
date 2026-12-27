use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn test_parse_ip_and_service_classifiers() {
    let ipw = parse_ipwhois_json(
        r#"{"success":true,"ip":"198.51.100.42","country":"Japan","country_code":"JP","city":"Tokyo","connection":{"asn":13335,"org":"ExampleNet"}}"#,
    )
    .unwrap();
    assert_eq!(ipw.ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(ipw.country_code.as_deref(), Some("JP"));
    assert_eq!(ipw.asn.as_deref(), Some("AS13335"));

    let ipa = parse_ipapi_json(
        r#"{"ip":"203.0.113.5","country_name":"United States","country_code":"US","city":"LA","asn":"AS15169","org":"Example"}"#,
    )
    .unwrap();
    assert_eq!(ipa.country_code.as_deref(), Some("US"));
    assert_eq!(ipa.asn.as_deref(), Some("AS15169"));

    assert_eq!(
        classify_service_response("openai", 200, "loc=US\n").0,
        ServiceCheckStatus::Reachable
    );
    assert_eq!(
        classify_service_response("openai", 200, "loc=HK\n").0,
        ServiceCheckStatus::RegionRestricted
    );
    assert_eq!(
        classify_service_response("netflix", 404, "").0,
        ServiceCheckStatus::RegionRestricted
    );
    assert_eq!(
        classify_service_response("netflix", 403, "").0,
        ServiceCheckStatus::Blocked
    );
    assert_eq!(
        classify_service_response("youtube", 204, "").0,
        ServiceCheckStatus::Reachable
    );
}

#[tokio::test]
async fn test_read_bounded_text_and_throughput_cancel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req).await;
            let payload = vec![b'A'; 128 * 1024];
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
        }
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .get(format!("http://{addr}/big"))
        .send()
        .await
        .unwrap();
    let bounded = read_bounded_text(resp, MAX_META_BODY_BYTES, &ExitCheckCancelToken::new())
        .await
        .unwrap();
    assert_eq!(bounded.len(), MAX_META_BODY_BYTES);

    let cancel = ExitCheckCancelToken::new();
    cancel.cancel();
    let res = run_capped_throughput_probe(
        &client,
        &format!("http://{addr}/big"),
        MAX_SPEEDTEST_BYTES,
        Duration::from_secs(2),
        &cancel,
    )
    .await;
    assert!(res.error.is_some());
    server.abort();
}

#[tokio::test]
async fn test_exit_check_cancel_aborts_stalled_probe_immediately() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            // Intentionally hold connection open with no response bytes.
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let cancel = ExitCheckCancelToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_bg.cancel();
    });

    let started = Instant::now();
    let res = run_capped_throughput_probe(
        &client,
        &format!("http://{addr}/stalled"),
        MAX_SPEEDTEST_BYTES,
        Duration::from_secs(8),
        &cancel,
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(res.error.as_deref(), Some("Cancelled"));
    assert!(
        elapsed < Duration::from_millis(500),
        "expected instant cancel, took {elapsed:?}"
    );
    server.abort();
}

#[test]
fn test_should_reuse_running_core_only_in_global_mode() {
    let mut status = CoreStatusInfo {
        lifecycle: CoreLifecycleState::Running,
        runtime_active_node_id: Some("node-1".to_string()),
        actual_mixed_port: Some(7890),
        ..Default::default()
    };
    assert!(should_reuse_running_core_for_exit_check(
        &status,
        false,
        Some(RoutingMode::Global),
        "node-1"
    ));
    // Direct and Rule modes must NOT reuse the running core's mixed-in (could divert to DIRECT or scene nodes).
    assert!(!should_reuse_running_core_for_exit_check(
        &status,
        false,
        Some(RoutingMode::Rule),
        "node-1"
    ));
    assert!(!should_reuse_running_core_for_exit_check(
        &status,
        false,
        Some(RoutingMode::Direct),
        "node-1"
    ));
    assert!(!should_reuse_running_core_for_exit_check(
        &status,
        true,
        Some(RoutingMode::Global),
        "node-1"
    ));
    assert!(!should_reuse_running_core_for_exit_check(
        &status,
        false,
        Some(RoutingMode::Global),
        "node-2"
    ));
    status.lifecycle = CoreLifecycleState::Stopped;
    assert!(!should_reuse_running_core_for_exit_check(
        &status,
        false,
        Some(RoutingMode::Global),
        "node-1"
    ));
}

#[tokio::test]
async fn exit_check_rejects_incomplete_success_bodies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 512];
        let _ = stream.read(&mut req).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nloc=US\n")
            .await
            .unwrap();
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let result = probe_single_service(
        &client,
        &ExitCheckCancelToken::new(),
        "openai",
        "OpenAI",
        &format!("http://{addr}/trace"),
    )
    .await;
    server.await.unwrap();
    assert_eq!(result.http_status, Some(200));
    assert_eq!(result.status, ServiceCheckStatus::Error);
    assert_eq!(result.latency_ms, None);
}

#[tokio::test]
async fn switching_a_live_route_or_cancelling_wins_over_queued_results() {
    let (change, changes) = tokio::sync::watch::channel(());
    change.send_replace(());
    let store = ExitCheckCancelStore::default();
    let old = store.start_new();
    let active = store.start_new();
    assert!(guard_exit_probe(&old, changes.clone(), false, async { 1 })
        .await
        .is_err());
    assert!(
        guard_exit_probe(&active, changes.clone(), true, async { 1 })
            .await
            .is_err()
    );
    assert_eq!(
        guard_exit_probe(&active, changes.clone(), false, async { 1 })
            .await
            .unwrap(),
        1
    );
    store.cancel_current();
    assert!(guard_exit_probe(&active, changes, false, async { 1 })
        .await
        .is_err());
}
