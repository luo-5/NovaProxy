use super::super::batch::batch_probe_with_clash_api;
use super::*;

#[tokio::test]
async fn test_probe_url_via_socks_proxy_warmed_excludes_cold_handshake() {
    // Keep-alive HTTP/1.1 204 endpoint
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let (seen, mut events) = tokio::sync::mpsc::unbounded_channel();
    let http_task = tokio::spawn(async move {
        while let Ok((mut sock, peer)) = http_listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                while crate::http_request::read(&mut sock).await.is_ok() {
                    seen.send((peer, Instant::now())).unwrap();
                    if sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    // Inject a measurable tunnel setup delay without capping host scheduling latency.
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let socks_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = socks_listener.accept().await {
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;

                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err() || req_hdr[1] != 0x01 {
                    return;
                }
                match req_hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; len[0] as usize];
                        if client.read_exact(&mut dom).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                let mut port_buf = [0u8; 2];
                if client.read_exact(&mut port_buf).await.is_err() {
                    return;
                }

                tokio::time::sleep(Duration::from_millis(40)).await;

                if let Ok(mut upstream) =
                    tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await
                {
                    let _ = client
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    let test_url = format!("http://127.0.0.1:{http_port}/generate_204");
    let cold_ms = probe_url_via_socks_proxy(socks_port, &test_url, Duration::from_secs(3))
        .await
        .expect("cold socks probe should succeed");
    let warmed_ms = probe_url_via_socks_proxy_warmed(socks_port, &test_url, Duration::from_secs(3))
        .await
        .expect("warmed socks probe should succeed");

    // Count both warm requests on the same connection, then bound the
    // measured interval by the actual time since the first reply started.
    let (cold_peer, _) = events.try_recv().unwrap();
    let (warm_peer, first_reply) = events.try_recv().unwrap();
    let (reused_peer, _) = events.try_recv().unwrap();
    assert_ne!(cold_peer, warm_peer);
    assert_eq!(warm_peer, reused_peer);
    assert!(cold_ms >= 39);
    assert!((1..=first_reply.elapsed().as_millis().max(1) as i64).contains(&warmed_ms));

    http_task.abort();
    socks_task.abort();
}

#[tokio::test]
async fn test_ephemeral_singbox_single_and_batch_unified_clash_api_delay() {
    let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores");
    if !cores_dir.join(CoreType::SingBox.binary_name()).exists() {
        return;
    }

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                if crate::http_request::read(&mut sock).await.is_err() {
                    return;
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_socks_port = socks_listener.local_addr().unwrap().port();
    let socks_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = socks_listener.accept().await {
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;

                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err() || req_hdr[1] != 0x01 {
                    return;
                }
                match req_hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; len[0] as usize];
                        if client.read_exact(&mut dom).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                let mut port_buf = [0u8; 2];
                if client.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                if let Ok(mut upstream) =
                    tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await
                {
                    let _ = client
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    let work = crate::test_support::WorkDir::new();
    let work_dir = &work.0;
    let mgr = CoreManager::new(cores_dir, work_dir);
    let db = Database::open_in_memory().expect("in-memory DB");
    let node = ProxyNode {
        id: "unified-socks-1".to_string(),
        name: "Unified Loopback SOCKS5".to_string(),
        server: "127.0.0.1".to_string(),
        port: mock_socks_port,
        protocol: ProtocolType::Socks5,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Socks5(Socks5Config {
            username: None,
            password: None,
            udp: false,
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
    db.upsert_node(&node).expect("seed node");

    let test_url = format!("http://127.0.0.1:{http_port}/generate_204");
    let single_ms = test_single_node_latency(
        &mgr,
        &node,
        &AppSettings::default(),
        LatencyTestMode::Url,
        &test_url,
        Duration::from_secs(4),
    )
    .await
    .expect("offline single-node Clash API delay probe should succeed");

    let batch = test_nodes_batch_with_dns(
        &db,
        &mgr,
        vec![node.clone()],
        &AppSettings::default(),
        None,
        LatencyTestMode::Url,
        &test_url,
        Duration::from_secs(4),
    )
    .await;
    let batch_ms = batch[0]
        .1
        .expect("offline batch Clash API delay probe should succeed");

    assert!(single_ms >= 1, "single_ms={single_ms}");
    assert!(batch_ms >= 1, "batch_ms={batch_ms}");

    let leftover_probes = std::fs::read_dir(work_dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().starts_with("probe-"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        leftover_probes, 0,
        "ephemeral probe dirs must be cleaned up"
    );

    http_task.abort();
    socks_task.abort();
}

#[test]
fn test_clash_api_supports_probe_url_matrix() {
    assert!(clash_api_supports_probe_url(
        CoreType::SingBox,
        "https://www.gstatic.com/generate_204"
    ));
    assert!(clash_api_supports_probe_url(
        CoreType::SingBox,
        "https://connect.rom.miui.com/generate_204"
    ));
    assert!(!clash_api_supports_probe_url(
        CoreType::SingBox,
        "http://www.gstatic.com/generate_204"
    ));
    assert!(!clash_api_supports_probe_url(
        CoreType::SingBox,
        "http://127.0.0.1:8080/generate_204"
    ));
    assert!(clash_api_supports_probe_url(
        CoreType::Mihomo,
        "http://www.gstatic.com/generate_204"
    ));
    assert!(clash_api_supports_probe_url(
        CoreType::Mihomo,
        "https://www.gstatic.com/generate_204"
    ));
    assert!(!clash_api_supports_probe_url(
        CoreType::Xray,
        "https://www.gstatic.com/generate_204"
    ));
    assert!(!clash_api_supports_probe_url(
        CoreType::Xray,
        "http://www.gstatic.com/generate_204"
    ));
}

#[tokio::test]
async fn test_single_and_batch_clash_api_probe_parity_against_mock_controller() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_requests = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let seen_bg = seen_requests.clone();

    let server_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen_conn = seen_bg.clone();
            tokio::spawn(async move {
                let Ok((line, _)) = crate::http_request::read(&mut sock).await else {
                    return;
                };
                let first_line = line.trim_end().to_owned();
                seen_conn.lock().push(first_line.clone());

                let (status, body) = if first_line.starts_with("GET /proxies/node-us-hy2/delay?")
                    || first_line.starts_with("GET /proxies/US%20Hy2%20%282%29/delay?")
                {
                    ("200 OK", r#"{"delay":248}"#)
                } else {
                    ("404 Not Found", r#"{"message":"proxy not found"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let node = ProxyNode {
        id: "node-us-hy2".to_string(),
        name: "US Hy2".to_string(),
        server: "example.com".to_string(),
        port: 443,
        protocol: ProtocolType::Socks5,
        tls: None,
        transport: None,
        settings: ProtocolConfig::Socks5(Socks5Config {
            username: None,
            password: None,
            udp: false,
        }),
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let mut mihomo_names = HashMap::new();
    mihomo_names.insert(node.id.clone(), "US Hy2 (2)".to_string());

    // 1. SingBox single + batch parity
    seen_requests.lock().clear();
    let sb_cands = build_clash_delay_candidates(CoreType::SingBox, &node, Some("US Hy2 (2)"));
    let sb_refs: Vec<&str> = sb_cands.iter().map(String::as_str).collect();
    let sb_single = probe_clash_api_delay(
        port,
        None,
        &sb_refs,
        DEFAULT_LATENCY_TEST_URL,
        Duration::from_secs(2),
    )
    .await
    .expect("sing-box single clash api delay");
    let sb_batch = batch_probe_with_clash_api(
        CoreType::SingBox,
        std::slice::from_ref(&node),
        &mihomo_names,
        port,
        None,
        DEFAULT_LATENCY_TEST_URL,
        Duration::from_secs(2),
        4,
    )
    .await
    .remove(&node.id)
    .unwrap()
    .expect("sing-box batch clash api delay");
    assert_eq!(sb_single, 248);
    assert_eq!(sb_batch, 248);
    {
        let reqs = seen_requests.lock();
        assert_eq!(
            reqs.len(),
            2,
            "sing-box single & batch must hit node.id directly with zero wasted 404s: {reqs:?}"
        );
        for r in reqs.iter() {
            assert!(r.starts_with("GET /proxies/node-us-hy2/delay?"), "{r}");
            assert!(
                r.contains("url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"),
                "{r}"
            );
        }
    }

    // 2. Mihomo single + batch parity
    seen_requests.lock().clear();
    let mh_cands = build_clash_delay_candidates(CoreType::Mihomo, &node, Some("US Hy2 (2)"));
    let mh_refs: Vec<&str> = mh_cands.iter().map(String::as_str).collect();
    let mh_single = probe_clash_api_delay(
        port,
        None,
        &mh_refs,
        DEFAULT_LATENCY_TEST_URL,
        Duration::from_secs(2),
    )
    .await
    .expect("mihomo single clash api delay");
    let mh_batch = batch_probe_with_clash_api(
        CoreType::Mihomo,
        std::slice::from_ref(&node),
        &mihomo_names,
        port,
        None,
        DEFAULT_LATENCY_TEST_URL,
        Duration::from_secs(2),
        4,
    )
    .await
    .remove(&node.id)
    .unwrap()
    .expect("mihomo batch clash api delay");
    assert_eq!(mh_single, 248);
    assert_eq!(mh_batch, 248);
    {
        let reqs = seen_requests.lock();
        assert_eq!(
            reqs.len(),
            2,
            "mihomo single & batch must hit disambiguated YAML name directly with zero wasted 404s: {reqs:?}"
        );
        for r in reqs.iter() {
            assert!(
                r.starts_with("GET /proxies/US%20Hy2%20%282%29/delay?"),
                "{r}"
            );
        }
    }

    server_task.abort();
}

#[test]
fn test_prepare_ephemeral_singbox_probe_config_strips_auto_for_single_probe() {
    let base_cfg = serde_json::json!({
        "experimental": {
            "cache_file": { "enabled": true, "store_fakeip": true }
        },
        "dns": {
            "servers": [
                { "tag": "dns-direct", "type": "https", "server": "223.5.5.5" },
                { "tag": "dns-remote", "type": "https", "server": "8.8.8.8", "detour": "proxy" }
            ]
        },
        "outbounds": [
            { "type": "selector", "tag": "proxy", "outbounds": ["auto", "node-1", "direct"], "default": "node-1" },
            { "type": "urltest", "tag": "auto", "outbounds": ["node-1"] },
            { "type": "vless", "tag": "node-1" },
            { "type": "direct", "tag": "direct" }
        ]
    })
    .to_string();

    // Single-node probe: removes `auto` outbound and selector reference, keeps dns-remote on `proxy`
    let single_out: serde_json::Value = serde_json::from_str(
        &prepare_ephemeral_singbox_probe_config(base_cfg.clone(), false),
    )
    .unwrap();
    assert_eq!(
        single_out.pointer("/experimental/cache_file/enabled"),
        Some(&serde_json::json!(false))
    );
    let single_obs = single_out["outbounds"].as_array().unwrap();
    assert!(single_obs
        .iter()
        .all(|o| o.get("tag").and_then(|t| t.as_str()) != Some("auto")));
    let proxy_members = single_obs
        .iter()
        .find(|o| o.get("tag").and_then(|t| t.as_str()) == Some("proxy"))
        .unwrap()["outbounds"]
        .as_array()
        .unwrap();
    assert!(proxy_members.iter().all(|m| m.as_str() != Some("auto")));
    assert_eq!(
        single_out["dns"]["servers"][1]["detour"],
        serde_json::json!("proxy")
    );

    // Batch probe: keeps `auto` outbound and redirects dns-remote detour to `auto`
    let batch_out: serde_json::Value =
        serde_json::from_str(&prepare_ephemeral_singbox_probe_config(base_cfg, true)).unwrap();
    let batch_obs = batch_out["outbounds"].as_array().unwrap();
    assert!(batch_obs
        .iter()
        .any(|o| o.get("tag").and_then(|t| t.as_str()) == Some("auto")));
    assert_eq!(
        batch_out["dns"]["servers"][1]["detour"],
        serde_json::json!("auto")
    );
}

#[tokio::test]
async fn test_is_loopback_tcp_listening_does_not_bind_free_port() {
    let (socket, free_port) = reserved_socket();
    assert!(
        !is_loopback_tcp_listening(free_port).await,
        "free port must report not listening"
    );
    let listener = socket.listen(8).expect("reserved port must remain usable");
    assert!(
        is_loopback_tcp_listening(free_port).await,
        "bound listener must report listening"
    );
    drop(listener);
}

#[tokio::test]
async fn failed_or_incomplete_clash_measurement_is_not_a_fast_proxy() {
    for body in [
        r#"{"delay":-1}"#,
        r#"{"delay":0}"#,
        r#"{"delay":25,"message":"timeout"}"#,
    ] {
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = api.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = api.accept().await.unwrap();
            crate::http_request::read(&mut stream).await.unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
        });
        let result = probe_clash_api_delay(
            port,
            None,
            &["test"],
            DEFAULT_LATENCY_TEST_URL,
            Duration::from_secs(1),
        )
        .await;
        server.await.unwrap();
        assert!(result.is_err(), "{body} was accepted as {result:?}");
    }
}

#[tokio::test]
async fn cancelled_batch_drops_queued_and_active_controller_requests() {
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = api.local_addr().unwrap().port();
    let nodes: Vec<_> = (0..5)
        .map(|i| {
            crate::parser::parse_share_link(&format!("socks5://127.0.0.1:108{i}#test{i}")).unwrap()
        })
        .collect();
    let batch = tokio::spawn(async move {
        batch_probe_with_clash_api(
            CoreType::SingBox,
            &nodes,
            &HashMap::new(),
            port,
            None,
            DEFAULT_LATENCY_TEST_URL,
            Duration::from_secs(5),
            1,
        )
        .await
    });
    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), api.accept())
        .await
        .unwrap()
        .unwrap();
    let (line, _) = crate::http_request::read(&mut stream).await.unwrap();
    assert!(line.starts_with("GET /proxies/"));
    batch.abort();
    let _ = batch.await;
    let closed =
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut Vec::new())).await;
    assert!(closed.is_ok(), "detached delay probe kept the request open");
    let _ = stream.shutdown().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(60), api.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn failed_warm_measurement_must_not_return_the_cold_sample() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 2];
        sock.read_exact(&mut greeting).await.unwrap();
        sock.read_exact(&mut vec![0; greeting[1] as usize])
            .await
            .unwrap();
        sock.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 4];
        sock.read_exact(&mut request).await.unwrap();
        let len = match request[3] {
            1 => 4,
            3 => sock.read_u8().await.unwrap() as usize,
            _ => panic!("unexpected address"),
        };
        sock.read_exact(&mut vec![0; len + 2]).await.unwrap();
        sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        for status in ["204 No Content", "503 Service Unavailable"] {
            crate::http_request::read(&mut sock).await.unwrap();
            sock.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                .await
                .unwrap();
        }
        let _ = sock.shutdown().await;
    });
    let result = probe_url_via_socks_proxy_warmed(
        port,
        "http://127.0.0.1:17003/test",
        Duration::from_secs(2),
    )
    .await;
    server.await.unwrap();
    assert!(result.unwrap_err().contains("503"));
}
