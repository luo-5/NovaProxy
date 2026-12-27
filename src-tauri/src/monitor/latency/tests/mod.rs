use super::*;
use crate::model::{ProtocolConfig, ProtocolType, Socks5Config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};

// Hold the ephemeral port without listening so a concurrent probe cannot claim it.
fn reserved_socket() -> (TcpSocket, u16) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}
mod integration;

#[tokio::test]
async fn test_tcp_ping_loopback_success_and_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = listener.local_addr().unwrap().port();
    let _accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let ok_ms = tcp_ping("127.0.0.1", open_port, Duration::from_secs(2))
        .await
        .expect("loopback tcp ping should succeed");
    assert!(ok_ms >= 0);

    let (_reservation, free_port) = reserved_socket();
    let err = tcp_ping("127.0.0.1", free_port, Duration::from_millis(500)).await;
    assert!(err.is_err());
}

#[tokio::test]
async fn test_url_latency_via_ephemeral_singbox_and_local_socks5_http204() {
    let cores_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join("cores");
    if !cores_dir.join(CoreType::SingBox.binary_name()).exists() {
        return;
    }

    // 1. Minimal local HTTP/1.1 204 endpoint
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

    // 2. Minimal no-auth SOCKS5 server forwarding ONLY to 127.0.0.1:{http_port}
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
                let target_host = match req_hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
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
                        String::from_utf8_lossy(&dom).to_string()
                    }
                    _ => return,
                };
                let mut port_buf = [0u8; 2];
                if client.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                let target_port = u16::from_be_bytes(port_buf);
                if target_host != "127.0.0.1" || target_port != http_port {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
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
    let mgr = CoreManager::new(cores_dir, &work.0);
    let node = ProxyNode {
        id: "socks-loopback".to_string(),
        name: "Loopback SOCKS5".to_string(),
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

    let test_url = format!("http://127.0.0.1:{http_port}/generate_204");
    let delay = test_single_node_latency(
        &mgr,
        &node,
        &AppSettings::default(),
        LatencyTestMode::Url,
        &test_url,
        Duration::from_secs(4),
    )
    .await
    .expect("real URL latency probe through ephemeral sing-box should succeed");
    assert!(delay >= 1);

    http_task.abort();
    socks_task.abort();
}

#[test]
fn test_collect_dialer_closure_fail_closed_for_valid_missing_and_cyclic_chains() {
    let make_socks = |id: &str, name: &str, dialer: Option<&str>| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        server: "127.0.0.1".to_string(),
        port: 1080,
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
        dialer_proxy: dialer.map(str::to_string),
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };

    let hop1 = make_socks("h1", "Hop-1", None);
    let hop2 = make_socks("h2", "Hop-2", Some("Hop-1"));
    let (closure, broken_valid) =
        collect_dialer_closure_fail_closed(std::slice::from_ref(&hop2), &[hop1, hop2.clone()]);
    assert!(broken_valid.is_empty(), "valid 2-hop chain must resolve");
    assert_eq!(closure.len(), 2);
    assert_eq!(closure[0].id, "h2");
    assert_eq!(closure[1].id, "h1");

    let broken = make_socks("b1", "Broken", Some("non-existent-hop"));
    let (broken_closure, broken_errs) = collect_dialer_closure_fail_closed(
        std::slice::from_ref(&broken),
        std::slice::from_ref(&broken),
    );
    assert!(broken_closure.is_empty());
    assert_eq!(
        broken_errs.len(),
        1,
        "missing dialer_proxy must fail closed instead of probing direct"
    );

    let cyc_a = make_socks("ca", "CycA", Some("cb"));
    let cyc_b = make_socks("cb", "CycB", Some("ca"));
    let (cyc_closure, cyc_errs) =
        collect_dialer_closure_fail_closed(std::slice::from_ref(&cyc_a), &[cyc_a.clone(), cyc_b]);
    assert!(cyc_closure.is_empty());
    assert_eq!(cyc_errs.len(), 1, "cyclic dialer_proxy must fail closed");
}

#[test]
fn test_build_clash_delay_candidates_per_core() {
    let node = ProxyNode {
        id: "node-uuid-1".to_string(),
        name: "JP Reality".to_string(),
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

    let sb = build_clash_delay_candidates(CoreType::SingBox, &node, Some("JP Reality (2)"));
    assert_eq!(sb, vec!["node-uuid-1", "JP Reality", "relay-node-uuid-1"]);

    let mh = build_clash_delay_candidates(CoreType::Mihomo, &node, Some("JP Reality (2)"));
    assert_eq!(
        mh,
        vec![
            "JP Reality (2)",
            "JP Reality",
            "node-uuid-1",
            "relay-node-uuid-1"
        ]
    );

    let mh_dedup = build_clash_delay_candidates(CoreType::Mihomo, &node, Some("JP Reality"));
    assert_eq!(
        mh_dedup,
        vec!["JP Reality", "node-uuid-1", "relay-node-uuid-1"]
    );
}

#[test]
fn test_udp_only_nodes_promote_out_of_tcp_mode() {
    use crate::model::{
        Hysteria2Config, MasqueConfig, NaiveConfig, TrustTunnelConfig, TuicConfig, VlessConfig,
        WireGuardConfig,
    };

    let wrap = |protocol: ProtocolType, settings: ProtocolConfig| ProxyNode {
        id: "u1".to_string(),
        name: "Node".to_string(),
        server: "example.com".to_string(),
        port: 443,
        protocol,
        tls: None,
        transport: None,
        settings,
        subscription_id: None,
        group_id: None,
        latency: None,
        dialer_proxy: None,
        preferred_core: None,
        sort_order: 0,
        multiplex: None,
        ipv4_only_egress: None,
    };

    assert!(is_udp_only_node(&wrap(
        ProtocolType::Hysteria2,
        ProtocolConfig::Hysteria2(Hysteria2Config {
            password: "pw".to_string(),
            up_mbps: None,
            down_mbps: None,
            obfs_type: None,
            obfs_password: None,
            ports: None,
            hop_interval: None,
            disable_mtu_discovery: None,
        }),
    )));
    assert!(is_udp_only_node(&wrap(
        ProtocolType::Tuic,
        ProtocolConfig::Tuic(TuicConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            password: "pw".to_string(),
            congestion_control: None,
            udp_relay_mode: None,
            zero_rtt_handshake: None,
            heartbeat: None,
        }),
    )));
    assert!(is_udp_only_node(&wrap(
        ProtocolType::WireGuard,
        ProtocolConfig::WireGuard(WireGuardConfig {
            private_key: "priv".to_string(),
            public_key: "pub".to_string(),
            preshared_key: None,
            local_address: vec!["10.0.0.2/32".to_string()],
            reserved: None,
            mtu: None,
            workers: None,
            persistent_keepalive: None,
        }),
    )));
    assert!(is_udp_only_node(&wrap(
        ProtocolType::Masque,
        ProtocolConfig::Masque(MasqueConfig {
            private_key: "priv".to_string(),
            public_key: "pub".to_string(),
            local_address: vec!["10.0.0.2/32".to_string()],
            mtu: None,
            congestion_control: None,
        }),
    )));
    assert!(is_udp_only_node(&wrap(
        ProtocolType::TrustTunnel,
        ProtocolConfig::TrustTunnel(TrustTunnelConfig {
            username: "u".to_string(),
            password: "p".to_string(),
            quic: true,
            health_check: None,
        }),
    )));
    assert!(!is_udp_only_node(&wrap(
        ProtocolType::TrustTunnel,
        ProtocolConfig::TrustTunnel(TrustTunnelConfig {
            username: "u".to_string(),
            password: "p".to_string(),
            quic: false,
            health_check: None,
        }),
    )));
    assert!(is_udp_only_node(&wrap(
        ProtocolType::Naive,
        ProtocolConfig::Naive(NaiveConfig {
            username: "u".to_string(),
            password: "p".to_string(),
            extra_headers: std::collections::BTreeMap::new(),
            insecure_concurrency: None,
            quic: true,
        }),
    )));
    assert!(!is_udp_only_node(&wrap(
        ProtocolType::Naive,
        ProtocolConfig::Naive(NaiveConfig {
            username: "u".to_string(),
            password: "p".to_string(),
            extra_headers: std::collections::BTreeMap::new(),
            insecure_concurrency: None,
            quic: false,
        }),
    )));
    assert!(!is_udp_only_node(&wrap(
        ProtocolType::Vless,
        ProtocolConfig::Vless(VlessConfig {
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: None,
            encryption: "none".to_string(),
            packet_encoding: None,
        }),
    )));
}

#[test]
fn test_prepare_ephemeral_singbox_probe_config_disables_cache_and_optional_auto_dns() {
    let raw = serde_json::json!({
        "experimental": {
            "clash_api": { "external_controller": "127.0.0.1:9090" },
            "cache_file": { "enabled": true, "store_fakeip": true }
        },
        "dns": {
            "servers": [
                { "tag": "dns-remote", "detour": "proxy" },
                { "tag": "dns-local", "detour": "direct" }
            ]
        }
    })
    .to_string();

    let single_cfg: serde_json::Value =
        serde_json::from_str(&prepare_ephemeral_singbox_probe_config(raw.clone(), false)).unwrap();
    assert_eq!(single_cfg["experimental"]["cache_file"]["enabled"], false);
    assert_eq!(single_cfg["dns"]["servers"][0]["detour"], "proxy");

    let batch_cfg: serde_json::Value =
        serde_json::from_str(&prepare_ephemeral_singbox_probe_config(raw, true)).unwrap();
    assert_eq!(batch_cfg["experimental"]["cache_file"]["enabled"], false);
    assert_eq!(batch_cfg["dns"]["servers"][0]["detour"], "auto");
    assert_eq!(batch_cfg["dns"]["servers"][1]["detour"], "direct");
}

#[test]
fn udp_transports_promote_to_url_probes_even_for_tcp_capable_protocols() {
    for transport in ["kcp", "quic", "ws"] {
        let link = format!(
            "vless://11111111-2222-4333-8444-555555555555@example.org:443?type={transport}#probe"
        );
        let node = crate::parser::parse_share_link(&link).unwrap();
        assert_eq!(is_udp_only_node(&node), transport != "ws");
    }
}

#[test]
fn probe_commit_skips_replaced_deleted_and_superseded_rows_only() {
    let db = Database::open_in_memory().unwrap();
    let snapshot: Vec<_> = (0..4)
        .map(|i| {
            let node = crate::parser::parse_share_link(&format!(
                "socks5://127.0.0.1:{}#test-{i}",
                1080 + i
            ))
            .unwrap();
            db.upsert_node(&node).unwrap();
            node
        })
        .collect();
    let entries: Vec<_> = snapshot
        .iter()
        .map(|n| (n.id.clone(), Some(45), "tcp".into(), None))
        .collect();
    let mut replacement = snapshot[0].clone();
    replacement.port = 8081;
    db.upsert_node(&replacement).unwrap();
    db.delete_node(&snapshot[1].id).unwrap();
    db.record_latency(&snapshot[2].id, Some(5), "url", None)
        .unwrap();
    assert_eq!(
        db.record_probe_results(&snapshot, &entries).unwrap(),
        vec![3]
    );
    for node in &snapshot[..2] {
        assert!(db.get_latency_history(&node.id, 5).unwrap().is_empty());
    }
    assert_eq!(db.get_node(&snapshot[0].id).unwrap().unwrap().latency, None);
    assert_eq!(
        db.get_node(&snapshot[2].id).unwrap().unwrap().latency,
        Some(5)
    );
    assert_eq!(
        db.get_node(&snapshot[3].id).unwrap().unwrap().latency,
        Some(45)
    );
}

#[tokio::test]
async fn probe_watch_sees_edits_and_runtime_changes_before_first_poll() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&work.0, &work.0);
    for edit in [true, false] {
        let mut watch = ProbeWatch::new(&db, &manager);
        assert!(!watch.invalid());
        if edit {
            let node = crate::parser::parse_share_link("socks5://127.0.0.1:1080#target").unwrap();
            db.upsert_node(&node).unwrap();
        } else {
            manager.record_hot_switch(CoreType::Mihomo, "target", Default::default());
        }
        assert!(watch.invalid());
        tokio::time::timeout(Duration::from_secs(1), watch.changed())
            .await
            .unwrap();
    }
}

#[test]
fn cooperative_relay_uses_the_exact_running_selector() {
    let work = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&work.0, &work.0);
    let node = crate::parser::parse_share_link("socks5://127.0.0.1:1080#DIRECT").unwrap();
    let tag = "DIRECT (Relay via Xray) (2)";
    manager.record_hot_switch(
        CoreType::Mihomo,
        &node.id,
        crate::core::CoreStartRequest {
            core_type: Some(CoreType::Mihomo),
            runtime_active_node_id: Some(node.id.clone()),
            expected_proxy_tags: vec![tag.to_owned()],
            ..Default::default()
        },
    );
    let mut status = manager.status();
    status.upstream_core = Some(CoreType::Xray);
    status.active_core = Some(CoreType::Mihomo);
    assert_eq!(
        active_probe_tag(&manager, &status, &node).as_deref(),
        Some(tag)
    );
    status.active_core = Some(CoreType::SingBox);
    assert_eq!(
        active_probe_tag(&manager, &status, &node),
        Some(format!("relay-{}", node.id))
    );
    status.runtime_active_node_id = None;
    assert!(active_probe_tag(&manager, &status, &node).is_none());
}

#[tokio::test]
async fn changing_lan_credentials_invalidates_the_measurement_snapshot() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&work.0, &work.0);
    let mut watch = ProbeWatch::new(&db, &manager);
    let settings = AppSettings {
        allow_lan: true,
        allow_lan_username: "local".into(),
        allow_lan_password: "fixture".into(),
        ..Default::default()
    };
    db.save_app_settings(&settings).unwrap();
    assert!(watch.invalid());
    tokio::time::timeout(Duration::from_secs(1), watch.changed())
        .await
        .unwrap();
}

#[tokio::test]
async fn exit_probe_rejects_inventory_changes_and_awaits_cleanup() {
    let db = Database::open_in_memory().unwrap();
    let work = crate::test_support::WorkDir::new();
    let manager = CoreManager::new(&work.0, &work.0);
    let watch = ProbeWatch::new(&db, &manager);
    let node = crate::parser::parse_share_link("socks5://127.0.0.1:1080#target").unwrap();
    let cancel = crate::monitor::ExitCheckCancelToken::new();
    let mut cleaned = false;
    let probe = async {
        db.upsert_node(&node).unwrap();
        cancel.cancelled().await;
        tokio::task::yield_now().await;
        cleaned = true;
        Ok(())
    };
    let result = tokio::time::timeout(Duration::from_secs(1), watch.guard_exit(&cancel, probe))
        .await
        .unwrap();
    assert!(result.is_err() && cleaned);
    let watch = ProbeWatch::new(&db, &manager);
    db.delete_node(&node.id).unwrap();
    let next = crate::monitor::ExitCheckCancelToken::new();
    assert!(watch.guard_exit(&next, async { Ok(1) }).await.is_err());
    assert!(next.is_cancelled());
}
