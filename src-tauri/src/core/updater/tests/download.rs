use super::*;

#[tokio::test]
async fn test_stream_download_progress_and_cancel_cleans_part_file() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mut payload = vec![b'A'; 4096];
    payload[0] = b'M';
    payload[1] = b'Z';
    let expected_sha = hex::encode_upper(Sha256::digest(&payload));
    let payload_clone = payload.clone();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_clone.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&payload_clone[..1024]).await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = stream.write_all(&payload_clone[1024..]).await;
                let _ = stream.shutdown().await;
            }
        }
    });

    let dir =
        std::env::temp_dir().join(format!("novaproxy_stream_dl_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let part_ok = dir.join("setup.exe.part");
    let client = build_http_client(None).unwrap();
    let url = format!("http://{addr}/NovaProxy_0.0.9_x64-setup.exe");

    // 1. Successful streaming download computes matching SHA-256 and emits progress
    let cancel_false = AtomicBool::new(false);
    let mut events: Vec<AppUpdateProgress> = Vec::new();
    let (actual_sha, bytes) =
        stream_download_to_part(&client, &url, &part_ok, None, &cancel_false, &mut |p| {
            events.push(p)
        })
        .await
        .expect("stream download succeeds");
    assert_eq!(bytes, 4096);
    assert_eq!(actual_sha, expected_sha);
    assert!(events.iter().any(|e| e.stage == "downloading"));
    assert_eq!(events.last().and_then(|e| e.percent), Some(100));
    assert!(verify_installer_file_magic(&part_ok, "NovaProxy_0.0.9_x64-setup.exe").is_ok());

    // 2. Cancelled download aborts and removes partial file
    let part_cancel = dir.join("cancel.exe.part");
    let cancel_true = AtomicBool::new(true);
    let mut cancel_events: Vec<AppUpdateProgress> = Vec::new();
    let err = stream_download_to_part(&client, &url, &part_cancel, None, &cancel_true, &mut |p| {
        cancel_events.push(p)
    })
    .await
    .expect_err("cancelled download should return Err");
    assert!(matches!(err, UpdaterError::Cancelled));
    assert!(!part_cancel.exists());
    assert!(cancel_events.iter().any(|e| e.stage == "cancelled"));

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_np_p0_03_version_order_and_windows_exe_whitelist() {
    assert!(is_newer_version_tag("v1.14.4", "v1.14.5"));
    assert!(!is_newer_version_tag("v1.14.5", "v1.14.4"));
    assert!(!is_newer_version_tag("v1.14.4", "1.14.4"));
    assert!(is_newer_version_tag("v26.10.31", "v26.11.9"));
    assert!(!is_newer_version_tag("v26.11.9", "v26.10.31"));

    assert!(is_allowed_windows_core_exe(
        "mihomo-windows-amd64-compatible.exe",
        "mihomo.exe",
        "mihomo"
    ));
    assert!(is_allowed_windows_core_exe(
        "sing-box.exe",
        "sing-box.exe",
        "sing-box"
    ));
    assert!(!is_allowed_windows_core_exe(
        "evil-helper.exe",
        "sing-box.exe",
        "sing-box"
    ));

    let temp_dir =
        std::env::temp_dir().join(format!("novaproxy_lock_atomic_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let lock_path = temp_dir.join("cores.lock.json");
    let updater = CoreUpdater::new(&temp_dir, &lock_path);
    let mut map = CoresLockMap::new();
    map.insert(
        "sing-box".to_string(),
        CoreLockEntry {
            version: "v1.14.4".to_string(),
            sha256: "ABCD".to_string(),
            url: "https://example.invalid/sb.zip".to_string(),
        },
    );
    updater.write_lock_file(&map).expect("atomic lock write");
    let loaded = updater.read_lock_file();
    assert_eq!(
        loaded.get("sing-box").map(|e| e.version.as_str()),
        Some("v1.14.4")
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_parse_github_asset_sha256_digest() {
    let raw = "sha256:1792dd1f0618937cfac0cf45d0dde6dbfd7e2e062e020942d49cc666d93abc58";
    assert_eq!(
        parse_github_asset_sha256_digest(Some(raw)).as_deref(),
        Some("1792DD1F0618937CFAC0CF45D0DDE6DBFD7E2E062E020942D49CC666D93ABC58")
    );
    assert_eq!(parse_github_asset_sha256_digest(Some("sha1:abcd")), None);
    assert_eq!(parse_github_asset_sha256_digest(Some("sha256:short")), None);
    for invalid in [
        format!(" {raw}"),
        format!("{raw}\n"),
        raw.replace(':', ": "),
        raw.to_uppercase(),
        format!("{raw}0"),
        format!("sha256:{}", "z".repeat(64)),
    ] {
        assert_eq!(parse_github_asset_sha256_digest(Some(&invalid)), None);
    }
    assert_eq!(parse_github_asset_sha256_digest(None), None);
}

#[tokio::test]
async fn test_range_resume_and_html_mirror_rejection_recover_cleanly() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Build a synthetic valid APK (PK\x03\x04) payload
    let mut payload = vec![b'X'; 8192];
    payload[0..4].copy_from_slice(b"PK\x03\x04");
    let expected_sha = hex::encode_upper(Sha256::digest(&payload));
    let payload_clone = payload.clone();

    let server = tokio::spawn(async move {
        let mut good_hits = 0usize;
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).await.unwrap_or(0);
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            if req_str.starts_with("GET /html-mirror ") {
                let body = "<!DOCTYPE html><html><body>Rate limited</body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
                continue;
            }

            // First hit to /good.apk truncates after 3000 bytes; second hit honors Range: bytes=3000-
            good_hits += 1;
            if good_hits == 1 {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_clone.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&payload_clone[..3000]).await;
                let _ = stream.shutdown().await;
            } else {
                let start = req_str
                    .lines()
                    .find_map(|l| {
                        let lower = l.to_ascii_lowercase();
                        lower
                            .strip_prefix("range: bytes=")
                            .and_then(|r| r.split('-').next())
                            .and_then(|s| s.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let rem = &payload_clone[start..];
                let header = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    start,
                    payload_clone.len() - 1,
                    payload_clone.len(),
                    rem.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(rem).await;
                let _ = stream.shutdown().await;
            }
        }
    });

    let dir =
        std::env::temp_dir().join(format!("novaproxy_resume_dl_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let part_path = dir.join("NovaProxy-0.0.14-android-universal.apk.part");
    let client = build_http_client(None).unwrap();

    let candidates = vec![
        DownloadCandidate {
            label: "broken-html-mirror",
            url: format!("http://{addr}/html-mirror"),
            client: &client,
            max_attempts: 1,
            clear_part_before_start: true,
        },
        DownloadCandidate {
            label: "resumable-apk-server",
            url: format!("http://{addr}/good.apk"),
            client: &client,
            max_attempts: 3,
            clear_part_before_start: false,
        },
    ];

    let cancel = AtomicBool::new(false);
    let mut events = Vec::new();
    let (actual_sha, bytes) = download_verified_installer_from_candidates(
        &candidates,
        &part_path,
        "NovaProxy-0.0.14-android-universal.apk",
        Some(payload.len() as u64),
        &expected_sha,
        &cancel,
        &mut |p| events.push(p),
    )
    .await
    .expect("should reject HTML mirror and resume truncated APK to full verified payload");

    assert_eq!(bytes, payload.len() as u64);
    assert_eq!(actual_sha, expected_sha);
    assert!(
        verify_installer_file_magic(&part_path, "NovaProxy-0.0.14-android-universal.apk").is_ok()
    );

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_updater_fail_closed_android_x86_can_auto_install_and_checksum_edge_cases() {
    // M-21: Unsupported Android 32-bit x86 must NEVER fall back to universal APK (which excludes lib/x86/**)
    let android_assets = vec![
        GithubAsset {
            name: "NovaProxy-0.0.15-android-arm64-v8a.apk".to_string(),
            browser_download_url: "https://example.invalid/arm64.apk".to_string(),
            size: Some(40_000_000),
            digest: None,
        },
        GithubAsset {
            name: "NovaProxy-0.0.15-android-universal.apk".to_string(),
            browser_download_url: "https://example.invalid/universal.apk".to_string(),
            size: Some(110_000_000),
            digest: None,
        },
    ];
    assert!(
        select_app_release_asset_for("android", "x86", Some("deb"), &android_assets).is_none(),
        "unsupported android x86 must fail closed"
    );

    // M-20: can_auto_install requires BOTH matched asset AND verified expected_sha256
    let rel = GithubRelease {
        tag_name: "v99.0.0".to_string(),
        html_url: None,
        published_at: None,
        body: None,
        assets: android_assets.clone(),
    };
    let without_hash = build_app_release_check_result(&rel, Some(&android_assets[0]), None);
    assert!(!without_hash.can_auto_install);
    let with_hash =
        build_app_release_check_result(&rel, Some(&android_assets[0]), Some("A".repeat(64)));
    assert!(with_hash.can_auto_install);

    // M-21: spaces & backslashes in SHA256SUMS + multi-file checksum must not fall back to unrelated .dgst line
    let h1 = "1".repeat(64);
    let h2 = "2".repeat(64);
    let manifest = format!("SHA2-256= {h1}\n{h2}  dir\\NovaProxy Setup 0.0.15.exe\n");
    assert_eq!(
        parse_release_checksum_for_asset(&manifest, "NovaProxy Setup 0.0.15.exe").as_deref(),
        Some(h2.as_str())
    );
    assert_eq!(
        parse_release_checksum_for_asset(&manifest, "OtherFile.exe"),
        None
    );
}

#[tokio::test]
async fn test_download_206_bad_range_restarts_clean_and_size_limit_aborts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let mut payload = b"PK\x03\x04".to_vec();
    payload.extend_from_slice(&vec![0x5Au8; 16 * 1024]);
    let expected_sha = {
        let mut h = Sha256::new();
        h.update(&payload);
        format!("{:X}", h.finalize())
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload_clone = payload.clone();

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            if req_text.starts_with("GET /oversized ") {
                let huge = vec![0x42u8; 64 * 1024];
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    huge.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&huge).await;
                let _ = stream.shutdown().await;
            } else if req_text.to_ascii_lowercase().contains("range:") {
                // Broken 206 with missing Content-Range: client must discard & re-request full GET!
                let header = "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Length: 100\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&[0xEEu8; 100]).await;
                let _ = stream.shutdown().await;
            } else {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_clone.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&payload_clone).await;
                let _ = stream.shutdown().await;
            }
        }
    });

    let dir = std::env::temp_dir().join(format!("novaproxy_bad206_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let part_path = dir.join("NovaProxy.apk.part");
    std::fs::write(&part_path, b"STALE_PREFIX_BYTES").unwrap();

    let client = build_http_client(None).unwrap();
    let cancel = AtomicBool::new(false);
    let mut events = Vec::new();
    let (sha, bytes) = stream_download_to_part(
        &client,
        &format!("http://{addr}/good"),
        &part_path,
        Some(payload.len() as u64),
        &cancel,
        &mut |p| events.push(p),
    )
    .await
    .expect("bad 206 Content-Range should recover cleanly via full non-Range GET");
    assert_eq!(bytes, payload.len() as u64);
    assert_eq!(sha, expected_sha);

    // Oversized stream exceeding expected fallback_total must abort and remove .part
    let over_part = dir.join("oversized.part");
    let over_res = stream_download_to_part(
        &client,
        &format!("http://{addr}/oversized"),
        &over_part,
        Some(4096),
        &cancel,
        &mut |_| {},
    )
    .await;
    assert!(matches!(over_res, Err(UpdaterError::InvalidInstaller(_))));
    assert!(!over_part.exists());

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_resolve_core_archive_expected_sha256_api_digest_fallback_and_crosscheck() {
    use super::core_update::resolve_core_archive_expected_sha256;

    let asset = "mihomo-linux-amd64-compatible-v1.19.36.gz";
    let sha_a = "fd5dffb1d8b3a9428fc63b42dc31c7620165cb46a76e0fe313eb1d41ef4d0f69";
    let sha_a_upper = sha_a.to_ascii_uppercase();
    let sha_b = "0000000000000000000000000000000000000000000000000000000000000001";
    let sums = format!("{sha_a}  {asset}\n");
    let api_a = format!("sha256:{sha_a}");
    let api_b = format!("sha256:{sha_b}");

    // (a) Standalone checksum file only (no API digest)
    assert_eq!(
        resolve_core_archive_expected_sha256(
            CoreType::Mihomo,
            "v1.19.36",
            asset,
            Some(("checksums.txt", &sums)),
            None,
        )
        .unwrap(),
        sha_a_upper
    );

    // (b) Standalone checksum file + matching API digest
    assert_eq!(
        resolve_core_archive_expected_sha256(
            CoreType::Mihomo,
            "v1.19.36",
            asset,
            Some(("checksums.txt", &sums)),
            Some(&api_a),
        )
        .unwrap(),
        sha_a_upper
    );

    // (c) Standalone checksum file + conflicting API digest fails closed with mismatch
    assert!(matches!(
        resolve_core_archive_expected_sha256(
            CoreType::Mihomo,
            "v1.19.36",
            asset,
            Some(("checksums.txt", &sums)),
            Some(&api_b),
        ),
        Err(UpdaterError::ChecksumMismatch { .. })
    ));

    // (d) Missing standalone checksum file falls back to valid GitHub Release API sha256 digest
    assert_eq!(
        resolve_core_archive_expected_sha256(
            CoreType::Mihomo,
            "v1.19.36",
            asset,
            None,
            Some(&api_a),
        )
        .unwrap(),
        sha_a_upper
    );
    assert_eq!(
        resolve_core_archive_expected_sha256(
            CoreType::SingBox,
            "v1.14.11",
            "sing-box-1.14.11-linux-amd64.tar.gz",
            None,
            Some(&api_a),
        )
        .unwrap(),
        sha_a_upper
    );

    // (e) Missing standalone checksum file + missing/invalid API digest stays fail-closed
    for bad in [None, Some(""), Some("sha1:abcd"), Some("sha256:short")] {
        assert!(matches!(
            resolve_core_archive_expected_sha256(CoreType::Mihomo, "v1.19.36", asset, None, bad,),
            Err(UpdaterError::ChecksumUnavailable(_))
        ));
    }

    // (f) Present checksum file missing the target entry must NOT silently fall back
    assert!(matches!(
        resolve_core_archive_expected_sha256(
            CoreType::Mihomo,
            "v1.19.36",
            asset,
            Some(("checksums.txt", "deadbeef  other.gz\n")),
            Some(&api_a),
        ),
        Err(UpdaterError::ChecksumUnavailable(_))
    ));
}

#[tokio::test]
async fn cancellation_during_verification_does_not_publish_an_installer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let temp = crate::test_support::WorkDir::new();
    let part = temp.0.join("setup.exe.part");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bytes = b"MZ0123456789";
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.write_all(bytes).await.unwrap();
    });
    let cancel = AtomicBool::new(false);
    let client = build_http_client(None).unwrap();
    let candidate = DownloadCandidate {
        label: "test",
        url: format!("http://{addr}/setup.exe"),
        client: &client,
        max_attempts: 1,
        clear_part_before_start: false,
    };
    let result = download_verified_installer_from_candidates(
        &[candidate],
        &part,
        "setup.exe",
        Some(12),
        &hex::encode(Sha256::digest(bytes)),
        &cancel,
        &mut |p| {
            if p.stage == "verifying" {
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        },
    )
    .await;
    server.await.unwrap();
    assert!(matches!(result, Err(UpdaterError::Cancelled)));
    assert!(!part.exists());
}
