use super::*;

#[tokio::test]
async fn test_minisign_fail_closed_public_key_and_missing_signature_rejection() {
    // 1. Embedded classic Minisign 0.12 public key must parse cleanly
    assert!(minisign_verify::PublicKey::from_base64(UPDATER_MINISIGN_PUBLIC_KEY).is_ok());

    // 2. Signature selector picks SHA256SUMS.txt.minisig and checksum selector excludes .minisig
    let mk = |name: &str, digest: Option<String>| GithubAsset {
        name: name.to_string(),
        browser_download_url: format!("https://example.invalid/{name}"),
        size: Some(1024),
        digest,
    };
    let assets_with_sig = vec![
        mk(
            "NovaProxy_0.1.24_x64-setup.exe",
            Some(format!("sha256:{}", "a".repeat(64))),
        ),
        mk("SHA256SUMS.txt", None),
        mk("SHA256SUMS.txt.minisig", None),
    ];
    assert_eq!(
        select_checksum_asset(&assets_with_sig, "NovaProxy_0.1.24_x64-setup.exe")
            .map(|a| a.name.as_str()),
        Some("SHA256SUMS.txt")
    );
    assert_eq!(
        select_checksum_signature_asset(&assets_with_sig).map(|a| a.name.as_str()),
        Some("SHA256SUMS.txt.minisig")
    );

    // 3. Corrupt, empty, or mismatched signatures must be rejected before parsing hashes
    let sums = format!("{}  NovaProxy_0.1.24_x64-setup.exe\n", "a".repeat(64));
    for bad_sig in [
        "",
        "not-a-minisig",
        "untrusted comment: fake\nAAAA\ntrusted comment: fake\nBBBB\n",
    ] {
        assert!(verify_signed_checksums_for_asset(
            sums.as_bytes(),
            bad_sig,
            UPDATER_MINISIGN_PUBLIC_KEY,
            "NovaProxy_0.1.24_x64-setup.exe",
        )
        .is_err());
    }
    // Wrong public key format / value rejected
    assert!(verify_signed_checksums_for_asset(
        sums.as_bytes(),
        "untrusted comment: fake\nAAAA\ntrusted comment: fake\nBBBB\n",
        "RWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "NovaProxy_0.1.24_x64-setup.exe",
    )
    .is_err());

    // 4. Unsigned GitHub API digest fallback is removed: missing SHA256SUMS.txt.minisig fails closed
    let release_without_sig = GithubRelease {
        tag_name: "v0.1.24".to_string(),
        html_url: None,
        published_at: None,
        body: None,
        assets: vec![
            mk(
                "NovaProxy_0.1.24_x64-setup.exe",
                Some(format!("sha256:{}", "a".repeat(64))),
            ),
            mk("SHA256SUMS.txt", None),
        ],
    };
    let client = build_http_client(None).unwrap();
    let err = fetch_release_asset_sha256_from_clients(
        &client,
        None,
        &release_without_sig,
        &release_without_sig.assets[0],
    )
    .await
    .expect_err("release without SHA256SUMS.txt.minisig must fail closed");
    assert!(matches!(err, UpdaterError::ChecksumUnavailable(_)));
}

#[tokio::test]
async fn test_checksum_mirror_fallback_requires_valid_minisig_and_rejects_tampered() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Disposable test-only Ed25519 Minisign 0.12 keypair & signature (no private key committed).
    const TEST_PUB_KEY: &str = "RWRHa1/NLy2X2PcdXDZeMTyYEvqx3H2+yGBvdqc3SjHkU5IvH+1EMygf";
    const TEST_SIG: &str = concat!(
        "untrusted comment: signature from minisign secret key\n",
        "RURHa1/NLy2X2PgRSTY/pPIj8M/Qg2Yksp2+9moZMHu703LLtotNqvf9M0WtJ57CacstGzmVEv60rYRyi8ZACIlL4wRZLUN5mAA=\n",
        "trusted comment: timestamp:1798165997\tfile:SHA256SUMS.txt\thashed\n",
        "mq2rpb6YuzYqnft4DJeqamyRBdNO2iakoUw8MXcgTq8ptodD+5uFntUC+uf/iutQf/oSClFt+uPs2/pcZMbGDw==\n"
    );
    let expected_hex = "A".repeat(64);
    let valid_sums = format!("{}  NovaProxy_0.1.27_x64-setup.exe\n", "a".repeat(64));
    let tampered_sums = format!("{}  NovaProxy_0.1.27_x64-setup.exe\n", "b".repeat(64));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_sums = valid_sums.clone();
    let server_tampered = tampered_sums.clone();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("");

            let (status, content_type, body) = match path {
                p if p.starts_with("/fail/") => (
                    "503 Service Unavailable",
                    "text/plain",
                    "timeout".to_string(),
                ),
                p if p.starts_with("/html/") => (
                    "200 OK",
                    "text/html",
                    "<html><body>captcha</body></html>".to_string(),
                ),
                p if p.starts_with("/tampered/") && p.ends_with(".minisig") => {
                    ("200 OK", "text/plain", TEST_SIG.to_string())
                }
                p if p.starts_with("/tampered/") => {
                    ("200 OK", "text/plain", server_tampered.clone())
                }
                p if p.starts_with("/good/") && p.ends_with(".minisig") => {
                    ("200 OK", "text/plain", TEST_SIG.to_string())
                }
                p if p.starts_with("/good/") => ("200 OK", "text/plain", server_sums.clone()),
                _ => ("404 Not Found", "text/plain", "missing".to_string()),
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let base_release = GithubRelease {
        tag_name: "v0.1.27".to_string(),
        html_url: None,
        published_at: None,
        body: None,
        assets: vec![
            GithubAsset {
                name: "NovaProxy_0.1.27_x64-setup.exe".to_string(),
                browser_download_url: "https://example.invalid/NovaProxy_0.1.27_x64-setup.exe"
                    .to_string(),
                size: Some(1024),
                digest: None,
            },
            GithubAsset {
                name: "SHA256SUMS.txt".to_string(),
                browser_download_url: "SHA256SUMS.txt".to_string(),
                size: None,
                digest: None,
            },
            GithubAsset {
                name: "SHA256SUMS.txt.minisig".to_string(),
                browser_download_url: "SHA256SUMS.txt.minisig".to_string(),
                size: None,
                digest: None,
            },
        ],
    };
    let client = build_metadata_http_client(None).unwrap();

    // 503 official -> HTML mirror -> tampered mirror -> valid signed mirror succeeds
    let fail_prefix = format!("http://{addr}/fail/");
    let html_prefix = format!("http://{addr}/html/");
    let tampered_prefix = format!("http://{addr}/tampered/");
    let good_prefix = format!("http://{addr}/good/");
    let sources = vec![
        (&client, Some(fail_prefix.as_str())),
        (&client, Some(html_prefix.as_str())),
        (&client, Some(tampered_prefix.as_str())),
        (&client, Some(good_prefix.as_str())),
    ];
    let verified = fetch_release_asset_sha256_from_sources(
        &sources,
        &base_release,
        &base_release.assets[0],
        TEST_PUB_KEY,
    )
    .await
    .expect("should reject 503/HTML/tampered mirrors and accept valid Minisign mirror");
    assert_eq!(verified, expected_hex);

    // Without a valid signed mirror, tampered manifest must fail closed
    let bad_only = vec![(&client, Some(tampered_prefix.as_str()))];
    let err = fetch_release_asset_sha256_from_sources(
        &bad_only,
        &base_release,
        &base_release.assets[0],
        TEST_PUB_KEY,
    )
    .await
    .expect_err("tampered manifest must fail closed");
    assert!(matches!(err, UpdaterError::ChecksumUnavailable(_)));

    server.abort();
}

#[test]
fn test_version_tag_comparison_and_metadata_client_construction() {
    assert!(!is_newer_version_tag("0.1.29", "v0.1.29"));
    assert!(!is_newer_version_tag("0.1.29", "0.1.28"));
    assert!(!is_newer_version_tag("0.2.0", "v0.1.99"));
    assert!(!is_newer_version_tag("0.1.31", "not-a-semver"));
    assert!(is_newer_version_tag("0.1.28", "v0.1.29"));
    assert!(is_newer_version_tag("0.1.29", "v0.2.0"));
    assert!(is_newer_version_tag("0.1.31-beta.1", "v0.1.31"));
    assert!(build_metadata_http_client(None).is_ok());
    assert!(build_metadata_http_client(Some("http://127.0.0.1:7890")).is_ok());
}

#[test]
fn test_cross_platform_asset_matching_and_minisig_fail_closed() {
    let mk = |name: &str| GithubAsset {
        name: name.to_string(),
        browser_download_url: format!("https://example.invalid/{name}"),
        size: Some(1024),
        digest: None,
    };
    let assets = vec![
        mk("NovaProxy_0.1.31_x64-setup.exe"),
        mk("NovaProxy_0.1.31_arm64-setup.exe"),
        mk("NovaProxy_0.1.31_aarch64.dmg"),
        mk("NovaProxy_0.1.31_x64.dmg"),
        mk("NovaProxy-0.1.31-android-arm64-v8a.apk"),
        mk("NovaProxy-0.1.31-android-armeabi-v7a.apk"),
        mk("NovaProxy-0.1.31-android-x86_64.apk"),
        mk("NovaProxy-0.1.31-android-universal.apk"),
        mk("SHA256SUMS.txt"),
        mk("SHA256SUMS.txt.minisig"),
    ];

    assert_eq!(
        select_app_release_asset_for("windows", "x86_64", None, &assets)
            .unwrap()
            .name,
        "NovaProxy_0.1.31_x64-setup.exe"
    );
    assert_eq!(
        select_app_release_asset_for("windows", "aarch64", None, &assets)
            .unwrap()
            .name,
        "NovaProxy_0.1.31_arm64-setup.exe"
    );
    assert_eq!(
        select_app_release_asset_for("macos", "aarch64", None, &assets)
            .unwrap()
            .name,
        "NovaProxy_0.1.31_aarch64.dmg"
    );
    assert_eq!(
        select_app_release_asset_for("macos", "x86_64", None, &assets)
            .unwrap()
            .name,
        "NovaProxy_0.1.31_x64.dmg"
    );
    assert_eq!(
        select_app_release_asset_for("android", "aarch64", None, &assets)
            .unwrap()
            .name,
        "NovaProxy-0.1.31-android-arm64-v8a.apk"
    );
    assert_eq!(
        select_checksum_asset(&assets, "NovaProxy_0.1.31_x64-setup.exe")
            .unwrap()
            .name,
        "SHA256SUMS.txt"
    );
    assert_eq!(
        select_checksum_signature_asset(&assets).unwrap().name,
        "SHA256SUMS.txt.minisig"
    );

    // Tampered manifest or missing signature must always fail closed
    let tampered = format!("{}  NovaProxy_0.1.31_x64-setup.exe\n", "f".repeat(64));
    assert!(verify_signed_checksums_for_asset(
        tampered.as_bytes(),
        "untrusted comment: fake\nAAAA\ntrusted comment: fake\nBBBB\n",
        "NovaProxy_0.1.31_x64-setup.exe",
        UPDATER_MINISIGN_PUBLIC_KEY
    )
    .is_err());
    assert!(verify_signed_checksums_for_asset(
        tampered.as_bytes(),
        "",
        "NovaProxy_0.1.31_x64-setup.exe",
        UPDATER_MINISIGN_PUBLIC_KEY
    )
    .is_err());
}
