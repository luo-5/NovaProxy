use super::*;

#[test]
fn test_ruleset_lock_parses_with_nine_pinned_entries() {
    let lock = load_ruleset_lock().expect("parse embedded rulesets.lock.json");
    assert_eq!(lock.version, 1);
    assert_eq!(lock.rulesets.len(), 9);
    assert_eq!(
        lock.commits.get("meta-rules-dat-sing").map(String::as_str),
        Some(META_RULES_SING_COMMIT)
    );
    assert_eq!(
        lock.commits.get("meta-rules-dat-meta").map(String::as_str),
        Some(META_RULES_META_COMMIT)
    );
    assert_eq!(
        lock.commits
            .get("meta-rules-dat-release")
            .map(String::as_str),
        Some(META_RULES_RELEASE_COMMIT)
    );
    assert_eq!(
        lock.commits.get("clash-rules-release").map(String::as_str),
        Some(CLASH_RULES_RELEASE_COMMIT)
    );

    for (key, entry) in &lock.rulesets {
        assert_eq!(entry.sha256.len(), 64, "invalid sha256 length for {key}");
        assert!(
            entry
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "sha256 must be lowercase hex for {key}"
        );
        assert!(
            !entry.url.contains("@sing/")
                && !entry.url.contains("@meta/")
                && !entry.url.contains("@release/"),
            "mutable ref found in lockfile URL for {key}: {}",
            entry.url
        );
        assert_eq!(pinned_url(key), Some(entry.url.as_str()));
    }
}

#[test]
fn test_verify_save_and_resolve_reject_tampered_bytes() {
    let dir = std::env::temp_dir().join(format!("novaproxy_ruleset_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    // Unknown key and tampered bytes are rejected before touching disk
    assert!(verify_ruleset_bytes("unknown-key", b"data").is_err());
    assert!(verify_ruleset_bytes("sing-geosite-ads", b"tampered").is_err());
    assert!(save_verified_ruleset(&dir, "sing-geosite-ads", b"tampered").is_err());
    assert!(!dir.join("sing-geosite-ads.srs").exists());

    // Pre-existing tampered cache file is deleted and returns None
    let tampered_path = dir.join("sing-geosite-ads.srs");
    std::fs::write(&tampered_path, b"corrupt-ruleset-bytes").unwrap();
    assert!(resolve_verified_ruleset_cache_path(&dir, "sing-geosite-ads").is_none());
    assert!(!tampered_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

fn make_entry(url: String, payload: &[u8]) -> RulesetEntry {
    RulesetEntry {
        url,
        size: payload.len() as u64,
        sha256: hex::encode(Sha256::digest(payload)),
    }
}

#[test]
fn test_matching_sha256_saves_and_resolves_verified_local_path() {
    let dir = std::env::temp_dir().join(format!("novaproxy_ruleset_ok_{}", uuid::Uuid::new_v4()));
    let payload = b"synthetic-verified-srs-bytes";
    let entry = make_entry("https://example.invalid/ok.srs".to_string(), payload);

    let saved = save_verified_ruleset_for_entry(&dir, "sing-geosite-ads", &entry, payload)
        .expect("matching sha256 must save");
    assert_eq!(saved, dir.join("sing-geosite-ads.srs"));
    assert_eq!(
        resolve_verified_ruleset_cache_path_for_entry(
            &dir,
            "sing-geosite-ads",
            &entry,
            CacheAccess::Maintain
        ),
        Some(saved.clone())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&saved).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "verified ruleset cache must be owner-only");
    }

    // Mutating the cached file invalidates it and removes it from disk
    std::fs::write(&saved, b"synthetic-tampered-srs-bytes").unwrap();
    assert!(resolve_verified_ruleset_cache_path_for_entry(
        &dir,
        "sing-geosite-ads",
        &entry,
        CacheAccess::Maintain
    )
    .is_none());
    assert!(!saved.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

async fn spawn_mock_ruleset_server(
    routes: BTreeMap<String, (&'static str, Vec<u8>, Option<String>)>,
) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock server");
    let addr = listener.local_addr().expect("mock server addr");
    let base_url = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let routes = routes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = match socket.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req_line = String::from_utf8_lossy(&buf[..n]);
                let path = req_line
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body, location) =
                    routes
                        .get(path)
                        .cloned()
                        .unwrap_or(("404 Not Found", Vec::new(), None));
                let extra = location
                    .map(|loc| format!("Location: {loc}\r\n"))
                    .unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                if !body.is_empty() {
                    let _ = socket.write_all(&body).await;
                }
                let _ = socket.flush().await;
                let _ = socket.shutdown().await;
            });
        }
    });

    (base_url, handle)
}

#[tokio::test]
async fn test_download_and_verify_matching_and_custom_mirror_mismatch_fails_closed() {
    let dir = std::env::temp_dir().join(format!("novaproxy_ruleset_dl_{}", uuid::Uuid::new_v4()));
    let good = b"verified-payload-0123456789".to_vec();
    let mut bad = good.clone();
    bad[0] ^= 0xFF;
    let mut oversize = good.clone();
    oversize.push(b'!');

    let mut routes: BTreeMap<String, (&'static str, Vec<u8>, Option<String>)> = BTreeMap::new();
    routes.insert("/ok.srs".to_string(), ("200 OK", good.clone(), None));
    routes.insert("/bad.srs".to_string(), ("200 OK", bad, None));
    routes.insert("/oversize.srs".to_string(), ("200 OK", oversize, None));
    routes.insert(
        "/downgrade".to_string(),
        (
            "302 Found",
            Vec::new(),
            Some("http://example.invalid/bad.srs".to_string()),
        ),
    );
    for hop in 0..=6u8 {
        routes.insert(
            format!("/redir/{hop}"),
            ("302 Found", Vec::new(), Some(format!("/redir/{}", hop + 1))),
        );
    }

    let (base, server) = spawn_mock_ruleset_server(routes).await;
    let mut rulesets = BTreeMap::new();
    rulesets.insert(
        "sing-geosite-ads".to_string(),
        make_entry(format!("{base}/ok.srs"), &good),
    );
    let lock = RulesetLock {
        version: 1,
        commits: BTreeMap::new(),
        rulesets,
    };

    // 1. Custom mirror returning mismatched SHA-256 fails closed without writing cache file
    let bad_url = format!("{base}/bad.srs?token=secret");
    let err =
        ensure_verified_ruleset_with_lock(&dir, "sing-geosite-ads", Some(&bad_url), &lock, true)
            .await
            .expect_err("custom mirror mismatch must fail closed");
    assert!(err.contains("fail-closed"));
    assert!(
        !err.contains("token=secret"),
        "query secret must be redacted"
    );
    assert!(!dir.join("sing-geosite-ads.srs").exists());

    // 2. Oversized response, redirect loop, and HTTPS downgrade all fail closed
    let over_url = format!("{base}/oversize.srs");
    assert!(ensure_verified_ruleset_with_lock(
        &dir,
        "sing-geosite-ads",
        Some(&over_url),
        &lock,
        true,
    )
    .await
    .is_err());
    let redir_url = format!("{base}/redir/0");
    assert!(ensure_verified_ruleset_with_lock(
        &dir,
        "sing-geosite-ads",
        Some(&redir_url),
        &lock,
        true,
    )
    .await
    .is_err());
    let downgrade_url = format!("{base}/downgrade");
    assert!(ensure_verified_ruleset_with_lock(
        &dir,
        "sing-geosite-ads",
        Some(&downgrade_url),
        &lock,
        true,
    )
    .await
    .is_err());

    // 3. Non-loopback plaintext HTTP is always rejected in production mode
    assert!(ensure_verified_ruleset(
        &dir,
        "sing-geosite-ads",
        Some("http://example.invalid/a.srs")
    )
    .await
    .is_err());
    assert!(validate_ruleset_download_url("https://127.0.0.1/a.srs", false).is_err());
    assert!(validate_ruleset_download_url("https://192.168.1.8/a.srs", false).is_err());
    assert!(validate_ruleset_download_url("https://localhost/a.srs", false).is_err());
    assert!(validate_ruleset_download_url("https://10.0.0.4/a.srs", false).is_err());

    // 4. Matching pinned payload downloads, verifies, saves, and resolves locally
    let path = ensure_verified_ruleset_with_lock(&dir, "sing-geosite-ads", None, &lock, true)
        .await
        .expect("matching payload must download and verify");
    assert_eq!(std::fs::read(&path).unwrap(), good);

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_verify_and_rewrite_core_rulesets_for_singbox_and_mihomo() {
    let root_dir =
        std::env::temp_dir().join(format!("novaproxy_ruleset_rw_{}", uuid::Uuid::new_v4()));
    let cache_dir = root_dir.join("rulesets");
    std::fs::create_dir_all(&root_dir).unwrap();

    let ads_srs = b"ads-srs-ok".to_vec();
    let cn_srs = b"cn-srs-ok".to_vec();
    let ip_srs = b"ip-srs-ok".to_vec();
    let geoip_dat = b"geoip-dat-ok".to_vec();
    let geosite_dat = b"geosite-dat-ok".to_vec();
    let country_mmdb = b"country-mmdb-ok".to_vec();
    let reject_txt = b"payload:\n  - '+.ads.example'\n".to_vec();
    let direct_txt = b"payload:\n  - '+.cn'\n".to_vec();
    let cncidr_txt = b"payload:\n  - '1.0.1.0/24'\n".to_vec();

    let mut routes: BTreeMap<String, (&'static str, Vec<u8>, Option<String>)> = BTreeMap::new();
    routes.insert(
        "/category-ads-all.srs".to_string(),
        ("200 OK", ads_srs.clone(), None),
    );
    routes.insert(
        "/geosite-cn.srs".to_string(),
        ("200 OK", cn_srs.clone(), None),
    );
    routes.insert(
        "/geoip-cn.srs".to_string(),
        ("200 OK", ip_srs.clone(), None),
    );
    routes.insert(
        "/geoip.dat".to_string(),
        ("200 OK", geoip_dat.clone(), None),
    );
    routes.insert(
        "/geosite.dat".to_string(),
        ("200 OK", geosite_dat.clone(), None),
    );
    routes.insert(
        "/country.mmdb".to_string(),
        ("200 OK", country_mmdb.clone(), None),
    );
    routes.insert(
        "/reject.txt".to_string(),
        ("200 OK", reject_txt.clone(), None),
    );
    routes.insert(
        "/direct.txt".to_string(),
        ("200 OK", direct_txt.clone(), None),
    );
    routes.insert(
        "/cncidr.txt".to_string(),
        ("200 OK", cncidr_txt.clone(), None),
    );
    routes.insert(
        "/mirror/geosite-cn.mrs".to_string(),
        ("200 OK", b"unpinned-mrs-bytes".to_vec(), None),
    );
    let google_srs = b"google-srs-ok".to_vec();
    routes.insert(
        "/google.srs".to_string(),
        ("200 OK", google_srs.clone(), None),
    );

    let (base, server) = spawn_mock_ruleset_server(routes).await;
    let mut rulesets = BTreeMap::new();
    for (key, path, payload) in [
        ("sing-geosite-ads", "/category-ads-all.srs", &ads_srs),
        ("sing-geosite-cn", "/geosite-cn.srs", &cn_srs),
        ("sing-geoip-cn", "/geoip-cn.srs", &ip_srs),
        ("mihomo-geoip-dat", "/geoip.dat", &geoip_dat),
        ("mihomo-geosite-dat", "/geosite.dat", &geosite_dat),
        ("mihomo-country-mmdb", "/country.mmdb", &country_mmdb),
        ("clash-reject-txt", "/reject.txt", &reject_txt),
        ("clash-direct-txt", "/direct.txt", &direct_txt),
        ("clash-cncidr-txt", "/cncidr.txt", &cncidr_txt),
    ] {
        rulesets.insert(
            key.to_string(),
            make_entry(format!("{base}{path}"), payload),
        );
    }
    let lock = RulesetLock {
        version: 1,
        commits: BTreeMap::new(),
        rulesets,
    };

    // 1. sing-box: rewrites locked remote + untrusted local entries and drops unused client
    let evil_local = root_dir.join("evil.srs");
    std::fs::write(&evil_local, b"evil-bytes").unwrap();
    let sb_input = serde_json::json!({
        "http_clients": [{ "tag": crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG }],
        "route": {
            "default_http_client": crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG,
            "rule_set": [
                {
                    "type": "local",
                    "tag": "geosite-ads",
                    "format": "binary",
                    "path": evil_local.to_string_lossy()
                },
                {
                    "type": "remote",
                    "tag": "geosite-cn",
                    "format": "binary",
                    "url": format!("{base}/geosite-cn.srs"),
                    "update_interval": "24h"
                },
                {
                    "type": "remote",
                    "tag": "geoip-cn",
                    "format": "binary",
                    "url": format!("{base}/geoip-cn.srs"),
                    "update_interval": "24h"
                }
            ]
        }
    })
    .to_string();

    let sb_out = verify_and_rewrite_core_rulesets_with_lock(
        CoreType::SingBox,
        &sb_input,
        &cache_dir,
        &root_dir,
        &lock,
        true,
        true,
    )
    .await
    .expect("rewrite sing-box config");
    let sb_val: serde_json::Value = serde_json::from_str(&sb_out).unwrap();
    assert!(sb_val.get("http_clients").is_none());
    assert!(sb_val["route"].get("default_http_client").is_none());
    for rs in sb_val["route"]["rule_set"].as_array().unwrap() {
        assert_eq!(rs["type"], "local");
        assert!(rs.get("url").is_none());
        assert!(rs.get("update_interval").is_none());
        assert_ne!(
            rs["path"].as_str(),
            Some(evil_local.to_string_lossy().as_ref())
        );
    }
    assert_eq!(
        std::fs::read(cache_dir.join("sing-geosite-ads.srs")).unwrap(),
        ads_srs
    );

    // 2. sing-box: custom GeoSite tags are client-downloaded, hash-cached, and rewritten local
    let sb_mixed_input = serde_json::json!({
        "http_clients": [{ "tag": crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG }],
        "route": {
            "default_http_client": crate::generator::routing::SINGBOX_DIRECT_HTTP_CLIENT_TAG,
            "rule_set": [
                {
                    "type": "remote",
                    "tag": "geosite-cn",
                    "format": "binary",
                    "url": format!("{base}/geosite-cn.srs")
                },
                {
                    "type": "remote",
                    "tag": "geosite-google",
                    "format": "binary",
                    "url": format!("{base}/google.srs")
                }
            ]
        }
    })
    .to_string();
    let sb_mixed_out = verify_and_rewrite_core_rulesets_with_lock(
        CoreType::SingBox,
        &sb_mixed_input,
        &cache_dir,
        &root_dir,
        &lock,
        true,
        true,
    )
    .await
    .expect("rewrite mixed sing-box config");
    let sb_mixed_val: serde_json::Value = serde_json::from_str(&sb_mixed_out).unwrap();
    assert!(sb_mixed_val.get("http_clients").is_none());
    assert!(sb_mixed_val["route"].get("default_http_client").is_none());
    assert_eq!(sb_mixed_val["route"]["rule_set"][0]["type"], "local");
    assert_eq!(sb_mixed_val["route"]["rule_set"][1]["type"], "local");
    assert!(sb_mixed_val["route"]["rule_set"][1].get("url").is_none());
    let custom_path = cache_dir.join("custom-geosite-google.srs");
    assert_eq!(std::fs::read(&custom_path).unwrap(), google_srs);
    assert!(cache_dir.join("custom-geosite-google.srs.sha256").is_file());

    // Tampered custom cache fails sidecar hash check and is deleted
    std::fs::write(&custom_path, b"tampered-google").unwrap();
    assert!(resolve_custom_ruleset_cache_path(
        &cache_dir,
        "custom-geosite-google",
        &format!("{base}/google.srs"),
        CacheAccess::Maintain
    )
    .is_none());
    assert!(!custom_path.exists());

    // 3. mihomo: custom mirror mismatch (.mrs) fails closed before caching
    let fresh_cache = root_dir.join("fresh_rulesets");
    let mh_bad_mirror = format!(
        concat!(
            "external-controller: 127.0.0.1:9090\n",
            "rule-providers:\n",
            "  cn-domain:\n",
            "    type: http\n",
            "    behavior: domain\n",
            "    format: mrs\n",
            "    url: \"{base}/mirror/geosite-cn.mrs\"\n",
            "    path: ./ruleset/cn-domain.mrs\n",
            "    interval: 86400\n",
        ),
        base = base
    );
    assert!(verify_and_rewrite_core_rulesets_with_lock(
        CoreType::Mihomo,
        &mh_bad_mirror,
        &fresh_cache,
        &root_dir,
        &lock,
        true,
        true,
    )
    .await
    .is_err());
    assert!(!fresh_cache.join("clash-direct-txt.txt").exists());

    // 4. mihomo: rewrites locked providers to type=file, stages geo files, removes geox-url
    let mh_input = format!(
        concat!(
            "external-controller: 127.0.0.1:9090\n",
            "geox-url:\n",
            "  geoip: \"{base}/geoip.dat\"\n",
            "  geosite: \"{base}/geosite.dat\"\n",
            "  mmdb: \"{base}/country.mmdb\"\n",
            "rule-providers:\n",
            "  ads-domain:\n",
            "    type: http\n",
            "    behavior: domain\n",
            "    format: yaml\n",
            "    url: {base}/reject.txt\n",
            "    path: ./ruleset/ads-domain.yaml\n",
            "    interval: 86400\n",
            "  cn-domain:\n",
            "    type: http\n",
            "    behavior: domain\n",
            "    format: yaml\n",
            "    url: {base}/direct.txt\n",
            "    path: ./ruleset/cn-domain.yaml\n",
            "    interval: 86400\n",
            "  cn-ip:\n",
            "    type: http\n",
            "    behavior: ipcidr\n",
            "    format: yaml\n",
            "    url: {base}/cncidr.txt\n",
            "    path: ./ruleset/cn-ip.yaml\n",
            "    interval: 86400\n",
        ),
        base = base
    );
    let mh_out = verify_and_rewrite_core_rulesets_with_lock(
        CoreType::Mihomo,
        &mh_input,
        &cache_dir,
        &root_dir,
        &lock,
        true,
        true,
    )
    .await
    .expect("rewrite mihomo config");
    let mh_val: serde_yaml::Value = serde_yaml::from_str(&mh_out).unwrap();
    assert_eq!(
        mh_val["external-controller"].as_str(),
        Some("127.0.0.1:9090")
    );
    assert_eq!(mh_val["geo-auto-update"].as_bool(), Some(false));
    assert!(mh_val["geox-url"].is_null());
    for provider in ["ads-domain", "cn-domain", "cn-ip"] {
        let entry = &mh_val["rule-providers"][provider];
        assert_eq!(entry["type"].as_str(), Some("file"));
        assert_eq!(entry["format"].as_str(), Some("yaml"));
        assert!(entry["url"].is_null());
        assert!(entry["interval"].is_null());
        assert!(entry["path"]
            .as_str()
            .is_some_and(|p| Path::new(p).is_file()));
    }
    assert_eq!(
        std::fs::read(root_dir.join("geoip.dat")).unwrap(),
        geoip_dat
    );
    assert_eq!(
        std::fs::read(root_dir.join("geosite.dat")).unwrap(),
        geosite_dat
    );
    assert_eq!(
        std::fs::read(root_dir.join("country.mmdb")).unwrap(),
        country_mmdb
    );

    server.abort();
    let _ = std::fs::remove_dir_all(&root_dir);
}

#[test]
fn test_custom_cache_paths_use_url_path_and_distinct_sidecars() {
    let dir = PathBuf::from("/tmp/novaproxy-ruleset-paths");
    let (srs_data, srs_sidecar) = custom_cache_paths(
        &dir,
        "custom-geosite-google",
        "https://cdn.example/geo/google.srs?v=2.0",
    )
    .unwrap();
    let (yaml_data, yaml_sidecar) = custom_cache_paths(
        &dir,
        "custom-geosite-google",
        "https://cdn.example/geo/google.yaml?token=abc",
    )
    .unwrap();
    assert_eq!(srs_data, dir.join("custom-geosite-google.srs"));
    assert_eq!(yaml_data, dir.join("custom-geosite-google.yaml"));
    assert_eq!(srs_sidecar, dir.join("custom-geosite-google.srs.sha256"));
    assert_eq!(yaml_sidecar, dir.join("custom-geosite-google.yaml.sha256"));
    assert_ne!(srs_sidecar, yaml_sidecar);
}

#[test]
fn test_custom_sidecar_mismatch_is_not_treated_as_valid() {
    let dir =
        std::env::temp_dir().join(format!("novaproxy_custom_sidecar_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = "https://cdn.example/google.srs";
    let saved = save_custom_ruleset(&dir, "custom-geosite-google", url, b"google-bytes")
        .expect("save custom ruleset");
    assert_eq!(
        resolve_custom_ruleset_cache_path(
            &dir,
            "custom-geosite-google",
            url,
            CacheAccess::Maintain
        ),
        Some(saved.clone())
    );
    std::fs::write(
        dir.join("custom-geosite-google.srs.sha256"),
        b"0".repeat(64),
    )
    .unwrap();
    assert!(resolve_custom_ruleset_cache_path(
        &dir,
        "custom-geosite-google",
        url,
        CacheAccess::Maintain
    )
    .is_none());
    assert!(!saved.exists());
    assert!(save_custom_ruleset(
        &dir,
        "custom-geosite-google",
        url,
        b"<!DOCTYPE html><html>error</html>"
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_cache_only_rewrite_does_not_download_missing_rulesets() {
    let root_dir = std::env::temp_dir().join(format!(
        "novaproxy_ruleset_preview_{}",
        uuid::Uuid::new_v4()
    ));
    let cache_dir = root_dir.join("rulesets");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let input = serde_json::json!({
        "route": {
            "rule_set": [{
                "type": "remote",
                "tag": "geosite-google",
                "format": "binary",
                "url": "https://example.invalid/google.srs"
            }]
        }
    })
    .to_string();
    let lock = RulesetLock {
        version: 1,
        commits: BTreeMap::new(),
        rulesets: BTreeMap::new(),
    };
    let out = verify_and_rewrite_core_rulesets_with_lock(
        CoreType::SingBox,
        &input,
        &cache_dir,
        &root_dir,
        &lock,
        false,
        false,
    )
    .await
    .expect("cache-only rewrite");
    let val: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(val["route"]["rule_set"][0]["type"], "remote");
    assert!(!cache_dir.join("custom-geosite-google.srs").exists());
    let _ = std::fs::remove_dir_all(&root_dir);
}

#[tokio::test]
async fn staged_geox_mutations_do_not_corrupt_the_verified_cache() {
    let temp = crate::test_support::WorkDir::new();
    let cache = temp.0.join("cache");
    let work = temp.0.join("work");
    let key = "mihomo-geoip-dat";
    let bytes = b"verified geo";
    let mut lock = load_ruleset_lock().unwrap();
    let entry = lock.rulesets.get_mut(key).unwrap();
    *entry = make_entry("https://example.org/geoip.dat".into(), bytes);
    let stored = save_verified_ruleset_for_entry(&cache, key, entry, bytes).unwrap();
    let dest = ensure_staged_geox_file(&cache, &work, key, "geoip.dat", None, &lock, false)
        .await
        .unwrap();
    std::fs::write(&dest, b"interrupted write").unwrap();
    assert_eq!(std::fs::read(&stored).unwrap(), bytes);
}

#[tokio::test]
async fn previews_preserve_corrupt_locked_and_custom_cache_for_diagnostics() {
    let root = crate::test_support::WorkDir::new();
    let cache = root.0.join("rulesets");
    std::fs::create_dir_all(&cache).unwrap();
    for (core, key, input) in [
        (
            CoreType::SingBox,
            "sing-geosite-cn",
            serde_json::json!({
                "route": {"rule_set":[
                    {"tag":"geosite-cn", "type":"remote", "url":"https://example.invalid/cn.srs"},
                    {"tag":"geosite-google", "type":"remote", "url":"https://example.invalid/google.srs"}
                ]}
            }),
        ),
        (
            CoreType::Mihomo,
            "clash-direct-txt",
            serde_json::json!({
                "geo-auto-update":false,
                "rule-providers":{
                    "cn-domain":{"type":"http","url":"https://example.invalid/cn.srs"},
                    "geosite-google":{"type":"http","url":"https://example.invalid/google.srs"}
                }
            }),
        ),
    ] {
        let mut lock = load_ruleset_lock().unwrap();
        let entry = make_entry("https://example.invalid/cn.srs".into(), b"valid");
        let stored = save_verified_ruleset_for_entry(&cache, key, &entry, b"valid").unwrap();
        lock.rulesets.insert(key.into(), entry);
        let custom = save_custom_ruleset(
            &cache,
            "custom-geosite-google",
            "https://example.invalid/google.srs",
            b"valid",
        )
        .unwrap();
        let sidecar = cache.join("custom-geosite-google.srs.sha256");
        let original = std::fs::read(&sidecar).unwrap();
        std::fs::write(&stored, b"wrong").unwrap();
        std::fs::write(&custom, b"wrong").unwrap();
        let preview = verify_and_rewrite_core_rulesets_with_lock(
            core,
            &input.to_string(),
            &cache,
            &root.0,
            &lock,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            serde_yaml::from_str::<serde_json::Value>(&preview).unwrap(),
            input
        );
        assert_eq!(std::fs::read(&stored).unwrap(), b"wrong");
        assert_eq!(std::fs::read(&custom).unwrap(), b"wrong");
        assert_eq!(std::fs::read(&sidecar).unwrap(), original);
    }
}
