use super::asset::{
    is_newer_version_tag, select_app_release_asset_for, select_checksum_asset,
    select_checksum_signature_asset,
};
use super::core_update::is_allowed_windows_core_exe;
use super::download::{
    download_verified_installer_from_candidates, stream_download_to_part, DownloadCandidate,
};
use super::release::{
    build_app_release_check_result, fetch_release_asset_sha256_from_clients,
    fetch_release_asset_sha256_from_sources, verify_signed_checksums_for_asset,
    UPDATER_MINISIGN_PUBLIC_KEY,
};
use super::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[tokio::test]
async fn test_rollback_when_candidate_binary_is_corrupted() {
    let temp_dir = std::env::temp_dir().join("novaproxy_test_updater_rollback");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let target_bin = temp_dir.join("sing-box.exe");
    let original_bytes = b"ORIGINAL_WORKING_BINARY_PLACEHOLDER";
    std::fs::write(&target_bin, original_bytes).unwrap();

    // Write an invalid/corrupted executable as the update candidate
    let corrupted_candidate = temp_dir.join("sing-box.candidate.exe");
    std::fs::write(&corrupted_candidate, b"NOT_A_VALID_PE_EXECUTABLE").unwrap();

    let res = apply_binary_update_with_rollback(
        CoreType::SingBox,
        &target_bin,
        &corrupted_candidate,
        None,
    )
    .await;

    assert!(matches!(
        res,
        Err(UpdaterError::VerificationFailedRolledBack {
            core: CoreType::SingBox,
            ..
        })
    ));

    // Verify original binary was restored intact and backup/candidate were cleaned up
    let restored_bytes = std::fs::read(&target_bin).unwrap();
    assert_eq!(restored_bytes, original_bytes);
    assert!(!corrupted_candidate.exists());
    assert!(!PathBuf::from(format!("{}.bak", target_bin.display())).exists());
}

#[tokio::test]
async fn test_checksum_mismatch_aborts_before_touching_target() {
    let temp_dir = std::env::temp_dir().join("novaproxy_test_updater_hash");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let target_bin = temp_dir.join("xray.exe");
    std::fs::write(&target_bin, b"ORIGINAL").unwrap();

    let candidate = temp_dir.join("xray.candidate.exe");
    std::fs::write(&candidate, b"CANDIDATE").unwrap();

    let res = apply_binary_update_with_rollback(
        CoreType::Xray,
        &target_bin,
        &candidate,
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
    )
    .await;

    assert!(matches!(res, Err(UpdaterError::ChecksumMismatch { .. })));
    assert_eq!(std::fs::read(&target_bin).unwrap(), b"ORIGINAL");
}

#[test]
fn test_sanitize_asset_filename_strict() {
    use super::asset::sanitize_asset_filename;
    assert_eq!(
        sanitize_asset_filename("sing-box-1.14.10-windows-amd64.zip").unwrap(),
        "sing-box-1.14.10-windows-amd64.zip"
    );
    for bad in [
        "",
        ".",
        "..",
        "dir/../evil.zip",
        "dir/evil.zip",
        r"dir\evil.zip",
        "C:evil.zip",
        "bad\nname.zip",
    ] {
        assert!(
            sanitize_asset_filename(bad).is_err(),
            "expected sanitize_asset_filename to reject {bad:?}"
        );
    }
}

#[test]
fn test_proxy_http_client_builder() {
    assert!(build_http_client(None).is_ok());
    assert!(build_http_client(Some("http://127.0.0.1:7890")).is_ok());
    assert!(build_http_client(Some("socks5h://127.0.0.1:7890")).is_ok());

    let err = build_http_client(Some("http://admin:s3cr3tPass@bad host:7890"))
        .expect_err("invalid proxy host must return error");
    let msg = err.to_string();
    assert!(
        !msg.contains("s3cr3tPass"),
        "proxy error must never leak credentials: {msg}"
    );
    assert!(
        msg.contains("***"),
        "proxy error should indicate redacted credentials: {msg}"
    );
}

#[tokio::test]
async fn test_with_bundled_dir_fallback_detection() {
    let base = std::env::temp_dir().join(format!(
        "novaproxy_bundled_fallback_{}",
        uuid::Uuid::new_v4()
    ));
    let user_dir = base.join("user");
    let bundled_dir = base.join("bundled");
    std::fs::create_dir_all(&user_dir).unwrap();
    std::fs::create_dir_all(&bundled_dir).unwrap();

    std::fs::write(user_dir.join(CoreType::SingBox.binary_name()), b"user-sb").unwrap();
    std::fs::write(
        bundled_dir.join(CoreType::SingBox.binary_name()),
        b"bundled-sb",
    )
    .unwrap();
    std::fs::write(
        bundled_dir.join(CoreType::Mihomo.binary_name()),
        b"bundled-mihomo",
    )
    .unwrap();

    let updater =
        CoreUpdater::new(&user_dir, base.join("cores.lock.json")).with_bundled_dir(&bundled_dir);
    let statuses = updater.get_installed_statuses().await;

    let sb = statuses
        .iter()
        .find(|s| s.core == CoreType::SingBox)
        .expect("sing-box status");
    assert!(sb.installed);
    assert_eq!(sb.source.as_deref(), Some("user"));
    assert_eq!(
        sb.binary_path.as_deref(),
        Some(
            user_dir
                .join(CoreType::SingBox.binary_name())
                .to_string_lossy()
                .as_ref()
        )
    );

    let mihomo = statuses
        .iter()
        .find(|s| s.core == CoreType::Mihomo)
        .expect("mihomo status");
    assert!(mihomo.installed);
    assert_eq!(mihomo.source.as_deref(), Some("bundled"));
    assert_eq!(
        mihomo.binary_path.as_deref(),
        Some(
            bundled_dir
                .join(CoreType::Mihomo.binary_name())
                .to_string_lossy()
                .as_ref()
        )
    );

    let xray = statuses
        .iter()
        .find(|s| s.core == CoreType::Xray)
        .expect("xray status");
    assert!(!xray.installed);
    assert!(xray.source.is_none());
    assert!(xray.binary_path.is_none());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_extract_semver_token() {
    assert_eq!(
        extract_semver_token("sing-box version 1.14.6"),
        Some("1.14.6".to_string())
    );
    assert_eq!(
        extract_semver_token("Mihomo Meta v1.19.34 linux amd64 with go1.23.4"),
        Some("v1.19.34".to_string())
    );
    assert_eq!(
        extract_semver_token("Xray 26.11.9 (Xray, Penetrates Everything.)"),
        Some("26.11.9".to_string())
    );
    assert_eq!(extract_semver_token("no version token"), None);
}

#[test]
fn test_summarize_components_health() {
    let make_core = |core: CoreType, installed: bool| CoreBinaryStatus {
        core,
        installed,
        installed_version: None,
        lock_version: None,
        sha256: None,
        source: None,
        binary_path: None,
    };
    let make_wintun = |wintun_present: bool| crate::system::WintunStatus {
        elevated: false,
        wintun_present,
        wintun_path: None,
        service_state: crate::system::ServiceState::NotInstalled,
        ready: false,
        message: String::new(),
        forwarding_interfaces: Vec::new(),
    };

    // On lean Windows installs, missing optional xray does NOT fail readiness; missing wintun.dll does.
    let win_health = summarize_components_health(
        vec![
            make_core(CoreType::SingBox, true),
            make_core(CoreType::Mihomo, false),
            make_core(CoreType::Xray, false),
        ],
        make_wintun(false),
        "windows",
        "x86_64",
    );
    assert!(!win_health.all_ready);
    assert_eq!(win_health.missing_components, vec!["wintun.dll"]);

    let win_lean_ready = summarize_components_health(
        vec![
            make_core(CoreType::SingBox, true),
            make_core(CoreType::Mihomo, false),
            make_core(CoreType::Xray, false),
        ],
        make_wintun(true),
        "windows",
        "x86_64",
    );
    assert!(win_lean_ready.all_ready);
    assert!(win_lean_ready.missing_components.is_empty());

    let android_arm_health = summarize_components_health(
        vec![
            make_core(CoreType::SingBox, true),
            make_core(CoreType::Mihomo, false),
            make_core(CoreType::Xray, false),
        ],
        make_wintun(false),
        "android",
        "arm",
    );
    assert!(android_arm_health.all_ready);
    assert!(android_arm_health.missing_components.is_empty());

    let missing_primary = summarize_components_health(
        vec![
            make_core(CoreType::SingBox, false),
            make_core(CoreType::Mihomo, true),
            make_core(CoreType::Xray, true),
        ],
        make_wintun(false),
        "linux",
        "aarch64",
    );
    assert!(!missing_primary.all_ready);
    assert_eq!(missing_primary.missing_components, vec!["sing-box"]);
}

#[test]
fn test_parse_release_checksum_for_asset() {
    let dgst = "MD5= 0000\nSHA1= 1111\nSHA2-256= aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899\n";
    assert_eq!(
        parse_release_checksum_for_asset(dgst, "Xray-windows-64.zip"),
        Some("AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899".to_string())
    );

    let sums = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  sing-box-1.14.4-linux-arm64.tar.gz\n";
    assert_eq!(
        parse_release_checksum_for_asset(sums, "sing-box-1.14.4-linux-arm64.tar.gz"),
        Some("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF".to_string())
    );
    assert_eq!(parse_release_checksum_for_asset(sums, "other.tar.gz"), None);
}

#[test]
fn test_select_checksum_asset_excludes_sig_and_wrong_arch() {
    let mk = |name: &str| GithubAsset {
        name: name.to_string(),
        browser_download_url: format!("https://example.invalid/{name}"),
        size: Some(1024),
        digest: None,
    };
    let assets = vec![
        mk("sing-box-1.14.4-linux-arm64.tar.gz.sha256"),
        mk("checksums.txt.sig"),
        mk("checksums.txt.asc"),
        mk("checksums.txt"),
    ];
    let picked = select_checksum_asset(&assets, "sing-box-1.14.4-windows-amd64.zip")
        .expect("should pick checksums.txt");
    assert_eq!(picked.name, "checksums.txt");

    let xray_assets = vec![
        mk("Xray-windows-64.zip.dgst.sig"),
        mk("Xray-linux-64.zip.dgst"),
        mk("Xray-windows-64.zip.dgst"),
    ];
    let picked_xray =
        select_checksum_asset(&xray_assets, "Xray-windows-64.zip").expect("pick exact dgst");
    assert_eq!(picked_xray.name, "Xray-windows-64.zip.dgst");
}

#[test]
fn test_select_app_release_asset_all_platforms_excludes_debug_and_portable() {
    let mk = |name: &str| GithubAsset {
        name: name.to_string(),
        browser_download_url: format!(
            "https://github.com/luo-5/NovaProxy/releases/download/v0.0.9/{name}"
        ),
        size: Some(25_000_000),
        digest: None,
    };
    let assets = vec![
        mk("NovaProxy-Debug_0.0.9_x64-setup.exe"),
        mk("NovaProxy-Debug_0.0.9_arm64-setup.exe"),
        mk("NovaProxy-Debug-0.0.9-android-universal.apk"),
        mk("NovaProxy-Debug_0.0.9_aarch64.dmg"),
        mk("NovaProxy-Debug_0.0.9_amd64.AppImage"),
        mk("NovaProxy-0.0.9-windows-x64-portable.zip"),
        mk("NovaProxy-0.0.9-windows-arm64-portable.zip"),
        mk("NovaProxy-0.0.9-macos-arm64.app.tar.gz"),
        mk("NovaProxy-0.0.9-linux-amd64-portable.tar.gz"),
        mk("NovaProxy_0.0.9_x64-setup.exe"),
        mk("NovaProxy_0.0.9_arm64-setup.exe"),
        mk("NovaProxy-0.0.9-android-universal.apk"),
        mk("NovaProxy_0.0.9_aarch64.dmg"),
        mk("NovaProxy_0.0.9_x64.dmg"),
        mk("NovaProxy_0.0.9_amd64.AppImage"),
        mk("NovaProxy_0.0.9_amd64.deb"),
        mk("NovaProxy-0.0.9-1.x86_64.rpm"),
        mk("NovaProxy_0.0.9_arm64.deb"),
        mk("NovaProxy-0.0.9-1.aarch64.rpm"),
        mk("SHA256SUMS.txt"),
    ];

    assert_eq!(
        select_app_release_asset_for("windows", "x86_64", None, &assets).map(|a| a.name.as_str()),
        Some("NovaProxy_0.0.9_x64-setup.exe")
    );
    assert_eq!(
        select_app_release_asset_for("windows", "aarch64", None, &assets).map(|a| a.name.as_str()),
        Some("NovaProxy_0.0.9_arm64-setup.exe")
    );
    assert_eq!(
        select_app_release_asset_for("android", "aarch64", None, &assets).map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.9-android-universal.apk")
    );
    assert_eq!(
        select_app_release_asset_for("macos", "aarch64", None, &assets).map(|a| a.name.as_str()),
        Some("NovaProxy_0.0.9_aarch64.dmg")
    );
    assert_eq!(
        select_app_release_asset_for("macos", "x86_64", None, &assets).map(|a| a.name.as_str()),
        Some("NovaProxy_0.0.9_x64.dmg")
    );
    assert_eq!(
        select_app_release_asset_for("linux", "x86_64", Some("appimage"), &assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy_0.0.9_amd64.AppImage")
    );
    assert_eq!(
        select_app_release_asset_for("linux", "x86_64", Some("deb"), &assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy_0.0.9_amd64.deb")
    );
    assert_eq!(
        select_app_release_asset_for("linux", "x86_64", Some("rpm"), &assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.9-1.x86_64.rpm")
    );
    assert_eq!(
        select_app_release_asset_for("linux", "aarch64", Some("deb"), &assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy_0.0.9_arm64.deb")
    );
    assert_eq!(
        select_app_release_asset_for("linux", "aarch64", Some("rpm"), &assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.9-1.aarch64.rpm")
    );

    let sums = select_checksum_asset(&assets, "NovaProxy_0.0.9_x64-setup.exe")
        .expect("should select SHA256SUMS.txt");
    assert_eq!(sums.name, "SHA256SUMS.txt");
}

#[test]
fn test_select_app_release_asset_android_split_abi_and_fail_closed() {
    let mk = |name: &str| GithubAsset {
        name: name.to_string(),
        browser_download_url: format!(
            "https://github.com/luo-5/NovaProxy/releases/download/v0.0.15/{name}"
        ),
        size: Some(42_000_000),
        digest: None,
    };
    let split_assets = vec![
        mk("NovaProxy-0.0.15-android-x86_64.apk"),
        mk("NovaProxy-0.0.15-android-armeabi-v7a.apk"),
        mk("NovaProxy-0.0.15-android-arm64-v8a.apk"),
        mk("NovaProxy-0.0.15-android-universal.apk"),
    ];

    assert_eq!(
        select_app_release_asset_for("android", "aarch64", None, &split_assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.15-android-arm64-v8a.apk")
    );
    assert_eq!(
        select_app_release_asset_for("android", "arm", None, &split_assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.15-android-armeabi-v7a.apk")
    );
    assert_eq!(
        select_app_release_asset_for("android", "x86_64", None, &split_assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.15-android-x86_64.apk")
    );
    // Unsupported CPU arch (e.g. riscv64 / x86) must fail closed instead of falling back to universal
    assert!(select_app_release_asset_for("android", "riscv64", None, &split_assets).is_none());

    // Short ABI aliases also match cleanly
    let short_assets = vec![
        mk("NovaProxy-0.0.15-android-arm64.apk"),
        mk("NovaProxy-0.0.15-android-armv7.apk"),
        mk("NovaProxy-0.0.15-android-amd64.apk"),
    ];
    assert_eq!(
        select_app_release_asset_for("android", "aarch64", None, &short_assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.15-android-arm64.apk")
    );
    assert_eq!(
        select_app_release_asset_for("android", "arm", None, &short_assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.15-android-armv7.apk")
    );
    assert_eq!(
        select_app_release_asset_for("android", "x86_64", None, &short_assets)
            .map(|a| a.name.as_str()),
        Some("NovaProxy-0.0.15-android-amd64.apk")
    );

    // Fail-closed: if only a foreign ABI APK exists (no matching ABI and no universal), return None
    let foreign_only = vec![mk("NovaProxy-0.0.15-android-x86_64.apk")];
    assert_eq!(
        select_app_release_asset_for("android", "aarch64", None, &foreign_only)
            .map(|a| a.name.as_str()),
        None
    );
}

#[test]
fn test_windows_nsis_dir_arg_with_spaces_and_chinese() {
    let spaced = Path::new(r"C:\Program Files\NovaProxy Client\");
    assert_eq!(
        build_windows_nsis_dir_arg(spaced).as_deref(),
        Some(r"/D=C:\Program Files\NovaProxy Client")
    );

    let chinese = Path::new(r"\\?\D:\工具软件\NovaProxy 客户端\");
    assert_eq!(
        build_windows_nsis_dir_arg(chinese).as_deref(),
        Some(r"/D=D:\工具软件\NovaProxy 客户端")
    );

    let drive_root = Path::new(r"C:\");
    assert_eq!(
        build_windows_nsis_dir_arg(drive_root).as_deref(),
        Some(r"/D=C:\")
    );

    // Must never contain quotes or control chars
    assert!(build_windows_nsis_dir_arg(Path::new(r#"C:\Bad"Dir"#)).is_none());
    assert!(build_windows_nsis_dir_arg(Path::new("C:\\Bad\nDir")).is_none());
}

#[test]
fn test_verify_installer_file_magic_and_fail_closed() {
    let dir = std::env::temp_dir().join(format!("novaproxy_magic_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    let exe = dir.join("NovaProxy_0.0.9_x64-setup.exe");
    let mut pe = vec![0u8; 128];
    pe[0] = b'M';
    pe[1] = b'Z';
    std::fs::write(&exe, &pe).unwrap();
    assert!(verify_installer_file_magic(&exe, "NovaProxy_0.0.9_x64-setup.exe").is_ok());

    let html_fake_exe = dir.join("fake_setup.exe");
    std::fs::write(
        &html_fake_exe,
        format!("<!DOCTYPE html><html>{}</html>", "x".repeat(120)),
    )
    .unwrap();
    assert!(verify_installer_file_magic(&html_fake_exe, "NovaProxy_0.0.9_x64-setup.exe").is_err());

    let apk = dir.join("NovaProxy-0.0.9-android-universal.apk");
    let mut zip_bytes = vec![0u8; 128];
    zip_bytes[0..4].copy_from_slice(b"PK\x03\x04");
    std::fs::write(&apk, &zip_bytes).unwrap();
    assert!(verify_installer_file_magic(&apk, "NovaProxy-0.0.9-android-universal.apk").is_ok());
    assert!(verify_installer_file_magic(&exe, "NovaProxy-0.0.9-android-universal.apk").is_err());

    let dmg = dir.join("NovaProxy_0.0.9_aarch64.dmg");
    let mut dmg_bytes = vec![0u8; 1024];
    dmg_bytes[512..516].copy_from_slice(b"koly");
    std::fs::write(&dmg, &dmg_bytes).unwrap();
    assert!(verify_installer_file_magic(&dmg, "NovaProxy_0.0.9_aarch64.dmg").is_ok());

    let deb = dir.join("NovaProxy_0.0.9_amd64.deb");
    let mut deb_bytes = vec![0u8; 128];
    deb_bytes[0..8].copy_from_slice(b"!<arch>\n");
    std::fs::write(&deb, &deb_bytes).unwrap();
    assert!(verify_installer_file_magic(&deb, "NovaProxy_0.0.9_amd64.deb").is_ok());

    let rpm = dir.join("NovaProxy-0.0.9-1.x86_64.rpm");
    let mut rpm_bytes = vec![0u8; 128];
    rpm_bytes[0..4].copy_from_slice(&[0xED, 0xAB, 0xEE, 0xDB]);
    std::fs::write(&rpm, &rpm_bytes).unwrap();
    assert!(verify_installer_file_magic(&rpm, "NovaProxy-0.0.9-1.x86_64.rpm").is_ok());

    let appimage = dir.join("NovaProxy_0.0.9_amd64.AppImage");
    let mut elf_bytes = vec![0u8; 128];
    elf_bytes[0..4].copy_from_slice(b"\x7FELF");
    std::fs::write(&appimage, &elf_bytes).unwrap();
    assert!(verify_installer_file_magic(&appimage, "NovaProxy_0.0.9_amd64.AppImage").is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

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
