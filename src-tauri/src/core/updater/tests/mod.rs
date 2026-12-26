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

mod download;
mod signatures;
