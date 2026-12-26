# NovaProxy Release Checklist

Use this checklist before tagging and publishing a formal release (e.g., `v0.1.25`). Items marked **[Manual / Owner]** require real hardware, OS signing certificates, or GitHub Secrets that CI cannot verify automatically.

---

## 1. Automated Quality Gates

- [ ] `pnpm lint` passes with zero warnings (`--max-warnings 0`).
- [ ] `pnpm exec tsc --noEmit` passes with zero errors.
- [ ] `pnpm test` passes (includes `i18nParity.test.ts`, `deepLinkConfirm.test.ts`, `lanAuth.test.ts`).
- [ ] `pnpm build` completes cleanly with no missing assets.
- [ ] `cargo fmt --check` passes inside `src-tauri/`.
- [ ] `cargo clippy --all-targets -- -D warnings` passes on Windows, Linux, and macOS.
- [ ] `cargo test -- --test-threads=4` passes on all desktop CI runners (including `generator_check_test`, updater Minisign tests, LAN auth tests, SQLite encryption migration tests, and `capabilities.rs` truth test).
- [ ] Cross-arch desktop checks (`rust-windows-arm64-check`: `cargo check --target aarch64-pc-windows-msvc`; `rust-macos-intel-check`: `cargo check --target x86_64-apple-darwin`) are green in CI.
- [ ] Android CI (`android-build`) passes Clippy/Check, split-ABI isolation, and 16 KB ELF page alignment checks.
- [ ] YAML syntax validation passes for `.github/workflows/ci.yml` and `.github/workflows/release.yml`.

## 2. Version, Lockfiles & Compliance

- [ ] Version bumped consistently across `package.json`, `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`, and `README.md` / `docs/USER_MANUAL.md` (when cutting the release commit).
- [ ] `cores.lock.json`, `scripts/build-trimmed-cores.sh`, `docs/CORE_SOURCE_OFFER.md`, and `docs/THIRD_PARTY_LICENSES.md` list identical versions, licenses, and Android trimmed build tags.
- [ ] `rulesets.lock.json` pinned commits and SHA-256 digests are current.
- [ ] `docs/CORE_SOURCE_OFFER.md` is verified present in release assets (`CORE_SOURCE_OFFER.md`) and covered by `SHA256SUMS.txt`.

## 3. Secrets & Signing Configuration

- [ ] Android Release keystore secrets configured (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`) and `ANDROID_EXPECTED_CERT_SHA256` matches the production certificate.
- [ ] `MINISIGN_SECRET_KEY` (classic Minisign `0.12` Ed25519 `-W` format) configured in GitHub Secrets and matches embedded public key `RWQDL6pvZZUxLxuPVqO5zNg/0OdFs1hHN1Pyw2Pdq+2C0yzHnEYlI1Mr` (Key ID `2F3195656FAA2F03`). Release workflow also pins the official `minisign-0.12-linux.tar.gz` SHA-256 (`9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73`) before extracting or reading `MINISIGN_SECRET_KEY`.
- [ ] **[Manual / Owner — Pending Owner Configuration]** Required desktop signing secrets and repository variable `REQUIRE_DESKTOP_SIGNING=true` are **pending owner configuration** before publishing signed desktop builds (never fabricate signing results; both Windows Authenticode and macOS signing/notarization steps fail closed when `REQUIRE_DESKTOP_SIGNING=true` and secrets are missing):
  - Windows Authenticode (RFC 3161 HTTPS timestamp `https://timestamp.digicert.com`): `WINDOWS_SIGN_CERT_BASE64`, `WINDOWS_SIGN_CERT_PASSWORD`
  - macOS Developer ID & notarization: `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`
  - GitHub Actions repository variable: `REQUIRE_DESKTOP_SIGNING=true`
- [ ] **[Manual / Owner]** After configuring signing secrets, verify a tagged release run produces signed Windows binaries (`signtool verify /pa` including `novaproxy-helper.exe`) and notarized macOS `.app`/`.dmg` (`codesign --verify` including `novaproxy-helper`, `spctl -a -t exec -vv`, `spctl -a -t open --context context:primary-signature -vv`, `xcrun stapler validate`).
- [ ] **[Manual / Owner]** Verify macOS LaunchDaemon helper (`com.novaproxy.helper`) bundles inside `NovaProxy.app/Contents/Resources/resources/cores/novaproxy-helper`, installs once via password prompt, runs as root with peer UID check on `/var/run/novaproxy-helper.sock`, and enables passwordless `utun` TUN mode.

## 4. Security & Behavioral Smoke Tests **[Manual / Owner]**

- [ ] **Deep-link confirmation (WP-02)**: Trigger `novaproxy://install-config?url=...` and `clash://install-config?url=...`. Confirm no database row or refresh occurs before clicking Confirm; verify Cancel leaves subscriptions unchanged.
- [ ] **HTTPS subscription opt-in (WP-08)**: Confirm plaintext `http://` subscription URLs are rejected unless the risk checkbox is ticked (both in Subscriptions page and deep-link modal), and `https://` continues to work directly.
- [ ] **LAN sharing auth (WP-03)**: Confirm `allow_lan=true` cannot be saved without non-empty valid username/password, unauthenticated LAN requests are rejected, local system proxy still works, and Clash API remains bound to `127.0.0.1`.
- [ ] **Runtime permissions & cleanup (WP-04/05)**: Confirm runtime configs are deleted on normal stop, Unix permissions are `0700`/`0600`, Windows ACL restricts app data to current user (`icacls`), and raw SQLite contains no plaintext `node_json` or subscription URLs.
- [ ] **Standalone Xray UI (WP-11)**: Select Xray primary core and verify Dashboard pauses live traffic polling with notice, Connections shows empty unsupported state, and Proxies warns that node switching restarts the core.
- [ ] **Minisign Fail-Closed updater (WP-06)**: Confirm in-app update verifies `SHA256SUMS.txt.minisig` + `SHA256SUMS.txt` against the embedded key and rejects releases missing `.minisig`, with mismatched signature, or with mismatched SHA-256.

## 5. Real-Device Platform Validation **[Manual / Owner]**

- [ ] **macOS Keychain (follow-up WP-03)**: On a real macOS device, confirm master key storage/lookup uses Keychain via `security -i` stdin (no secret in process `argv`), legacy `master_key` migrates and is deleted, and unavailable/locked Keychain fails closed in release builds without creating a plaintext key file.
- [ ] **Linux Secret Service (follow-up WP-03)**: On a real Linux desktop with `DBUS_SESSION_BUS_ADDRESS` and `secret-tool`, confirm master key storage/lookup succeeds via Secret Service, legacy `master_key` migrates and is deleted, and unavailable Secret Service fails closed in release builds without creating a plaintext key file.
- [ ] **LAN inbound auth handshake**: Enable `allow_lan=true` with valid credentials from another LAN host; confirm unauthenticated HTTP/SOCKS requests are rejected (`407`/auth failure), authenticated requests succeed, and Clash API remains unreachable outside `127.0.0.1`.
- [ ] **Windows `icacls` ACL check (follow-up WP-01 / WP-04)**: Inspect NovaProxy app data directory, SQLite database, and active runtime config via `icacls <path>`; confirm access is restricted to the current user (no broad `Users`/`Everyone` grants) and no plaintext pre-encrypt backup remains after migration.
- [ ] **Windows `signtool verify /pa` (follow-up WP-08)**: Once owner configures Windows signing secrets and `REQUIRE_DESKTOP_SIGNING=true`, verify downloaded `novaproxy.exe` and NSIS installer with `signtool verify /pa /v <file>` (including RFC 3161 HTTPS timestamp via `https://timestamp.digicert.com`).
- [ ] **macOS `spctl` / notary ticket (follow-up WP-08)**: Once owner configures Apple signing/notarization secrets and `REQUIRE_DESKTOP_SIGNING=true`, verify `spctl -a -t exec -vv NovaProxy.app`, `spctl -a -t open --context context:primary-signature -vv NovaProxy-*.dmg`, and `xcrun stapler validate NovaProxy.app NovaProxy-*.dmg`.
- [ ] **Android `android:allowBackup="false"` APK manifest inspection (follow-up WP-10)**: Run `aapt2 dump xmltree <release.apk> --file AndroidManifest.xml` (or `apkanalyzer manifest print`) and confirm `android:allowBackup` is explicitly `false`.
- [ ] **Windows (x64 / ARM64)**: Install NSIS package, enable System Proxy, relaunch elevated for TUN (`wintun.dll`), toggle Airplane/Wi-Fi (`NotifyIpInterfaceChange`), test in-app upgrade preserving `/D=<dir>`, and confirm exit restores proxy baseline.
- [ ] **macOS (arm64 / x64)**: Open `.dmg`, verify `networksetup` System Proxy, test elevated full-app TUN (`utun`), verify `Info.plist` deep links, and confirm clean exit restores proxy.
- [ ] **Linux (Ubuntu/Debian `.deb`, Fedora/EL10 `.rpm`, Rocky 9 `.AppImage`)**: Verify GNOME/KDE proxy sync, `pkexec setcap` passwordless `CAP_NET_ADMIN` TUN mode, XDG deep links, and clean shutdown.
- [ ] **Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `universal`)**: In-place upgrade from previous signed release preserves data; test non-root `VpnService` + `hev-socks5-tunnel`, Root transparent proxy mode (on Magisk/KernelSU/APatch device, including cleanup button), QR camera/gallery import, and deep-link confirmation.

## 6. Post-Release Verification

- [ ] GitHub Release contains all platform bundles, `CORE_SOURCE_OFFER.md`, `SHA256SUMS.txt`, and `SHA256SUMS.txt.minisig`.
- [ ] Verify locally: `minisign -V -P RWQDL6pvZZUxLxuPVqO5zNg/0OdFs1hHN1Pyw2Pdq+2C0yzHnEYlI1Mr -m SHA256SUMS.txt -x SHA256SUMS.txt.minisig` and `sha256sum -c SHA256SUMS.txt`.
- [ ] Release notes document any platform limitations (Windows/macOS full-app TUN elevation, Android trimmed `sing-box` stripped protocols, Tor external binary requirement, Xray lack of Clash API).

## Headless CLI, migration and distribution

- [ ] Build Linux amd64 and arm64 CLI archives on Ubuntu 22.04 without frontend assets. Run `scripts/check-cli.sh`, verify GLIBC ≤ 2.35 and confirm no GUI libraries with `ldd` and `readelf -d`.
- [ ] Run `scripts/test-cli.py` and `scripts/test-multicore.py` against the release binary with all three verified cores. Confirm signed checksum entries use the exact CLI archive names.
- [ ] Exercise backup preview, merge and replacement on a disposable profile. Check the 2,000-node scale test and Android text transfer. Smoke-test the Compose health check and stop the container gracefully.
- [ ] Inspect Windows ZIP and NSIS installations, macOS app archives and DMGs, Linux portable, CLI, deb and rpm payloads, and all APKs for LICENSE, THIRD_PARTY_LICENSES.md and CORE_SOURCE_OFFER.md.
- [ ] Run `node scripts/test-configure-android.mjs`. Verify the four standard signed APKs before assembling arm64-v8a-fdroid-lite. Verify the fifth APK signature, size below 30 MiB, 16 KiB alignment, bundled licenses, sing-box only, disabled backup and absence of REQUEST_INSTALL_PACKAGES.
- [ ] Confirm store builds hide in-app updates. Follow the [distribution guide](FDROID_DISTRIBUTION.md) for separate repository keys, checksum verification and manual publication. Check the index fingerprint on a device.
