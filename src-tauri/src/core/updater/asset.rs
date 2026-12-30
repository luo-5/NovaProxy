use crate::model::CoreType;
use std::path::Path;

use super::{ComponentsHealth, CoreBinaryStatus, GithubAsset, UpdaterError};

/// Selects the detached Minisign signature asset (`SHA256SUMS.txt.minisig`) for release verification.
pub(super) fn select_checksum_signature_asset(assets: &[GithubAsset]) -> Option<&GithubAsset> {
    assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt.minisig"))
}

/// Selects the most specific official SHA-256 checksum asset for `target_asset_name`,
/// strictly excluding detached signatures (`.sig`, `.asc`, `.minisig`, etc.) and
/// architecture-specific checksums belonging to other archives.
pub(super) fn select_checksum_asset<'a>(
    assets: &'a [GithubAsset],
    target_asset_name: &str,
) -> Option<&'a GithubAsset> {
    let target_lower = target_asset_name.to_ascii_lowercase();
    let is_excluded = |lower: &str| {
        lower.ends_with(".sig")
            || lower.ends_with(".asc")
            || lower.ends_with(".minisig")
            || lower.ends_with(".pem")
            || lower.ends_with(".pub")
            || lower.ends_with(".sbom")
            || lower.ends_with(".json")
            || lower.ends_with(".zst")
            || lower.ends_with(".gz")
            || lower.ends_with(".zip")
            || lower.ends_with(".exe")
            || lower.ends_with(".deb")
            || lower.ends_with(".rpm")
    };

    for suffix in [".dgst", ".sha256", ".sha256sum", ".sha256.txt"] {
        let exact = format!("{target_lower}{suffix}");
        if let Some(found) = assets.iter().find(|a| a.name.to_ascii_lowercase() == exact) {
            return Some(found);
        }
    }

    assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        if is_excluded(&lower) {
            return false;
        }
        lower == "checksums.txt"
            || lower == "checksums"
            || lower == "sha256sums"
            || lower == "sha256sums.txt"
            || lower == "sha256sum.txt"
            || lower == "sha256.txt"
            || ((lower.contains("sha256") || lower.contains("checksum"))
                && !lower.contains(".tar.")
                && !lower.contains(".zip")
                && !lower.contains(".gz")
                && !lower.contains(".deb")
                && !lower.contains(".rpm")
                && !lower.contains("amd64")
                && !lower.contains("x86_64")
                && !lower.contains("x86")
                && !lower.contains("arm64")
                && !lower.contains("aarch64")
                && !lower.contains("386")
                && !lower.contains("windows")
                && !lower.contains("linux")
                && !lower.contains("darwin"))
    })
}

/// Parses an authoritative GitHub Release API asset `digest` field (e.g. `"sha256:<64-hex>"`)
/// and returns the uppercase 64-character SHA-256 hex digest.
pub fn parse_github_asset_sha256_digest(raw: Option<&str>) -> Option<String> {
    let clean = raw?.strip_prefix("sha256:")?;
    if clean.len() == 64 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(clean.to_ascii_uppercase())
    } else {
        None
    }
}

/// Parses an official release checksum file (`.dgst` for Xray, `SHA256SUMS` / `checksums.txt` for sing-box/mihomo)
/// and extracts the expected 64-char hex SHA-256 digest for `asset_name`.
pub fn parse_release_checksum_for_asset(text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim().replace('\\', "/").to_ascii_lowercase();
    let mut saw_filename_entry = false;
    let mut dgst_candidate: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Standard sha256sum format: `<64-hex><spaces>[*]<filename (may contain spaces)>`
        if trimmed.len() > 65 && trimmed.is_char_boundary(64) {
            let (hash_part, rest) = trimmed.split_at(64);
            if hash_part.chars().all(|c| c.is_ascii_hexdigit())
                && rest.starts_with(|c: char| c.is_whitespace())
            {
                let raw_fname = rest.trim_start().trim_start_matches('*');
                if !raw_fname.is_empty() {
                    saw_filename_entry = true;
                    let cleaned_fname = raw_fname.replace('\\', "/").to_ascii_lowercase();
                    if cleaned_fname == target || cleaned_fname.ends_with(&format!("/{target}")) {
                        return Some(hash_part.to_ascii_uppercase());
                    }
                    continue;
                }
            }
        }
        // Single-asset Xray `.dgst` format: `SHA2-256= <64-hex>` or `SHA256= <64-hex>`
        if dgst_candidate.is_none() {
            if let Some((lhs, rhs)) = trimmed.split_once('=') {
                let key = lhs.trim().to_ascii_uppercase();
                if key == "SHA2-256" || key == "SHA256" {
                    let candidate = rhs.trim();
                    if candidate.len() == 64 && candidate.chars().all(|c| c.is_ascii_hexdigit()) {
                        dgst_candidate = Some(candidate.to_ascii_uppercase());
                    }
                }
            }
        }
    }

    // Only accept unnamed `.dgst` lines when the file is NOT a multi-file checksum manifest
    if !saw_filename_entry {
        dgst_candidate
    } else {
        None
    }
}

pub(super) fn github_repo_for_core(core: CoreType) -> &'static str {
    match core {
        CoreType::SingBox => "SagerNet/sing-box",
        CoreType::Mihomo => "MetaCubeX/mihomo",
        CoreType::Xray => "XTLS/Xray-core",
    }
}

pub(super) fn select_platform_asset(
    core: CoreType,
    assets: &[GithubAsset],
) -> Option<&GithubAsset> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;

    match (core, os, arch) {
        // ---- sing-box ----
        (CoreType::SingBox, "windows", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-windows-amd64.zip")),
        (CoreType::SingBox, "windows", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-windows-arm64.zip")),
        (CoreType::SingBox, "macos", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-darwin-arm64.tar.gz")),
        (CoreType::SingBox, "macos", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-darwin-amd64.tar.gz")),
        (CoreType::SingBox, "linux", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-linux-amd64.tar.gz")),
        (CoreType::SingBox, "linux", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-linux-arm64.tar.gz")),
        (CoreType::SingBox, "android", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-android-arm64.tar.gz")),
        (CoreType::SingBox, "android", "arm") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-android-arm.tar.gz")),
        (CoreType::SingBox, "android", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with("-android-amd64.tar.gz")),

        // ---- mihomo ----
        (CoreType::Mihomo, "windows", "x86_64") => assets
            .iter()
            .find(|a| {
                a.name.starts_with("mihomo-windows-amd64-compatible-") && a.name.ends_with(".zip")
            })
            .or_else(|| {
                assets.iter().find(|a| {
                    a.name.starts_with("mihomo-windows-amd64-") && a.name.ends_with(".zip")
                })
            }),
        (CoreType::Mihomo, "windows", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-windows-arm64-") && a.name.ends_with(".zip")),
        (CoreType::Mihomo, "macos", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-darwin-arm64-v") && a.name.ends_with(".gz"))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.starts_with("mihomo-darwin-arm64-") && a.name.ends_with(".gz"))
            }),
        (CoreType::Mihomo, "macos", "x86_64") => assets
            .iter()
            .find(|a| {
                a.name.starts_with("mihomo-darwin-amd64-compatible-") && a.name.ends_with(".gz")
            })
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.starts_with("mihomo-darwin-amd64-") && a.name.ends_with(".gz"))
            }),
        (CoreType::Mihomo, "linux", "x86_64") => assets
            .iter()
            .find(|a| {
                a.name.starts_with("mihomo-linux-amd64-compatible-") && a.name.ends_with(".gz")
            })
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.starts_with("mihomo-linux-amd64-") && a.name.ends_with(".gz"))
            }),
        (CoreType::Mihomo, "linux", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-linux-arm64-v") && a.name.ends_with(".gz"))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.starts_with("mihomo-linux-arm64-") && a.name.ends_with(".gz"))
            }),
        (CoreType::Mihomo, "android", "aarch64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-android-arm64-v8-") && a.name.ends_with(".gz")),
        (CoreType::Mihomo, "android", "arm") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-android-armv7-") && a.name.ends_with(".gz")),
        (CoreType::Mihomo, "android", "x86_64") => assets
            .iter()
            .find(|a| a.name.starts_with("mihomo-android-amd64-") && a.name.ends_with(".gz")),

        // ---- xray ----
        (CoreType::Xray, "windows", "x86_64") => {
            assets.iter().find(|a| a.name == "Xray-windows-64.zip")
        }
        (CoreType::Xray, "windows", "aarch64") => assets
            .iter()
            .find(|a| a.name == "Xray-windows-arm64-v8a.zip"),
        (CoreType::Xray, "macos", "aarch64") => {
            assets.iter().find(|a| a.name == "Xray-macos-arm64-v8a.zip")
        }
        (CoreType::Xray, "macos", "x86_64") => {
            assets.iter().find(|a| a.name == "Xray-macos-64.zip")
        }
        (CoreType::Xray, "linux", "x86_64") => {
            assets.iter().find(|a| a.name == "Xray-linux-64.zip")
        }
        (CoreType::Xray, "linux", "aarch64") => {
            assets.iter().find(|a| a.name == "Xray-linux-arm64-v8a.zip")
        }
        (CoreType::Xray, "android", "aarch64") => assets
            .iter()
            .find(|a| a.name == "Xray-android-arm64-v8a.zip"),
        (CoreType::Xray, "android", "x86_64") => {
            assets.iter().find(|a| a.name == "Xray-android-amd64.zip")
        }
        _ => None,
    }
}

pub(super) fn normalize_version_tag(v: &str) -> String {
    v.trim().trim_start_matches('v').to_ascii_lowercase()
}

fn is_version_token(token: &str) -> bool {
    let body = token
        .strip_prefix('v')
        .or_else(|| token.strip_prefix('V'))
        .unwrap_or(token);
    let core_part = body.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core_part.split('.').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

/// Extracts a version token (e.g. `1.14.6`, `v1.19.34`, `26.11.9`) from `verify_core_binary_exec` output.
pub fn extract_semver_token(raw: &str) -> Option<String> {
    for raw_tok in raw.split_whitespace() {
        let cleaned = raw_tok.trim_matches(|c: char| {
            matches!(c, ',' | ';' | ')' | '(' | '[' | ']' | ':' | '"' | '\'')
        });
        if is_version_token(cleaned) {
            return Some(cleaned.to_string());
        }
    }
    None
}

/// Summarizes component readiness across installed core binaries and OS TUN prerequisites.
/// `sing-box` is the sole mandatory primary core across all platforms (`mihomo` and `xray`
/// are optional / on-demand cores so lean packages stay small without raising false missing-core alarms).
pub fn summarize_components_health(
    cores: Vec<CoreBinaryStatus>,
    wintun: crate::system::WintunStatus,
    os: &str,
    _arch: &str,
) -> ComponentsHealth {
    let mut missing_components = Vec::new();

    let singbox_installed = os == "ios"
        || cores
            .iter()
            .any(|s| s.core == CoreType::SingBox && s.installed);
    if !singbox_installed {
        missing_components.push(CoreType::SingBox.as_str().to_string());
    }

    if os == "windows" && !wintun.wintun_present {
        missing_components.push("wintun.dll".to_string());
    }

    let all_ready = missing_components.is_empty();
    ComponentsHealth {
        cores,
        wintun,
        missing_components,
        all_ready,
    }
}

pub(super) fn detect_linux_pkg_preference() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("APPIMAGE").is_some() {
            return Some("appimage");
        }
        if let Ok(os_release) = std::fs::read_to_string("/etc/os-release") {
            let lower = os_release.to_ascii_lowercase();
            if lower.contains("debian")
                || lower.contains("ubuntu")
                || lower.contains("linuxmint")
                || lower.contains("pop!_os")
                || lower.contains("kali")
                || lower.contains("raspbian")
            {
                return Some("deb");
            }
            if lower.contains("fedora")
                || lower.contains("rhel")
                || lower.contains("centos")
                || lower.contains("rocky")
                || lower.contains("almalinux")
                || lower.contains("opensuse")
                || lower.contains("suse")
            {
                return Some("rpm");
            }
        }
        Some("appimage")
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn is_candidate_release_installer(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !(lower.contains("novaproxy-debug")
        || lower.ends_with(".txt")
        || lower.ends_with(".sha256")
        || lower.ends_with(".sig")
        || lower.ends_with(".asc")
        || lower.ends_with("-portable.zip")
        || lower.ends_with("-portable.tar.gz")
        || lower.ends_with(".app.tar.gz"))
}

pub(super) fn select_app_release_asset_for<'a>(
    os: &str,
    arch: &str,
    linux_pkg_hint: Option<&str>,
    assets: &'a [GithubAsset],
) -> Option<&'a GithubAsset> {
    let candidates: Vec<&GithubAsset> = assets
        .iter()
        .filter(|a| is_candidate_release_installer(&a.name))
        .collect();

    match (os, arch) {
        ("windows", "x86_64") => candidates
            .iter()
            .copied()
            .find(|a| {
                let l = a.name.to_ascii_lowercase();
                l.ends_with("_x64-setup.exe") || l.ends_with("-x64-setup.exe")
            })
            .or_else(|| {
                candidates.iter().copied().find(|a| {
                    let l = a.name.to_ascii_lowercase();
                    (l.contains("x64") || l.contains("amd64") || l.contains("x86_64"))
                        && l.ends_with("-setup.exe")
                })
            }),
        ("windows", "aarch64") => candidates
            .iter()
            .copied()
            .find(|a| {
                let l = a.name.to_ascii_lowercase();
                l.ends_with("_arm64-setup.exe") || l.ends_with("-arm64-setup.exe")
            })
            .or_else(|| {
                candidates.iter().copied().find(|a| {
                    let l = a.name.to_ascii_lowercase();
                    (l.contains("arm64") || l.contains("aarch64")) && l.ends_with("-setup.exe")
                })
            }),
        ("android", android_arch) => {
            // Prefer the exact CPU-ABI split APK (~41 MB vs ~111 MB universal). Fall back only to
            // the universal APK for supported ABIs (`aarch64`, `arm`, `x86_64`); fail closed (`None`)
            // for unsupported ABIs like 32-bit `x86` whose native libs are excluded from universal.
            let abi_suffixes: &[&str] = match android_arch {
                "aarch64" => &[
                    "-android-arm64-v8a.apk",
                    "-android-arm64.apk",
                    "-android-armv8a.apk",
                ],
                "arm" => &[
                    "-android-armeabi-v7a.apk",
                    "-android-armv7.apk",
                    "-android-arm.apk",
                ],
                "x86_64" => &["-android-x86_64.apk", "-android-amd64.apk"],
                _ => return None,
            };
            abi_suffixes
                .iter()
                .find_map(|suffix| {
                    candidates
                        .iter()
                        .copied()
                        .find(|a| a.name.to_ascii_lowercase().ends_with(*suffix))
                })
                .or_else(|| {
                    candidates.iter().copied().find(|a| {
                        a.name
                            .to_ascii_lowercase()
                            .ends_with("-android-universal.apk")
                    })
                })
        }
        ("macos", "aarch64") => candidates.iter().copied().find(|a| {
            let l = a.name.to_ascii_lowercase();
            (l.contains("aarch64") || l.contains("arm64")) && l.ends_with(".dmg")
        }),
        ("macos", "x86_64") => candidates.iter().copied().find(|a| {
            let l = a.name.to_ascii_lowercase();
            (l.contains("x64") || l.contains("x86_64") || l.contains("amd64"))
                && l.ends_with(".dmg")
        }),
        ("ios", "aarch64") => candidates
            .iter()
            .copied()
            .find(|a| {
                let l = a.name.to_ascii_lowercase();
                (l.contains("ios") || l.contains("arm64")) && l.ends_with(".ipa")
            })
            .or_else(|| {
                candidates
                    .iter()
                    .copied()
                    .find(|a| a.name.to_ascii_lowercase().ends_with(".ipa"))
            }),
        ("linux", "x86_64") => {
            let find_ext = |ext: &str| {
                candidates.iter().copied().find(|a| {
                    let l = a.name.to_ascii_lowercase();
                    (l.contains("amd64") || l.contains("x86_64")) && l.ends_with(ext)
                })
            };
            let order: [&str; 3] = match linux_pkg_hint {
                Some("deb") => [".deb", ".appimage", ".rpm"],
                Some("rpm") => [".rpm", ".appimage", ".deb"],
                _ => [".appimage", ".deb", ".rpm"],
            };
            order.into_iter().find_map(find_ext)
        }
        ("linux", "aarch64") => {
            let find_ext = |ext: &str| {
                candidates.iter().copied().find(|a| {
                    let l = a.name.to_ascii_lowercase();
                    (l.contains("arm64") || l.contains("aarch64")) && l.ends_with(ext)
                })
            };
            let order: [&str; 3] = match linux_pkg_hint {
                Some("rpm") => [".rpm", ".deb", ".appimage"],
                Some("appimage") => [".appimage", ".deb", ".rpm"],
                _ => [".deb", ".rpm", ".appimage"],
            };
            order.into_iter().find_map(find_ext)
        }
        _ => None,
    }
}

pub(super) fn sanitize_asset_filename(asset_name: &str) -> Result<String, UpdaterError> {
    let trimmed = asset_name.trim();
    let fname = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| {
            !s.is_empty()
                && *s == trimmed
                && !s.contains('/')
                && !s.contains('\\')
                && !s.contains(':')
                && !s.chars().any(char::is_control)
                && *s != "."
                && *s != ".."
        })
        .ok_or_else(|| {
            UpdaterError::InvalidInstaller(format!(
                "Invalid release asset filename: '{asset_name}'"
            ))
        })?;
    Ok(fname.to_string())
}

pub(super) fn is_newer_version_tag(current: &str, latest: &str) -> bool {
    let curr_norm = normalize_version_tag(current);
    let latest_norm = normalize_version_tag(latest);
    if curr_norm == latest_norm {
        return false;
    }
    if let (Ok(c), Ok(l)) = (
        semver::Version::parse(&curr_norm),
        semver::Version::parse(&latest_norm),
    ) {
        return l > c;
    }
    let parse_tuple = |s: &str| -> Option<Vec<u64>> {
        let base = s.split('-').next().unwrap_or(s);
        let nums: Option<Vec<u64>> = base.split('.').map(|p| p.parse::<u64>().ok()).collect();
        nums.filter(|v| !v.is_empty())
    };
    if let (Some(c), Some(l)) = (parse_tuple(&curr_norm), parse_tuple(&latest_norm)) {
        return l > c;
    }
    false
}
