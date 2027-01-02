//! Cross-platform TUN mode readiness inspection and settings

#[cfg(target_os = "linux")]
use super::elevation::can_use_tun_on_host;
use super::elevation::is_elevated;
#[cfg(target_os = "linux")]
use super::elevation::linux_binary_has_cap_net_admin;
use super::service::{query_service_state, ServiceState};
use super::sysproxy::SystemError;
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(test)]
use ts_rs::TS;

/// Tun device and routing parameters
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TunSettings {
    pub enabled: bool,
    pub interface_name: String,
    pub address: String,
    pub auto_route: bool,
    pub strict_route: bool,
    pub stack: String,
    pub mtu: u16,
}

impl Default for TunSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            interface_name: default_tun_interface_name(),
            address: "172.19.0.1/30".to_string(),
            auto_route: true,
            strict_route: true,
            stack: "system".to_string(),
            mtu: 1500,
        }
    }
}

pub fn default_tun_interface_name() -> String {
    #[cfg(target_os = "macos")]
    {
        "utun9".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        "novaproxy0".to_string()
    }
    #[cfg(target_os = "android")]
    {
        "tun0".to_string()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    {
        "NovaProxy-TUN".to_string()
    }
}

/// Runtime readiness status for TUN mode across Windows, macOS, Linux, and Android
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct WintunStatus {
    pub elevated: bool,
    pub wintun_present: bool,
    pub wintun_path: Option<String>,
    pub service_state: ServiceState,
    pub ready: bool,
    pub message: String,
    #[serde(default)]
    pub forwarding_interfaces: Vec<String>,
}

/// Detects connected non-loopback Windows IPv4 interfaces that have `IPv4 forwarding` enabled,
/// which causes TUN routing loops (`IPv4 forwarding is enabled on <iface>`).
/// Uses native Win32 `iphlpapi::GetIpInterfaceTable` directly (zero shell/`netsh` invocation).
pub fn detect_windows_ipv4_forwarding_interfaces() -> Vec<String> {
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }

    #[cfg(target_os = "windows")]
    {
        const AF_INET: u16 = 2;
        const NO_ERROR: u32 = 0;
        const IF_TYPE_SOFTWARE_LOOPBACK: u16 = 24;
        const NDIS_IF_MAX_STRING_SIZE: usize = 256;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct MibIpInterfaceRow {
            family: u16,
            interface_luid: u64,
            interface_index: u32,
            max_reassembly_size: u32,
            interface_identifier: u64,
            min_router_advertisement_interval: u32,
            max_router_advertisement_interval: u32,
            advertising_enabled: u8,
            forwarding_enabled: u8,
            weak_host_send: u8,
            weak_host_receive: u8,
            use_automatic_metric: u8,
            use_neighbor_unreachability_detection: u8,
            managed_address_configuration_supported: u8,
            other_stateful_configuration_supported: u8,
            advertise_default_route: u8,
            router_discovery_behavior: i32,
            dad_transmits: u32,
            base_reachable_time: u32,
            retransmit_time: u32,
            path_mtu_discovery_timeout: u32,
            link_local_address_behavior: i32,
            link_local_address_timeout: u32,
            zone_indices: [u32; 16],
            site_prefix_length: u32,
            metric: u32,
            nl_mtu: u32,
            connected: u8,
            supports_wake_up_patterns: u8,
            supports_neighbor_discovery: u8,
            supports_router_discovery: u8,
            reachable_time: u32,
            transmit_offload: u8,
            receive_offload: u8,
            disable_default_routes: u8,
        }

        #[repr(C)]
        struct MibIpInterfaceTable {
            num_entries: u32,
            table: [MibIpInterfaceRow; 1],
        }

        #[link(name = "iphlpapi")]
        extern "system" {
            fn GetIpInterfaceTable(family: u16, table: *mut *mut MibIpInterfaceTable) -> u32;
            fn FreeMibTable(memory: *mut std::ffi::c_void);
            fn ConvertInterfaceLuidToAlias(
                interface_luid: *const u64,
                interface_alias: *mut u16,
                length: usize,
            ) -> u32;
        }

        struct InterfaceTable(*mut MibIpInterfaceTable);
        impl Drop for InterfaceTable {
            fn drop(&mut self) {
                // SAFETY: Each successful GetIpInterfaceTable allocation enters
                // one guard and is released by its matching FreeMibTable call.
                unsafe {
                    FreeMibTable(self.0.cast());
                }
            }
        }

        let mut table_ptr: *mut MibIpInterfaceTable = std::ptr::null_mut();
        // SAFETY: AF_INET is supported. table_ptr is a writable pointer slot
        // whose result is only consumed on success and after a null check.
        let rc = unsafe { GetIpInterfaceTable(AF_INET, &mut table_ptr) };
        if rc != NO_ERROR || table_ptr.is_null() {
            return Vec::new();
        }

        let table = InterfaceTable(table_ptr);
        let mut results = Vec::new();
        // SAFETY: Iphlpapi returns a repr(C) header followed by num_entries
        // consecutive, aligned rows in this same allocation. Keep the guard
        // live for the slice, and do not borrow the one-element placeholder.
        let rows = unsafe {
            let count = (*table.0).num_entries as usize;
            if count == 0
                || count > (isize::MAX as usize) / std::mem::size_of::<MibIpInterfaceRow>()
            {
                return results;
            }
            let first = std::ptr::addr_of!((*table.0).table).cast::<MibIpInterfaceRow>();
            std::slice::from_raw_parts(first, count)
        };
        for row in rows {
            if row.forwarding_enabled == 0 || row.connected == 0 {
                continue;
            }
            let if_type = ((row.interface_luid >> 48) & 0xFFFF) as u16;
            if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let mut alias_buf = [0u16; NDIS_IF_MAX_STRING_SIZE + 1];
            // SAFETY: The LUID is borrowed from a live row. The writable
            // UTF-16 array length is passed in code units, including NUL space.
            let alias = if unsafe {
                ConvertInterfaceLuidToAlias(
                    &row.interface_luid,
                    alias_buf.as_mut_ptr(),
                    alias_buf.len(),
                )
            } == NO_ERROR
            {
                let nul = alias_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(alias_buf.len());
                String::from_utf16_lossy(&alias_buf[..nul])
            } else {
                format!("ifIndex#{}", row.interface_index)
            };
            let lower = alias.to_ascii_lowercase();
            if lower.contains("novaproxy-tun")
                || lower.contains("loopback")
                || lower.contains("vethernet")
            {
                continue;
            }
            if !results.contains(&alias) {
                results.push(alias);
            }
        }
        results
    }
}

/// Formats a user-facing pre-flight TUN routing warning if Windows IPv4 forwarding is enabled
/// on any connected physical network interface.
pub fn format_windows_ipv4_forwarding_warning() -> Option<String> {
    let ifaces = detect_windows_ipv4_forwarding_interfaces();
    if ifaces.is_empty() {
        return None;
    }
    Some(format!(
        "IPv4 forwarding is enabled on {} (may cause TUN routing loops; switch to System Proxy or disable IPv4 forwarding on that interface)",
        ifaces.join(", ")
    ))
}

/// Inspects OS privilege / TUN driver readiness for the active platform.
pub fn check_wintun_status(cores_dir: &Path) -> WintunStatus {
    check_wintun_status_with_context(cores_dir, None, None)
}

/// Inspects OS privilege / TUN driver readiness across both `override_cores_dir` and `bundled_cores_dir`.
pub fn check_wintun_status_with_dirs(
    bundled_cores_dir: &Path,
    override_cores_dir: Option<&Path>,
) -> WintunStatus {
    check_wintun_status_with_context(bundled_cores_dir, override_cores_dir, None)
}

/// Inspects OS privilege / TUN driver readiness including live verification of `NovaProxyHelper`
/// against `work_dir` when running unprivileged on Windows.
pub fn check_wintun_status_with_context(
    bundled_cores_dir: &Path,
    override_cores_dir: Option<&Path>,
    work_dir: Option<&Path>,
) -> WintunStatus {
    let elevated = is_elevated();
    let service_state = query_service_state().unwrap_or(ServiceState::NotInstalled);

    #[cfg(target_os = "windows")]
    {
        let helper_ready_detail = if !elevated && service_state == ServiceState::Running {
            if let Some(expected_work_dir) = work_dir {
                let info = crate::system::helper_client::inspect_helper_service(
                    bundled_cores_dir,
                    override_cores_dir,
                    expected_work_dir,
                );
                let has_tun_core = info.installed_cores.iter().any(|c| {
                    matches!(
                        c,
                        crate::model::CoreType::SingBox | crate::model::CoreType::Mihomo
                    )
                });
                if info.reachable && has_tun_core && !info.needs_sync {
                    Ok(info.helper_version.unwrap_or_default())
                } else if info.reachable && !has_tun_core {
                    Err("NovaProxyHelper service is running but missing sing-box/mihomo; click Sync/Upgrade.".to_string())
                } else {
                    Err(info.detail)
                }
            } else {
                match crate::system::helper_client::ping_helper_blocking(
                    std::time::Duration::from_millis(350),
                ) {
                    Ok(pong) => {
                        let has_tun_core = pong.installed_cores.iter().any(|c| {
                            matches!(
                                c.core,
                                crate::model::CoreType::SingBox | crate::model::CoreType::Mihomo
                            )
                        });
                        if has_tun_core {
                            Ok(pong.helper_version)
                        } else {
                            Err("NovaProxyHelper service is running but missing sing-box/mihomo; click Sync/Upgrade.".to_string())
                        }
                    }
                    Err(err) => Err(format!(
                        "NovaProxyHelper service is running but pipe is unreachable: {err}"
                    )),
                }
            }
        } else {
            Err(String::new())
        };
        let helper_ready = helper_ready_detail.is_ok();
        let can_privilege = elevated || helper_ready;
        let mut candidates = Vec::new();
        if let Some(override_dir) = override_cores_dir {
            candidates.push(override_dir.join("wintun.dll"));
        }
        candidates.push(bundled_cores_dir.join("wintun.dll"));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wintun.dll"));
            }
        }
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            candidates.push(Path::new(&sys_root).join("System32").join("wintun.dll"));
        }

        let found_path = candidates.into_iter().find(|p| p.exists());
        let wintun_present = found_path.is_some();
        let wintun_path = found_path.map(|p| p.to_string_lossy().to_string());

        let forwarding_interfaces = detect_windows_ipv4_forwarding_interfaces();
        let message = match (can_privilege, wintun_present, forwarding_interfaces.is_empty()) {
            (true, true, false) => format!(
                "Windows TUN ready, but IPv4 forwarding is enabled on {} (may cause TUN loops; consider System Proxy)",
                forwarding_interfaces.join(", ")
            ),
            (true, true, true) => {
                if let Ok(ref ver) = helper_ready_detail {
                    format!("Windows TUN ready via NovaProxyHelper v{ver} (no UAC needed)")
                } else {
                    "Windows TUN prerequisites satisfied (Wintun ready)".to_string()
                }
            }
            (true, false, _) => {
                if let Ok(ref ver) = helper_ready_detail {
                    format!("NovaProxyHelper v{ver} ready; sing-box/mihomo will load or unpack Wintun on TUN start")
                } else {
                    "Elevated privileges ready; sing-box/mihomo will load or unpack Wintun on TUN start".to_string()
                }
            }
            (false, _, _) => match &helper_ready_detail {
                Err(msg) if !msg.is_empty() => msg.clone(),
                _ => "Install NovaProxyHelper service once (recommended) or relaunch as Administrator for TUN on Windows".to_string(),
            },
        };

        WintunStatus {
            elevated,
            wintun_present,
            wintun_path,
            service_state,
            ready: can_privilege,
            message,
            forwarding_interfaces,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let _ = work_dir;
        let tun_dev = Path::new("/dev/net/tun");
        let wintun_present = tun_dev.exists();
        // B-09: Resolve the actual effective binary for each TUN-capable core (override takes precedence over bundled)
        // so an updated binary whose xattr was cleared is NOT falsely reported as ready due to an old bundled binary.
        let effective_bin = |name: &str| -> std::path::PathBuf {
            if let Some(ov) = override_cores_dir {
                let candidate = ov.join(name);
                if candidate.is_file() {
                    return candidate;
                }
            }
            bundled_cores_dir.join(name)
        };
        let effective_singbox = effective_bin("sing-box");
        let effective_mihomo = effective_bin("mihomo");
        let can_privilege = elevated
            || service_state == ServiceState::Running
            || linux_binary_has_cap_net_admin(&effective_singbox)
            || linux_binary_has_cap_net_admin(&effective_mihomo);
        let ready = wintun_present && can_privilege;
        let message = if !wintun_present {
            "/dev/net/tun kernel device not found (modprobe tun)".to_string()
        } else if can_privilege {
            "Linux TUN ready (/dev/net/tun + CAP_NET_ADMIN/root)".to_string()
        } else {
            "Linux TUN requires root or CAP_NET_ADMIN capability (click Relaunch Elevated or grant setcap cap_net_admin=eip)".to_string()
        };

        WintunStatus {
            elevated,
            wintun_present,
            wintun_path: wintun_present.then(|| "/dev/net/tun".to_string()),
            service_state,
            ready,
            message,
            forwarding_interfaces: Vec::new(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut effective_service_state = service_state;
        let helper_ready_detail = if !elevated && service_state != ServiceState::NotInstalled {
            if let Some(expected_work_dir) = work_dir {
                let info = crate::system::helper_client::inspect_helper_service(
                    bundled_cores_dir,
                    override_cores_dir,
                    expected_work_dir,
                );
                effective_service_state = info.service_state;
                let has_tun_core = info.installed_cores.iter().any(|c| {
                    matches!(
                        c,
                        crate::model::CoreType::SingBox | crate::model::CoreType::Mihomo
                    )
                });
                if info.reachable && has_tun_core && !info.needs_sync {
                    Ok(info.helper_version.unwrap_or_default())
                } else if !info.reachable && service_state != ServiceState::Running {
                    Err(String::new())
                } else if info.reachable && !has_tun_core {
                    Err("com.novaproxy.helper is running but missing sing-box/mihomo; click Sync/Upgrade.".to_string())
                } else {
                    Err(info.detail)
                }
            } else {
                match crate::system::helper_client::ping_helper_blocking(
                    std::time::Duration::from_millis(350),
                ) {
                    Ok(pong) => {
                        effective_service_state = ServiceState::Running;
                        let has_tun_core = pong.installed_cores.iter().any(|c| {
                            matches!(
                                c.core,
                                crate::model::CoreType::SingBox | crate::model::CoreType::Mihomo
                            )
                        });
                        if has_tun_core {
                            Ok(pong.helper_version)
                        } else {
                            Err("com.novaproxy.helper is running but missing sing-box/mihomo; click Sync/Upgrade.".to_string())
                        }
                    }
                    Err(err) if service_state == ServiceState::Running => Err(format!(
                        "com.novaproxy.helper is running but socket is unreachable: {err}"
                    )),
                    Err(_) => Err(String::new()),
                }
            }
        } else {
            Err(String::new())
        };
        let service_state = effective_service_state;
        let can_privilege = elevated || helper_ready_detail.is_ok();
        let message = if let Ok(ref ver) = helper_ready_detail {
            format!("macOS utun ready via com.novaproxy.helper v{ver} (no password needed)")
        } else if can_privilege {
            "macOS utun prerequisites satisfied".to_string()
        } else if let Err(ref msg) = helper_ready_detail {
            if !msg.is_empty() {
                msg.clone()
            } else {
                "Install com.novaproxy.helper LaunchDaemon once (recommended) or relaunch as Administrator for utun on macOS".to_string()
            }
        } else {
            "Install com.novaproxy.helper LaunchDaemon once (recommended) or relaunch as Administrator for utun on macOS".to_string()
        };
        WintunStatus {
            elevated,
            wintun_present: true,
            wintun_path: Some("utun".to_string()),
            service_state,
            ready: can_privilege,
            message,
            forwarding_interfaces: Vec::new(),
        }
    }

    #[cfg(target_os = "android")]
    {
        let _ = (bundled_cores_dir, override_cores_dir, work_dir, elevated);
        WintunStatus {
            elevated: true,
            wintun_present: true,
            wintun_path: Some("android.net.VpnService".to_string()),
            service_state,
            ready: true,
            message:
                "Android VpnService + hev-socks5-tunnel ready (OS consent prompted on connect)"
                    .to_string(),
            forwarding_interfaces: Vec::new(),
        }
    }

    #[cfg(not(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )))]
    {
        let _ = (bundled_cores_dir, override_cores_dir, work_dir);
        WintunStatus {
            elevated,
            wintun_present: false,
            wintun_path: None,
            service_state,
            ready: false,
            message: "Unsupported platform for TUN inspection".to_string(),
            forwarding_interfaces: Vec::new(),
        }
    }
}

/// Verifies that the host process has privileges required for TUN virtual adapters
pub fn verify_tun_prerequisites() -> Result<(), SystemError> {
    verify_tun_impl(is_elevated())
}

/// Like [`verify_tun_prerequisites`] but also accepts Linux file capabilities on core binaries.
pub fn verify_tun_prerequisites_with_cores(cores_dir: &Path) -> Result<(), SystemError> {
    #[cfg(target_os = "linux")]
    let ok = can_use_tun_on_host(cores_dir);
    #[cfg(target_os = "windows")]
    let ok = {
        let _ = cores_dir;
        is_elevated()
            || crate::system::helper_client::ping_helper_blocking(std::time::Duration::from_millis(
                350,
            ))
            .is_ok()
    };
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let ok = {
        let _ = cores_dir;
        is_elevated()
    };
    verify_tun_impl(ok)
}

fn verify_tun_impl(privileged: bool) -> Result<(), SystemError> {
    if !privileged {
        #[cfg(target_os = "windows")]
        return Err(SystemError::General(
            "TUN mode requires Administrator privileges on Windows. Please relaunch NovaProxy as Administrator.".to_string(),
        ));
        #[cfg(target_os = "macos")]
        return Err(SystemError::General(
            "TUN mode requires Administrator privileges on macOS to open utun devices.".to_string(),
        ));
        #[cfg(target_os = "linux")]
        return Err(SystemError::General(
            "TUN mode requires root or CAP_NET_ADMIN on Linux (relaunch elevated or run setcap cap_net_admin=eip).".to_string(),
        ));
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        return Err(SystemError::General(
            "TUN mode requires elevated privileges on this OS.".to_string(),
        ));
    }
    #[cfg(target_os = "linux")]
    if !Path::new("/dev/net/tun").exists() {
        return Err(SystemError::General(
            "/dev/net/tun device missing on Linux host".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tun_settings_default() {
        let tun = TunSettings::default();
        assert!(!tun.interface_name.is_empty());
        assert!(tun.auto_route);
    }

    #[test]
    fn test_detect_windows_ipv4_forwarding_interfaces_safe() {
        let ifaces = detect_windows_ipv4_forwarding_interfaces();
        for name in &ifaces {
            let lower = name.to_ascii_lowercase();
            assert!(!lower.contains("loopback"));
            assert!(!lower.contains("novaproxy-tun"));
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_check_wintun_status_detects_bundled_dll() {
        let dir = &crate::test_support::WorkDir::new().0;
        let dll = dir.join("wintun.dll");
        std::fs::write(&dll, b"dummy").unwrap();

        let status = check_wintun_status(dir);
        assert!(status.wintun_present);
        assert!(status
            .wintun_path
            .as_deref()
            .unwrap_or("")
            .ends_with("wintun.dll"));
    }

    #[test]
    fn test_check_wintun_status_with_dirs_override() {
        let base = &crate::test_support::WorkDir::new().0;
        let bundled = base.join("bundled");
        let override_dir = base.join("override");
        let _ = std::fs::create_dir_all(&bundled);
        let _ = std::fs::create_dir_all(&override_dir);

        #[cfg(target_os = "windows")]
        {
            std::fs::write(override_dir.join("wintun.dll"), b"override").unwrap();
            std::fs::write(bundled.join("wintun.dll"), b"bundled").unwrap();
            let status = check_wintun_status_with_dirs(&bundled, Some(&override_dir));
            assert!(status.wintun_present);
            let expected = override_dir
                .join("wintun.dll")
                .to_string_lossy()
                .to_string();
            assert_eq!(status.wintun_path.as_deref(), Some(expected.as_str()));
        }

        #[cfg(not(target_os = "windows"))]
        {
            let status = check_wintun_status_with_dirs(&bundled, Some(&override_dir));
            assert!(!status.message.is_empty());
        }
    }
}
