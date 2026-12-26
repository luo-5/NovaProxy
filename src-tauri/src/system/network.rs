//! Cross-platform Network Change Listener
//! Listens for network interface, adapter, and IP routing changes:
//! - Windows: Win32 `NotifyIpInterfaceChange` + `NotifyUnicastIpAddressChange` + WinINet refresh
//! - macOS / Linux / Android: lightweight default-route/interface IP watcher

use crate::monitor::TelemetryTracker;
use crate::system::sysproxy::SystemProxyManager;
#[cfg(target_os = "windows")]
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(not(target_os = "windows"))]
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
struct OutboundRouteSnapshot {
    ipv4: Option<std::net::IpAddr>,
    ipv6: Option<std::net::IpAddr>,
}

fn probe_outbound_route_snapshot() -> OutboundRouteSnapshot {
    let ipv4 = std::net::UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|sock| {
            sock.connect("1.1.1.1:80").ok()?;
            sock.local_addr().ok().map(|a| a.ip())
        });
    let ipv6 = std::net::UdpSocket::bind("[::]:0").ok().and_then(|sock| {
        sock.connect("[2606:4700:4700::1111]:80").ok()?;
        sock.local_addr().ok().map(|a| a.ip())
    });
    OutboundRouteSnapshot { ipv4, ipv6 }
}

fn same_ipv6_prefix64(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
    match (a, b) {
        (std::net::IpAddr::V6(va), std::net::IpAddr::V6(vb)) => {
            va.octets()[..8] == vb.octets()[..8]
        }
        _ => a == b,
    }
}

/// Returns `true` only when the default outbound route changed materially (ignoring RFC 4941
/// temporary IPv6 address churn within the same `/64` prefix and transient IPv6 flaps while
/// IPv4 remains stable).
fn has_meaningful_route_change(prev: &OutboundRouteSnapshot, next: &OutboundRouteSnapshot) -> bool {
    if prev.ipv4 != next.ipv4 {
        return true;
    }
    if prev.ipv4.is_some() {
        return match (prev.ipv6, next.ipv6) {
            (Some(a), Some(b)) => !same_ipv6_prefix64(a, b),
            _ => false,
        };
    }
    match (prev.ipv6, next.ipv6) {
        (Some(a), Some(b)) => !same_ipv6_prefix64(a, b),
        (None, None) => false,
        _ => true,
    }
}

#[cfg(target_os = "windows")]
mod win32 {
    use std::ffi::c_void;

    pub type Handle = *mut c_void;
    pub type Dword = u32;
    pub type MibChangeCallback = unsafe extern "system" fn(
        caller_context: *mut c_void,
        row: *const c_void,
        notification_type: u32,
    );

    pub const AF_UNSPEC: u16 = 0;
    pub const NO_ERROR: u32 = 0;
    pub const WAIT_OBJECT_0: u32 = 0;
    pub const INFINITE: u32 = u32::MAX;
    pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;
    pub const MIB_ADD_INSTANCE: u32 = 1;
    pub const MIB_DELETE_INSTANCE: u32 = 2;
    pub const MIB_INITIAL_NOTIFICATION: u32 = 3;

    #[link(name = "iphlpapi")]
    extern "system" {
        pub fn NotifyIpInterfaceChange(
            family: u16,
            callback: MibChangeCallback,
            caller_context: *const c_void,
            initial_notification: u8,
            notification_handle: *mut Handle,
        ) -> Dword;
        pub fn NotifyUnicastIpAddressChange(
            family: u16,
            callback: MibChangeCallback,
            caller_context: *const c_void,
            initial_notification: u8,
            notification_handle: *mut Handle,
        ) -> Dword;
        pub fn CancelMibChangeNotify2(notification_handle: Handle) -> Dword;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateEventW(
            lp_event_attributes: *mut c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> Handle;

        pub fn SetEvent(h_event: Handle) -> i32;
        pub fn ResetEvent(h_event: Handle) -> i32;
        pub fn WaitForMultipleObjects(
            n_count: u32,
            lp_handles: *const Handle,
            b_wait_all: i32,
            dw_milliseconds: u32,
        ) -> u32;
        pub fn CloseHandle(h_object: Handle) -> i32;
    }

    /// Lock-free Win32 callback invoked by IP Helper when an interface state changes.
    /// Ignores `MibInitialNotification` (3).
    pub unsafe extern "system" fn on_mib_interface_change(
        caller_context: *mut c_void,
        _row: *const c_void,
        notification_type: u32,
    ) {
        if !caller_context.is_null() && notification_type != MIB_INITIAL_NOTIFICATION {
            SetEvent(caller_context as Handle);
        }
    }

    /// Lock-free Win32 callback invoked by IP Helper when a unicast IP is added or removed.
    /// Ignores `MibParameterNotification` (0, e.g., frequent IPv6 RA lifetime refreshes) and
    /// `MibInitialNotification` (3).
    pub unsafe extern "system" fn on_mib_unicast_ip_change(
        caller_context: *mut c_void,
        _row: *const c_void,
        notification_type: u32,
    ) {
        if !caller_context.is_null()
            && (notification_type == MIB_ADD_INSTANCE || notification_type == MIB_DELETE_INSTANCE)
        {
            SetEvent(caller_context as Handle);
        }
    }
}

type ChangeCallback = Arc<dyn Fn() + Send + Sync>;

pub struct NetworkChangeListener {
    #[cfg_attr(target_os = "android", allow(dead_code))]
    sysproxy: SystemProxyManager,
    telemetry: Option<TelemetryTracker>,
    on_change: Option<ChangeCallback>,
    running: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    stop_event: Arc<Mutex<Option<usize>>>,
    #[cfg(not(target_os = "windows"))]
    stop_event: tokio::sync::Notify,
    core_activity: Option<crate::core::CoreManager>,
}

impl NetworkChangeListener {
    pub fn new(sysproxy: SystemProxyManager) -> Self {
        Self {
            sysproxy,
            telemetry: None,
            on_change: None,
            running: Arc::new(AtomicBool::new(false)),
            #[cfg(target_os = "windows")]
            stop_event: Arc::new(Mutex::new(None)),
            #[cfg(not(target_os = "windows"))]
            stop_event: tokio::sync::Notify::new(),
            core_activity: None,
        }
    }

    pub fn with_telemetry(sysproxy: SystemProxyManager, telemetry: TelemetryTracker) -> Self {
        let mut listener = Self::new(sysproxy);
        listener.telemetry = Some(telemetry);
        listener
    }

    /// Suspend periodic route probes while the managed core is inactive.
    pub fn with_core_activity(mut self, manager: crate::core::CoreManager) -> Self {
        self.core_activity = Some(manager);
        self
    }

    fn core_active(&self) -> bool {
        self.core_activity.as_ref().is_none_or(|manager| {
            manager.status().lifecycle == crate::core::CoreLifecycleState::Running
        })
    }

    #[cfg(not(target_os = "windows"))]
    async fn watch_routes(&self) {
        let mut changes = self
            .core_activity
            .as_ref()
            .map(|manager| manager.status_changes());
        let mut previous = None;
        while self.is_running() {
            let active = self.core_active();
            if active && previous.is_none() {
                previous = Some(probe_outbound_route_snapshot());
            } else if !active {
                previous = None;
            }
            tokio::select! {
                _ = self.stop_event.notified() => continue,
                _ = async {
                    match &mut changes {
                        Some(events) => events.changed().await,
                        None => std::future::pending().await,
                    }
                } => continue,
                _ = async { tokio::time::sleep(Duration::from_secs(3)).await }, if active => (),
            }
            if !self.is_running() || !self.core_active() {
                continue;
            }
            let current = probe_outbound_route_snapshot();
            if previous
                .as_ref()
                .is_some_and(|prev| has_meaningful_route_change(prev, &current))
            {
                if let Some(ref t) = self.telemetry {
                    t.record_network_change();
                }
                if let Some(ref cb) = self.on_change {
                    cb();
                }
                tracing::info!(prev = ?previous, next = ?current, "Network default interface IP change detected");
                previous = Some(current);
                #[cfg(not(target_os = "android"))]
                if self.sysproxy.is_active() {
                    let _ = self.sysproxy.reapply_active();
                }
            }
        }
    }

    pub fn with_change_callback<F>(mut self, cb: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.on_change = Some(Arc::new(cb));
        self
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        #[cfg(not(target_os = "windows"))]
        self.stop_event.notify_one();
        #[cfg(target_os = "windows")]
        {
            let guard = self.stop_event.lock();
            if let Some(raw_h) = *guard {
                if raw_h != 0 {
                    unsafe {
                        win32::SetEvent(raw_h as win32::Handle);
                    }
                }
            }
        }
    }

    pub fn start(self: Arc<Self>) -> Result<std::thread::JoinHandle<()>, std::io::Error> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "network listener already running",
            ));
        }
        let listener = self.clone();

        let spawned = std::thread::Builder::new()
            .name("novaproxy-netchange".to_string())
            .spawn(move || {
                tracing::info!("Network change listener thread started");

                #[cfg(target_os = "windows")]
                {
                    use win32::*;
                    let stop_h =
                        unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
                    let change_h =
                        unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };

                    if stop_h.is_null() || change_h.is_null() {
                        if !stop_h.is_null() {
                            unsafe { CloseHandle(stop_h) };
                        }
                        if !change_h.is_null() {
                            unsafe { CloseHandle(change_h) };
                        }
                        listener.running.store(false, Ordering::SeqCst);
                        tracing::error!("CreateEventW failed for network change listener");
                        return;
                    }

                    {
                        let mut guard = listener.stop_event.lock();
                        *guard = Some(stop_h as usize);
                        if !listener.running.load(Ordering::SeqCst) {
                            unsafe { SetEvent(stop_h) };
                        }
                    }

                    let mut if_notify_handle: Handle = std::ptr::null_mut();
                    let mut ip_notify_handle: Handle = std::ptr::null_mut();

                    let rc_if = unsafe {
                        NotifyIpInterfaceChange(
                            AF_UNSPEC,
                            on_mib_interface_change,
                            change_h as *const std::ffi::c_void,
                            0,
                            &mut if_notify_handle,
                        )
                    };
                    if rc_if != NO_ERROR {
                        tracing::warn!(code = rc_if, "NotifyIpInterfaceChange registration failed");
                        if_notify_handle = std::ptr::null_mut();
                    }

                    let rc_ip = unsafe {
                        NotifyUnicastIpAddressChange(
                            AF_UNSPEC,
                            on_mib_unicast_ip_change,
                            change_h as *const std::ffi::c_void,
                            0,
                            &mut ip_notify_handle,
                        )
                    };
                    if rc_ip != NO_ERROR {
                        tracing::warn!(
                            code = rc_ip,
                            "NotifyUnicastIpAddressChange registration failed"
                        );
                        ip_notify_handle = std::ptr::null_mut();
                    }

                    let mut last_snapshot = probe_outbound_route_snapshot();
                    let handles = [stop_h, change_h];
                    while listener.running.load(Ordering::SeqCst) {
                        let wait_res =
                            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };

                        if wait_res == WAIT_OBJECT_0 {
                            break;
                        } else if wait_res == WAIT_OBJECT_0 + 1 {
                            // Coalesce burst IP/interface events over 1200ms while remaining stoppable
                            let stop_during_debounce =
                                unsafe { WaitForMultipleObjects(1, &stop_h, 0, 1200) };
                            if stop_during_debounce == WAIT_OBJECT_0 {
                                break;
                            }
                            unsafe {
                                ResetEvent(change_h);
                            }
                            if !listener.core_active() {
                                continue;
                            }
                            let current_snapshot = probe_outbound_route_snapshot();
                            if !has_meaningful_route_change(&last_snapshot, &current_snapshot) {
                                tracing::debug!(
                                    prev = ?last_snapshot,
                                    next = ?current_snapshot,
                                    "Ignored non-routing network notification (e.g., temporary IPv6 refresh)"
                                );
                                continue;
                            }
                            tracing::info!(
                                prev = ?last_snapshot,
                                next = ?current_snapshot,
                                "Network interface or address change detected"
                            );
                            last_snapshot = current_snapshot;
                            if let Some(ref t) = listener.telemetry {
                                t.record_network_change();
                            }
                            if let Some(ref cb) = listener.on_change {
                                cb();
                            }
                            if listener.sysproxy.is_active() {
                                let _ = SystemProxyManager::refresh_wininet();
                                tracing::debug!(
                                    "Refreshed WinINet proxy settings after network change"
                                );
                            }
                        } else if wait_res == WAIT_FAILED {
                            tracing::warn!(
                                "WaitForMultipleObjects returned WAIT_FAILED; exiting listener"
                            );
                            break;
                        }
                    }

                    // CRITICAL: Cancel MIB notifications BEFORE closing `change_h`, because
                    // `CancelMibChangeNotify2` waits for any in-flight callback to finish.
                    if !if_notify_handle.is_null() {
                        unsafe {
                            let _ = CancelMibChangeNotify2(if_notify_handle);
                        }
                    }
                    if !ip_notify_handle.is_null() {
                        unsafe {
                            let _ = CancelMibChangeNotify2(ip_notify_handle);
                        }
                    }

                    // Hold stop_event lock while clearing and closing stop_h so stop() never calls SetEvent on a closed handle
                    {
                        let mut guard = listener.stop_event.lock();
                        *guard = None;
                        unsafe {
                            CloseHandle(stop_h);
                        }
                    }
                    unsafe {
                        CloseHandle(change_h);
                    }
                }

                #[cfg(not(target_os = "windows"))]
                match tokio::runtime::Builder::new_current_thread().enable_time().build() {
                    Ok(runtime) => runtime.block_on(listener.watch_routes()),
                    Err(err) => {
                        listener.running.store(false, Ordering::SeqCst);
                        tracing::error!(error = %err, "Failed to start network listener runtime");
                    }
                }

                tracing::info!("Network change listener thread stopped");
            });

        if spawned.is_err() {
            self.running.store(false, Ordering::SeqCst);
        }
        spawned
    }
}

impl Drop for NetworkChangeListener {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_listener_start_and_stop() {
        let sysproxy = SystemProxyManager::new();
        let listener = Arc::new(NetworkChangeListener::new(sysproxy));
        assert!(!listener.is_running());

        let handle = listener
            .clone()
            .start()
            .expect("spawn network change listener");
        assert!(listener.is_running());

        assert_eq!(
            listener.clone().start().unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        listener.stop();
        handle.join().expect("listener stops without polling");
        assert!(!listener.is_running());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn stopped_core_waits_without_a_timer() {
        let work = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let manager = crate::core::CoreManager::new(std::env::temp_dir(), &work);
        let listener =
            NetworkChangeListener::new(SystemProxyManager::new()).with_core_activity(manager);
        listener.running.store(true, Ordering::SeqCst);
        // Deliberately omit enable_time: constructing a timer in this state would panic.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let routes = listener.watch_routes();
            tokio::pin!(routes);
            tokio::select! {
                biased;
                _ = &mut routes => panic!("listener must wait for activity"),
                _ = tokio::task::yield_now() => (),
            }
            listener.stop();
            routes.await;
        });
        drop(listener);
        let _ = std::fs::remove_dir_all(work);
    }

    #[test]
    fn test_has_meaningful_route_change_filters_temp_ipv6_churn() {
        use std::net::IpAddr;
        let v4_a: IpAddr = "192.168.43.10".parse().unwrap();
        let v4_b: IpAddr = "192.168.1.4".parse().unwrap();
        let v6_p1_a: IpAddr = "2409:8950:1234:5678:1111:2222:3333:4444".parse().unwrap();
        let v6_p1_b: IpAddr = "2409:8950:1234:5678:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let v6_p2: IpAddr = "240e:0390:9999:0001::1234".parse().unwrap();

        // 1. IPv4 switched (e.g., Wi-Fi <-> hotspot) -> meaningful
        assert!(has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: Some(v6_p1_a),
            },
            &OutboundRouteSnapshot {
                ipv4: Some(v4_b),
                ipv6: Some(v6_p1_a),
            },
        ));

        // 2. Disconnected / reconnected -> meaningful
        assert!(has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: Some(v6_p1_a),
            },
            &OutboundRouteSnapshot {
                ipv4: None,
                ipv6: None,
            },
        ));
        assert!(has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: None,
                ipv6: None,
            },
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: None,
            },
        ));

        // 3. RFC 4941 temporary IPv6 rotation within same /64 -> ignored
        assert!(!has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: Some(v6_p1_a),
            },
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: Some(v6_p1_b),
            },
        ));

        // 4. Dual-stack transient IPv6 flap while IPv4 stays stable -> ignored
        assert!(!has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: Some(v6_p1_a),
            },
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: None,
            },
        ));
        assert!(!has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: None,
            },
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: Some(v6_p1_a),
            },
        ));

        // 5. IPv6 /64 prefix changed even with same private IPv4 (e.g., upstream hotspot handoff) -> meaningful
        assert!(has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: Some(v6_p1_a),
            },
            &OutboundRouteSnapshot {
                ipv4: Some(v4_a),
                ipv6: Some(v6_p2),
            },
        ));

        // 6. IPv6-only environment -> same /64 ignored, prefix change or drop triggers
        assert!(!has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: None,
                ipv6: Some(v6_p1_a),
            },
            &OutboundRouteSnapshot {
                ipv4: None,
                ipv6: Some(v6_p1_b),
            },
        ));
        assert!(has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: None,
                ipv6: Some(v6_p1_a),
            },
            &OutboundRouteSnapshot {
                ipv4: None,
                ipv6: Some(v6_p2),
            },
        ));
        assert!(has_meaningful_route_change(
            &OutboundRouteSnapshot {
                ipv4: None,
                ipv6: Some(v6_p1_a),
            },
            &OutboundRouteSnapshot {
                ipv4: None,
                ipv6: None,
            },
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_network_listener_sustained_without_code6() {
        let sysproxy = SystemProxyManager::new();
        let telemetry = TelemetryTracker::new();
        let listener = Arc::new(NetworkChangeListener::with_telemetry(sysproxy, telemetry));
        let handle = listener
            .clone()
            .start()
            .expect("spawn windows network change listener");
        assert!(listener.is_running());
        std::thread::sleep(std::time::Duration::from_millis(2500));
        assert!(listener.is_running());
        listener.stop();
        handle.join().expect("join network listener thread");
        assert!(!listener.is_running());
    }
}
