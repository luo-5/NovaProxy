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
    pub const WAIT_TIMEOUT: u32 = 258;
    pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;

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

    /// Lock-free Win32 callback invoked by IP Helper when an interface or unicast IP changes.
    pub unsafe extern "system" fn on_mib_network_change(
        caller_context: *mut c_void,
        _row: *const c_void,
        _notification_type: u32,
    ) {
        if !caller_context.is_null() {
            SetEvent(caller_context as Handle);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn probe_outbound_local_ip() -> Option<String> {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("1.1.1.1:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                return Some(addr.ip().to_string());
            }
        }
    }
    // NP-P2-01: IPv6-only networks fallback probe
    let sock6 = std::net::UdpSocket::bind("[::]:0").ok()?;
    sock6.connect("[2606:4700:4700::1111]:80").ok()?;
    sock6.local_addr().ok().map(|a| a.ip().to_string())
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
        }
    }

    pub fn with_telemetry(sysproxy: SystemProxyManager, telemetry: TelemetryTracker) -> Self {
        Self {
            sysproxy,
            telemetry: Some(telemetry),
            on_change: None,
            running: Arc::new(AtomicBool::new(false)),
            #[cfg(target_os = "windows")]
            stop_event: Arc::new(Mutex::new(None)),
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
        self.running.store(true, Ordering::SeqCst);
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
                            on_mib_network_change,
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
                            on_mib_network_change,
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

                    let handles = [stop_h, change_h];
                    while listener.running.load(Ordering::SeqCst) {
                        let wait_res =
                            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 5000) };

                        if wait_res == WAIT_OBJECT_0 {
                            break;
                        } else if wait_res == WAIT_OBJECT_0 + 1 {
                            // Coalesce burst IP/interface events over 500ms while remaining stoppable
                            let stop_during_debounce =
                                unsafe { WaitForMultipleObjects(1, &stop_h, 0, 500) };
                            if stop_during_debounce == WAIT_OBJECT_0 {
                                break;
                            }
                            unsafe {
                                ResetEvent(change_h);
                            }
                            if let Some(ref t) = listener.telemetry {
                                t.record_network_change();
                            }
                            if let Some(ref cb) = listener.on_change {
                                cb();
                            }
                            tracing::info!("Network interface or address change detected");
                            if listener.sysproxy.is_active() {
                                let _ = SystemProxyManager::refresh_wininet();
                                tracing::debug!(
                                    "Refreshed WinINet proxy settings after network change"
                                );
                            }
                        } else if wait_res == WAIT_TIMEOUT {
                            continue;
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
                {
                    let mut last_ip = probe_outbound_local_ip();
                    let mut elapsed_ms = 0u32;
                    while listener.running.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(250));
                        elapsed_ms = elapsed_ms.saturating_add(250);
                        if elapsed_ms >= 3000 {
                            elapsed_ms = 0;
                            let current_ip = probe_outbound_local_ip();
                            if current_ip != last_ip {
                                if let Some(ref t) = listener.telemetry {
                                    t.record_network_change();
                                }
                                if let Some(ref cb) = listener.on_change {
                                    cb();
                                }
                                tracing::info!(
                                    prev = ?last_ip,
                                    next = ?current_ip,
                                    "Network default interface IP change detected"
                                );
                                last_ip = current_ip;
                                #[cfg(not(target_os = "android"))]
                                {
                                    if listener.sysproxy.is_active() {
                                        let _ = listener.sysproxy.reapply_active();
                                    }
                                }
                            }
                        }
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

        std::thread::sleep(std::time::Duration::from_millis(50));
        listener.stop();
        let _ = handle.join();
        assert!(!listener.is_running());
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
