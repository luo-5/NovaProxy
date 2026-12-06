//! Cross-platform Network Change Listener
//! Listens for network interface, adapter, and IP routing changes:
//! - Windows: Win32 `NotifyAddrChange` + WinINet refresh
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

    #[repr(C)]
    #[derive(Default)]
    pub struct Overlapped {
        pub internal: usize,
        pub internal_high: usize,
        pub offset: u32,
        pub offset_high: u32,
        pub h_event: Handle,
    }

    pub const WAIT_OBJECT_0: u32 = 0;
    pub const WAIT_TIMEOUT: u32 = 258;
    pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;
    pub const ERROR_IO_PENDING: u32 = 997;
    pub const INVALID_HANDLE_VALUE: isize = -1;

    #[link(name = "iphlpapi")]
    extern "system" {
        pub fn NotifyAddrChange(handle: *mut Handle, overlapped: *mut Overlapped) -> Dword;
        pub fn CancelIPChangeNotify(notify_overlapped: *const Overlapped) -> i32;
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
}

#[cfg(not(target_os = "windows"))]
fn probe_outbound_local_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip().to_string())
}

pub struct NetworkChangeListener {
    #[cfg_attr(target_os = "android", allow(dead_code))]
    sysproxy: SystemProxyManager,
    telemetry: Option<TelemetryTracker>,
    running: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    stop_event: Arc<Mutex<Option<usize>>>,
}

impl NetworkChangeListener {
    pub fn new(sysproxy: SystemProxyManager) -> Self {
        Self {
            sysproxy,
            telemetry: None,
            running: Arc::new(AtomicBool::new(false)),
            #[cfg(target_os = "windows")]
            stop_event: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_telemetry(sysproxy: SystemProxyManager, telemetry: TelemetryTracker) -> Self {
        Self {
            sysproxy,
            telemetry: Some(telemetry),
            running: Arc::new(AtomicBool::new(false)),
            #[cfg(target_os = "windows")]
            stop_event: Arc::new(Mutex::new(None)),
        }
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
                        // If stop() was already called before stop_h was published, signal immediately
                        if !listener.running.load(Ordering::SeqCst) {
                            unsafe { SetEvent(stop_h) };
                        }
                    }

                    // Heap-pin Overlapped for stable address during async Win32 IRP
                    let mut overlapped = Box::new(Overlapped {
                        h_event: change_h,
                        ..Default::default()
                    });

                    let handles = [stop_h, change_h];
                    let mut pending_notify = false;
                    let mut active_handle_out: Handle = std::ptr::null_mut();

                    let close_notify_handle = |h: &mut Handle| {
                        if !h.is_null() && (*h as isize) != INVALID_HANDLE_VALUE {
                            unsafe {
                                CloseHandle(*h);
                            }
                        }
                        *h = std::ptr::null_mut();
                    };

                    while listener.running.load(Ordering::SeqCst) {
                        unsafe {
                            if !pending_notify {
                                close_notify_handle(&mut active_handle_out);
                                ResetEvent(change_h);
                                overlapped.internal = 0;
                                overlapped.internal_high = 0;
                                overlapped.offset = 0;
                                overlapped.offset_high = 0;
                                overlapped.h_event = change_h;

                                let mut handle_out: Handle = std::ptr::null_mut();
                                let rc = NotifyAddrChange(&mut handle_out, &mut *overlapped);
                                if rc == ERROR_IO_PENDING {
                                    active_handle_out = handle_out;
                                    pending_notify = true;
                                } else if rc == 0 {
                                    active_handle_out = handle_out;
                                    close_notify_handle(&mut active_handle_out);
                                    if let Some(ref t) = listener.telemetry {
                                        t.record_network_change();
                                    }
                                    if listener.sysproxy.is_active() {
                                        let _ = SystemProxyManager::refresh_wininet();
                                    }
                                    continue;
                                } else {
                                    tracing::warn!(
                                        code = rc,
                                        "NotifyAddrChange returned unexpected status; backing off"
                                    );
                                    let wait_stop =
                                        WaitForMultipleObjects(1, handles.as_ptr(), 0, 2000);
                                    if wait_stop == WAIT_OBJECT_0 || wait_stop == WAIT_FAILED {
                                        break;
                                    }
                                    continue;
                                }
                            }

                            let wait_res = WaitForMultipleObjects(2, handles.as_ptr(), 0, 3000);

                            if wait_res == WAIT_OBJECT_0 {
                                break;
                            } else if wait_res == WAIT_OBJECT_0 + 1 {
                                pending_notify = false;
                                close_notify_handle(&mut active_handle_out);
                                if let Some(ref t) = listener.telemetry {
                                    t.record_network_change();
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
                    }

                    // CRITICAL: Cancel any pending async kernel IRP BEFORE freeing `overlapped` or `change_h`
                    if pending_notify {
                        unsafe {
                            let _ = CancelIPChangeNotify(&*overlapped);
                        }
                    }
                    close_notify_handle(&mut active_handle_out);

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
                    drop(overlapped);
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
}
