//! Queue startup links until AppState is available and route new links to the main window.
use std::sync::OnceLock;
use tauri::AppHandle;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::RuntimeHandles;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::system::{acquire_single_instance_with_retry, SingleInstanceOutcome};
#[cfg(not(target_os = "android"))]
use tauri::Emitter;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::Manager;

pub(crate) fn release_single_instance_lock(app: &AppHandle) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Some(handles) = app.try_state::<RuntimeHandles>() {
        if let Some(guard) = handles.single_instance.lock().as_ref() {
            guard.release_lock();
        }
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = app;
}

pub(crate) fn reacquire_single_instance_lock(app: &AppHandle) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Some(handles) = app.try_state::<RuntimeHandles>() {
        let mut slot = handles.single_instance.lock();
        let needs_reacquire = slot.as_ref().map(|g| g.listen_port() == 0).unwrap_or(true);
        if needs_reacquire {
            let cb_handle = handles.deep_link_handle.clone();
            if let Ok(SingleInstanceOutcome::Primary(guard)) = acquire_single_instance_with_retry(
                &handles.app_data_dir,
                None,
                false,
                move |incoming_uri| {
                    if let Some(app) = cb_handle.get() {
                        handle_incoming_deep_link(app, incoming_uri);
                    }
                },
            ) {
                *slot = Some(guard);
            }
        }
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = app;
}

static PENDING_DEEP_LINKS: OnceLock<parking_lot::Mutex<Vec<String>>> = OnceLock::new();

fn pending_deep_links_queue() -> &'static parking_lot::Mutex<Vec<String>> {
    PENDING_DEEP_LINKS.get_or_init(|| parking_lot::Mutex::new(Vec::new()))
}

pub(crate) fn queue_pending_deep_link(uri: String) {
    let trimmed = uri.trim();
    if crate::system::parse_deep_link(trimmed).is_none() {
        return;
    }
    let mut q = pending_deep_links_queue().lock();
    if !q.iter().any(|link| link == trimmed) {
        if q.len() >= crate::service::tickets::MAX_DEEP_LINK_TICKETS {
            q.remove(0);
        }
        q.push(trimmed.to_owned());
    }
}

pub(crate) fn drain_pending_deep_links() -> Vec<String> {
    let mut q = pending_deep_links_queue().lock();
    std::mem::take(&mut *q)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn focus_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        if win.show().is_ok() {
            let _ = win.emit("app://window-visible", true);
        }
        let _ = win.set_focus();
    }
}

#[cfg(not(target_os = "android"))]
pub(super) fn handle_incoming_deep_link(app: &AppHandle, uri: Option<String>) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    focus_main_window(app);
    if let Some(raw_uri) = uri {
        // A managed AppState does not mean the webview has subscribed. Keep
        // the link in the native queue until the frontend actually drains it.
        queue_pending_deep_link(raw_uri);
        let _ = app.emit("app://deep-link", ());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_events_preserve_distinct_links_and_drain_once() {
        let first = "novaproxy://install-config?url=https://example.org/a";
        let second = "clash://install-config?url=https://example.org/A";
        queue_pending_deep_link(first.into());
        queue_pending_deep_link(format!(" {first} "));
        queue_pending_deep_link(second.into());
        // Invalid arrivals must not evict a valid link before the webview mounts.
        for i in 0..crate::service::tickets::MAX_DEEP_LINK_TICKETS {
            queue_pending_deep_link(format!("novaproxy://install-config?url=https://:{i}"));
        }
        queue_pending_deep_link(format!("{second}{}", "a".repeat(16 * 1024)));
        assert_eq!(drain_pending_deep_links(), [first, second]);
        assert!(drain_pending_deep_links().is_empty());
    }
}
