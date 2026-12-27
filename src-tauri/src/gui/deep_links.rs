//! Queue startup links until AppState is available and route new links to the main window.
use std::sync::OnceLock;
use tauri::AppHandle;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::RuntimeHandles;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::{
    commands::{preview_deep_link_subscription, AppState},
    parser,
    system::{acquire_single_instance_with_retry, SingleInstanceOutcome},
};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::{Emitter, Manager};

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
    let trimmed = uri.trim().to_string();
    if trimmed.is_empty() {
        return;
    }
    let mut q = pending_deep_links_queue().lock();
    if !q.contains(&trimmed) {
        q.push(trimmed);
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

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn handle_incoming_deep_link(app: &AppHandle, uri: Option<String>) {
    focus_main_window(app);
    if let Some(raw_uri) = uri {
        let Some(state) = app.try_state::<AppState>() else {
            // B-08: AppState/DB not yet managed (warm startup race); buffer for frontend drain
            queue_pending_deep_link(raw_uri);
            return;
        };
        match preview_deep_link_subscription(&state.db, &state.deep_link_tickets, &raw_uri) {
            Ok(Some(pending)) => {
                let _ = app.emit("app://deep-link", &pending);
            }
            Ok(None) => {
                tracing::warn!(
                    "Ignored unrecognized deep-link URI: {}",
                    parser::redact_url_query(&raw_uri)
                );
            }
            Err(err) => {
                tracing::error!("Failed to parse deep-link subscription: {}", err);
            }
        }
    }
}
