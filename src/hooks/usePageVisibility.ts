import { useSyncExternalStore } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { isTauriRuntime } from "../lib/runtime";

let nativeVisible: boolean | undefined;
const listeners = new Set<() => void>();
let stopListening: (() => void) | undefined;

function usesNativeVisibility() {
  return isTauriRuntime() && !window.NovaAndroidTheme;
}

export function readIsVisible(): boolean {
  // At desktop startup the document can be "visible" while the window opens in the tray.
  const visible = nativeVisible ?? !usesNativeVisibility();
  return visible && (typeof document === "undefined" || document.visibilityState !== "hidden");
}

function listenForVisibility() {
  const notify = () => listeners.forEach((listener) => listener());

  // Some desktop WebViews stay "visible" when the OS window hides to tray.
  // Subscribe before reading startup state so tray clicks win over a stale IPC response.
  let disposed = false;
  let receivedEvent = false;
  let visibilityEpoch = 0;
  let recheckInFlight = false;
  let unlisten: (() => void) | undefined;

  const maybeRefreshNativeVisibility = () => {
    if (
      disposed ||
      recheckInFlight ||
      !usesNativeVisibility() ||
      nativeVisible !== false ||
      (typeof document !== "undefined" && document.visibilityState === "hidden")
    ) {
      return;
    }
    const checkEpoch = visibilityEpoch;
    recheckInFlight = true;
    void getCurrentWindow()
      .isVisible()
      .then((visible) => {
        if (!disposed && checkEpoch === visibilityEpoch && visible && !nativeVisible) {
          nativeVisible = true;
          notify();
        }
      })
      .catch(() => undefined)
      .finally(() => {
        recheckInFlight = false;
      });
  };

  const onFocusOrVisible = () => {
    notify();
    maybeRefreshNativeVisibility();
  };

  document.addEventListener("visibilitychange", onFocusOrVisible);
  window.addEventListener("blur", notify);
  window.addEventListener("focus", onFocusOrVisible);

  if (usesNativeVisibility()) {
    void listen<boolean>("app://window-visible", ({ payload }) => {
      if (disposed) return;
      visibilityEpoch += 1;
      receivedEvent = true;
      nativeVisible = payload;
      notify();
    }).then(async (stop) => {
      if (disposed) return stop();
      unlisten = stop;
      const checkEpoch = visibilityEpoch;
      const visible = await getCurrentWindow().isVisible();
      if (!disposed && !receivedEvent && checkEpoch === visibilityEpoch) {
        nativeVisible = visible;
        notify();
      }
    }).catch(() => {
      // Fall back to the Page Visibility API on platforms without window IPC.
      if (!disposed && !receivedEvent) {
        nativeVisible = true;
        notify();
      }
    });
  }

  return () => {
    disposed = true;
    document.removeEventListener("visibilitychange", onFocusOrVisible);
    window.removeEventListener("blur", notify);
    window.removeEventListener("focus", onFocusOrVisible);
    unlisten?.();
    nativeVisible = undefined;
  };
}

export function subscribeVisibility(listener: () => void) {
  if (listeners.size === 0) stopListening = listenForVisibility();
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      stopListening?.();
      stopListening = undefined;
    }
  };
}

export function usePageVisibility(): boolean {
  return useSyncExternalStore(subscribeVisibility, readIsVisible, readIsVisible);
}

/** Cancel even before React commits its effect cleanup after a visibility change. */
export function visibleInterval(callback: () => void, ms: number) {
  let timer: ReturnType<typeof setInterval> | undefined;
  const stop = () => {
    if (timer !== undefined) clearInterval(timer);
    timer = undefined;
  };
  const update = () => {
    if (!readIsVisible()) stop();
    else if (timer === undefined) timer = setInterval(callback, ms);
  };
  const unsubscribe = subscribeVisibility(update);
  update();
  return () => {
    unsubscribe();
    stop();
  };
}
