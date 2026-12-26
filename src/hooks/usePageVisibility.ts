import { useSyncExternalStore } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { isTauriRuntime } from "../lib/runtime";

let nativeVisible = true;
const listeners = new Set<() => void>();
let stopListening: (() => void) | undefined;

export function readIsVisible(): boolean {
  return nativeVisible && (typeof document === "undefined" || document.visibilityState !== "hidden");
}

function listenForVisibility() {
  const notify = () => listeners.forEach((listener) => listener());
  document.addEventListener("visibilitychange", notify);
  window.addEventListener("blur", notify);
  window.addEventListener("focus", notify);

  // Some desktop WebViews stay "visible" when the OS window hides to tray.
  // Subscribe before reading startup state so tray clicks win over a stale IPC response.
  let disposed = false;
  let receivedEvent = false;
  let unlisten: (() => void) | undefined;
  if (isTauriRuntime() && !window.NovaAndroidTheme) {
    void listen<boolean>("app://window-visible", ({ payload }) => {
      if (disposed) return;
      receivedEvent = true;
      nativeVisible = payload;
      notify();
    }).then(async (stop) => {
      if (disposed) return stop();
      unlisten = stop;
      const visible = await getCurrentWindow().isVisible();
      if (!disposed && !receivedEvent) {
        nativeVisible = visible;
        notify();
      }
    }).catch(() => {
      // Fall back to the Page Visibility API on platforms without window IPC.
    });
  }

  return () => {
    disposed = true;
    document.removeEventListener("visibilitychange", notify);
    window.removeEventListener("blur", notify);
    window.removeEventListener("focus", notify);
    unlisten?.();
    nativeVisible = true;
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
