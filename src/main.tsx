import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";
import "./styles/themes/index.css";
import "./i18n";
import {
  logFrontendEvent,
  sanitizeFrontendDiagnosticText,
  setVerboseIpcLoggingEnabled,
} from "./lib/ipc";
import { useAppStore } from "./stores/appStore";

const WINDOW_ERROR_COOLDOWN_MS = 2000;
const WINDOW_ERROR_BURST_WINDOW_MS = 10_000;
const WINDOW_ERROR_MAX_PER_WINDOW = 10;

function installVerboseWindowErrorCapture(): () => void {
  if (typeof window === "undefined") {
    return () => {};
  }

  let attached = false;
  const lastSeenByKey = new Map<string, number>();
  let burstWindowStart = 0;
  let burstCount = 0;

  const shouldForward = (key: string): boolean => {
    const now = Date.now();
    if (now - burstWindowStart >= WINDOW_ERROR_BURST_WINDOW_MS) {
      burstWindowStart = now;
      burstCount = 0;
    }
    if (burstCount >= WINDOW_ERROR_MAX_PER_WINDOW) {
      return false;
    }
    const prev = lastSeenByKey.get(key);
    if (prev !== undefined && now - prev < WINDOW_ERROR_COOLDOWN_MS) {
      return false;
    }
    if (lastSeenByKey.size > 64) {
      for (const [k, ts] of lastSeenByKey) {
        if (now - ts >= WINDOW_ERROR_COOLDOWN_MS) {
          lastSeenByKey.delete(k);
        }
      }
    }
    lastSeenByKey.set(key, now);
    burstCount += 1;
    return true;
  };

  const handleWindowError = (ev: ErrorEvent) => {
    const rawDetail =
      ev.error instanceof Error ? ev.error.stack || ev.error.message : ev.message;
    const loc = ev.filename ? ` (${ev.filename}:${ev.lineno})` : "";
    const summary = sanitizeFrontendDiagnosticText(
      `${ev.message}${loc} ${rawDetail ?? ""}`.trim()
    );
    if (!shouldForward(`error:${summary}`)) return;
    void logFrontendEvent("error", "window", summary);
  };

  const handleUnhandledRejection = (ev: PromiseRejectionEvent) => {
    const rawReason =
      ev.reason instanceof Error
        ? `${ev.reason.name}: ${ev.reason.message}`
        : String(ev.reason);
    const summary = sanitizeFrontendDiagnosticText(
      `UnhandledRejection: ${rawReason}`
    );
    if (!shouldForward(`rejection:${summary}`)) return;
    void logFrontendEvent("error", "window", summary);
  };

  const sync = (enabled: boolean) => {
    setVerboseIpcLoggingEnabled(enabled);
    if (enabled && !attached) {
      window.addEventListener("error", handleWindowError);
      window.addEventListener("unhandledrejection", handleUnhandledRejection);
      attached = true;
    } else if (!enabled && attached) {
      window.removeEventListener("error", handleWindowError);
      window.removeEventListener("unhandledrejection", handleUnhandledRejection);
      attached = false;
      lastSeenByKey.clear();
      burstCount = 0;
    }
  };

  sync(Boolean(useAppStore.getState().appSettings?.verbose_diagnostics));
  return useAppStore.subscribe((state) => {
    sync(Boolean(state.appSettings?.verbose_diagnostics));
  });
}

installVerboseWindowErrorCapture();

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
