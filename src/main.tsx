import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";
import "./styles/themes/index.css";
import "./i18n";
import { logFrontendEvent } from "./lib/ipc";

if (typeof window !== "undefined") {
  window.addEventListener("error", (ev) => {
    const detail = ev.error instanceof Error ? ev.error.stack || ev.error.message : ev.message;
    void logFrontendEvent(
      "error",
      "window.onerror",
      `${ev.message} (${ev.filename}:${ev.lineno}) ${detail ?? ""}`.trim()
    );
  });
  window.addEventListener("unhandledrejection", (ev) => {
    const reason =
      ev.reason instanceof Error
        ? `${ev.reason.name}: ${ev.reason.message}`
        : String(ev.reason);
    void logFrontendEvent("error", "unhandledrejection", reason);
  });
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
