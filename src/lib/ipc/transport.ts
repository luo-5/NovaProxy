import { invoke } from "@tauri-apps/api/core";
import i18n from "../../i18n";
import { localizeSelectionError } from "../coreSelection";
import type { LogLevel } from "../../types/bindings";
import { redactSensitiveText, sanitizeFrontendDiagnosticText } from "../diagnosticText";

export { sanitizeFrontendDiagnosticText };

const SLOW_IPC_THRESHOLD_MS = 1500;
let verboseIpcLoggingEnabled = false;
let isLoggingIpcEvent = false;

export function setVerboseIpcLoggingEnabled(enabled: boolean): void {
  verboseIpcLoggingEnabled = enabled;
}

function recordIpcDiagnostic(level: LogLevel, message: string): void {
  if (!verboseIpcLoggingEnabled || isLoggingIpcEvent) return;
  isLoggingIpcEvent = true;
  Promise.resolve(
    invoke<void>("log_frontend_event", {
      level,
      component: "ipc",
      message,
    })
  )
    .catch(() => {})
    .finally(() => {
      isLoggingIpcEvent = false;
    });
}

export async function trackedInvoke<T>(
  command: string,
  args?: Record<string, unknown>
): Promise<T> {
  const trace = command !== "log_frontend_event" && verboseIpcLoggingEnabled && !isLoggingIpcEvent;
  const now = () => typeof performance !== "undefined" ? performance.now() : Date.now();
  const startedAt = trace ? now() : 0;
  try {
    const result = args !== undefined ? await invoke<T>(command, args) : await invoke<T>(command);
    if (trace) {
      const durationMs = Math.round(now() - startedAt);
      if (durationMs > SLOW_IPC_THRESHOLD_MS) {
        recordIpcDiagnostic("warn", `Slow IPC ${command} (${durationMs}ms)`);
      }
    }
    return result;
  } catch (err) {
    if (trace) {
      const durationMs = Math.round(now() - startedAt);
      recordIpcDiagnostic(
        "error",
        `IPC ${command} failed (${durationMs}ms): ${sanitizeFrontendDiagnosticText(err)}`
      );
    }
    // Normal Tauri failures are strings. Do not let an exception with a raw
    // stack, cause or attached payload escape into a component's error state.
    throw localizeSelectionError(redactSensitiveText(err), i18n.t);
  }
}
