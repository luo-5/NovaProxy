import { invoke } from "@tauri-apps/api/core";
import type { LogLevel } from "../../types/bindings";

const SLOW_IPC_THRESHOLD_MS = 1500;
let verboseIpcLoggingEnabled = false;
let isLoggingIpcEvent = false;

export function setVerboseIpcLoggingEnabled(enabled: boolean): void {
  verboseIpcLoggingEnabled = enabled;
}

export function sanitizeFrontendDiagnosticText(raw: unknown): string {
  const str =
    raw instanceof Error
      ? `${raw.name}: ${raw.message}`
      : typeof raw === "string"
      ? raw
      : String(raw);
  return str
    .replace(
      /-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)/gi,
      "-----BEGIN PRIVATE KEY-----\n***REDACTED***\n-----END PRIVATE KEY-----"
    )
    .replace(
      /\b([a-z][a-z0-9+.-]*:\/\/)([^@\s/]+@)?([^\s?#"'`]+)(\?[^\s#"'`]*)?/gi,
      (
        _match,
        scheme: string,
        auth: string | undefined,
        host: string,
        query: string | undefined
      ) => {
        const lower = scheme.toLowerCase();
        if (
          lower === "vmess://" ||
          lower === "vless://" ||
          lower === "trojan://" ||
          lower === "ss://" ||
          lower === "ssr://" ||
          lower === "hy2://" ||
          lower === "hysteria2://" ||
          lower === "hysteria://" ||
          lower === "tuic://" ||
          lower === "wireguard://" ||
          lower === "wg://" ||
          lower === "amneziawg://" ||
          lower === "awg://" ||
          lower === "anytls://" ||
          lower === "masque://" ||
          lower === "naive+https://" ||
          lower === "naive+quic://"
        ) {
          return `${scheme}***REDACTED***`;
        }
        return `${scheme}${auth ? "***@" : ""}${host}${query ? "?***REDACTED***" : ""}`;
      }
    )
    .replace(/\b(Bearer|Basic)\s+[^\s"',;]+/gi, "$1 ***REDACTED***")
    .replace(
      /(["']?\b(?:password|passwd|secret|clash_api_secret|token|access_token|refresh_token|id_token|api_key|api-key|apiKey|client_secret|auth|auth_key|auth_str|authorization|proxy-authorization|psk|pre_shared_key|preshared_key|pre-shared-key|private_key|private-key|privateKey|private_key_passphrase|passphrase|secretKey|uuid|obfs-password|obfs_password|short_id|short-id|shortId|pbk|sid|salamander|credentials?)\b["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s&,;}]+)/gi,
      (fullMatch, prefix: string, value: string) => {
        if (/^(?:Bearer|Basic)$/i.test(value)) {
          return fullMatch;
        }
        const quote =
          value.length >= 2 && (value[0] === '"' || value[0] === "'") && value[value.length - 1] === value[0]
            ? value[0]
            : "";
        return `${prefix}${quote}***REDACTED***${quote}`;
      }
    )
    .replace(
      /("id"\s*:\s*")([^"\r\n]{8,})(")/gi,
      (_match, prefix: string, value: string, suffix: string) =>
        /^\d+$/.test(value) || value === "***REDACTED***"
          ? `${prefix}${value}${suffix}`
          : `${prefix}***REDACTED***${suffix}`
    )
    .replace(
      /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
      "***UUID***"
    )
    .slice(0, 400);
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
  if (
    command === "log_frontend_event" ||
    !verboseIpcLoggingEnabled ||
    isLoggingIpcEvent
  ) {
    return args !== undefined
      ? await invoke<T>(command, args)
      : await invoke<T>(command);
  }
  const startedAt =
    typeof performance !== "undefined" ? performance.now() : Date.now();
  try {
    const result =
      args !== undefined
        ? await invoke<T>(command, args)
        : await invoke<T>(command);
    const durationMs = Math.round(
      (typeof performance !== "undefined" ? performance.now() : Date.now()) -
        startedAt
    );
    if (durationMs > SLOW_IPC_THRESHOLD_MS) {
      recordIpcDiagnostic("warn", `Slow IPC ${command} (${durationMs}ms)`);
    }
    return result;
  } catch (err) {
    const durationMs = Math.round(
      (typeof performance !== "undefined" ? performance.now() : Date.now()) -
        startedAt
    );
    recordIpcDiagnostic(
      "error",
      `IPC ${command} failed (${durationMs}ms): ${sanitizeFrontendDiagnosticText(err)}`
    );
    throw err;
  }
}
