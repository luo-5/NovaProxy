import { redactSensitiveText } from "./diagnosticText";

/** Wait for platform detection so a store build never starts a background GitHub check. */
export function supportsInAppUpdate(
  platform: { supports_in_app_update: boolean; distribution_channel: string } | null | undefined
): boolean {
  return platform?.supports_in_app_update === true && platform.distribution_channel === "standard";
}

export type AppUpdateStage =
  | "idle"
  | "checking"
  | "downloading"
  | "verifying"
  | "launching"
  | "permission_required"
  | "cancelled"
  | "failed";

export interface AppUpdateProgressPayload {
  stage: string;
  downloaded_bytes: number;
  total_bytes: number | null;
  percent: number | null;
  message?: string | null;
}

export interface AppUpdateInstallResultPayload {
  status: string;
  installer_path: string;
  sha256: string;
  target_install_dir?: string | null;
  will_exit: boolean;
  message: string;
}

export interface AppUpdateUiState {
  running: boolean;
  stage: AppUpdateStage;
  downloadedBytes: number;
  totalBytes: number | null;
  percent: number | null;
  error: string | null;
  notice: string | null;
}

export const INITIAL_APP_UPDATE_UI_STATE: AppUpdateUiState = {
  running: false,
  stage: "idle",
  downloadedBytes: 0,
  totalBytes: null,
  percent: null,
  error: null,
  notice: null,
};

export function normalizeVersionDisplay(ver: string): string {
  const trimmed = ver.trim();
  if (!trimmed) return "v0.0.0";
  return trimmed.startsWith("v") || trimmed.startsWith("V")
    ? `v${trimmed.slice(1)}`
    : `v${trimmed}`;
}

export function formatBytesMB(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "0 MB";
  if (bytes === 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) {
    return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function parseStage(raw: string): AppUpdateStage {
  switch (raw) {
    case "checking":
    case "downloading":
    case "verifying":
    case "launching":
    case "permission_required":
    case "cancelled":
    case "failed":
      return raw;
    default:
      return "downloading";
  }
}

export function reduceAppUpdateProgress(
  prev: AppUpdateUiState,
  event: AppUpdateProgressPayload
): AppUpdateUiState {
  const stage = parseStage(event.stage);
  const message = event.message == null ? null : redactSensitiveText(event.message);
  const terminal =
    stage === "failed" || stage === "cancelled" || stage === "permission_required";
  const isLaunching = stage === "launching";
  const nextDownloaded =
    event.downloaded_bytes > 0 || stage === "downloading"
      ? event.downloaded_bytes
      : prev.downloadedBytes;
  const nextTotal = event.total_bytes ?? prev.totalBytes;
  const nextPercent =
    event.percent ??
    (nextTotal && nextTotal > 0
      ? Math.min(100, Math.floor((nextDownloaded * 100) / nextTotal))
      : prev.percent);

  return {
    running: !terminal && !isLaunching,
    stage,
    downloadedBytes: nextDownloaded,
    totalBytes: nextTotal,
    percent: nextPercent,
    error: stage === "failed" ? message ?? prev.error : null,
    notice:
      stage === "permission_required" || stage === "launching" || stage === "cancelled"
        ? message ?? prev.notice
        : null,
  };
}

export function reduceAppUpdateInstallResult(
  prev: AppUpdateUiState,
  result: AppUpdateInstallResultPayload
): AppUpdateUiState {
  if (result.status === "permission_required") {
    return {
      ...prev,
      running: false,
      stage: "permission_required",
      percent: 100,
      error: null,
      notice: redactSensitiveText(result.message),
    };
  }
  return {
    ...prev,
    running: false,
    stage: "launching",
    percent: 100,
    error: null,
    notice: redactSensitiveText(result.message),
  };
}

export function reduceAppUpdateError(
  prev: AppUpdateUiState,
  err: unknown
): AppUpdateUiState {
  const msg = redactSensitiveText(err);
  const cancelled = msg.toLowerCase().includes("cancel");
  return {
    ...prev,
    running: false,
    stage: cancelled ? "cancelled" : "failed",
    error: cancelled ? null : msg,
    notice: cancelled ? msg : null,
  };
}

export function deriveVerboseDiagnosticsUiSummary(enabled: boolean): {
  effectiveLevel: "debug" | "info";
  rotationLabel: string;
  badge: string;
} {
  if (enabled) {
    return {
      effectiveLevel: "debug",
      rotationLabel: "10 MiB × 6",
      badge: "DEBUG · 10 MiB × 6",
    };
  }
  return {
    effectiveLevel: "info",
    rotationLabel: "4 MiB × 4",
    badge: "INFO · 4 MiB × 4",
  };
}

/**
 * Only cache complete update check results in sessionStorage. When a newer release
 * was discovered but SHA-256 checksum prefetch failed (`can_auto_install === false`),
 * leave it uncached so switching tabs or connecting the proxy can retry cleanly.
 */
export function shouldCacheAppUpdateCheck(res: {
  has_update: boolean;
  can_auto_install: boolean;
}): boolean {
  return !(res.has_update && !res.can_auto_install);
}

/**
 * Returns true when Dashboard should silently re-check updates once the core enters `running`
 * (either never checked yet, or a previous check saw an update without verified checksum metadata).
 */
export function shouldRetryAppUpdateOnConnect(
  info: { has_update: boolean; can_auto_install: boolean } | null
): boolean {
  return info === null || (info.has_update && !info.can_auto_install);
}

/** Share the result across StrictMode re-mounts and dashboard tab switches.
 * Keep the cache in the same lifetime as the store, never a timestamp without a result.
 */
export function createDashboardUpdateCheck<T extends { has_update: boolean; can_auto_install: boolean }>(
  load: () => Promise<T>,
  now = Date.now,
) {
  let inFlight: Promise<T> | undefined;
  let lastComplete: number | undefined;
  return (force: boolean, hasResult: boolean): Promise<T> | undefined => {
    if (inFlight) return inFlight;
    const age = lastComplete === undefined ? Infinity : now() - lastComplete;
    if (!force && hasResult && age >= 0 && age < 30 * 60 * 1000) return;
    lastComplete = undefined;
    inFlight = load()
      .then((result) => {
        if (shouldCacheAppUpdateCheck(result)) lastComplete = now();
        return result;
      })
      .finally(() => { inFlight = undefined; });
    return inFlight;
  };
}
