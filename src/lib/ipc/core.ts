import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  CoreLogEntry, CoreStartRequest, CoreStatusInfo, FailoverEvent, HealthAlertEvent,
  LogFileInfo, LogLevel, TelemetrySummary, TrafficStatsSummary,
} from "../../types/bindings";
import { sanitizeFrontendDiagnosticText } from "../diagnosticText";
import { dedupeInflight, trackedInvoke } from "./transport";

export async function getCoreDefaultConfig(mixedPort?: number): Promise<string> {
  return await trackedInvoke<string>("core_default_config", { mixedPort });
}

export async function coreStart(
  request?: Partial<CoreStartRequest>
): Promise<CoreStatusInfo> {
  return await trackedInvoke<CoreStatusInfo>("core_start", { request });
}

export async function coreStop(): Promise<CoreStatusInfo> {
  return await trackedInvoke<CoreStatusInfo>("core_stop");
}

export async function coreRestart(
  request?: Partial<CoreStartRequest>
): Promise<CoreStatusInfo> {
  return await trackedInvoke<CoreStatusInfo>("core_restart", { request });
}

export async function coreStatus(): Promise<CoreStatusInfo> {
  return await dedupeInflight("core_status", () =>
    trackedInvoke<CoreStatusInfo>("core_status")
  );
}

export async function coreLogs(
  sinceSeq?: number,
  limit?: number
): Promise<CoreLogEntry[]> {
  return await trackedInvoke<CoreLogEntry[]>("core_logs", { sinceSeq, limit });
}

export async function coreClearLogs(): Promise<void> {
  return await trackedInvoke<void>("core_clear_logs");
}

export async function setLiveLogStreamEnabled(enabled: boolean): Promise<void> {
  await invoke<void>("set_live_log_stream_enabled", { enabled }).catch(() => {});
}

export async function onCoreLog(
  handler: (entry: CoreLogEntry) => void
): Promise<UnlistenFn> {
  return await listen<CoreLogEntry>("core://log", (event) => {
    handler(event.payload);
  });
}

export async function onCoreStatusChange(
  handler: (status: CoreStatusInfo) => void
): Promise<UnlistenFn> {
  return await listen<CoreStatusInfo>("core://status", (event) => {
    handler(event.payload);
  });
}

export type FailoverEventPayload = FailoverEvent;

export async function onCoreFailover(
  handler: (event: FailoverEventPayload) => void
): Promise<UnlistenFn> {
  return await listen<FailoverEventPayload>("core://failover", (event) => {
    handler(event.payload);
  });
}

export async function onCoreHealthAlert(
  handler: (event: HealthAlertEvent) => void
): Promise<UnlistenFn> {
  return await listen<HealthAlertEvent>("core://health-alert", (event) => {
    handler(event.payload);
  });
}

export interface CoreTraffic {
  up: number;
  down: number;
}

export interface ConnectionMetadata {
  network?: string;
  type?: string;
  sourceIP?: string;
  destinationIP?: string;
  sourcePort?: string;
  destinationPort?: string;
  host?: string;
  dnsMode?: string;
  process?: string;
  processPath?: string;
}

export interface ConnectionItem {
  id: string;
  metadata: ConnectionMetadata;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rulePayload?: string;
}

export interface CoreConnectionsReport {
  downloadTotal: number;
  uploadTotal: number;
  connections: ConnectionItem[];
}

export async function getCoreTraffic(): Promise<CoreTraffic> {
  return await trackedInvoke<CoreTraffic>("get_core_traffic");
}

export async function getCoreConnections(expectedInstanceId?: number | null): Promise<CoreConnectionsReport> {
  // Cores differ in how they encode absent fields and numeric ports.
  const raw = await trackedInvoke<CoreConnectionsReport | null>("get_core_connections", { expectedInstanceId });
  // Legacy stopped snapshots can be null, and idle Mihomo sends a null list.
  if ((!raw && expectedInstanceId != null) || (raw && raw.connections !== null && !Array.isArray(raw.connections))) {
    throw new Error("连接列表格式异常");
  }
  const bytes = (v: unknown) => typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0;
  const connections: ConnectionItem[] = [];
  for (const row of Array.isArray(raw?.connections) ? raw.connections : []) {
    if (typeof row?.id !== "string" || !row.id.trim()) continue;
    const metadata: ConnectionMetadata = {};
    for (const key of ["network", "type", "sourceIP", "destinationIP", "host", "dnsMode", "process", "processPath"] as const) {
      const field = row.metadata?.[key];
      if (typeof field === "string") metadata[key] = field;
    }
    for (const key of ["sourcePort", "destinationPort"] as const) {
      const port = row.metadata?.[key];
      if (typeof port === "string" || typeof port === "number") metadata[key] = String(port);
    }
    connections.push({
      id: row.id,
      metadata,
      upload: bytes(row.upload),
      download: bytes(row.download),
      start: typeof row.start === "string" ? row.start : "",
      chains: Array.isArray(row.chains) ? row.chains.filter((v) => typeof v === "string") : [],
      rule: typeof row.rule === "string" ? row.rule : "",
      rulePayload: typeof row.rulePayload === "string" ? row.rulePayload : undefined,
    });
  }
  if (raw?.connections?.length && !connections.length) throw new Error("连接列表格式异常");
  return { connections, uploadTotal: bytes(raw?.uploadTotal), downloadTotal: bytes(raw?.downloadTotal) };
}

export async function closeCoreConnection(id?: string, expectedInstanceId?: number | null): Promise<void> {
  return await trackedInvoke<void>("close_core_connection", { id, expectedInstanceId });
}

export async function getTelemetrySummary(): Promise<TelemetrySummary> {
  return await trackedInvoke<TelemetrySummary>("get_telemetry_summary");
}

export async function getLogFiles(): Promise<LogFileInfo[]> {
  return await trackedInvoke<LogFileInfo[]>("get_log_files");
}

export async function readLogFile(
  fileName: string,
  tailLines?: number
): Promise<string> {
  return await trackedInvoke<string>("read_log_file", { fileName, tailLines });
}

export async function logFrontendEvent(
  level: LogLevel,
  component: string,
  message: string
): Promise<void> {
  await invoke<void>("log_frontend_event", {
    level,
    component: sanitizeFrontendDiagnosticText(component),
    message: sanitizeFrontendDiagnosticText(message),
  }).catch(() => {});
}

export async function openLogDirectory(): Promise<string> {
  return await trackedInvoke<string>("open_log_directory");
}

export async function getEffectiveRuntimeConfig(): Promise<string> {
  return await trackedInvoke<string>("get_effective_runtime_config");
}

export async function getTrafficStats(days?: number): Promise<TrafficStatsSummary> {
  return await trackedInvoke<TrafficStatsSummary>("get_traffic_stats", { days });
}

export async function clearTrafficStats(): Promise<void> {
  return await trackedInvoke<void>("clear_traffic_stats");
}
