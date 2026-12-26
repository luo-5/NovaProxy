import { addPluginListener, invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AndroidInstalledApp,
  AppReleaseCheckResult,
  AppSettings,
  AppUpdateInstallResult,
  AppUpdateProgress,
  ComponentsHealth,
  CoreBinaryStatus,
  CoreLogEntry,
  CoreStartRequest,
  CoreStatusInfo,
  CoreType,
  CoreUpdateCheckResult,
  CoreUpdateResult,
  DiagnosticBundleResult,
  DnsSettings,
  FailoverEvent,
  HealthAlertEvent,
  HelperServiceInfo,
  LatencyTestMode,
  LocalConfigImportResult,
  LogFileInfo,
  LogLevel,
  NodeExitCheckReport,
  NodeGroup,
  PendingDeepLink,
  PlatformInfo,
  ProxyNode,
  RoutingSettings,
  RuleItem,
  RuleSimulationInput,
  RuleSimulationResult,
  SceneGroup,
  SceneSwitchResult,
  SceneTargetMode,
  ServiceState,
  Subscription,
  SubscriptionParseReport,
  SysProxySnapshot,
  TelemetrySummary,
  TrafficStatsSummary,
  UrlSchemeStatus,
  WintunStatus,
} from "../types/bindings";

export type {
  AndroidInstalledApp,
  AndroidProxyAppMode,
  AmneziaWgConfig,
  AnyTlsConfig,
  AppReleaseCheckResult,
  AppSettings,
  AppUpdateInstallResult,
  AppUpdateProgress,
  CapabilityRule,
  ComponentsHealth,
  CoreBinaryStatus,
  CoreCapabilities,
  CoreLifecycleState,
  CoreLogEntry,
  CoreSelection,
  CoreStartRequest,
  CoreStartSample,
  CoreStatusInfo,
  CoreType,
  CoreUpdateCheckResult,
  CoreUpdateResult,
  CrashSample,
  DiagnosticBundleResult,
  DnsSettings,
  DnsStrategy,
  FrontendErrorSample,
  GroupType,
  HelperServiceInfo,
  HttpConfig,
  Hysteria2Config,
  HysteriaConfig,
  InsightSeverity,
  LatencyRecord,
  LatencyTestMode,
  LocalConfigImportResult,
  LogFileInfo,
  LogLevel,
  LogStream,
  MasqueConfig,
  MieruConfig,
  MultiplexConfig,
  NaiveConfig,
  NodeExitCheckReport,
  NodeGroup,
  OptimizationInsight,
  PendingDeepLink,
  PlatformInfo,
  ProtocolConfig,
  ProtocolLatencyStats,
  ProtocolType,
  ProxyNode,
  RealityConfig,
  RoutingMode,
  RoutingSettings,
  RuleAction,
  RuleEvaluationStep,
  RuleItem,
  RuleSimulationInput,
  RuleSimulationResult,
  RuleType,
  SceneGroup,
  SceneSwitchResult,
  SceneTargetMode,
  ServiceCheckStatus,
  ServiceReachabilityItem,
  ServiceState,
  ShadowTlsConfig,
  ShadowsocksConfig,
  ShadowsocksRConfig,
  SnellConfig,
  Socks5Config,
  SshConfig,
  Subscription,
  SubscriptionFormat,
  SubscriptionParseReport,
  SubscriptionUserInfo,
  SudokuConfig,
  SysProxySnapshot,
  TailscaleConfig,
  TelemetrySummary,
  ThroughputCheckResult,
  TlsConfig,
  TorConfig,
  TrafficDailyRecord,
  TrafficDelta,
  TrafficSnapshot,
  TrafficStatsSummary,
  TransportConfig,
  TransportKind,
  TrustTunnelConfig,
  TunSettings,
  TuicConfig,
  UrlSchemeStatus,
  VlessConfig,
  VmessConfig,
  WintunStatus,
  WireGuardConfig,
} from "../types/bindings";

export interface AndroidVpnStatus {
  running: boolean;
  rootModeActive?: boolean;
  prepared: boolean;
  nativeLibDir: string | null;
  rxBytes: number;
  txBytes: number;
}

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

async function trackedInvoke<T>(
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

/**
 * Type-safe Tauri IPC wrapper
 */
export async function getAppVersion(): Promise<string> {
  return await trackedInvoke<string>("get_app_version");
}

export async function getPlatformInfo(): Promise<PlatformInfo> {
  return await trackedInvoke<PlatformInfo>("get_platform_info");
}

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
  return await trackedInvoke<CoreStatusInfo>("core_status");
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

export async function onAndroidVpnPluginEvent<T>(
  eventName: string,
  handler: (payload: T) => void
): Promise<UnlistenFn> {
  const listener = await addPluginListener<T>("android-vpn", eventName, handler);
  return () => {
    void listener.unregister();
  };
}

// ==================== Phase P2: Share Links, Subscriptions & QR Code ====================

export async function parseLink(uri: string): Promise<ProxyNode> {
  return await trackedInvoke<ProxyNode>("parse_link", { uri });
}

export async function exportNodeLink(node: ProxyNode): Promise<string> {
  return await trackedInvoke<string>("export_node_link", { node });
}

export async function parseSubscriptionText(
  content: string
): Promise<SubscriptionParseReport> {
  return await trackedInvoke<SubscriptionParseReport>("parse_subscription_text", {
    content,
  });
}

export async function importClipboardNodes(
  content: string
): Promise<SubscriptionParseReport> {
  return await trackedInvoke<SubscriptionParseReport>("import_clipboard_nodes", {
    content,
  });
}

export async function listNodes(subscriptionId?: string): Promise<ProxyNode[]> {
  return await trackedInvoke<ProxyNode[]>("list_nodes", { subscriptionId });
}

export async function upsertNode(node: ProxyNode): Promise<ProxyNode> {
  return await trackedInvoke<ProxyNode>("upsert_node", { node });
}

export async function deleteNode(id: string): Promise<boolean> {
  return await trackedInvoke<boolean>("delete_node", { id });
}

export async function listSubscriptions(): Promise<Subscription[]> {
  return await trackedInvoke<Subscription[]>("list_subscriptions");
}

export type SubscriptionQuota = Pick<Subscription, "name" | "upload" | "download" | "total">;

export async function getSubscriptionQuota(id: string): Promise<SubscriptionQuota | null> {
  return await trackedInvoke<SubscriptionQuota | null>("get_subscription_quota", { id });
}

export async function upsertSubscription(
  subscription: Subscription
): Promise<Subscription> {
  return await trackedInvoke<Subscription>("upsert_subscription", { subscription });
}

export async function deleteSubscription(id: string): Promise<boolean> {
  return await trackedInvoke<boolean>("delete_subscription", { id });
}

export async function refreshSubscription(
  id: string
): Promise<SubscriptionParseReport> {
  return await trackedInvoke<SubscriptionParseReport>("refresh_subscription", { id });
}

export async function encodeNodeQr(node: ProxyNode): Promise<string> {
  return await trackedInvoke<string>("encode_node_qr", { node });
}

export async function decodeQrImageBase64(
  imageBase64: string
): Promise<string[]> {
  return await trackedInvoke<string[]>("decode_qr_image_base64", { imageBase64 });
}

export async function scanScreenQr(): Promise<string[]> {
  return await trackedInvoke<string[]>("scan_screen_qr");
}

export interface AndroidQrScanResult {
  content: string;
  cancelled: boolean;
}

export async function readNativeClipboardText(): Promise<string> {
  return await trackedInvoke<string>("read_clipboard_text");
}

export async function writeNativeClipboardText(text: string): Promise<void> {
  return await trackedInvoke<void>("write_clipboard_text", { text });
}

export async function scanMobileQr(): Promise<AndroidQrScanResult> {
  return await trackedInvoke<AndroidQrScanResult>("scan_mobile_qr");
}

export async function pickMobileQrImage(): Promise<AndroidQrScanResult> {
  return await trackedInvoke<AndroidQrScanResult>("pick_mobile_qr_image");
}

// ==================== Phase P3: Routing, DNS & Config Generation ====================

export async function getRoutingSettings(): Promise<RoutingSettings> {
  return await trackedInvoke<RoutingSettings>("get_routing_settings");
}

export async function saveRoutingSettings(
  settings: RoutingSettings
): Promise<RoutingSettings> {
  return await trackedInvoke<RoutingSettings>("save_routing_settings", { settings });
}

export async function getDefaultSceneGroups(): Promise<SceneGroup[]> {
  return await trackedInvoke<SceneGroup[]>("get_default_scene_groups");
}

export async function switchSceneGroupTarget(
  sceneId: string,
  targetMode: SceneTargetMode,
  targetNodeId?: string | null,
  targetGroupId?: string | null
): Promise<SceneSwitchResult> {
  return await trackedInvoke<SceneSwitchResult>("switch_scene_group_target", {
    sceneId,
    targetMode,
    targetNodeId: targetNodeId ?? null,
    targetGroupId: targetGroupId ?? null,
  });
}

export async function listRoutingRules(): Promise<RuleItem[]> {
  return await trackedInvoke<RuleItem[]>("list_routing_rules");
}

export async function upsertRoutingRule(rule: RuleItem): Promise<RuleItem> {
  return await trackedInvoke<RuleItem>("upsert_routing_rule", { rule });
}

export async function deleteRoutingRule(id: string): Promise<boolean> {
  return await trackedInvoke<boolean>("delete_routing_rule", { id });
}

export async function reorderRoutingRules(ids: string[]): Promise<void> {
  return await trackedInvoke<void>("reorder_routing_rules", { ids });
}

export async function getDnsSettings(): Promise<DnsSettings> {
  return await trackedInvoke<DnsSettings>("get_dns_settings");
}

export async function saveDnsSettings(
  settings: DnsSettings
): Promise<DnsSettings> {
  return await trackedInvoke<DnsSettings>("save_dns_settings", { settings });
}

export async function generateConfig(
  coreType?: CoreType,
  activeNodeId?: string
): Promise<string> {
  return await trackedInvoke<string>("generate_config", { coreType, activeNodeId });
}

// ==================== Phase P4: System Proxy, TUN & Deep Links ====================

export async function getSysproxyStatus(): Promise<SysProxySnapshot> {
  return await trackedInvoke<SysProxySnapshot>("get_sysproxy_status");
}

export async function setSysproxy(
  enabled: boolean
): Promise<SysProxySnapshot> {
  return await trackedInvoke<SysProxySnapshot>("set_sysproxy", { enabled });
}

export async function isProcessElevated(): Promise<boolean> {
  return await trackedInvoke<boolean>("is_process_elevated");
}

export async function requestAdminRelaunch(
  enableTun?: boolean,
  autoConnect?: boolean
): Promise<void> {
  return await trackedInvoke<void>("request_admin_relaunch", {
    enableTun,
    autoConnect,
  });
}

export async function getAutostartStatus(): Promise<boolean> {
  return await trackedInvoke<boolean>("get_autostart_status");
}

export async function setAutostartStatus(enabled: boolean): Promise<boolean> {
  return await trackedInvoke<boolean>("set_autostart_status", { enabled });
}

export async function handleDeepLinkUrl(
  uri: string
): Promise<PendingDeepLink | null> {
  return await trackedInvoke<PendingDeepLink | null>("handle_deep_link_url", { uri });
}

export async function takePendingDeepLinks(): Promise<PendingDeepLink[]> {
  return await trackedInvoke<PendingDeepLink[]>("take_pending_deep_links");
}

export async function confirmDeepLinkSubscription(
  ticketId: string,
  allowInsecureHttp = false
): Promise<Subscription> {
  return await trackedInvoke<Subscription>("confirm_deep_link_subscription", {
    ticketId,
    allowInsecureHttp,
  });
}

export async function cancelDeepLinkSubscription(
  ticketId: string
): Promise<boolean> {
  return await trackedInvoke<boolean>("cancel_deep_link_subscription", {
    ticketId,
  });
}

// ==================== Phase P5: App Settings, Latency & Traffic ====================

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

export async function getAppSettings(): Promise<AppSettings> {
  return await trackedInvoke<AppSettings>("get_app_settings");
}

export async function saveAppSettings(
  settings: AppSettings
): Promise<AppSettings> {
  return await trackedInvoke<AppSettings>("save_app_settings", { settings });
}

let settingsPatchChain: Promise<unknown> = Promise.resolve();

/**
 * Serialized partial update against backend `patch_app_settings` (F-02):
 * eliminates stale frontend snapshots overwriting `active_node_id` or concurrent edits.
 */
export function patchAppSettings(
  patch: Partial<AppSettings>
): Promise<AppSettings> {
  const run = settingsPatchChain.then(() =>
    trackedInvoke<AppSettings>("patch_app_settings", { patch })
  );
  settingsPatchChain = run.catch(() => {});
  return run;
}

export async function testNodeLatency(
  id: string,
  mode?: LatencyTestMode,
  testUrl?: string
): Promise<number | null> {
  return await trackedInvoke<number | null>("test_node_latency", {
    id,
    mode,
    testUrl,
  });
}

export async function testAllNodesLatency(
  mode?: LatencyTestMode,
  testUrl?: string
): Promise<[string, number | null][]> {
  return await trackedInvoke<[string, number | null][]>("test_all_nodes_latency", {
    mode,
    testUrl,
  });
}

export async function listGroups(resolveMembers = false): Promise<NodeGroup[]> {
  return trackedInvoke<NodeGroup[]>("list_groups", { resolveMembers });
}

export function savePolicyGroup(group: NodeGroup) {
  return trackedInvoke<NodeGroup>("upsert_node_group", { group });
}

export function removePolicyGroup(id: string) {
  return trackedInvoke<void>("delete_node_group", { id });
}

export function previewPolicyMembers(group: NodeGroup) {
  return trackedInvoke<string[]>("preview_node_group_members", { group });
}

export type PolicySelections = Record<string, { now: string; delay: number | null }>;

export function getPolicySelections() {
  return trackedInvoke<PolicySelections>("get_group_runtime_selection");
}

export async function selectActiveNode(id: string): Promise<void> {
  return await trackedInvoke<void>("select_active_node", { id });
}

export async function getCoreTraffic(): Promise<CoreTraffic> {
  return await trackedInvoke<CoreTraffic>("get_core_traffic");
}

export async function getCoreConnections(): Promise<CoreConnectionsReport> {
  // Cores differ in how they encode absent fields and numeric ports.
  const raw = await trackedInvoke<CoreConnectionsReport | null>("get_core_connections");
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
  return { connections, uploadTotal: bytes(raw?.uploadTotal), downloadTotal: bytes(raw?.downloadTotal) };
}

export async function closeCoreConnection(id?: string): Promise<void> {
  return await trackedInvoke<void>("close_core_connection", { id });
}

export async function checkDatabaseIntegrity(): Promise<boolean> {
  return await trackedInvoke<boolean>("check_database_integrity");
}

export async function backupDatabase(targetPath: string): Promise<void> {
  return await trackedInvoke<void>("backup_database", { targetPath });
}

export async function exportDiagnosticsReport(): Promise<Record<string, unknown>> {
  return await trackedInvoke<Record<string, unknown>>("export_diagnostics_report");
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
    component,
    message,
  }).catch(() => {});
}

export async function exportDiagnosticBundle(): Promise<DiagnosticBundleResult> {
  return await trackedInvoke<DiagnosticBundleResult>("export_diagnostic_bundle");
}

export async function prepareAndroidVpn(): Promise<boolean> {
  return await trackedInvoke<boolean>("prepare_android_vpn");
}

export async function getAndroidVpnStatus(): Promise<AndroidVpnStatus> {
  return await trackedInvoke<AndroidVpnStatus>("get_android_vpn_status");
}

export async function checkAndroidRootAvailable(
  forceRefresh?: boolean
): Promise<boolean> {
  return await trackedInvoke<boolean>("check_android_root_available", {
    forceRefresh,
  });
}

export async function cleanupAndroidRootRules(): Promise<boolean> {
  return await trackedInvoke<boolean>("cleanup_android_root_rules");
}

export async function listAndroidInstalledApps(): Promise<AndroidInstalledApp[]> {
  return await trackedInvoke<AndroidInstalledApp[]>("list_android_installed_apps");
}

export async function takeAndroidPendingTileAction(): Promise<string | null> {
  return await trackedInvoke<string | null>("take_android_pending_tile_action");
}

export async function getServiceStatus(): Promise<ServiceState> {
  return await trackedInvoke<ServiceState>("get_service_status");
}

export async function getHelperServiceInfo(): Promise<HelperServiceInfo> {
  return await trackedInvoke<HelperServiceInfo>("get_helper_service_info");
}

export async function installTunService(): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("install_tun_service");
}

export async function uninstallTunService(): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("uninstall_tun_service");
}

export async function checkWintunStatus(): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("check_wintun_status");
}

export async function grantTunCapabilities(): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("grant_tun_capabilities");
}

export async function getUrlSchemeStatus(): Promise<UrlSchemeStatus> {
  return await trackedInvoke<UrlSchemeStatus>("get_url_scheme_status");
}

export async function setClashUrlScheme(enabled: boolean): Promise<UrlSchemeStatus> {
  return await trackedInvoke<UrlSchemeStatus>("set_clash_url_scheme", { enabled });
}

export async function getCoreVersions(): Promise<CoreBinaryStatus[]> {
  return await trackedInvoke<CoreBinaryStatus[]>("get_core_versions");
}

export async function checkCoreUpdate(
  core: CoreType,
  useProxy?: boolean
): Promise<CoreUpdateCheckResult> {
  return await trackedInvoke<CoreUpdateCheckResult>("check_core_update", {
    core,
    useProxy,
  });
}

export async function installCoreUpdate(
  core: CoreType,
  useProxy?: boolean
): Promise<CoreUpdateResult> {
  return await trackedInvoke<CoreUpdateResult>("install_core_update", {
    core,
    useProxy,
  });
}

export async function getComponentsHealth(): Promise<ComponentsHealth> {
  return await trackedInvoke<ComponentsHealth>("get_components_health");
}

export async function installWintunDriver(
  useProxy?: boolean
): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("install_wintun_driver", { useProxy });
}

export async function checkAppUpdate(
  useProxy?: boolean
): Promise<AppReleaseCheckResult> {
  return await trackedInvoke<AppReleaseCheckResult>("check_app_update", { useProxy });
}

export async function downloadAndInstallAppUpdate(
  useProxy?: boolean
): Promise<AppUpdateInstallResult> {
  return await trackedInvoke<AppUpdateInstallResult>("download_and_install_app_update", {
    useProxy,
  });
}

export async function cancelAppUpdateDownload(): Promise<void> {
  return await trackedInvoke<void>("cancel_app_update_download");
}

export function onAppUpdateProgress(
  handler: (progress: AppUpdateProgress) => void
): Promise<UnlistenFn> {
  return listen<AppUpdateProgress>("app://update-progress", (event) => {
    handler(event.payload);
  });
}

export async function importConfigFile(
  path: string
): Promise<LocalConfigImportResult> {
  return await trackedInvoke<LocalConfigImportResult>("import_config_file", { path });
}

export async function importConfigContent(
  fileName: string,
  content: string
): Promise<LocalConfigImportResult> {
  return await trackedInvoke<LocalConfigImportResult>("import_config_content", {
    fileName,
    content,
  });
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

export async function checkNodeExitHealth(
  nodeId: string,
  includeSpeedTest?: boolean
): Promise<NodeExitCheckReport> {
  return await trackedInvoke<NodeExitCheckReport>("check_node_exit_health", {
    nodeId,
    includeSpeedTest: includeSpeedTest ?? false,
  });
}

export async function cancelNodeExitCheck(): Promise<void> {
  return await trackedInvoke<void>("cancel_node_exit_check");
}

export async function simulateRoutingRule(
  input: RuleSimulationInput
): Promise<RuleSimulationResult> {
  return await trackedInvoke<RuleSimulationResult>("simulate_routing_rule", { input });
}

export function onDeepLinkImport(
  handler: (pending: PendingDeepLink) => void
): Promise<UnlistenFn> {
  return listen<PendingDeepLink>("app://deep-link", (event) => {
    handler(event.payload);
  });
}
