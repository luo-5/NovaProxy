import React, { useEffect, useRef, useState, useMemo, useCallback } from "react";
import { useTranslation } from "react-i18next";
import {
  Terminal,
  Play,
  Square,
  RotateCcw,
  Trash2,
  Code2,
  Copy,
  Check,
  Search,
  Pause,
  ArrowDownCircle,
  Activity,
  Download,
  RefreshCw,
  AlertTriangle,
  FileText,
  Sparkles,
  CheckCircle2,
  FolderOpen,
  Eye,
  ChevronDown,
  ChevronUp,
} from "lucide-react";
import {
  coreClearLogs,
  coreLogs,
  coreRestart,
  coreStart,
  coreStatus,
  coreStop,
  exportDiagnosticBundle,
  getAppSettings,
  getCoreDefaultConfig,
  getEffectiveRuntimeConfig,
  getLogFiles,
  getTelemetrySummary,
  logFrontendEvent,
  onCoreLog,
  onCoreStatusChange,
  openLogDirectory,
  readLogFile,
  type AppSettings,
  type CoreLogEntry,
  type CoreStatusInfo,
  type CoreType,
  type LogFileInfo,
  type LogLevel,
  type TelemetrySummary,
} from "../lib/ipc";
import { formatBytes } from "../lib/utils";
import { useAppStore } from "../stores/appStore";
import { writeClipboardText } from "../lib/clipboard";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { MobileSheet } from "../components/MobileSheet";
import { usePageVisibility } from "../hooks/usePageVisibility";

const DEFAULT_MINIMAL_SINGBOX_CONFIG = JSON.stringify(
  {
    log: {
      level: "info",
      timestamp: true,
    },
    inbounds: [
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: 7890,
      },
    ],
    outbounds: [
      {
        type: "direct",
        tag: "direct",
      },
    ],
  },
  null,
  2
);

export const Logs: React.FC = () => {
  const { t, i18n } = useTranslation();
  const { setCoreStatus, appSettings, setAppSettings, patchSettings, platformInfo } = useAppStore();

  const [status, setStatus] = useState<CoreStatusInfo | null>(null);
  const [logs, setLogs] = useState<CoreLogEntry[]>([]);
  const [selectedCore, setSelectedCore] = useState<CoreType>("sing-box");
  const [coreManuallySelected, setCoreManuallySelected] = useState<boolean>(false);
  const [mixedPort, setMixedPort] = useState<number>(7890);
  const [mixedPortInput, setMixedPortInput] = useState<string>("7890");
  const [logLevel, setLogLevel] = useState<LogLevel>(appSettings?.log_level ?? "info");
  const [verboseDiagnostics, setVerboseDiagnostics] = useState<boolean>(
    appSettings?.verbose_diagnostics ?? false
  );

  useEffect(() => {
    if (appSettings) {
      setLogLevel(appSettings.log_level);
      setVerboseDiagnostics(Boolean(appSettings.verbose_diagnostics));
    }
  }, [appSettings]);
  const [showEffectiveConfig, setShowEffectiveConfig] = useState<boolean>(false);
  const [effectiveConfigText, setEffectiveConfigText] = useState<string>("");
  const [loadingEffectiveConfig, setLoadingEffectiveConfig] = useState<boolean>(false);
  const [configText, setConfigText] = useState<string>(DEFAULT_MINIMAL_SINGBOX_CONFIG);
  const [configEdited, setConfigEdited] = useState<boolean>(false);
  const [showConfigEditor, setShowConfigEditor] = useState<boolean>(false);
  const [busy, setBusy] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  // Filters & Controls
  const [viewMode, setViewMode] = useState<"live" | "files">("live");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [levelFilter, setLevelFilter] = useState<string>("all");
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [autoScroll, setAutoScroll] = useState<boolean>(true);
  const [copied, setCopied] = useState<boolean>(false);

  // Telemetry & Disk Logs
  const [telemetry, setTelemetry] = useState<TelemetrySummary | null>(null);
  const [logFiles, setLogFiles] = useState<LogFileInfo[]>([]);
  const [selectedLogFile, setSelectedLogFile] = useState<string>("");
  const [diskFileContent, setDiskFileContent] = useState<string>("");
  const [loadingDiagnostics, setLoadingDiagnostics] = useState<boolean>(false);
  const [exportingBundle, setExportingBundle] = useState<boolean>(false);
  const [showAllLogs, setShowAllLogs] = useState<boolean>(false);
  const [isMobileViewport, setIsMobileViewport] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.innerWidth < 768 : false
  );

  useEffect(() => {
    const handleResize = () => {
      setIsMobileViewport(window.innerWidth < 768);
    };
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, []);

  const isPageVisible = usePageVisibility();
  const isPageVisibleRef = useRef<boolean>(isPageVisible);
  isPageVisibleRef.current = isPageVisible;

  const logBottomRef = useRef<HTMLDivElement | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const pendingLogsRef = useRef<CoreLogEntry[]>([]);
  const seenSeqRef = useRef<Set<number>>(new Set());
  const maxSeqRef = useRef<number>(0);
  const flushTimerRef = useRef<number | null>(null);
  const wasHiddenRef = useRef<boolean>(false);

  const flushPendingLogs = useCallback(() => {
    if (flushTimerRef.current !== null) {
      window.clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    if (pendingLogsRef.current.length === 0) return;
    const batch = pendingLogsRef.current;
    pendingLogsRef.current = [];
    setLogs((prev) => {
      const next = prev.length === 0 ? batch : [...prev, ...batch];
      if (next.length > 1000) {
        const trimmed = next.slice(next.length - 1000);
        const kept = new Set<number>();
        for (const item of trimmed) kept.add(item.seq);
        seenSeqRef.current = kept;
        return trimmed;
      }
      return next;
    });
  }, []);

  // F-08 / M-09: When returning from tray/background, paginate cursor-based backfill cleanly
  useEffect(() => {
    if (!isPageVisible) {
      wasHiddenRef.current = true;
      return;
    }
    flushPendingLogs();
    if (wasHiddenRef.current) {
      wasHiddenRef.current = false;
      let cancelled = false;
      void (async () => {
        const PAGE_SIZE = 500;
        const MAX_PAGES = 6;
        let cursor = maxSeqRef.current > 0 ? maxSeqRef.current : undefined;
        let added = false;
        for (let page = 0; page < MAX_PAGES && !cancelled; page++) {
          const entries = await coreLogs(cursor, PAGE_SIZE).catch(() => null);
          if (cancelled || !entries || entries.length === 0) break;
          for (const entry of entries) {
            if (entry.seq > maxSeqRef.current) maxSeqRef.current = entry.seq;
            if (!seenSeqRef.current.has(entry.seq)) {
              seenSeqRef.current.add(entry.seq);
              pendingLogsRef.current.push(entry);
              added = true;
            }
          }
          if (cursor === undefined || entries.length < PAGE_SIZE) break;
          cursor = maxSeqRef.current;
        }
        if (!cancelled && added) flushPendingLogs();
      })();
      return () => {
        cancelled = true;
      };
    }
  }, [isPageVisible, flushPendingLogs]);

  const showToast = useCallback((msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg(null);
      toastTimerRef.current = null;
    }, 3500);
  }, []);

  const refreshDiagnostics = useCallback(async () => {
    setLoadingDiagnostics(true);
    try {
      const [telRes, filesRes] = await Promise.allSettled([
        getTelemetrySummary(),
        getLogFiles(),
      ]);
      if (telRes.status === "fulfilled") {
        setTelemetry(telRes.value);
      }
      if (filesRes.status === "fulfilled") {
        setLogFiles(filesRes.value);
        setSelectedLogFile((prev) =>
          prev && filesRes.value.some((f) => f.name === prev)
            ? prev
            : filesRes.value[0]?.name ?? ""
        );
      }
    } finally {
      setLoadingDiagnostics(false);
    }
  }, []);

  useEffect(() => {
    let disposed = false;

    Promise.allSettled([coreStatus(), getAppSettings()])
      .then(([statusRes, settingsRes]) => {
        if (disposed) return;
        const s = statusRes.status === "fulfilled" ? statusRes.value : null;
        const settings = settingsRes.status === "fulfilled" ? settingsRes.value : null;
        if (s) {
          setStatus(s);
          setCoreStatus(s);
        }
        const preferred = s?.active_core ?? settings?.preferred_core;
        if (preferred) setSelectedCore(preferred);
        const port = s?.actual_mixed_port ?? settings?.mixed_port;
        if (port) {
          setMixedPort(port);
          setMixedPortInput(String(port));
        }
        if (settings) {
          setAppSettings(settings);
          setLogLevel(settings.log_level);
          setVerboseDiagnostics(Boolean(settings.verbose_diagnostics));
        }
      })
      .catch(() => {});

    getCoreDefaultConfig(7890)
      .then((cfg) => {
        if (!disposed && cfg) setConfigText(cfg);
      })
      .catch(() => {});

    void refreshDiagnostics();

    let unlistenLog: (() => void) | undefined;
    let unlistenStatus: (() => void) | undefined;

    // M-38: Register live event listener BEFORE snapshotting initial logs, and merge snapshot +
    // buffered events by seq so no entries emitted during mount are lost or wiped.
    onCoreLog((entry) => {
      if (disposed) return;
      if (entry.seq > maxSeqRef.current) maxSeqRef.current = entry.seq;
      if (seenSeqRef.current.has(entry.seq)) return;
      seenSeqRef.current.add(entry.seq);
      pendingLogsRef.current.push(entry);
      if (pendingLogsRef.current.length > 1000) {
        pendingLogsRef.current.splice(0, pendingLogsRef.current.length - 1000);
      }
      if (!isPageVisibleRef.current) return;
      if (flushTimerRef.current === null) {
        flushTimerRef.current = window.setTimeout(flushPendingLogs, 150);
      }
    })
      .then((fn) => {
        if (disposed) {
          fn();
          return;
        }
        unlistenLog = fn;
      })
      .catch(() => {})
      .finally(() => {
        if (disposed) return;
        coreLogs(undefined, 500)
          .then((entries) => {
            if (disposed) return;
            const mergedBySeq = new Map<number, CoreLogEntry>();
            for (const item of entries) {
              mergedBySeq.set(item.seq, item);
            }
            for (const item of pendingLogsRef.current) {
              mergedBySeq.set(item.seq, item);
            }
            const merged = Array.from(mergedBySeq.values())
              .sort((a, b) => a.seq - b.seq)
              .slice(-2000);
            const seen = new Set<number>();
            let maxSeq = maxSeqRef.current;
            for (const item of merged) {
              seen.add(item.seq);
              if (item.seq > maxSeq) maxSeq = item.seq;
            }
            seenSeqRef.current = seen;
            maxSeqRef.current = maxSeq;
            pendingLogsRef.current = [];
            setLogs(merged);
          })
          .catch(() => {});
      });

    onCoreStatusChange((newStatus) => {
      if (disposed) return;
      setStatus(newStatus);
      setCoreStatus(newStatus);
      if (newStatus.active_core) setSelectedCore(newStatus.active_core);
      if (newStatus.actual_mixed_port) {
        setMixedPort(newStatus.actual_mixed_port);
        setMixedPortInput(String(newStatus.actual_mixed_port));
      }
      void refreshDiagnostics();
    })
      .then((fn) => {
        if (disposed) fn();
        else unlistenStatus = fn;
      })
      .catch(() => {});

    return () => {
      disposed = true;
      if (unlistenLog) unlistenLog();
      if (unlistenStatus) unlistenStatus();
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, [refreshDiagnostics, setAppSettings, setCoreStatus, flushPendingLogs]);

  useEffect(() => {
    if (viewMode === "files" && selectedLogFile) {
      readLogFile(selectedLogFile, 500)
        .then(setDiskFileContent)
        .catch((err) => setDiskFileContent(`Failed to read log file: ${String(err)}`));
    }
  }, [viewMode, selectedLogFile]);

  useEffect(() => {
    if (autoScroll && viewMode === "live" && isPageVisible) {
      logBottomRef.current?.scrollIntoView({ behavior: "auto" });
    }
  }, [logs, autoScroll, viewMode, isPageVisible]);

  const resolveEffectivePort = () => {
    const parsed = Number(mixedPortInput.trim());
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) {
      if (parsed !== mixedPort) setMixedPort(parsed);
      return parsed;
    }
    return mixedPort;
  };

  const handleStart = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const effectivePort = resolveEffectivePort();
      const s = await coreStart({
        core_type: coreManuallySelected || configEdited ? selectedCore : null,
        config_json: configEdited ? configText : null,
        mixed_port: effectivePort,
        allow_lan: appSettings?.allow_lan ?? false,
        auto_port_fallback: appSettings?.auto_port_fallback ?? true,
      });
      setStatus(s);
      setCoreStatus(s);
      void refreshDiagnostics();
    } catch (err) {
      setErrorMsg(String(err));
      void logFrontendEvent("error", "LogsPage", `Manual core start failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const s = await coreStop();
      setStatus(s);
      setCoreStatus(s);
      void refreshDiagnostics();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRestart = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const effectivePort = resolveEffectivePort();
      const s = await coreRestart({
        core_type: coreManuallySelected || configEdited ? selectedCore : null,
        config_json: configEdited ? configText : null,
        mixed_port: effectivePort,
        allow_lan: appSettings?.allow_lan ?? false,
        auto_port_fallback: appSettings?.auto_port_fallback ?? true,
      });
      setStatus(s);
      setCoreStatus(s);
      void refreshDiagnostics();
    } catch (err) {
      setErrorMsg(String(err));
      void logFrontendEvent("error", "LogsPage", `Core restart failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleClearLogs = async () => {
    pendingLogsRef.current = [];
    seenSeqRef.current.clear();
    try {
      await coreClearLogs();
      setLogs([]);
    } catch {
      setLogs([]);
    }
  };

  const handleExportBundle = async () => {
    if (exportingBundle) return;
    setExportingBundle(true);
    try {
      const res = await exportDiagnosticBundle();
      showToast(
        t("logs.bundleExported", {
          path: res.path,
          defaultValue: `Diagnostic bundle saved to ${res.path}`,
        })
      );
      void refreshDiagnostics();
    } catch (err) {
      showToast(String(err));
    } finally {
      setExportingBundle(false);
    }
  };

  const handlePersistLogSettings = async (partial: Partial<AppSettings>) => {
    try {
      const saved = await patchSettings(partial);
      setLogLevel(saved.log_level);
      setVerboseDiagnostics(Boolean(saved.verbose_diagnostics));
      showToast(
        isRunning ? t("logs.restartCoreForLogLevel") : t("common.success")
      );
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleOpenLogDirectory = async () => {
    try {
      const dir = await openLogDirectory();
      showToast(t("logs.logDirOpened", { path: dir }));
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleToggleEffectiveConfig = async () => {
    const next = !showEffectiveConfig;
    setShowEffectiveConfig(next);
    if (next) {
      setLoadingEffectiveConfig(true);
      try {
        const cfg = await getEffectiveRuntimeConfig();
        setEffectiveConfigText(cfg);
      } catch (err) {
        setEffectiveConfigText(`Error: ${String(err)}`);
      } finally {
        setLoadingEffectiveConfig(false);
      }
    }
  };

  const entrySourceCategory = (entry: CoreLogEntry): string => {
    if (entry.stream === "frontend") return "frontend";
    if (entry.core) return entry.core;
    if (entry.stream === "app") return "app";
    return "system";
  };

  const filteredLogs = useMemo(() => {
    return logs.filter((entry) => {
      if (levelFilter !== "all" && entry.level.toLowerCase() !== levelFilter) {
        return false;
      }
      if (sourceFilter !== "all") {
        const cat = entrySourceCategory(entry);
        if (sourceFilter === "cores") {
          if (!entry.core) return false;
        } else if (cat !== sourceFilter) {
          return false;
        }
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const src = (entry.source ?? entry.core ?? entry.stream).toLowerCase();
        if (!entry.message.toLowerCase().includes(q) && !src.includes(q)) {
          return false;
        }
      }
      return true;
    });
  }, [logs, levelFilter, sourceFilter, searchQuery]);

  const formatLogLine = (l: CoreLogEntry): string => {
    const tag = l.source ?? l.core ?? l.stream;
    const dur = l.duration_ms != null ? ` (${l.duration_ms}ms)` : "";
    return `[${new Date(l.timestamp).toLocaleTimeString()}] [${l.level.toUpperCase()}] [${tag}]${dur} ${l.message}`;
  };

  const handleCopyLogs = () => {
    const text =
      viewMode === "files"
        ? diskFileContent
        : filteredLogs.map(formatLogLine).join("\n");
    writeClipboardText(text)
      .then(() => {
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      })
      .catch((err) => showToast(String(err)));
  };

  const handleCopySingleLog = (entry: CoreLogEntry) => {
    const selection = window.getSelection()?.toString();
    if (selection) return;
    void writeClipboardText(formatLogLine(entry))
      .then(() => {
        showToast(t("logs.tapLineCopied"));
      })
      .catch((err) => showToast(String(err)));
  };

  const isMobile = isMobileViewport || Boolean(platformInfo?.is_mobile);
  const MOBILE_LOG_CAP = 300;
  const isLogsCapped = isMobile && !showAllLogs && filteredLogs.length > MOBILE_LOG_CAP;
  const displayedLogs = isLogsCapped
    ? filteredLogs.slice(filteredLogs.length - MOBILE_LOG_CAP)
    : filteredLogs;

  const lifecycleState = status?.lifecycle.state ?? "stopped";
  const isRunning = lifecycleState === "running";
  const isZh = i18n.language.startsWith("zh");

  const levelBadgeClass = (level: string) => {
    switch (level) {
      case "error":
        return "text-red-400 bg-red-500/10 border-red-500/30";
      case "warn":
        return "text-amber-400 bg-amber-500/10 border-amber-500/30";
      case "debug":
      case "trace":
        return "text-purple-400 bg-purple-500/10 border-purple-500/30";
      default:
        return "text-emerald-400 bg-emerald-500/10 border-emerald-500/30";
    }
  };

  const insightSeverityClass = (sev: string) => {
    switch (sev) {
      case "critical":
        return "border-red-500/30 bg-red-500/10 text-red-400";
      case "warn":
        return "border-amber-500/30 bg-amber-500/10 text-amber-400";
      default:
        return "border-sky-500/30 bg-sky-500/10 text-sky-400";
    }
  };

  const telemetryBody = (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Activity className="w-4 h-4 text-primary" />
          <h3 className="text-xs font-semibold uppercase tracking-wider text-foreground">
            {t("logs.telemetryTitle")}
          </h3>
          {telemetry && (
            <span className="text-[11px] font-mono text-muted-foreground">
              ({telemetry.os}/{telemetry.arch})
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={() => void refreshDiagnostics()}
          className="flex items-center gap-1.5 px-2.5 min-h-[36px] md:min-h-0 py-1 rounded-xl bg-secondary hover:bg-secondary/80 text-xs text-muted-foreground hover:text-foreground transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingDiagnostics ? "animate-spin" : ""}`} />
          <span>{t("common.refresh")}</span>
        </button>
      </div>

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-2.5 text-xs">
        <div className="p-3 rounded-xl bg-secondary/40 border border-border/50">
          <span className="text-[11px] text-muted-foreground block">{t("logs.avgStartMs")}</span>
          <span className="text-sm font-bold font-mono text-foreground">
            {telemetry?.avg_core_start_ms ?? 0} ms
          </span>
        </div>
        <div className="p-3 rounded-xl bg-secondary/40 border border-border/50">
          <span className="text-[11px] text-muted-foreground block">{t("logs.crashCount")}</span>
          <span
            className={`text-sm font-bold font-mono ${
              (telemetry?.crash_count ?? 0) > 0 ? "text-destructive" : "text-foreground"
            }`}
          >
            {telemetry?.crash_count ?? 0}
          </span>
        </div>
        <div className="p-3 rounded-xl bg-secondary/40 border border-border/50">
          <span className="text-[11px] text-muted-foreground block">{t("logs.failoverCount")}</span>
          <span className="text-sm font-bold font-mono text-foreground">
            {telemetry?.failover_count ?? 0}
          </span>
        </div>
        <div className="p-3 rounded-xl bg-secondary/40 border border-border/50">
          <span className="text-[11px] text-muted-foreground block">{t("logs.netChanges")}</span>
          <span className="text-sm font-bold font-mono text-foreground">
            {telemetry?.network_change_count ?? 0}
          </span>
        </div>
        <div className="p-3 rounded-xl bg-secondary/40 border border-border/50">
          <span className="text-[11px] text-muted-foreground block">{t("logs.subRefreshStats")}</span>
          <span className="text-sm font-bold font-mono text-foreground">
            {telemetry?.subscription_refresh_count ?? 0} /{" "}
            <span className={(telemetry?.subscription_fail_count ?? 0) > 0 ? "text-amber-500 dark:text-amber-400" : ""}>
              {telemetry?.subscription_fail_count ?? 0} err
            </span>
          </span>
        </div>
        <div className="p-3 rounded-xl bg-secondary/40 border border-border/50">
          <span className="text-[11px] text-muted-foreground block">{t("logs.logStorage")}</span>
          <span className="text-sm font-bold font-mono text-foreground">
            {formatBytes(telemetry?.total_log_bytes ?? 0)}
          </span>
        </div>
      </div>

      {/* Optimization Insights */}
      {telemetry && telemetry.insights.length > 0 ? (
        <div className="space-y-2">
          {telemetry.insights.map((ins) => (
            <div
              key={ins.code}
              className={`p-3 rounded-xl border text-xs flex flex-col gap-1 ${insightSeverityClass(ins.severity)}`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold">
                  {ins.severity === "info" ? (
                    <Sparkles className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  )}
                  <span>{isZh ? ins.title_zh : ins.title_en}</span>
                </div>
                <span className="font-mono text-[11px] opacity-80">{ins.metric}</span>
              </div>
              <p className="text-[11px] opacity-90 leading-relaxed">
                {isZh ? ins.suggestion_zh : ins.suggestion_en}
              </p>
            </div>
          ))}
        </div>
      ) : (
        <div className="flex items-center gap-2 px-3 py-2 rounded-xl bg-emerald-500/5 border border-emerald-500/20 text-xs text-emerald-600 dark:text-emerald-400">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{t("logs.noInsights")}</span>
        </div>
      )}

      {/* Protocol Latency Breakdown */}
      {telemetry && telemetry.latency_by_protocol.length > 0 && (
        <div className="space-y-1.5 pt-1">
          <span className="text-[11px] font-medium text-muted-foreground">
            {t("logs.protocolStatsTitle")}
          </span>
          <div className="flex flex-wrap gap-2">
            {telemetry.latency_by_protocol.map((p) => (
              <div
                key={p.protocol}
                className="px-2.5 py-1.5 rounded-xl bg-secondary/40 border border-border/50 text-[11px] font-mono flex items-center gap-2"
              >
                <span className="font-semibold uppercase text-foreground">{p.protocol}</span>
                <span className="text-emerald-600 dark:text-emerald-400">
                  {p.successes} {t("logs.protoSuccess")}
                </span>
                {p.timeouts > 0 && (
                  <span className="text-amber-600 dark:text-amber-400">
                    {p.timeouts} {t("logs.protoTimeouts")}
                  </span>
                )}
                <span className="text-muted-foreground">avg {p.avg_ms}ms</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );

  const controlsBody = (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex flex-wrap items-center gap-2.5 md:gap-3">
        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <span>Core:</span>
          <select
            value={selectedCore}
            onChange={(e) => {
              setSelectedCore(e.target.value as CoreType);
              setCoreManuallySelected(true);
              setConfigEdited(false);
            }}
            className="bg-secondary/70 text-foreground text-xs rounded-xl px-2.5 py-1.5 min-h-[38px] md:min-h-0 border border-border focus:outline-none"
          >
            <option value="sing-box">sing-box</option>
            <option value="mihomo">mihomo</option>
            <option value="xray">xray</option>
          </select>
        </label>

        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <span>Port:</span>
          <input
            type="text"
            inputMode="numeric"
            value={mixedPortInput}
            onChange={(e) => {
              const raw = e.target.value.replace(/[^\d]/g, "").slice(0, 5);
              setMixedPortInput(raw);
              const v = Number(raw);
              if (Number.isInteger(v) && v >= 1 && v <= 65535) {
                setMixedPort(v);
              }
            }}
            onBlur={() => {
              const v = Number(mixedPortInput);
              if (Number.isInteger(v) && v >= 1 && v <= 65535) {
                setMixedPort(v);
                setMixedPortInput(String(v));
              } else {
                setMixedPortInput(String(mixedPort));
              }
            }}
            className="w-20 bg-secondary/70 text-foreground text-xs font-mono rounded-xl px-2 py-1.5 min-h-[38px] md:min-h-0 border border-border focus:outline-none"
          />
        </label>

        <button
          type="button"
          onClick={() => setShowConfigEditor(!showConfigEditor)}
          className="flex items-center gap-1.5 px-3 py-1.5 min-h-[38px] md:min-h-0 rounded-xl text-xs bg-secondary hover:bg-secondary/80 text-foreground transition-colors"
        >
          <Code2 className="w-3.5 h-3.5" />
          <span>{showConfigEditor ? "Hide Config" : "Edit Config"}</span>
        </button>

        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <span>{t("logs.level")}:</span>
          <select
            value={logLevel}
            onChange={(e) => {
              const nextLevel = e.target.value as LogLevel;
              setLogLevel(nextLevel);
              void handlePersistLogSettings({ log_level: nextLevel });
            }}
            className="bg-secondary/70 text-foreground text-xs rounded-xl px-2.5 py-1.5 min-h-[38px] md:min-h-0 border border-border focus:outline-none"
          >
            <option value="trace">trace</option>
            <option value="debug">debug</option>
            <option value="info">info</option>
            <option value="warn">warn</option>
            <option value="error">error</option>
          </select>
        </label>

        <label className="flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none px-2.5 py-1.5 min-h-[38px] md:min-h-0 md:py-1 rounded-xl bg-secondary/40 border border-border/50">
          <input
            type="checkbox"
            checked={verboseDiagnostics}
            onChange={(e) => {
              const checked = e.target.checked;
              setVerboseDiagnostics(checked);
              void handlePersistLogSettings({ verbose_diagnostics: checked });
            }}
            className="rounded border-border text-primary focus:ring-0"
          />
          <span>{t("logs.verboseDiagnostics")}</span>
        </label>

        <button
          type="button"
          onClick={handleToggleEffectiveConfig}
          className="flex items-center gap-1.5 px-3 py-1.5 min-h-[38px] md:min-h-0 rounded-xl text-xs bg-secondary hover:bg-secondary/80 text-foreground transition-colors"
        >
          <Eye className="w-3.5 h-3.5" />
          <span>{t("logs.effectiveConfigBtn")}</span>
          {showEffectiveConfig ? (
            <ChevronUp className="w-3.5 h-3.5" />
          ) : (
            <ChevronDown className="w-3.5 h-3.5" />
          )}
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy || isRunning}
          onClick={handleStart}
          className="flex items-center gap-1.5 px-3 py-1.5 min-h-[40px] md:min-h-0 rounded-xl text-xs font-medium bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white transition-colors"
        >
          <Play className="w-3.5 h-3.5" />
          <span>Start</span>
        </button>

        <button
          type="button"
          disabled={busy || !isRunning}
          onClick={handleStop}
          className="flex items-center gap-1.5 px-3 py-1.5 min-h-[40px] md:min-h-0 rounded-xl text-xs font-medium bg-red-600 hover:bg-red-500 disabled:opacity-40 text-white transition-colors"
        >
          <Square className="w-3.5 h-3.5" />
          <span>Stop</span>
        </button>

        <button
          type="button"
          disabled={busy}
          onClick={handleRestart}
          className="flex items-center gap-1.5 px-3 py-1.5 min-h-[40px] md:min-h-0 rounded-xl text-xs font-medium bg-primary hover:bg-primary/90 disabled:opacity-40 text-primary-foreground transition-colors"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>Restart</span>
        </button>

        <button
          type="button"
          onClick={handleClearLogs}
          className="flex items-center gap-1.5 px-2.5 py-1.5 min-h-[40px] md:min-h-0 rounded-xl text-xs font-medium bg-secondary hover:bg-secondary/80 text-muted-foreground hover:text-foreground transition-colors"
        >
          <Trash2 className="w-3.5 h-3.5" />
          <span>Clear</span>
        </button>
      </div>
    </div>
  );

  const mobileLevelChips = [
    { value: "all", label: "ALL" },
    { value: "error", label: "ERR" },
    { value: "warn", label: "WARN" },
    { value: "info", label: "INFO" },
    { value: "debug", label: "DBG" },
    { value: "trace", label: "TRC" },
  ] as const;

  return (
    <div className="p-3 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-5">
      <MobileHeaderActions>
        <button
          type="button"
          disabled={exportingBundle}
          onClick={handleExportBundle}
          aria-label={t("logs.exportBundle")}
          title={t("logs.exportBundle")}
          className="icon-hit-expand inline-flex items-center gap-1 px-2.5 h-8 rounded-lg bg-primary text-primary-foreground text-xs font-medium hover:bg-primary/90 disabled:opacity-50 transition-colors shadow-sm"
        >
          <Download className={`w-3.5 h-3.5 shrink-0 ${exportingBundle ? "animate-bounce" : ""}`} />
          <span>.zip</span>
        </button>
        <button
          type="button"
          onClick={handleClearLogs}
          aria-label={t("logs.clear")}
          title={t("logs.clear")}
          className="icon-hit-expand inline-flex items-center justify-center w-8 h-8 rounded-lg bg-secondary text-muted-foreground hover:text-foreground transition-colors"
        >
          <Trash2 className="w-4 h-4" />
        </button>
      </MobileHeaderActions>

      {toastMsg && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-20 md:bottom-6 right-4 md:right-6 z-50 max-w-md px-4 py-2.5 rounded-xl bg-card border border-border text-foreground shadow-2xl text-xs font-medium break-all"
        >
          {toastMsg}
        </div>
      )}

      {/* Header (Desktop) */}
      <div className="hidden md:flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-xl font-bold">{t("logs.title")}</h2>
            {platformInfo?.is_debug_build && (
              <span className="px-2 py-0.5 rounded-md bg-amber-500/15 border border-amber-500/30 text-amber-400 text-[10px] font-bold uppercase tracking-wider">
                DEBUG
              </span>
            )}
          </div>
          <p className="text-xs text-muted-foreground">{t("logs.subtitle")}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`px-2.5 py-1 rounded-full text-xs font-semibold uppercase tracking-wide ${
              isRunning
                ? "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30"
                : lifecycleState === "crashed"
                ? "bg-red-500/20 text-red-400 border border-red-500/30"
                : "bg-secondary text-muted-foreground"
            }`}
          >
            {lifecycleState}
          </span>
          {status?.pid && (
            <span className="text-xs font-mono px-2 py-1 rounded-xl bg-secondary text-foreground">
              PID: {status.pid}
            </span>
          )}
          {status?.actual_mixed_port && (
            <span className="text-xs font-mono px-2 py-1 rounded-xl bg-primary/15 text-primary">
              Port: {status.actual_mixed_port}
              {status.port_reassigned ? " (auto-switched)" : ""}
            </span>
          )}
          {!platformInfo?.is_mobile && (
            <button
              type="button"
              onClick={handleOpenLogDirectory}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium bg-secondary hover:bg-secondary/80 text-foreground transition-colors"
            >
              <FolderOpen className="w-3.5 h-3.5" />
              <span>{t("logs.openLogFolder")}</span>
            </button>
          )}
          <button
            type="button"
            disabled={exportingBundle}
            onClick={handleExportBundle}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50 transition-colors shadow-sm"
          >
            <Download className={`w-3.5 h-3.5 ${exportingBundle ? "animate-bounce" : ""}`} />
            <span>{t("logs.exportBundle")}</span>
          </button>
        </div>
      </div>

      {platformInfo?.is_debug_build && (
        <div className="px-4 py-2.5 rounded-2xl bg-amber-500/10 border border-amber-500/25 text-amber-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <span>{t("logs.debugBuildBanner")}</span>
        </div>
      )}

      {/* Telemetry & Optimization Insights Panel (Desktop expanded, Mobile collapsible) */}
      <div className="hidden md:block bg-card border border-border rounded-2xl p-5 shadow-sm">
        {telemetryBody}
      </div>

      <details className="md:hidden group bg-card border border-border rounded-2xl shadow-sm overflow-hidden">
        <summary className="list-none cursor-pointer min-h-[44px] px-3.5 py-2.5 flex items-center justify-between gap-2 select-none">
          <div className="flex items-center gap-2 min-w-0">
            <Activity className="w-4 h-4 text-primary shrink-0" />
            <span className="text-xs font-semibold text-foreground truncate">
              {t("logs.telemetryCollapseTitle")}
            </span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            {telemetry && (
              <>
                <span className="px-1.5 py-0.5 rounded bg-secondary text-[10px] font-mono text-muted-foreground">
                  {telemetry.avg_core_start_ms}ms
                </span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                    telemetry.crash_count > 0
                      ? "bg-destructive/15 text-destructive"
                      : "bg-secondary text-muted-foreground"
                  }`}
                >
                  {telemetry.crash_count} err
                </span>
              </>
            )}
            <ChevronDown className="w-4 h-4 text-muted-foreground transition-transform group-open:rotate-180" />
          </div>
        </summary>
        <div className="px-3.5 pb-3.5 pt-2 border-t border-border/60">
          {telemetryBody}
        </div>
      </details>

      {/* Control Bar (Desktop expanded, Mobile collapsible) */}
      <div className="hidden md:block bg-card border border-border rounded-2xl p-4 shadow-sm">
        {controlsBody}
      </div>

      <details className="md:hidden group bg-card border border-border rounded-2xl shadow-sm overflow-hidden">
        <summary className="list-none cursor-pointer min-h-[44px] px-3.5 py-2.5 flex items-center justify-between gap-2 select-none">
          <div className="flex items-center gap-2 min-w-0">
            <Code2 className="w-4 h-4 text-primary shrink-0" />
            <span className="text-xs font-semibold text-foreground truncate">
              {t("logs.controlsCollapseTitle")}
            </span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <span className="px-1.5 py-0.5 rounded bg-secondary text-[10px] font-mono text-foreground">
              {selectedCore}
            </span>
            <span
              className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
                isRunning
                  ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                  : "bg-secondary text-muted-foreground"
              }`}
            >
              {lifecycleState}
            </span>
            <ChevronDown className="w-4 h-4 text-muted-foreground transition-transform group-open:rotate-180" />
          </div>
        </summary>
        <div className="px-3.5 pb-3.5 pt-2.5 border-t border-border/60">
          {controlsBody}
        </div>
      </details>

      {errorMsg && (
        <div className="bg-destructive/10 border border-destructive/20 rounded-2xl p-3 text-xs text-destructive font-mono whitespace-pre-wrap">
          {errorMsg}
        </div>
      )}

      {/* Effective Runtime Config (Redacted) Sheet */}
      <MobileSheet
        isOpen={showEffectiveConfig}
        onClose={() => setShowEffectiveConfig(false)}
        title={t("logs.effectiveConfigTitle")}
        size="lg"
        fullHeightOnMobile
        headerActions={
          <button
            type="button"
            onClick={() => {
              void writeClipboardText(effectiveConfigText)
                .then(() => showToast(t("common.copied")))
                .catch((err) => showToast(String(err)));
            }}
            className="min-h-[36px] px-2.5 py-1 rounded-lg bg-secondary hover:bg-secondary/80 text-xs font-medium text-primary"
          >
            {t("common.copy")}
          </button>
        }
      >
        <pre className="w-full overflow-x-auto bg-background border border-border rounded-xl p-3 font-mono text-xs text-foreground/90 whitespace-pre-wrap break-all select-text">
          {loadingEffectiveConfig
            ? t("common.loading")
            : effectiveConfigText || t("logs.emptyFile")}
        </pre>
      </MobileSheet>

      {/* Minimal Config Editor */}
      {showConfigEditor && (
        <div className="bg-card border border-border rounded-2xl p-4 shadow-sm space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-muted-foreground">
              Direct JSON / YAML Config Editor
            </span>
            <button
              onClick={() => {
                setConfigText(DEFAULT_MINIMAL_SINGBOX_CONFIG);
                setConfigEdited(false);
              }}
              className="text-[11px] text-primary hover:underline"
            >
              Reset to Minimal Default
            </button>
          </div>
          <textarea
            value={configText}
            onChange={(e) => {
              setConfigText(e.target.value);
              setConfigEdited(true);
            }}
            rows={8}
            spellCheck={false}
            className="w-full bg-background border border-border rounded-xl p-3 font-mono text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
          />
        </div>
      )}

      {/* Filter and Stream Toolbar */}
      <div className="bg-card border border-border rounded-2xl p-3 shadow-sm flex flex-col md:flex-row md:flex-wrap md:items-center md:justify-between gap-2.5 md:gap-3 text-xs">
        <div className="flex flex-col md:flex-row md:flex-wrap md:items-center gap-2 flex-1 md:min-w-[240px]">
          {/* Mode Switch: Live vs Saved Files */}
          <div className="grid grid-cols-2 md:flex items-center gap-1 p-1 rounded-xl bg-secondary/60 border border-border/50">
            <button
              type="button"
              onClick={() => setViewMode("live")}
              className={`min-h-[36px] md:min-h-0 px-2.5 py-1 rounded-lg font-medium transition-all ${
                viewMode === "live"
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {t("logs.viewLiveStream")}
            </button>
            <button
              type="button"
              onClick={() => setViewMode("files")}
              className={`min-h-[36px] md:min-h-0 px-2.5 py-1 rounded-lg font-medium transition-all ${
                viewMode === "files"
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {t("logs.viewSavedFiles")} ({logFiles.length})
            </button>
          </div>

          {viewMode === "live" ? (
            <>
              <div className="relative w-full md:flex-1 md:min-w-[160px]">
                <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={t("logs.searchPlaceholder")}
                  className="w-full pl-8 pr-3 min-h-[38px] md:min-h-0 py-1.5 rounded-xl bg-secondary/50 border border-border text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
                />
              </div>

              {/* Mobile quick level chips */}
              <div className="flex md:hidden items-center gap-1 overflow-x-auto pb-0.5">
                {mobileLevelChips.map((chip) => (
                  <button
                    key={chip.value}
                    type="button"
                    onClick={() => setLevelFilter(chip.value)}
                    className={`shrink-0 min-h-[34px] px-2.5 py-1 rounded-lg text-[11px] font-mono font-semibold transition-colors ${
                      levelFilter === chip.value
                        ? "bg-primary text-primary-foreground shadow-sm"
                        : "bg-secondary/60 text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    {chip.label}
                  </button>
                ))}
              </div>

              <select
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
                className="hidden md:block bg-secondary/70 text-foreground text-xs rounded-xl px-2.5 py-1.5 border border-border focus:outline-none"
              >
                <option value="all">{t("logs.allSources")}</option>
                <option value="cores">All Cores</option>
                <option value="sing-box">sing-box</option>
                <option value="mihomo">mihomo</option>
                <option value="xray">xray</option>
                <option value="app">Rust App</option>
                <option value="system">System</option>
                <option value="frontend">Frontend UI</option>
              </select>

              <select
                value={levelFilter}
                onChange={(e) => setLevelFilter(e.target.value)}
                className="hidden md:block bg-secondary/70 text-foreground text-xs rounded-xl px-2.5 py-1.5 border border-border focus:outline-none"
              >
                <option value="all">All Levels</option>
                <option value="info">Info</option>
                <option value="warn">Warn</option>
                <option value="error">Error</option>
                <option value="debug">Debug</option>
                <option value="trace">Trace</option>
              </select>
            </>
          ) : (
            <div className="flex flex-wrap items-center gap-2 flex-1">
              <FileText className="w-3.5 h-3.5 text-primary shrink-0" />
              <select
                value={selectedLogFile}
                onChange={(e) => setSelectedLogFile(e.target.value)}
                className="flex-1 md:flex-initial min-w-0 bg-secondary/70 text-foreground text-xs font-mono rounded-xl px-2.5 py-1.5 min-h-[38px] md:min-h-0 border border-border focus:outline-none"
              >
                {logFiles.length === 0 ? (
                  <option value="">{t("logs.emptyFile")}</option>
                ) : (
                  logFiles.map((f) => (
                    <option key={f.name} value={f.name}>
                      {f.name} ({formatBytes(f.size_bytes)})
                    </option>
                  ))
                )}
              </select>
              <button
                type="button"
                onClick={() => {
                  if (selectedLogFile) {
                    void readLogFile(selectedLogFile, 500).then(setDiskFileContent);
                  }
                }}
                className="px-2.5 py-1.5 min-h-[38px] md:min-h-0 rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium"
              >
                {t("common.refresh")}
              </button>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          {viewMode === "live" && (
            <button
              type="button"
              onClick={() => setAutoScroll(!autoScroll)}
              className={`flex-1 md:flex-initial flex items-center justify-center gap-1.5 px-3 py-1.5 min-h-[40px] md:min-h-0 rounded-xl font-medium transition-colors ${
                autoScroll
                  ? "bg-primary/10 text-primary"
                  : "bg-secondary text-muted-foreground hover:text-foreground"
              }`}
            >
              {autoScroll ? (
                <ArrowDownCircle className="w-3.5 h-3.5" />
              ) : (
                <Pause className="w-3.5 h-3.5" />
              )}
              <span>{autoScroll ? t("logs.autoScroll") : t("logs.pause")}</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleCopyLogs}
            className="flex-1 md:flex-initial flex items-center justify-center gap-1.5 px-3 py-1.5 min-h-[40px] md:min-h-0 rounded-xl bg-secondary hover:bg-secondary/80 text-muted-foreground hover:text-foreground font-medium transition-colors"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5 text-emerald-500" />
            ) : (
              <Copy className="w-3.5 h-3.5" />
            )}
            <span>{copied ? t("common.copied") : t("logs.copyAll")}</span>
          </button>
        </div>
      </div>

      {/* Console Display */}
      {viewMode === "live" ? (
        <div
          onScroll={(e) => {
            const el = e.currentTarget;
            const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
            if (distanceFromBottom > 48 && autoScroll) {
              setAutoScroll(false);
            } else if (distanceFromBottom <= 16 && !autoScroll) {
              setAutoScroll(true);
            }
          }}
          className="bg-card border border-border rounded-2xl p-3 md:p-5 font-mono text-xs h-[58dvh] md:h-96 overflow-y-auto space-y-2 md:space-y-1.5 select-text shadow-sm"
        >
          <div className="flex items-center justify-between text-primary font-sans font-medium pb-2 mb-2 border-b border-border/60">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 shrink-0" />
              <span>Unified Log Console ({filteredLogs.length} events)</span>
            </div>
            {telemetry?.log_dir && (
              <span className="hidden md:inline text-[10px] font-mono text-muted-foreground truncate max-w-xs">
                {telemetry.log_dir}
              </span>
            )}
          </div>

          {isLogsCapped && (
            <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded-xl bg-secondary/60 border border-border/60 font-sans text-[11px] text-muted-foreground">
              <span>
                {t("logs.showingRecentLogs", {
                  shown: MOBILE_LOG_CAP,
                  total: filteredLogs.length,
                })}
              </span>
              <button
                type="button"
                onClick={() => setShowAllLogs(true)}
                className="text-primary font-medium hover:underline min-h-[32px] px-1.5"
              >
                {t("logs.showAllLogs", { count: filteredLogs.length })}
              </button>
            </div>
          )}

          {filteredLogs.length === 0 ? (
            <p className="text-muted-foreground/60">
              [System] Console ready. Core stdout/stderr, Rust subsystem traces, and UI errors stream here in real time.
            </p>
          ) : (
            displayedLogs.map((entry) => {
              const sourceTag = entry.source ?? entry.core ?? entry.stream;
              return (
                <div
                  key={entry.seq}
                  onClick={() => handleCopySingleLog(entry)}
                  className="flex flex-col md:flex-row md:items-baseline gap-0.5 md:gap-2 leading-relaxed cursor-pointer active:bg-secondary/40 rounded px-1 -mx-1 transition-colors"
                >
                  <div className="flex items-center flex-wrap gap-1.5 md:contents">
                    <span className="text-muted-foreground/60 shrink-0 font-mono text-[10px] md:text-[11px]">
                      {new Date(entry.timestamp).toLocaleTimeString()}
                    </span>
                    <span
                      className={`px-1.5 py-0.2 rounded text-[10px] uppercase border shrink-0 font-sans font-semibold ${levelBadgeClass(
                        entry.level
                      )}`}
                    >
                      {entry.level}
                    </span>
                    <span className="px-1.5 py-0.2 rounded text-[10px] bg-secondary text-muted-foreground shrink-0 font-mono">
                      {sourceTag}
                    </span>
                    {entry.duration_ms != null && (
                      <span className="text-[10px] text-sky-600 dark:text-sky-400 shrink-0 font-mono">
                        {entry.duration_ms}ms
                      </span>
                    )}
                  </div>
                  <span className="text-foreground/90 font-mono text-[11px] md:text-xs leading-snug md:leading-relaxed [overflow-wrap:anywhere] break-words">
                    {entry.message}
                  </span>
                </div>
              );
            })
          )}
          <div ref={logBottomRef} />
        </div>
      ) : (
        <div className="bg-card border border-border rounded-2xl p-3 md:p-5 font-mono text-xs h-[58dvh] md:h-96 overflow-y-auto select-text shadow-sm">
          <pre className="whitespace-pre-wrap [overflow-wrap:anywhere] break-words text-foreground/90 leading-relaxed">
            {diskFileContent || t("logs.emptyFile")}
          </pre>
        </div>
      )}
    </div>
  );
};
