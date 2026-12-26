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
  X,
} from "../components/icons/SketchIcons";
import {
  coreClearLogs,
  coreLogs,
  coreRestart,
  coreStart,
  coreStatus,
  coreStop,
  exportDiagnosticBundle,
  getAppSettings,
  getAppVersion,
  getCoreDefaultConfig,
  getEffectiveRuntimeConfig,
  getLogFiles,
  getTelemetrySummary,
  logFrontendEvent,
  onCoreLog,
  onCoreStatusChange,
  openLogDirectory,
  readLogFile,
  sanitizeFrontendDiagnosticText,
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
import { toast } from "../lib/toastStore";
import { deriveVerboseDiagnosticsUiSummary } from "../lib/appUpdater";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { MobileSheet } from "../components/MobileSheet";
import { usePageVisibility } from "../hooks/usePageVisibility";
import {
  SkinCornerOrnaments,
  SkinDivider,
  SkinEmptyIllustration,
  SkinIcon,
  SkinOrnament,
  useDraftingKicker,
  useIsMoonlitSketch,
} from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";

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
  const [appVersion, setAppVersion] = useState<string>("");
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

  // Filters & Controls
  const [viewMode, setViewMode] = useState<"live" | "files">("live");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [levelFilter, setLevelFilter] = useState<string>("all");
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [autoScroll, setAutoScroll] = useState<boolean>(true);
  const [copied, setCopied] = useState<boolean>(false);
  const copiedTimerRef = useRef<number | null>(null);
  const [reportCopied, setReportCopied] = useState<boolean>(false);
  const reportCopiedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
        copiedTimerRef.current = null;
      }
      if (reportCopiedTimerRef.current !== null) {
        window.clearTimeout(reportCopiedTimerRef.current);
        reportCopiedTimerRef.current = null;
      }
    };
  }, []);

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

  const logContainerRef = useRef<HTMLDivElement | null>(null);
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
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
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

  const showToast = useCallback((msg: string, tone: "info" | "success" | "warn" | "error" = "info") => {
    toast.show({ message: msg, tone });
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
    if (isPageVisible) void refreshDiagnostics();
  }, [isPageVisible, refreshDiagnostics]);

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

    getAppVersion()
      .then((ver) => {
        if (!disposed && ver) setAppVersion(ver);
      })
      .catch(() => {});

    getCoreDefaultConfig(7890)
      .then((cfg) => {
        if (!disposed && cfg) setConfigText(cfg);
      })
      .catch(() => {});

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
        const dropped = pendingLogsRef.current.splice(0, pendingLogsRef.current.length - 1000);
        for (const item of dropped) seenSeqRef.current.delete(item.seq);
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
      if (isPageVisibleRef.current) void refreshDiagnostics();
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
    if (autoScroll && viewMode === "live" && isPageVisible && logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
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
        setEffectiveConfigText(String(err));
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
      if (levelFilter === "warn_error") {
        const lv = entry.level.toLowerCase();
        if (lv !== "warn" && lv !== "error") return false;
      } else if (levelFilter !== "all" && entry.level.toLowerCase() !== levelFilter) {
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
    const seq = verboseDiagnostics ? ` #${l.seq}` : "";
    return `[${new Date(l.timestamp).toLocaleTimeString()}] [${l.level.toUpperCase()}] [${tag}]${dur}${seq} ${l.message}`;
  };

  const handleCopyBugReport = () => {
    const platformLabel = platformInfo
      ? `${platformInfo.os}/${platformInfo.arch}`
      : telemetry
      ? `${telemetry.os}/${telemetry.arch}`
      : "unknown";
    const verLabel = appVersion
      ? appVersion.startsWith("v") || appVersion.startsWith("V")
        ? `v${appVersion.slice(1)}`
        : `v${appVersion}`
      : "unknown";
    const verboseSummary = deriveVerboseDiagnosticsUiSummary(verboseDiagnostics);
    const formatMdLine = (entry: CoreLogEntry) => {
      const tag = entry.source ?? entry.core ?? entry.stream;
      const ts = new Date(entry.timestamp).toISOString();
      const msg = sanitizeFrontendDiagnosticText(entry.message).replace(/[\r\n]+/g, " ");
      return `- \`${ts}\` **[${entry.level.toUpperCase()}]** \`#${entry.seq}\` \`[${tag}]\` ${msg}`;
    };
    const warnErrors = logs
      .filter((entry) => {
        const lv = entry.level.toLowerCase();
        return lv === "warn" || lv === "error";
      })
      .slice(-40);
    const tailLines = filteredLogs.slice(-40);

    const lines: string[] = [
      "# NovaProxy Bug Report Summary",
      "",
      `- **App Version:** \`${verLabel}\``,
      `- **Platform:** \`${platformLabel}\``,
      `- **Verbose Diagnostics:** \`${verboseDiagnostics ? `ON (${verboseSummary.badge})` : "OFF"}\``,
      `- **Core Status:** \`${lifecycleState}\` (core=\`${status?.active_core ?? "none"}\`, pid=\`${status?.pid ?? "none"}\`, port=\`${status?.actual_mixed_port ?? mixedPort}\`)`,
      `- **Settings:** mode=\`${appSettings?.routing_mode ?? "unknown"}\`, tun=\`${Boolean(appSettings?.tun_mode)}\`, sysproxy=\`${Boolean(appSettings?.system_proxy)}\`, ipv6=\`${Boolean(appSettings?.ipv6)}\`, log_level=\`${logLevel}\``,
      "",
      `## Recent Errors & Warnings (${warnErrors.length}, max 40)`,
      "",
      ...(warnErrors.length > 0 ? warnErrors.map(formatMdLine) : ["- (none)"]),
      "",
      `## Filtered Log Tail (${tailLines.length}, max 40)`,
      "",
      ...(tailLines.length > 0 ? tailLines.map(formatMdLine) : ["- (none)"]),
    ];

    writeClipboardText(lines.join("\n"))
      .then(() => {
        setReportCopied(true);
        showToast(t("logs.bugReportCopied"));
        if (reportCopiedTimerRef.current !== null) {
          window.clearTimeout(reportCopiedTimerRef.current);
        }
        reportCopiedTimerRef.current = window.setTimeout(() => {
          reportCopiedTimerRef.current = null;
          setReportCopied(false);
        }, 2000);
      })
      .catch((err) => showToast(String(err)));
  };

  const handleCopyLogs = () => {
    const text =
      viewMode === "files"
        ? diskFileContent
        : filteredLogs.map(formatLogLine).join("\n");
    writeClipboardText(text)
      .then(() => {
        setCopied(true);
        if (copiedTimerRef.current !== null) {
          window.clearTimeout(copiedTimerRef.current);
        }
        copiedTimerRef.current = window.setTimeout(() => {
          copiedTimerRef.current = null;
          setCopied(false);
        }, 2000);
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
  const lifecycleLabel =
    lifecycleState === "running"
      ? t("logs.stateRunning")
      : lifecycleState === "stopped"
      ? t("logs.stateStopped")
      : lifecycleState === "starting"
      ? t("logs.stateStarting")
      : lifecycleState === "stopping"
      ? t("logs.stateStopping")
      : lifecycleState === "crashed"
      ? t("logs.stateCrashed")
      : lifecycleState;
  const isRunning = lifecycleState === "running";
  const isZh = i18n.language.startsWith("zh");
  const isMoonlit = useIsMoonlitSketch();
  const pageKicker = useDraftingKicker("FIG. 06 / FIELD NOTES", "PLATE — 06 · LOGS");

  const levelBadgeClass = (level: string) => {
    switch (level) {
      case "error":
        return "sketch-badge sketch-badge-red text-[10px] uppercase font-mono tabular-nums shrink-0";
      case "warn":
        return "sketch-badge sketch-badge-amber text-[10px] uppercase font-mono tabular-nums shrink-0";
      case "debug":
      case "trace":
        return "sketch-badge text-[10px] uppercase font-mono tabular-nums shrink-0";
      default:
        return "sketch-badge sketch-badge-blue text-[10px] uppercase font-mono tabular-nums shrink-0";
    }
  };

  const insightSeverityClass = (sev: string) => {
    switch (sev) {
      case "critical":
        return "border-[color:var(--sketch-red)] bg-[color:var(--sketch-red-soft)] text-[color:var(--sketch-red-ink)]";
      case "warn":
        return "border-[color:var(--sketch-amber)] bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)]";
      default:
        return "border-[color:var(--sketch-blue)] bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)]";
    }
  };

  const telemetryBody = (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.diagnostics}
            fallback={<Activity className="w-4 h-4 text-primary" />}
            className="h-4 w-4"
          />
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
          className="sketch-btn px-2.5 min-h-[36px] md:min-h-0 py-1 text-xs text-muted-foreground hover:text-foreground"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingDiagnostics ? "animate-spin" : ""}`} />
          <span>{t("common.refresh")}</span>
        </button>
      </div>

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-2.5 text-xs">
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.avgStartMs")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {telemetry?.avg_core_start_ms ?? 0} ms
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.crashCount")}</span>
          <span
            className={`text-sm font-bold font-mono tabular-nums ${
              (telemetry?.crash_count ?? 0) > 0 ? "text-destructive" : "text-foreground"
            }`}
          >
            {telemetry?.crash_count ?? 0}
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.failoverCount")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {telemetry?.failover_count ?? 0}
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.netChanges")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {telemetry?.network_change_count ?? 0}
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.subRefreshStats")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {telemetry?.subscription_refresh_count ?? 0} /{" "}
            <span className={(telemetry?.subscription_fail_count ?? 0) > 0 ? "text-[color:var(--sketch-amber-ink)]" : ""}>
              {telemetry?.subscription_fail_count ?? 0} err
            </span>
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.logStorage")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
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
              className={`p-3 rounded-sketch border text-xs flex flex-col gap-1 ${insightSeverityClass(ins.severity)}`}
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
        <div className="flex items-center gap-2 px-3 py-2 rounded-sketch-control border bg-[color:var(--sketch-green-soft)] border-[color:var(--sketch-green)] text-xs text-[color:var(--sketch-green-ink)]">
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
                className="sketch-pill px-2.5 py-1.5 text-[11px] font-mono flex items-center gap-2"
              >
                <span className="font-semibold uppercase text-foreground">{p.protocol}</span>
                <span className="text-[color:var(--sketch-green-ink)]">
                  {p.successes} {t("logs.protoSuccess")}
                </span>
                {p.timeouts > 0 && (
                  <span className="text-[color:var(--sketch-amber-ink)]">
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
          <span>{t("logs.coreLabel")}:</span>
          <select
            value={selectedCore}
            onChange={(e) => {
              setSelectedCore(e.target.value as CoreType);
              setCoreManuallySelected(true);
              setConfigEdited(false);
            }}
            className="sketch-input !w-auto text-xs px-2.5 pr-7 py-1.5 min-h-[38px] md:min-h-0 whitespace-nowrap shrink-0 min-w-[110px]"
          >
            <option value="sing-box">sing-box</option>
            <option value="mihomo">mihomo</option>
            <option value="xray">xray</option>
          </select>
        </label>

        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <span>{t("logs.portLabel")}:</span>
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
            className="sketch-input w-20 text-xs font-mono px-2 py-1.5 min-h-[38px] md:min-h-0"
          />
        </label>

        <button
          type="button"
          onClick={() => setShowConfigEditor(!showConfigEditor)}
          className="sketch-btn text-xs min-h-[38px] md:min-h-0"
        >
          <Code2 className="w-3.5 h-3.5" />
          <span>{showConfigEditor ? t("logs.hideConfig") : t("logs.editConfig")}</span>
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
            className="sketch-input w-auto text-xs px-2.5 pr-7 py-1.5 min-h-[38px] md:min-h-0 whitespace-nowrap min-w-[84px]"
          >
            <option value="trace">trace</option>
            <option value="debug">debug</option>
            <option value="info">info</option>
            <option value="warn">warn</option>
            <option value="error">error</option>
          </select>
        </label>

        <label className="flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none px-2.5 py-1.5 min-h-[38px] md:min-h-0 md:py-1 rounded-sketch-control bg-secondary/40 border border-border/50">
          <input
            type="checkbox"
            checked={verboseDiagnostics}
            onChange={(e) => {
              const checked = e.target.checked;
              setVerboseDiagnostics(checked);
              void handlePersistLogSettings({ verbose_diagnostics: checked });
            }}
            className="rounded-[1px] border-border text-primary accent-primary focus:ring-0"
          />
          <span>{t("logs.verboseDiagnostics")}</span>
        </label>

        <button
          type="button"
          onClick={handleToggleEffectiveConfig}
          className="sketch-btn text-xs min-h-[38px] md:min-h-0"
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
          className="sketch-btn sketch-btn-success text-xs min-h-[40px] md:min-h-0 disabled:opacity-40"
        >
          <Play className="w-3.5 h-3.5" />
          <span>{t("logs.startCore")}</span>
        </button>

        <button
          type="button"
          disabled={busy || !isRunning}
          onClick={handleStop}
          className="sketch-btn sketch-btn-danger text-xs min-h-[40px] md:min-h-0 disabled:opacity-40"
        >
          <Square className="w-3.5 h-3.5" />
          <span>{t("logs.stopCore")}</span>
        </button>

        <button
          type="button"
          disabled={busy}
          onClick={handleRestart}
          className="sketch-btn sketch-btn-primary text-xs min-h-[40px] md:min-h-0 disabled:opacity-40"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>{t("logs.restartCore")}</span>
        </button>

        <button
          type="button"
          onClick={handleClearLogs}
          className="sketch-btn text-xs min-h-[40px] md:min-h-0 text-muted-foreground hover:text-foreground"
        >
          <Trash2 className="w-3.5 h-3.5" />
          <span>{t("logs.clear")}</span>
        </button>
      </div>
    </div>
  );

  const warnErrorCount = useMemo(
    () =>
      logs.reduce((acc, entry) => {
        const lv = entry.level.toLowerCase();
        return acc + (lv === "warn" || lv === "error" ? 1 : 0);
      }, 0),
    [logs]
  );

  const mobileLevelChips = [
    { value: "all", label: "ALL" },
    {
      value: "warn_error",
      label: warnErrorCount > 0 ? `W/E (${warnErrorCount})` : "W/E",
    },
    { value: "error", label: "ERR" },
    { value: "warn", label: "WARN" },
    { value: "info", label: "INFO" },
    { value: "debug", label: "DBG" },
    { value: "trace", label: "TRC" },
  ] as const;

  const mobileSourceChips = [
    { value: "all", label: t("common.all") },
    { value: "cores", label: t("logs.allCores") },
    { value: "sing-box", label: "sing-box" },
    { value: "mihomo", label: "mihomo" },
    { value: "xray", label: "xray" },
    { value: "app", label: t("logs.sourceRust") },
    { value: "system", label: t("logs.sourceSystem") },
    { value: "frontend", label: t("logs.sourceFrontend") },
  ] as const;

  const hasLogFilters =
    levelFilter !== "all" || sourceFilter !== "all" || searchQuery.trim().length > 0;

  const resetLogFilters = () => {
    setLevelFilter("all");
    setSourceFilter("all");
    setSearchQuery("");
  };

  return (
    <div className="p-3 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-5">
      <MobileHeaderActions>
        <button
          type="button"
          disabled={exportingBundle}
          onClick={handleExportBundle}
          aria-label={t("logs.exportBundle")}
          title={t("logs.exportBundle")}
          className="icon-hit-expand sketch-btn sketch-btn-primary h-8 min-h-0 px-2.5 text-xs disabled:opacity-50"
        >
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.backup}
            fallback={<Download className={`w-3.5 h-3.5 shrink-0 ${exportingBundle ? "animate-bounce" : ""}`} />}
            className={`h-3.5 w-3.5 shrink-0 ${exportingBundle ? "animate-bounce" : ""}`}
            imgClassName="moonlit-ink-on-accent"
          />
          <span>.zip</span>
        </button>
        <button
          type="button"
          onClick={handleClearLogs}
          aria-label={t("logs.clear")}
          title={t("logs.clear")}
          className="icon-hit-expand sketch-btn w-8 h-8 min-h-0 p-0 text-muted-foreground hover:text-foreground"
        >
          <Trash2 className="w-4 h-4" />
        </button>
      </MobileHeaderActions>

      {/* Header (Desktop) */}
      <div className={`hidden md:flex flex-wrap items-end justify-between gap-4 ${isMoonlit ? "relative isolate overflow-x-clip" : ""}`}>
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.featherRight}
          className="absolute -right-1 -top-2 h-20 w-16 opacity-[0.22]"
        />
        <div className="min-w-0 relative z-10">
          <p className="sketch-section-kicker mb-1.5">{pageKicker}</p>
          <div className="flex items-center gap-2">
            <h2 className="text-2xl">{t("logs.title")}</h2>
            {platformInfo?.is_debug_build && (
              <span className="sketch-badge sketch-badge-amber text-[10px] font-bold uppercase tracking-wider">
                DEBUG
              </span>
            )}
          </div>
          <p className="text-xs text-muted-foreground font-mono mt-1">{t("logs.subtitle")}</p>
        </div>

        <div className="relative z-10 flex flex-wrap items-center gap-2">
          <span
            className={`sketch-badge text-xs font-semibold uppercase tracking-wide ${
              isRunning
                ? "sketch-badge-green"
                : lifecycleState === "crashed"
                ? "sketch-badge-red"
                : ""
            }`}
          >
            {lifecycleLabel}
          </span>
          {status?.pid && (
            <span className="sketch-badge text-xs font-mono">
              PID: {status.pid}
            </span>
          )}
          {status?.actual_mixed_port && (
            <span className="sketch-badge sketch-badge-blue text-xs font-mono">
              {t("logs.portLabel")}: {status.actual_mixed_port}
              {status.port_reassigned ? ` (${t("logs.portAutoSwitched")})` : ""}
            </span>
          )}
          {!platformInfo?.is_mobile && (
            <button
              type="button"
              onClick={handleOpenLogDirectory}
              className="sketch-btn text-xs"
            >
              <FolderOpen className="w-3.5 h-3.5" />
              <span>{t("logs.openLogFolder")}</span>
            </button>
          )}
          <button
            type="button"
            disabled={exportingBundle}
            onClick={handleExportBundle}
            className="sketch-btn sketch-btn-primary text-xs disabled:opacity-50"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.backup}
              fallback={<Download className={`w-3.5 h-3.5 ${exportingBundle ? "animate-bounce" : ""}`} />}
              className={`h-3.5 w-3.5 ${exportingBundle ? "animate-bounce" : ""}`}
              imgClassName="moonlit-ink-on-accent"
            />
            <span>{t("logs.exportBundle")}</span>
          </button>
        </div>
      </div>

      {platformInfo?.is_debug_build && (
        <div className="sketch-banner-warn px-4 py-2.5 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{t("logs.debugBuildBanner")}</span>
        </div>
      )}

      {verboseDiagnostics && (
        <div
          role="status"
          className="rounded-sketch border border-[color:var(--sketch-blue)] bg-[color:var(--sketch-blue-soft)] px-4 py-2.5 text-xs text-[color:var(--sketch-blue-ink)] flex flex-wrap items-center gap-2"
        >
          <span className="inline-flex h-2 w-2 rounded-full bg-[color:var(--sketch-blue)] animate-pulse shrink-0" />
          <span className="font-semibold">{t("logs.verboseRecordingTitle")}</span>
          <span className="sketch-badge sketch-badge-blue text-[10px] font-mono">
            {deriveVerboseDiagnosticsUiSummary(true).badge}
          </span>
          <span className="text-[11px] opacity-90">
            {t("logs.verboseRecordingDesc")}
          </span>
        </div>
      )}

      {/* Telemetry & Optimization Insights Panel (Desktop expanded, Mobile collapsible) */}
      <div className="hidden md:block sketch-card relative isolate p-5">
        <SkinCornerOrnaments variant="leaf" positions="diagonal" />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.sparkleSingle}
          className="absolute -top-2 right-6 h-4 w-4 opacity-[0.3]"
        />
        {telemetryBody}
      </div>

      <div className="md:hidden sketch-card relative isolate">
        <SkinCornerOrnaments variant="leaf" positions="diagonal" />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.sparkleSingle}
          className="absolute -top-2 right-6 h-4 w-4 opacity-[0.24]"
        />
        <details className="group">
          <summary className="list-none cursor-pointer min-h-[44px] px-3.5 py-2.5 flex items-center justify-between gap-2 select-none">
            <div className="flex items-center gap-2 min-w-0">
              <SkinIcon
                asset={MOONLIT_ASSETS.utils.diagnostics}
                fallback={<Activity className="w-4 h-4 text-primary shrink-0" />}
                className="h-4 w-4"
              />
              <span className="text-xs font-semibold text-foreground truncate">
                {t("logs.telemetryCollapseTitle")}
              </span>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {telemetry && (
                <>
                  <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                    {telemetry.avg_core_start_ms}ms
                  </span>
                  <span
                    className={`sketch-badge text-[10px] font-mono ${
                      telemetry.crash_count > 0 ? "sketch-badge-red" : "text-muted-foreground"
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
      </div>

      {/* Control Bar (Desktop expanded, Mobile collapsible) */}
      <div className="hidden md:block sketch-card p-4">
        {controlsBody}
      </div>

      <details className="md:hidden group sketch-card">
        <summary className="list-none cursor-pointer min-h-[44px] px-3.5 py-2.5 flex items-center justify-between gap-2 select-none">
          <div className="flex items-center gap-2 min-w-0">
            <Code2 className="w-4 h-4 text-primary shrink-0" />
            <span className="text-xs font-semibold text-foreground truncate">
              {t("logs.controlsCollapseTitle")}
            </span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <span className="sketch-badge text-[10px] font-mono">
              {selectedCore}
            </span>
            <span
              className={`sketch-badge text-[10px] font-semibold uppercase ${
                isRunning ? "sketch-badge-green" : "text-muted-foreground"
              }`}
            >
              {lifecycleLabel}
            </span>
            <ChevronDown className="w-4 h-4 text-muted-foreground transition-transform group-open:rotate-180" />
          </div>
        </summary>
        <div className="px-3.5 pb-3.5 pt-2.5 border-t border-border/60">
          {controlsBody}
        </div>
      </details>

      {errorMsg && (
        <div className="sketch-banner-danger p-3 text-xs font-mono whitespace-pre-wrap [overflow-wrap:anywhere] overflow-x-auto">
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
            className="sketch-btn min-h-[36px] px-2.5 py-1 text-xs text-primary"
          >
            {t("common.copy")}
          </button>
        }
      >
        <pre className="w-full overflow-x-auto sketch-card-flat p-3 font-mono text-xs text-foreground/90 whitespace-pre-wrap break-all select-text">
          {loadingEffectiveConfig
            ? t("common.loading")
            : effectiveConfigText || t("logs.emptyFile")}
        </pre>
      </MobileSheet>

      {/* Minimal Config Editor */}
      {showConfigEditor && (
        <div className="sketch-card p-4 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-muted-foreground">
              {t("logs.configEditorTitle")}
            </span>
            <button
              onClick={() => {
                setConfigText(DEFAULT_MINIMAL_SINGBOX_CONFIG);
                setConfigEdited(false);
              }}
              className="text-[11px] text-primary hover:underline"
            >
              {t("logs.resetMinimalConfig")}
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
            className="sketch-input w-full p-3 font-mono text-xs"
          />
        </div>
      )}

      {/* Filter and Stream Toolbar */}
      <div className="sketch-card p-3 flex flex-col md:flex-row md:flex-wrap md:items-center md:justify-between gap-2.5 md:gap-3 text-xs">
        <div className="flex flex-col md:flex-row md:flex-wrap md:items-center gap-2 flex-1 md:min-w-[240px]">
          {/* Mode Switch: Live vs Saved Files */}
          <div className="sketch-segment grid grid-cols-2 md:flex">
            <button
              type="button"
              onClick={() => setViewMode("live")}
              className={`sketch-segment-item min-w-0 min-h-[36px] md:min-h-0 px-2 md:px-2.5 py-1 ${
                viewMode === "live" ? "sketch-segment-active" : ""
              }`}
            >
              <span className="truncate">{t("logs.viewLiveStream")}</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode("files")}
              className={`sketch-segment-item min-w-0 min-h-[36px] md:min-h-0 px-2 md:px-2.5 py-1 ${
                viewMode === "files" ? "sketch-segment-active" : ""
              }`}
            >
              <span className="truncate">{t("logs.viewSavedFiles")} ({logFiles.length})</span>
            </button>
          </div>

          {viewMode === "live" ? (
            <>
              <div className="relative w-full md:flex-1 md:min-w-[160px]">
                <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none" />
                <input
                  type="text"
                  data-page-search="true"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      if (searchQuery) {
                        e.preventDefault();
                        setSearchQuery("");
                      } else {
                        e.currentTarget.blur();
                      }
                    }
                  }}
                  placeholder={t("logs.searchPlaceholder")}
                  className="sketch-input w-full pl-8 pr-8 min-h-[38px] md:min-h-0 py-1.5 text-xs"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => setSearchQuery("")}
                    aria-label={t("common.close")}
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-muted-foreground hover:text-foreground transition-colors"
                  >
                    <X className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>

              {/* Mobile quick level chips */}
              <div className="flex md:hidden items-center gap-1 overflow-x-auto pb-0.5">
                {mobileLevelChips.map((chip) => (
                  <button
                    key={chip.value}
                    type="button"
                    onClick={() => setLevelFilter(chip.value)}
                    className={`shrink-0 sketch-badge min-h-[34px] px-2.5 py-1 text-[11px] font-mono ${
                      levelFilter === chip.value ? "sketch-badge-blue" : "text-muted-foreground"
                    }`}
                  >
                    {chip.label}
                  </button>
                ))}
              </div>

              {/* Mobile quick source chips */}
              <div className="flex md:hidden items-center gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden pb-0.5">
                {mobileSourceChips.map((chip) => (
                  <button
                    key={chip.value}
                    type="button"
                    onClick={() => setSourceFilter(chip.value)}
                    className={`shrink-0 sketch-pill min-h-[30px] px-2.5 py-0.5 text-[10px] ${
                      sourceFilter === chip.value
                        ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                        : "text-muted-foreground"
                    }`}
                  >
                    {chip.label}
                  </button>
                ))}
              </div>

              <select
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
                className="hidden md:inline-block sketch-input !w-auto text-xs px-2.5 !pr-8 py-1.5 whitespace-nowrap shrink-0 min-w-[138px]"
              >
                <option value="all">{t("logs.allSources")}</option>
                <option value="cores">{t("logs.allCores")}</option>
                <option value="sing-box">sing-box</option>
                <option value="mihomo">mihomo</option>
                <option value="xray">xray</option>
                <option value="app">{t("logs.sourceRust")}</option>
                <option value="system">{t("logs.sourceSystem")}</option>
                <option value="frontend">{t("logs.sourceFrontend")}</option>
              </select>

              <button
                type="button"
                aria-pressed={levelFilter === "warn_error"}
                onClick={() =>
                  setLevelFilter((prev) =>
                    prev === "warn_error" ? "all" : "warn_error"
                  )
                }
                className={`hidden md:inline-flex sketch-btn shrink-0 text-xs min-h-[38px] md:min-h-0 whitespace-nowrap ${
                  levelFilter === "warn_error"
                    ? "bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)]"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>{t("logs.warnErrorOnly")}</span>
                {warnErrorCount > 0 && (
                  <span className="ml-0.5 rounded-[1px] bg-[color:var(--sketch-amber-soft)] px-1 py-0 font-mono text-[10px] tabular-nums text-[color:var(--sketch-amber-ink)] border border-[color:var(--sketch-amber)]/60">
                    {warnErrorCount}
                  </span>
                )}
              </button>

              <select
                value={levelFilter}
                onChange={(e) => setLevelFilter(e.target.value)}
                className="hidden md:inline-block sketch-input !w-auto text-xs px-2.5 !pr-8 py-1.5 whitespace-nowrap shrink-0 min-w-[116px]"
              >
                <option value="all">{t("logs.allLevels")}</option>
                <option value="warn_error">{t("logs.warnErrorOnly")}</option>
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
                className="sketch-input w-auto flex-1 md:flex-initial min-w-0 text-xs font-mono px-2.5 pr-7 py-1.5 min-h-[38px] md:min-h-0 whitespace-nowrap"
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
                className="sketch-btn text-xs min-h-[38px] md:min-h-0"
              >
                {t("common.refresh")}
              </button>
            </div>
          )}
        </div>

        <div
          className={
            viewMode === "live"
              ? "grid grid-cols-3 gap-1.5 md:flex md:flex-wrap md:items-center md:gap-2"
              : "grid grid-cols-2 gap-1.5 md:flex md:flex-wrap md:items-center md:gap-2"
          }
        >
          {viewMode === "live" && (
            <button
              type="button"
              onClick={() => setAutoScroll(!autoScroll)}
              className={`sketch-btn min-w-0 justify-center px-2 md:px-3 text-[11px] md:text-xs min-h-[40px] md:min-h-0 ${
                autoScroll
                  ? "bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {autoScroll ? (
                <ArrowDownCircle className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <Pause className="w-3.5 h-3.5 shrink-0" />
              )}
              <span className="truncate">{autoScroll ? t("logs.autoScroll") : t("logs.pause")}</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleCopyBugReport}
            className="sketch-btn min-w-0 justify-center px-2 md:px-3 text-[11px] md:text-xs min-h-[40px] md:min-h-0 text-muted-foreground hover:text-foreground"
          >
            {reportCopied ? (
              <Check className="w-3.5 h-3.5 shrink-0 text-sketch-green" />
            ) : (
              <FileText className="w-3.5 h-3.5 shrink-0" />
            )}
            <span className="truncate">{reportCopied ? t("common.copied") : t("logs.copyBugReport")}</span>
          </button>

          <button
            type="button"
            onClick={handleCopyLogs}
            className="sketch-btn min-w-0 justify-center px-2 md:px-3 text-[11px] md:text-xs min-h-[40px] md:min-h-0 text-muted-foreground hover:text-foreground"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5 shrink-0 text-sketch-green" />
            ) : (
              <Copy className="w-3.5 h-3.5 shrink-0" />
            )}
            <span className="truncate">{copied ? t("common.copied") : t("logs.copyAll")}</span>
          </button>
        </div>
      </div>

      <SkinDivider variant="bow" className="h-5 md:-my-1" />

      {/* Console Display */}
      {viewMode === "live" ? (
        <div className="relative">
          <div
            ref={logContainerRef}
            onScroll={(e) => {
              const el = e.currentTarget;
              const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
              if (distanceFromBottom > 48 && autoScroll) {
                setAutoScroll(false);
              } else if (distanceFromBottom <= 16 && !autoScroll) {
                setAutoScroll(true);
              }
            }}
            className="sketch-card np-log-stream p-3 md:p-5 font-mono tabular-nums text-xs h-[58dvh] md:h-96 overflow-y-auto space-y-2 md:space-y-1.5 select-text bg-[color:var(--paper)]"
          >
            <div className="flex items-center justify-between text-primary font-sans font-medium pb-2 mb-2 border-b border-border/60 bg-[color:var(--paper-muted)] px-2 -mx-1">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 shrink-0" />
                <span className="truncate">
                  {t("logs.consoleTitle", { count: filteredLogs.length })}
                </span>
              </div>
              {telemetry?.log_dir && (
                <span className="hidden md:inline text-[10px] font-mono text-muted-foreground truncate max-w-xs">
                  {telemetry.log_dir}
                </span>
              )}
            </div>

            {isLogsCapped && (
              <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 sketch-card-flat font-sans text-[11px] text-muted-foreground bg-[color:var(--paper-muted)]">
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
              logs.length > 0 && hasLogFilters ? (
                <div className="flex min-h-[180px] flex-col items-center justify-center gap-2.5 py-4 font-sans text-center">
                  <p className="text-xs text-muted-foreground">
                    {t("logs.noMatchingLogs")}
                  </p>
                  <button
                    type="button"
                    onClick={resetLogFilters}
                    className="sketch-btn text-xs"
                  >
                    {t("common.resetFilters")}
                  </button>
                </div>
              ) : isMoonlit ? (
                <div className="flex min-h-[220px] flex-col items-center justify-center gap-3 py-4 font-sans">
                  <SkinEmptyIllustration src={MOONLIT_ASSETS.misc.emptyLogs} className="max-w-[240px]" />
                  <p className="max-w-sm text-center text-[11px] leading-relaxed text-muted-foreground">
                    {t("logs.consoleReady")}
                  </p>
                </div>
              ) : (
                <p className="text-muted-foreground">
                  {t("logs.consoleReady")}
                </p>
              )
            ) : (
              displayedLogs.map((entry) => {
                const sourceTag = entry.source ?? entry.core ?? entry.stream;
                const lv = entry.level.toLowerCase();
                const rowToneClass =
                  lv === "error"
                    ? "log-row-error"
                    : lv === "warn"
                    ? "log-row-warn"
                    : "";
                return (
                  <div
                    key={entry.seq}
                    onClick={() => handleCopySingleLog(entry)}
                    className={`flex flex-col md:flex-row md:items-baseline gap-0.5 md:gap-2 leading-relaxed cursor-pointer hover:bg-secondary/40 active:bg-secondary/50 rounded-[1px] px-1.5 py-0.5 -mx-1 transition-colors ${rowToneClass}`}
                  >
                    <div className="flex items-center flex-wrap gap-1.5 md:contents">
                      <span className="text-muted-foreground shrink-0 font-mono tabular-nums text-[10px] md:text-[11px]">
                        {new Date(entry.timestamp).toLocaleTimeString()}
                      </span>
                      <span className={levelBadgeClass(entry.level)}>
                        {entry.level}
                      </span>
                      <span className="sketch-badge text-[10px] font-mono text-muted-foreground shrink-0">
                        {sourceTag}
                      </span>
                      {verboseDiagnostics && (
                        <span className="text-[10px] text-muted-foreground/80 shrink-0 font-mono tabular-nums">
                          #{entry.seq}
                        </span>
                      )}
                      {entry.duration_ms != null && (
                        <span className="text-[10px] text-[color:var(--sketch-blue-ink)] shrink-0 font-mono tabular-nums">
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
          </div>

          {!autoScroll && filteredLogs.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setAutoScroll(true);
                if (logContainerRef.current) {
                  logContainerRef.current.scrollTo({
                    top: logContainerRef.current.scrollHeight,
                    behavior: "smooth",
                  });
                }
              }}
              className="sketch-btn sketch-btn-primary absolute bottom-3 right-3 z-10 min-h-[34px] px-3 py-1 text-xs shadow-md"
            >
              <ArrowDownCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("logs.jumpToLatest")}</span>
            </button>
          )}
        </div>
      ) : (
        <div className="sketch-card np-log-stream p-3 md:p-5 font-mono tabular-nums text-xs h-[58dvh] md:h-96 overflow-y-auto select-text bg-[color:var(--paper)]">
          <pre className="whitespace-pre-wrap [overflow-wrap:anywhere] break-words text-foreground/90 leading-relaxed">
            {diskFileContent || t("logs.emptyFile")}
          </pre>
        </div>
      )}
    </div>
  );
};
