import { useEffect, useRef, useState, useMemo, useCallback } from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import {
  coreClearLogs, coreLogs, coreRestart, coreStart, coreStatus, coreStop,
  exportDiagnosticBundle, getAppSettings, getAppVersion, getCoreDefaultConfig,
  getEffectiveRuntimeConfig, getLogFiles, getSysproxyStatus, getTelemetrySummary, logFrontendEvent, onCoreLog,
  onCoreStatusChange, openLogDirectory, readLogFile, sanitizeFrontendDiagnosticText,
  setLiveLogStreamEnabled,
  type AppSettings, type CoreLogEntry, type CoreStatusInfo, type CoreType,
  type LogFileInfo, type LogLevel, type TelemetrySummary,
} from "../../lib/ipc";
import { useAppStore } from "../../stores/appStore";
import { writeClipboardText } from "../../lib/clipboard";
import { toast } from "../../lib/toastStore";
import { deriveVerboseDiagnosticsUiSummary } from "../../lib/appUpdater";
import { RecentLogs } from "../../lib/recentLogs";
import { useIsDesktopViewport } from "../../hooks/useIsDesktopViewport";
import { usePageVisibility } from "../../hooks/usePageVisibility";
import { useIsMoonlitSketch } from "../../components/SkinDecor";
import { DEFAULT_MINIMAL_SINGBOX_CONFIG } from "./defaultConfig";

const logTimeCache = new Map<number, string>();
let logTimeCacheLocale = "";

function formatCachedLogTime(timestampMs: number, locale: string): string {
  if (logTimeCacheLocale !== locale) {
    logTimeCache.clear();
    logTimeCacheLocale = locale;
  }
  const sec = Math.floor(timestampMs / 1000);
  let label = logTimeCache.get(sec);
  if (label === undefined) {
    if (logTimeCache.size >= 2000) logTimeCache.clear();
    label = new Date(timestampMs).toLocaleTimeString();
    logTimeCache.set(sec, label);
  }
  return label;
}

export function useLogs() {
  const { t, i18n } = useTranslation();
  const { coreStatus: status, setCoreStatus, appSettings, setAppSettings, patchSettings, platformInfo } = useAppStore(
    useShallow((s) => ({
      coreStatus: s.coreStatus,
      setCoreStatus: s.setCoreStatus,
      appSettings: s.appSettings,
      setAppSettings: s.setAppSettings,
      patchSettings: s.patchSettings,
      platformInfo: s.platformInfo,
    }))
  );

  const [appVersion, setAppVersion] = useState<string>("");
  const [logs, setLogs] = useState<CoreLogEntry[]>([]);
  const [selectedCore, setSelectedCore] = useState<CoreType>("sing-box");
  const [coreManuallySelected, setCoreManuallySelected] = useState<boolean>(false);
  const launchEdits = useRef({ core: false, port: false });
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
  const [effectiveConfig, setEffectiveConfig] = useState<{ text: string; error?: string } | null>(null);
  const [defaultConfig, setDefaultConfig] = useState(DEFAULT_MINIMAL_SINGBOX_CONFIG);
  const [configDraft, setConfigText] = useState<string | null>(null);
  const configText = configDraft ?? defaultConfig;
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
  const [diskFile, setDiskFile] = useState<{ name: string; content: string } | null>(null);
  const diskFileContent = diskFile?.name === selectedLogFile ? diskFile.content : "";
  const [diskRevision, setDiskRevision] = useState(0);
  const refreshLogFile = () => setDiskRevision((revision) => revision + 1);
  const diagnosticsSeq = useRef(0);
  const [loadingDiagnostics, setLoadingDiagnostics] = useState<boolean>(false);
  const [exportingBundle, setExportingBundle] = useState<boolean>(false);
  const [showAllLogs, setShowAllLogs] = useState<boolean>(false);
  const isMobileViewport = !useIsDesktopViewport();

  const isPageVisible = usePageVisibility();
  const isPageVisibleRef = useRef<boolean>(isPageVisible);

  const logContainerRef = useRef<HTMLDivElement | null>(null);
  const bufferRef = useRef<RecentLogs<CoreLogEntry> | null>(null);
  if (!bufferRef.current) bufferRef.current = new RecentLogs(1000);
  const flushTimerRef = useRef<number | null>(null);
  const [logListenerReady, setLogListenerReady] = useState(false);

  const flushPendingLogs = useCallback(() => {
    if (flushTimerRef.current !== null) {
      window.clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    const snapshot = bufferRef.current?.snapshot();
    if (snapshot) setLogs(snapshot);
  }, []);

  // Subscribe before the first snapshot. Gate backend `core://log` IPC emission so
  // WebView is never flooded while the Logs tab is unmounted or hidden.
  useEffect(() => {
    if (!isPageVisible || !logListenerReady) {
      void setLiveLogStreamEnabled(false);
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      return;
    }
    void setLiveLogStreamEnabled(true);
    flushPendingLogs();
    const buffer = bufferRef.current;
    if (!buffer) {
      return () => {
        void setLiveLogStreamEnabled(false);
      };
    }
    let cancelled = false;
    void coreLogs(undefined, buffer.cursor === undefined ? 500 : 1000)
      .then((entries) => {
        if (cancelled || buffer !== bufferRef.current) return;
        buffer.merge(entries);
        flushPendingLogs();
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      void setLiveLogStreamEnabled(false);
    };
  }, [isPageVisible, logListenerReady, flushPendingLogs]);

  const showToast = useCallback((msg: string, tone: "info" | "success" | "warn" | "error" = "info") => {
    toast.show({ message: msg, tone });
  }, []);

  const refreshDiagnostics = useCallback(async () => {
    if (!isPageVisibleRef.current) return;
    const seq = ++diagnosticsSeq.current;
    setLoadingDiagnostics(true);
    try {
      const [telRes, filesRes] = await Promise.allSettled([
        getTelemetrySummary(),
        getLogFiles(),
      ]);
      if (seq !== diagnosticsSeq.current) return;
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
      if (seq === diagnosticsSeq.current) setLoadingDiagnostics(false);
    }
  }, []);

  useEffect(() => {
    isPageVisibleRef.current = isPageVisible;
    if (!isPageVisible) return;
    void refreshDiagnostics();
    return () => {
      isPageVisibleRef.current = false;
      diagnosticsSeq.current += 1;
    };
  }, [isPageVisible, refreshDiagnostics]);

  useEffect(() => {
    let disposed = false;

    const before = useAppStore.getState();
    let observed = before.coreStatus;
    const syncLaunchFields = (s: CoreStatusInfo | null, settings?: AppSettings | null) => {
      // Initial IPC and same-instance status events can arrive while the user
      // edits the next launch. A replacement instance owns its actual ports.
      if (observed && s?.instance_id != null && observed.instance_id !== s.instance_id) {
        launchEdits.current = { core: false, port: false };
      }
      observed = s;
      const preferred = s?.active_core ?? settings?.preferred_core;
      if (preferred && !launchEdits.current.core) setSelectedCore(preferred);
      const port = s?.actual_mixed_port ?? settings?.mixed_port;
      if (port && !launchEdits.current.port) {
        setMixedPort(port);
        setMixedPortInput(String(port));
      }
    };
    Promise.allSettled([coreStatus(), getAppSettings()])
      .then(([statusRes, settingsRes]) => {
        if (disposed) return;
        const current = useAppStore.getState();
        const s = current.coreStatus !== before.coreStatus
          ? current.coreStatus
          : statusRes.status === "fulfilled" ? statusRes.value : null;
        const settings = current.appSettings !== before.appSettings
          ? current.appSettings
          : settingsRes.status === "fulfilled" ? settingsRes.value : null;
        if (s && s !== current.coreStatus) setCoreStatus(s);
        syncLaunchFields(useAppStore.getState().coreStatus, settings);
        if (settings && settings !== current.appSettings) {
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
        if (!disposed && cfg) setDefaultConfig(cfg);
      })
      .catch(() => {});

    let unlistenLog: (() => void) | undefined;
    let unlistenStatus: (() => void) | undefined;

    // M-38: Register live event listener BEFORE snapshotting initial logs, and merge snapshot +
    // buffered events by seq so no entries emitted during mount are lost or wiped.
    onCoreLog((entry) => {
      if (disposed) return;
      if (!bufferRef.current?.push(entry)) return;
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
        if (!disposed) setLogListenerReady(true);
      });

    onCoreStatusChange((newStatus) => {
      if (disposed) return;
      setCoreStatus(newStatus);
      if (useAppStore.getState().coreStatus !== newStatus) return;
      syncLaunchFields(newStatus);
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
    if (!isPageVisible || viewMode !== "files" || !selectedLogFile) return;
    let cancelled = false;
    void readLogFile(selectedLogFile, 500)
      .catch((err) => t("logs.fileReadFailed", { error: sanitizeFrontendDiagnosticText(String(err)) }))
      .then((content) => {
        if (!cancelled) setDiskFile({ name: selectedLogFile, content });
      });
    return () => {
      cancelled = true;
    };
  }, [isPageVisible, viewMode, selectedLogFile, diskRevision, t]);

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

  const syncGlobalRuntimeStore = () => {
    void getAppSettings()
      .then((latest) => {
        const store = useAppStore.getState();
        store.setAppSettings(latest);
        store.setSystemProxy(latest.system_proxy);
        store.setTunMode(latest.tun_mode);
        store.setRoutingMode(latest.routing_mode);
      })
      .catch(() => undefined);
    void getSysproxyStatus()
      .then((sp) => {
        useAppStore.getState().setSystemProxy(sp.enabled);
      })
      .catch(() => undefined);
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
      setCoreStatus(s);
      syncGlobalRuntimeStore();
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
      setCoreStatus(s);
      syncGlobalRuntimeStore();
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
      setCoreStatus(s);
      syncGlobalRuntimeStore();
      void refreshDiagnostics();
    } catch (err) {
      setErrorMsg(String(err));
      void logFrontendEvent("error", "LogsPage", `Core restart failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleClearLogs = async () => {
    bufferRef.current = new RecentLogs(1000);
    setLogs([]);
    await coreClearLogs().catch(() => undefined);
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

  const handleToggleEffectiveConfig = () => setShowEffectiveConfig((open) => !open);

  useEffect(() => {
    if (!showEffectiveConfig) {
      setEffectiveConfig(null);
      return;
    }
    let active = true;
    void getEffectiveRuntimeConfig()
      .then((text) => {
        if (active) setEffectiveConfig({ text });
      })
      .catch((err) => {
        if (active) setEffectiveConfig({ text: "", error: sanitizeFrontendDiagnosticText(String(err)) });
      });
    return () => { active = false; };
  }, [showEffectiveConfig]);

  const entrySourceCategory = (entry: CoreLogEntry): string => {
    if (entry.stream === "frontend") return "frontend";
    if (entry.core) return entry.core;
    if (entry.stream === "app") return "app";
    return "system";
  };

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim() ? searchQuery.toLowerCase() : "";
    if (!q && levelFilter === "all" && sourceFilter === "all") return logs;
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
      if (q) {
        const src = (entry.source ?? entry.core ?? entry.stream).toLowerCase();
        if (!entry.message.toLowerCase().includes(q) && !src.includes(q)) {
          return false;
        }
      }
      return true;
    });
  }, [logs, levelFilter, sourceFilter, searchQuery]);

  const formatLogTime = useCallback(
    (timestampMs: number) => formatCachedLogTime(timestampMs, i18n.language),
    [i18n.language]
  );

  const formatLogLine = (l: CoreLogEntry): string => {
    const tag = l.source ?? l.core ?? l.stream;
    const dur = l.duration_ms != null ? ` (${l.duration_ms}ms)` : "";
    const seq = verboseDiagnostics ? ` #${l.seq}` : "";
    return `[${formatLogTime(l.timestamp)}] [${l.level.toUpperCase()}] [${tag}]${dur}${seq} ${l.message}`;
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
        if (!isPageVisibleRef.current) return;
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
        if (!isPageVisibleRef.current) return;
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
  const INITIAL_LOG_CAP = isMobile ? 200 : 250;
  const isLogsCapped = !showAllLogs && filteredLogs.length > INITIAL_LOG_CAP;
  const displayedLogs = isLogsCapped
    ? filteredLogs.slice(filteredLogs.length - INITIAL_LOG_CAP)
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

  const warnErrorCount = useMemo(
    () =>
      logs.reduce((acc, entry) => {
        const lv = entry.level.toLowerCase();
        return acc + (lv === "warn" || lv === "error" ? 1 : 0);
      }, 0),
    [logs]
  );

  const levelLabels = new Map<string, string>([
    ["error", t("logLevel.error")],
    ["warn", t("logLevel.warn")],
    ["info", t("logLevel.info")],
    ["debug", t("logLevel.debug")],
    ["trace", t("logLevel.trace")],
  ]);
  const mobileLevelChips = [
    { value: "all", label: t("common.all") },
    {
      value: "warn_error",
      label: t("logs.warnErrorOnly") + (warnErrorCount ? ` (${warnErrorCount})` : ""),
    },
    ...Array.from(levelLabels, ([value, label]) => ({ value, label })),
  ];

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

  return {
    t, platformInfo, status, logs, selectedCore, setCoreManuallySelected,
    setSelectedCore: (core: CoreType) => {
      launchEdits.current.core = true;
      setSelectedCore(core);
    },
    mixedPort, setMixedPort, mixedPortInput,
    setMixedPortInput: (value: string) => {
      if (value !== mixedPortInput) launchEdits.current.port = true;
      setMixedPortInput(value);
    },
    logLevel, setLogLevel,
    verboseDiagnostics, setVerboseDiagnostics, showEffectiveConfig, setShowEffectiveConfig,
    effectiveConfigText: effectiveConfig?.text ?? "",
    effectiveConfigError: effectiveConfig?.error,
    loadingEffectiveConfig: effectiveConfig === null,
    configText, setConfigText,
    setConfigEdited, showConfigEditor, setShowConfigEditor, busy, errorMsg, viewMode,
    setViewMode, searchQuery, setSearchQuery, levelFilter, setLevelFilter, sourceFilter,
    setSourceFilter, autoScroll, setAutoScroll, copied, reportCopied, telemetry, logFiles,
    selectedLogFile, setSelectedLogFile, diskFileContent, refreshLogFile,
    loadingDiagnostics, exportingBundle, setShowAllLogs, logContainerRef, showToast,
    refreshDiagnostics, handleStart, handleStop, handleRestart, handleClearLogs,
    handleExportBundle, handlePersistLogSettings, handleOpenLogDirectory,
    handleToggleEffectiveConfig, filteredLogs, handleCopyBugReport, handleCopyLogs,
    handleCopySingleLog, INITIAL_LOG_CAP, formatLogTime, isLogsCapped, displayedLogs, lifecycleState,
    lifecycleLabel, isRunning, isZh, isMoonlit, levelBadgeClass,
    insightSeverityClass, warnErrorCount, levelLabels, mobileLevelChips, mobileSourceChips,
    hasLogFilters, resetLogFilters,
  } as const;
}

export type LogsState = ReturnType<typeof useLogs>;
