import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { FileUp, Loader2 } from "./components/icons/SketchIcons";
import { Sidebar } from "./components/Sidebar";
import { Dashboard } from "./pages/Dashboard";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ToastViewport } from "./components/ToastViewport";
import { ShortcutsModal } from "./components/ShortcutsModal";
import { toast } from "./lib/toastStore";

const Proxies = lazy(() => import("./pages/Proxies").then((m) => ({ default: m.Proxies })));
const Subscriptions = lazy(() =>
  import("./pages/Subscriptions").then((m) => ({ default: m.Subscriptions }))
);
const Rules = lazy(() => import("./pages/Rules").then((m) => ({ default: m.Rules })));
const Connections = lazy(() =>
  import("./pages/Connections").then((m) => ({ default: m.Connections }))
);
const Logs = lazy(() => import("./pages/Logs").then((m) => ({ default: m.Logs })));
const Settings = lazy(() => import("./pages/Settings").then((m) => ({ default: m.Settings })));
import { useAppStore } from "./stores/appStore";
import { normalizeUiTheme, resolveMobileUiPlatform } from "./lib/themes";
import {
  cancelDeepLinkSubscription,
  confirmDeepLinkSubscription,
  coreStart,
  coreStatus,
  coreStop,
  getAppSettings,
  getPlatformInfo,
  handleDeepLinkUrl,
  importConfigContent,
  importConfigFile,
  listNodes,
  logFrontendEvent,
  onAndroidVpnPluginEvent,
  onAppUpdateProgress,
  onCoreFailover,
  onCoreHealthAlert,
  onCoreStatusChange,
  onDeepLinkImport,
  refreshSubscription,
  takeAndroidPendingTileAction,
  takePendingDeepLinks,
  type PendingDeepLink,
} from "./lib/ipc";
import { DeepLinkConfirmModal } from "./components/DeepLinkConfirmModal";
import { createDeepLinkConfirmController, enqueueDeepLink } from "./lib/deepLinkConfirm";
import { syncTabBackHistory } from "./lib/mobileBackStack";
import { findVisiblePageSearch, resolveGlobalShortcut } from "./lib/shortcuts";

const SUPPORTED_CONFIG_EXTS = [".yaml", ".yml", ".json", ".conf", ".txt"];

function isSupportedConfigFile(name: string): boolean {
  const lower = name.toLowerCase();
  return SUPPORTED_CONFIG_EXTS.some((ext) => lower.endsWith(ext));
}

function getFileBasename(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

interface DropToastState {
  kind: "success" | "warn";
  message: string;
}

export const App: React.FC = () => {
  const { t, i18n } = useTranslation();
  const currentTab = useAppStore((s) => s.currentTab);
  const platformOs = useAppStore((s) => s.platformInfo?.os ?? null);
  const {
    setCurrentTab,
    setPlatformInfo,
    setAppSettings,
    setTheme,
    setUiTheme,
    setSystemProxy,
    setTunMode,
    setRoutingMode,
    setCoreStatus,
    setActiveNode,
    applyAppUpdateProgress,
  } = useAppStore(
    useShallow((s) => ({
      setCurrentTab: s.setCurrentTab,
      setPlatformInfo: s.setPlatformInfo,
      setAppSettings: s.setAppSettings,
      setTheme: s.setTheme,
      setUiTheme: s.setUiTheme,
      setSystemProxy: s.setSystemProxy,
      setTunMode: s.setTunMode,
      setRoutingMode: s.setRoutingMode,
      setCoreStatus: s.setCoreStatus,
      setActiveNode: s.setActiveNode,
      applyAppUpdateProgress: s.applyAppUpdateProgress,
    }))
  );
  const isAndroidRuntime =
    platformOs === "android" ||
    (platformOs === null && typeof window !== "undefined" && Boolean(window.NovaAndroidTheme));
  const [pendingDeepLinks, setPendingDeepLinks] = useState<PendingDeepLink[]>([]);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [shortcutsOpen, setShortcutsOpen] = useState<boolean>(false);
  const mainRef = useRef<HTMLElement | null>(null);
  const tileToggleBusyRef = useRef<boolean>(false);
  const tRef = useRef(t);
  tRef.current = t;

  useEffect(() => {
    const onOpenShortcuts = () => setShortcutsOpen(true);
    window.addEventListener("novaproxy:open-shortcuts", onOpenShortcuts);
    return () => window.removeEventListener("novaproxy:open-shortcuts", onOpenShortcuts);
  }, []);

  useEffect(() => {
    if (mainRef.current) {
      mainRef.current.scrollTop = 0;
    }
    syncTabBackHistory(currentTab, () => setCurrentTab("dashboard"));
  }, [currentTab, setCurrentTab]);

  useEffect(() => {
    let focusTimer: number | null = null;
    const onKeyDown = (e: KeyboardEvent) => {
      const hasOpenDialog = Boolean(
        document.querySelector('dialog[open], [role="dialog"]')
      );
      const action = resolveGlobalShortcut(e, hasOpenDialog);
      if (!action) return;
      if (action.type === "switch-tab") {
        e.preventDefault();
        setCurrentTab(action.tab);
      } else if (action.type === "focus-search") {
        const searchInput = findVisiblePageSearch();
        if (searchInput) {
          e.preventDefault();
          e.stopPropagation();
          if (e.key === "/") {
            // Defer focus past any paired char/beforeinput dispatch so `/` never enters the input.
            if (focusTimer !== null) window.clearTimeout(focusTimer);
            focusTimer = window.setTimeout(() => {
              focusTimer = null;
              searchInput.focus();
              searchInput.select();
            }, 0);
          } else {
            searchInput.focus();
            searchInput.select();
          }
        }
      } else if (action.type === "open-shortcuts") {
        e.preventDefault();
        setShortcutsOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      if (focusTimer !== null) window.clearTimeout(focusTimer);
    };
  }, [setCurrentTab]);

  const showDropToast = useCallback(
    (item: DropToastState) => {
      if (item.kind === "success") {
        toast.success(item.message, {
          action: {
            label: tRef.current("common.viewProxies"),
            onClick: () => setCurrentTab("proxies"),
          },
        });
      } else {
        toast.warn(item.message);
      }
    },
    [setCurrentTab]
  );

  const handleImportPaths = useCallback(
    async (paths: string[]) => {
      const supported = paths.filter(isSupportedConfigFile);
      const unsupportedCount = paths.length - supported.length;
      if (supported.length === 0) {
        if (paths.length > 0) {
          showDropToast({
            kind: "warn",
            message: t("common.dropUnsupported", {
              formats: SUPPORTED_CONFIG_EXTS.join(", "),
              defaultValue: `Unsupported file format. Supported: ${SUPPORTED_CONFIG_EXTS.join(", ")}`,
            }),
          });
        }
        return;
      }

      let totalNodes = 0;
      let totalGroups = 0;
      const importedNames: string[] = [];
      const errors: string[] = [];

      for (const filePath of supported) {
        const fileName = getFileBasename(filePath);
        try {
          const res = await importConfigFile(filePath);
          totalNodes += res.report.nodes.length;
          totalGroups += res.report.groups.length;
          importedNames.push(fileName);
        } catch (err) {
          errors.push(`${fileName}: ${String(err)}`);
          void logFrontendEvent("warn", "drag-drop", `Import ${fileName} failed: ${String(err)}`);
        }
      }

      if (importedNames.length > 0) {
        window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
        const summary = t("common.dropImportSuccess", {
          file: importedNames.join(", "),
          nodes: totalNodes,
          groups: totalGroups,
          defaultValue: `Imported ${importedNames.join(", ")}: ${totalNodes} nodes, ${totalGroups} groups`,
        });
        const extra =
          unsupportedCount > 0
            ? ` (${t("common.dropIgnoredUnsupported", {
                count: unsupportedCount,
                defaultValue: `${unsupportedCount} unsupported skipped`,
              })})`
            : "";
        showDropToast({ kind: "success", message: `${summary}${extra}` });
      } else if (errors.length > 0) {
        showDropToast({ kind: "warn", message: errors[0] });
      }
    },
    [showDropToast, t]
  );

  const handleImportFiles = useCallback(
    async (files: File[]) => {
      const supported = files.filter((f) => isSupportedConfigFile(f.name));
      const unsupportedCount = files.length - supported.length;
      if (supported.length === 0) {
        if (files.length > 0) {
          showDropToast({
            kind: "warn",
            message: t("common.dropUnsupported", {
              formats: SUPPORTED_CONFIG_EXTS.join(", "),
              defaultValue: `Unsupported file format. Supported: ${SUPPORTED_CONFIG_EXTS.join(", ")}`,
            }),
          });
        }
        return;
      }

      let totalNodes = 0;
      let totalGroups = 0;
      const importedNames: string[] = [];
      const errors: string[] = [];

      for (const file of supported) {
        try {
          const content = await file.text();
          const res = await importConfigContent(file.name, content);
          totalNodes += res.report.nodes.length;
          totalGroups += res.report.groups.length;
          importedNames.push(file.name);
        } catch (err) {
          errors.push(`${file.name}: ${String(err)}`);
          void logFrontendEvent("warn", "drag-drop", `Import ${file.name} failed: ${String(err)}`);
        }
      }

      if (importedNames.length > 0) {
        window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
        const summary = t("common.dropImportSuccess", {
          file: importedNames.join(", "),
          nodes: totalNodes,
          groups: totalGroups,
          defaultValue: `Imported ${importedNames.join(", ")}: ${totalNodes} nodes, ${totalGroups} groups`,
        });
        const extra =
          unsupportedCount > 0
            ? ` (${t("common.dropIgnoredUnsupported", {
                count: unsupportedCount,
                defaultValue: `${unsupportedCount} unsupported skipped`,
              })})`
            : "";
        showDropToast({ kind: "success", message: `${summary}${extra}` });
      } else if (errors.length > 0) {
        showDropToast({ kind: "warn", message: errors[0] });
      }
    },
    [showDropToast, t]
  );

  useEffect(() => {
    let disposed = false;
    const initial = useAppStore.getState();
    getPlatformInfo()
      .then((platform) => { if (!disposed) setPlatformInfo(platform); })
      .catch(() => undefined);
    getAppSettings()
      .then((settings) => {
        if (disposed) return;
        // A dashboard refresh or edit can complete before startup IPC.
        const s = useAppStore.getState().appSettings ?? settings;
        setAppSettings(s);
        setTheme(s.theme === "light" ? "light" : "dark");
        setUiTheme(
          normalizeUiTheme(
            s.ui_theme,
            resolveMobileUiPlatform(useAppStore.getState().platformInfo)
          )
        );
        setSystemProxy(s.system_proxy);
        setTunMode(s.tun_mode);
        setRoutingMode(s.routing_mode);
        // F-10: Restore persisted UI language on startup
        if (s.language && s.language !== i18n.language) {
          void i18n.changeLanguage(s.language);
        }
      })
      .catch(() => undefined);
    // F-08: Hydrate initial core status globally so Sidebar/other pages are always in sync
    coreStatus()
      .then((status) => {
        if (!disposed && useAppStore.getState().coreStatus === initial.coreStatus) {
          setCoreStatus(status);
        }
      })
      .catch(() => undefined);
    return () => { disposed = true; };
  }, [
    i18n,
    setPlatformInfo,
    setAppSettings,
    setTheme,
    setUiTheme,
    setSystemProxy,
    setTunMode,
    setRoutingMode,
    setCoreStatus,
  ]);

  // F-08 + F-03 + C-04: Global core status, failover, and Android VPN revocation listeners
  useEffect(() => {
    let disposed = false;
    const unlisteners: Array<() => void> = [];

    void listen<string>("subscription://auto-refreshed", ({ payload }) => {
      if (disposed) return;
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated", { detail: payload }));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => undefined);

    let failoverSequence = 0;
    onCoreStatusChange((status) => {
      if (disposed) return;
      setCoreStatus(status);
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => undefined);

    onAppUpdateProgress((progress) => {
      if (disposed) return;
      applyAppUpdateProgress(progress);
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => undefined);

    onCoreFailover((ev) => {
      if (disposed) return;
      const sequence = ++failoverSequence;
      const before = useAppStore.getState();
      void Promise.all([getAppSettings(), listNodes(), coreStatus()])
        .then(([settings, nodes, status]) => {
          if (disposed || sequence !== failoverSequence) return;
          const current = useAppStore.getState();
          if (current.appSettings === before.appSettings) setAppSettings(settings);
          if (current.coreStatus === before.coreStatus) setCoreStatus(status);
          const latest = useAppStore.getState().coreStatus;
          if (latest?.lifecycle.state !== "running" || current.activeNode !== before.activeNode) return;
          const selected = latest.runtime_active_node_id ?? ev.new_node_id;
          setActiveNode(nodes.find((n) => n.id === selected) ?? null);
        })
        .catch(() => undefined);
      showDropToast({
        kind: ev.is_failback ? "success" : "warn",
        message: ev.is_failback
          ? tRef.current("dashboard.failbackToast", {
              from: ev.previous_node_name,
              to: ev.new_node_name,
            })
          : tRef.current("dashboard.failoverToast", {
              from: ev.previous_node_name,
              to: ev.new_node_name,
              preferred: ev.preferred_node_name,
            }),
      });
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => undefined);

    onCoreHealthAlert((alert) => {
      if (disposed) return;
      showDropToast({
        kind: "warn",
        message: tRef.current("dashboard.healthAlertToast", {
          node: alert.node_name,
          count: alert.failure_count,
        }),
      });
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => undefined);

    return () => {
      disposed = true;
      for (const fn of unlisteners) fn();
    };
  }, [setCoreStatus, setAppSettings, setActiveNode, showDropToast, applyAppUpdateProgress]);

  // Android-only native plugin listeners (gated so desktop never registers bogus Android listeners)
  useEffect(() => {
    if (!isAndroidRuntime) return;
    let disposed = false;
    const unlisteners: Array<() => void> = [];

    // C-04: Stop local proxy core when Android OS or another VPN app revokes VpnService
    onAndroidVpnPluginEvent<{ reason?: string }>("vpn-revoked", (payload) => {
      if (disposed) return;
      void logFrontendEvent(
        "warn",
        "android-vpn",
        `Android VpnService lost: ${payload?.reason ?? "revoked"}`
      );
      void coreStop()
        .then(setCoreStatus)
        .catch(() => undefined);
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => undefined);

    const runTileToggle = async (action?: string | null) => {
      if (disposed || !action || tileToggleBusyRef.current) return;
      if (action !== "start" && action !== "stop") return;
      tileToggleBusyRef.current = true;
      try {
        if (action === "stop") {
          const stopped = await coreStop();
          if (!disposed) setCoreStatus(stopped);
        } else {
          const cur = await coreStatus().catch(() => null);
          if (cur?.lifecycle.state === "running") {
            if (!disposed) setCoreStatus(cur);
            return;
          }
          const started = await coreStart();
          if (!disposed) {
            setCoreStatus(started);
            toast.success(tRef.current("dashboard.connected"));
          }
        }
      } catch (err) {
        if (!disposed) {
          toast.warn(String(err));
        }
      } finally {
        tileToggleBusyRef.current = false;
      }
    };

    const drainPendingTileAction = () => {
      void takeAndroidPendingTileAction()
        .then((action) => {
          if (!disposed && action) {
            void runTileToggle(action);
          }
        })
        .catch(() => undefined);
    };

    onAndroidVpnPluginEvent<{ action?: string }>("tile-toggle", (payload) => {
      if (disposed) return;
      void runTileToggle(payload?.action);
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => undefined);

    drainPendingTileAction();

    const onResumeVisibility = () => {
      if (disposed || document.visibilityState === "hidden") return;
      drainPendingTileAction();
      void coreStatus()
        .then((st) => {
          if (!disposed) setCoreStatus(st);
        })
        .catch(() => undefined);
    };
    document.addEventListener("visibilitychange", onResumeVisibility);

    return () => {
      disposed = true;
      document.removeEventListener("visibilitychange", onResumeVisibility);
      for (const fn of unlisteners) fn();
    };
  }, [isAndroidRuntime, setCoreStatus]);

  useEffect(() => {
    let disposed = false;
    let unlistenDragDrop: (() => void) | undefined;

    try {
      const webview = getCurrentWebview();
      webview
        .onDragDropEvent((event) => {
          if (disposed) return;
          const payload = event.payload;
          if (payload.type === "enter" || payload.type === "over") {
            setIsDragging(true);
          } else if (payload.type === "leave") {
            setIsDragging(false);
          } else if (payload.type === "drop") {
            setIsDragging(false);
            if ("paths" in payload && Array.isArray(payload.paths)) {
              void handleImportPaths(payload.paths);
            }
          }
        })
        .then((fn) => {
          if (disposed) fn();
          else unlistenDragDrop = fn;
        })
        .catch(() => undefined);
    } catch {
      // Non-Tauri environment fallback uses HTML5 drag events below
    }

    const onDragOver = (e: DragEvent) => {
      if (e.dataTransfer?.types?.includes("Files")) {
        e.preventDefault();
        setIsDragging(true);
      }
    };
    const onDragLeave = (e: DragEvent) => {
      if (e.relatedTarget === null) {
        setIsDragging(false);
      }
    };
    const onDrop = (e: DragEvent) => {
      const files = Array.from(e.dataTransfer?.files ?? []);
      if (files.length > 0) {
        e.preventDefault();
        setIsDragging(false);
        void handleImportFiles(files);
      } else {
        setIsDragging(false);
      }
    };

    window.addEventListener("dragover", onDragOver);
    window.addEventListener("dragleave", onDragLeave);
    window.addEventListener("drop", onDrop);

    return () => {
      disposed = true;
      if (unlistenDragDrop) unlistenDragDrop();
      window.removeEventListener("dragover", onDragOver);
      window.removeEventListener("dragleave", onDragLeave);
      window.removeEventListener("drop", onDrop);
    };
  }, [handleImportFiles, handleImportPaths]);

  const enqueuePendingDeepLink = useCallback((item: PendingDeepLink | null | undefined) => {
    if (!item || !item.ticket_id?.trim() || !item.url?.trim()) return;
    setPendingDeepLinks((prev) => enqueueDeepLink(prev, item));
  }, []);

  // WP-02 / WP-05: a deep link is persisted only by consuming its one-time server ticket.
  const deepLinkConfirmController = useMemo(
    () =>
      createDeepLinkConfirmController({
        confirmSubscription: (ticketId, allowInsecureHttp) =>
          confirmDeepLinkSubscription(ticketId, allowInsecureHttp),
        cancelSubscription: (ticketId) => cancelDeepLinkSubscription(ticketId),
        refresh: (subscriptionId) => {
          refreshSubscription(subscriptionId)
            .catch(() => {
              void logFrontendEvent("warn", "deep-link", "导入后自动刷新失败");
            })
            .finally(() => {
              window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
              window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
            });
        },
      }),
    []
  );

  const handleConfirmDeepLink = useCallback(
    async (pending: PendingDeepLink, allowInsecureHttp: boolean) => {
      const result = await deepLinkConfirmController.confirm(pending, allowInsecureHttp);
      if (result.status !== "confirmed") return;
      const sub = result.subscription;
      setPendingDeepLinks((prev) => prev.filter((item) => item.ticket_id !== pending.ticket_id));
      toast.success(
        tRef.current("common.deepLinkImported", {
          name: sub.name,
          defaultValue: `已导入订阅: ${sub.name}`,
        })
      );
      setCurrentTab("subscriptions");
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
    },
    [setCurrentTab, deepLinkConfirmController]
  );

  // WP-02: cancelling only drops the pending link; nothing is imported or refreshed.
  const handleCancelDeepLink = useCallback(() => {
    const head = pendingDeepLinks[0];
    if (!head || deepLinkConfirmController.cancel([head]).length) return;
    setPendingDeepLinks((prev) => prev.filter((item) => item.ticket_id !== head.ticket_id));
  }, [deepLinkConfirmController, pendingDeepLinks]);

  useEffect(() => {
    let disposed = false;
    const unlisteners: Array<() => void> = [];

    const onPendingEvent = (event: Event) => {
      const detail = (event as CustomEvent<PendingDeepLink>).detail;
      if (!disposed && detail) {
        enqueuePendingDeepLink(detail);
      }
    };
    window.addEventListener("novaproxy:pending-deep-link", onPendingEvent);

    // Subscribe before draining to close the startup gap. Serialize drains
    // so consecutive native notifications cannot reorder pending decisions.
    let drain = Promise.resolve();
    const requestDrain = () => {
      drain = drain.then(async () => {
        if (disposed) return;
        const items = await takePendingDeepLinks();
        if (!disposed) items.forEach(enqueuePendingDeepLink);
      }).catch(() => undefined);
    };
    onDeepLinkImport((pending) => {
      if (disposed) return;
      if (pending) enqueuePendingDeepLink(pending);
      else requestDrain();
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => undefined)
      .finally(requestDrain);

    // C-05 + WP-02: Connect Android plugin warm deep-link events to unified confirmation queue
    if (isAndroidRuntime) {
      onAndroidVpnPluginEvent<{ url?: string }>("deep-link", (payload) => {
        const url = payload?.url?.trim();
        if (disposed || !url) return;
        void handleDeepLinkUrl(url)
          .then((pending) => {
            if (!disposed && pending) enqueuePendingDeepLink(pending);
          })
          .catch(() => {
            void logFrontendEvent("warn", "deep-link", "无法解析 Android 订阅链接");
          });
      })
        .then((fn) => {
          if (disposed) fn();
          else unlisteners.push(fn);
        })
        .catch(() => undefined);
    }

    return () => {
      disposed = true;
      window.removeEventListener("novaproxy:pending-deep-link", onPendingEvent);
      for (const fn of unlisteners) fn();
    };
  }, [enqueuePendingDeepLink, isAndroidRuntime]);

  return (
    <ErrorBoundary>
      <div className="flex flex-col md:flex-row h-[100dvh] w-full bg-background text-foreground overflow-hidden relative">
        <Sidebar />
        <main
          ref={mainRef}
          className="flex-1 min-h-0 overflow-y-auto overscroll-y-contain min-w-0 scroll-pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))]"
        >
          <ErrorBoundary key={currentTab}>
            {currentTab === "dashboard" && <Dashboard />}
            {currentTab !== "dashboard" && (
              <Suspense
                fallback={
                  <div className="flex items-center justify-center h-64 text-muted-foreground">
                    <Loader2 className="w-5 h-5 animate-spin" aria-hidden="true" />
                  </div>
                }
              >
                {currentTab === "proxies" && <Proxies />}
                {currentTab === "subscriptions" && <Subscriptions />}
                {currentTab === "rules" && <Rules />}
                {currentTab === "connections" && <Connections />}
                {currentTab === "logs" && <Logs />}
                {currentTab === "settings" && <Settings />}
              </Suspense>
            )}
          </ErrorBoundary>
        </main>

        {isDragging && (
          <div className="fixed inset-0 z-50 bg-background/85 flex items-center justify-center p-6 pointer-events-none">
            <div className="sketch-card border-dashed bg-card px-10 py-12 text-center max-w-md w-full space-y-3">
              <div className="w-14 h-14 rounded-sketch-control border border-ink/45 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] flex items-center justify-center mx-auto">
                <FileUp className="w-7 h-7" aria-hidden="true" />
              </div>
              <h3 className="text-base font-bold text-foreground">
                {t("common.dropOverlayTitle")}
              </h3>
              <p className="text-xs text-muted-foreground">
                {t("common.dropOverlayFormats", {
                  formats: SUPPORTED_CONFIG_EXTS.join("  ·  "),
                })}
              </p>
            </div>
          </div>
        )}
        <DeepLinkConfirmModal
          key={pendingDeepLinks[0]?.ticket_id}
          pending={pendingDeepLinks[0] ?? null}
          onConfirm={handleConfirmDeepLink}
          onCancel={handleCancelDeepLink}
        />
        <ShortcutsModal
          isOpen={shortcutsOpen}
          onClose={() => setShortcutsOpen(false)}
        />
        <ToastViewport />
      </div>
    </ErrorBoundary>
  );
};

export default App;
