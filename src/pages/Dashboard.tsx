import React, { useEffect, useState, useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import {
  ArrowUp,
  ArrowDown,
  ArrowLeftRight,
  Globe,
  Power,
  Shield,
  Zap,
  Server,
  AlertCircle,
  AlertTriangle,
  Cpu,
  Download,
  Sparkles,
  CheckCircle2,
  Network,
  RefreshCw,
  Copy,
  Check,
} from "../components/icons/SketchIcons";
import { useAppStore } from "../stores/appStore";
import {
  coreStart,
  coreStatus,
  coreStop,
  getAppSettings,
  getSysproxyStatus,
  setSysproxy,
  isProcessElevated,
  checkWintunStatus,
  getHelperServiceInfo,
  installTunService,
  requestAdminRelaunch,
  listNodes,
  selectActiveNode,
  testNodeLatency,
  testAllNodesLatency,
  getCoreTraffic,
  onCoreStatusChange,
  getAndroidVpnStatus,
  prepareAndroidVpn,
  grantTunCapabilities,
  getComponentsHealth,
  installCoreUpdate,
  installWintunDriver,
  checkAppUpdate,
  logFrontendEvent,
  type AndroidVpnStatus,
  type ComponentsHealth,
  type CoreStatusInfo,
  type HelperServiceInfo,
  type ProxyNode,
} from "../lib/ipc";
import { formatBytes, formatLatency, getProtocolBadge } from "../lib/utils";
import {
  formatUptime,
  resolveActiveNode,
  resolveDashboardConnectionPhase,
  type DashboardPendingOp,
} from "../lib/listHelpers";
import { writeClipboardText } from "../lib/clipboard";
import { toast } from "../lib/toastStore";
import { SpeedChart } from "../components/SpeedChart";
import { TrafficStatsCard } from "../components/TrafficStatsCard";
import { QuickNodeSheet } from "../components/QuickNodeSheet";
import { MobileSheet } from "../components/MobileSheet";
import { AppUpdatePanel } from "../components/AppUpdatePanel";
import { StructuralStudyArt } from "../components/StructuralStudyArt";
import {
  SkinCornerOrnaments,
  SkinDivider,
  SkinIcon,
  SkinPowerArtwork,
  getProtocolFrameVariant,
  useIsMoonlitSketch,
  } from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import {
  shouldCacheAppUpdateCheck,
  shouldRetryAppUpdateOnConnect,
} from "../lib/appUpdater";
import { usePageVisibility } from "../hooks/usePageVisibility";

let appUpdateCheckInFlight = false;
const APP_UPDATE_LAST_CHECK_KEY = "novaproxy_last_app_update_check_ms";

export const Dashboard: React.FC = () => {
  const { t } = useTranslation();
  const isPageVisible = usePageVisibility();
  const isMoonlit = useIsMoonlitSketch();
  const {
    isConnected,
    setCoreStatus,
    theme,
    systemProxy,
    setSystemProxy,
    tunMode,
    setTunMode,
    routingMode,
    setRoutingMode,
    activeNode,
    setActiveNode,
    appSettings,
    setAppSettings,
    patchSettings,
    trafficHistory,
    addTrafficPoint,
    setCurrentTab,
    platformInfo,
    appUpdateInfo,
    setAppUpdateInfo,
  } = useAppStore();

  const [status, setStatus] = useState<CoreStatusInfo | null>(null);
  const [pendingOp, setPendingOp] = useState<DashboardPendingOp>(null);
  const busy = pendingOp !== null;
  const [isElevated, setIsElevated] = useState<boolean>(false);
  const [tunReady, setTunReady] = useState<boolean>(false);
  const [androidVpnStatus, setAndroidVpnStatus] = useState<AndroidVpnStatus | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [health, setHealth] = useState<ComponentsHealth | null>(null);
  const [downloadingComponents, setDownloadingComponents] = useState<boolean>(false);
  const [startWarningOpen, setStartWarningOpen] = useState<boolean>(false);
  const [elevationPrompt, setElevationPrompt] = useState<{
    open: boolean;
    autoConnect: boolean;
  }>({ open: false, autoConnect: false });
  const [helperInfo, setHelperInfo] = useState<HelperServiceInfo | null>(null);
  const [installingHelper, setInstallingHelper] = useState<boolean>(false);
  const [currentSpeed, setCurrentSpeed] = useState<{ up: number; down: number }>({
    up: 0,
    down: 0,
  });
  const [allNodes, setAllNodes] = useState<ProxyNode[]>([]);
  const [nodeSheetOpen, setNodeSheetOpen] = useState<boolean>(false);
  const [switchingNodeId, setSwitchingNodeId] = useState<string | null>(null);
  const [testingNodeIds, setTestingNodeIds] = useState<Set<string>>(new Set());
  const [testingAllNodes, setTestingAllNodes] = useState<boolean>(false);
  const [portCopied, setPortCopied] = useState<boolean>(false);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const portCopyTimerRef = useRef<number | null>(null);
  const syncSeqRef = useRef<number>(0);
  const opLockRef = useRef<boolean>(false);

  useEffect(() => {
    return () => {
      if (portCopyTimerRef.current !== null) {
        window.clearTimeout(portCopyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!isConnected || !isPageVisible || !status?.started_at) {
      return;
    }
    setNowMs(Date.now());
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [isConnected, isPageVisible, status?.started_at]);

  // Initial load & live resync helper with monotonic seq guard against out-of-order overwrites (F-07)
  useEffect(() => {
    let active = true;

    const syncDashboardState = async (
      coreState?: CoreStatusInfo,
      includeEnvChecks = true
    ) => {
      const seq = ++syncSeqRef.current;
      try {
        const isAndroid = platformInfo?.os === "android";
        const [settingsRes, elevatedRes, sysproxyRes, statusRes, nodesRes, wintunRes] =
          await Promise.allSettled([
            getAppSettings(),
            includeEnvChecks ? isProcessElevated() : Promise.reject("skip"),
            !isAndroid ? getSysproxyStatus() : Promise.reject("skip"),
            coreState ? Promise.resolve(coreState) : coreStatus(),
            listNodes(),
            includeEnvChecks ? checkWintunStatus() : Promise.reject("skip"),
          ]);
        if (!active || seq !== syncSeqRef.current) return;

        const currentStatus =
          statusRes.status === "fulfilled" ? statusRes.value : null;
        if (currentStatus) {
          setStatus(currentStatus);
          setCoreStatus(currentStatus);
        }
        const running = currentStatus?.lifecycle.state === "running";

        const loadedSettings =
          settingsRes.status === "fulfilled" ? settingsRes.value : null;
        if (loadedSettings) {
          if (platformInfo?.os === "android" && loadedSettings.system_proxy) {
            // NP-P1-03: Respect user's Android tun_mode toggle (allow local-port-only mode);
            // only clear desktop system_proxy flag on Android.
            const normalized = { ...loadedSettings, system_proxy: false };
            setAppSettings(normalized);
            setTunMode(normalized.tun_mode);
            setSystemProxy(false);
            setRoutingMode(normalized.routing_mode);
            void patchSettings({ system_proxy: false }).catch(() => {});
          } else {
            setAppSettings(loadedSettings);
            setTunMode(loadedSettings.tun_mode);
            setRoutingMode(loadedSettings.routing_mode);
          }
        }

        if (elevatedRes.status === "fulfilled") {
          setIsElevated(elevatedRes.value);
        }
        if (wintunRes.status === "fulfilled") {
          setTunReady(wintunRes.value.ready);
        }
        if (includeEnvChecks && (platformInfo?.os === "windows" || platformInfo?.os === "macos")) {
          const hInfo = await getHelperServiceInfo().catch(() => null);
          if (active && seq === syncSeqRef.current && hInfo) setHelperInfo(hInfo);
        }

        if (platformInfo?.os === "android") {
          const vpnRes = await getAndroidVpnStatus().catch(() => null);
          if (active && seq === syncSeqRef.current && vpnRes) setAndroidVpnStatus(vpnRes);
        }

        if (platformInfo?.os === "android") {
          setSystemProxy(false);
        } else if (running && sysproxyRes.status === "fulfilled") {
          setSystemProxy(sysproxyRes.value.enabled);
        } else if (loadedSettings) {
          setSystemProxy(loadedSettings.system_proxy);
        }

        if (nodesRes.status === "fulfilled") {
          const nodes = nodesRes.value;
          setAllNodes(nodes);
          if (nodes.length === 0) {
            setActiveNode(null);
          } else {
            const activeId =
              running && currentStatus?.is_failover_active && currentStatus.runtime_active_node_id
                ? currentStatus.runtime_active_node_id
                : loadedSettings?.active_node_id;
            setActiveNode(resolveActiveNode(nodes, activeId));
          }
        }
      } catch {
        // ignore transient fetch errors
      }
    };

    void syncDashboardState();

    const onNodesUpdated = () => {
      void syncDashboardState();
    };
    window.addEventListener("novaproxy:nodes-updated", onNodesUpdated);

    getComponentsHealth()
      .then((res) => {
        if (active) setHealth(res);
      })
      .catch(() => {});

    const triggerAppUpdateCheck = (force: boolean) => {
      if (appUpdateCheckInFlight) return;
      const lastCheckMs = Number(
        sessionStorage.getItem(APP_UPDATE_LAST_CHECK_KEY) || "0"
      );
      if (
        !force &&
        Number.isFinite(lastCheckMs) &&
        lastCheckMs > 0 &&
        Date.now() - lastCheckMs <= 30 * 60 * 1000
      ) {
        return;
      }
      appUpdateCheckInFlight = true;
      checkAppUpdate()
        .then((res) => {
          if (shouldCacheAppUpdateCheck(res)) {
            sessionStorage.setItem(
              APP_UPDATE_LAST_CHECK_KEY,
              String(Date.now())
            );
          } else {
            sessionStorage.removeItem(APP_UPDATE_LAST_CHECK_KEY);
          }
          if (active) setAppUpdateInfo(res);
        })
        .catch(() => {})
        .finally(() => {
          appUpdateCheckInFlight = false;
        });
    };

    // NP-P2-02: Cache complete app update checks for 30 minutes per session so tab switches
    // don't spam GitHub API, while transient offline/checksum-prefetch failures can retry cleanly.
    triggerAppUpdateCheck(false);

    // Retry once per connection when the core enters `running` and we still lack a verified
    // checksum manifest for a discovered update (or haven't completed an initial check yet).
    let retriedUpdateForRunning = false;

    // Listen for core status transitions (including background failover or tray actions)
    // Apply immediate status transition to UI, then coalesce rapid burst events into one IPC resync.
    let unlisten: (() => void) | undefined;
    let statusSyncTimer: number | null = null;
    onCoreStatusChange((newStatus) => {
      if (!active) return;
      // M-22: Invalidate any in-flight stale syncDashboardState response immediately
      syncSeqRef.current += 1;
      setStatus(newStatus);
      setCoreStatus(newStatus);
      if (newStatus.lifecycle.state === "running") {
        if (
          !retriedUpdateForRunning &&
          shouldRetryAppUpdateOnConnect(useAppStore.getState().appUpdateInfo)
        ) {
          retriedUpdateForRunning = true;
          triggerAppUpdateCheck(true);
        }
      } else if (
        newStatus.lifecycle.state === "stopped" ||
        newStatus.lifecycle.state === "crashed"
      ) {
        retriedUpdateForRunning = false;
      }
      if (statusSyncTimer !== null) {
        window.clearTimeout(statusSyncTimer);
      }
      const isTerminalState =
        newStatus.lifecycle.state === "running" ||
        newStatus.lifecycle.state === "stopped" ||
        newStatus.lifecycle.state === "crashed";
      statusSyncTimer = window.setTimeout(() => {
        statusSyncTimer = null;
        if (active) {
          void syncDashboardState(newStatus, isTerminalState);
        }
      }, 150);
    })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      if (statusSyncTimer !== null) {
        window.clearTimeout(statusSyncTimer);
      }
      window.removeEventListener("novaproxy:nodes-updated", onNodesUpdated);
      if (unlisten) unlisten();
    };
  }, [setAppSettings, patchSettings, setCoreStatus, setRoutingMode, setActiveNode, setSystemProxy, setTunMode, setAppUpdateInfo, platformInfo?.os]);

  // Periodic traffic sampling (automatically pauses when app is backgrounded, hidden to tray, or core lacks Clash API)
  const isNoClashApi = isConnected && status !== null && !status.supports_clash_api;
  useEffect(() => {
    if (!isConnected || isNoClashApi) {
      setCurrentSpeed({ up: 0, down: 0 });
      return;
    }
    if (!isPageVisible) {
      return;
    }

    let cancelled = false;
    let inFlight = false;

    const sampleTraffic = () => {
      if (inFlight || cancelled) return;
      inFlight = true;
      getCoreTraffic()
        .then((data) => {
          if (cancelled) return;
          const up = data.up || 0;
          const down = data.down || 0;
          setCurrentSpeed({ up, down });
          addTrafficPoint(up, down);
        })
        .catch(() => {})
        .finally(() => {
          inFlight = false;
        });
    };

    sampleTraffic();
    const timer = setInterval(sampleTraffic, 1000);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isConnected, isNoClashApi, isPageVisible, addTrafficPoint]);

  const isAndroid = platformInfo?.os === "android";
  const isAndroidRootTun =
    isAndroid && Boolean(appSettings?.android_root_mode) && Boolean(appSettings?.tun_mode);
  const isWindows = !platformInfo || platformInfo.os === "windows";
  const isMacos = platformInfo?.os === "macos";
  const canInstallTunHelper = Boolean(helperInfo?.supported && helperInfo?.bundled_helper_present);
  const isLinux = platformInfo?.os === "linux";

  const runSingleFlightOp = async (
    op: Exclude<DashboardPendingOp, null>,
    fn: () => Promise<void>
  ) => {
    if (opLockRef.current) return;
    opLockRef.current = true;
    setPendingOp(op);
    try {
      await fn();
    } finally {
      opLockRef.current = false;
      setPendingOp(null);
    }
  };

  const startCoreInner = async () => {
    setErrorMsg(null);
    try {
      const s = await coreStart();
      setStatus(s);
      setCoreStatus(s);
      const running = s.lifecycle.state === "running";
      if (running) {
        const snap = await getSysproxyStatus().catch(() => null);
        if (snap && !isAndroid) setSystemProxy(snap.enabled);
        const latestSettings = await getAppSettings().catch(() => null);
        if (latestSettings) {
          setAppSettings(latestSettings);
        }
      }
    } catch (err) {
      setErrorMsg(String(err));
      void logFrontendEvent("error", "Dashboard.connect", String(err));
    }
  };

  const startCoreNow = async () => {
    await runSingleFlightOp("starting", startCoreInner);
  };

  // F-07: Persist sysproxy mode first and let backend apply OS proxy ONLY after core starts
  const switchToSysproxyAndStart = async () => {
    await runSingleFlightOp("starting", async () => {
      setErrorMsg(null);
      try {
        await patchSettings({ system_proxy: true, tun_mode: false });
        setSystemProxy(true);
        setTunMode(false);
        await startCoreInner();
      } catch (err) {
        setErrorMsg(String(err));
      }
    });
  };

  // Handle hero connect toggle
  const handleToggleConnect = async () => {
    if (opLockRef.current || busy) return;
    if (isConnected) {
      await runSingleFlightOp("stopping", async () => {
        setErrorMsg(null);
        try {
          const s = await coreStop();
          setStatus(s);
          setCoreStatus(s);
          const freshSettings = await getAppSettings().catch(() => null);
          if (freshSettings) {
            setAppSettings(freshSettings);
            setSystemProxy(freshSettings.system_proxy);
          }
        } catch (err) {
          setErrorMsg(String(err));
          void logFrontendEvent("error", "Dashboard.connect", String(err));
        }
      });
      return;
    }

    if (isAndroid) {
      await activateTunMode(true);
      return;
    }

    if (tunMode) {
      // M-32: Guard async readiness probe inside single-flight lock to prevent double-click TOCTOU
      let readyNow = tunReady;
      if (!readyNow) {
        opLockRef.current = true;
        try {
          readyNow = await checkWintunStatus()
            .then((w) => {
              setTunReady(w.ready);
              setIsElevated(w.elevated);
              return w.ready;
            })
            .catch(() => false);
        } finally {
          opLockRef.current = false;
        }
      }
      if (!readyNow) {
        await activateTunMode(true);
        return;
      }
    }

    const noInterception = !systemProxy && !tunMode;
    if (noInterception) {
      setStartWarningOpen(true);
      return;
    }

    await startCoreNow();
  };

  const activateTunMode = async (autoConnectAfter = false) => {
    await runSingleFlightOp(
      isConnected || autoConnectAfter ? "starting" : "updating",
      async () => {
      setErrorMsg(null);
      try {
        if (isAndroid) {
          const granted = await prepareAndroidVpn();
          const vpnRes = await getAndroidVpnStatus().catch(() => null);
          if (vpnRes) setAndroidVpnStatus(vpnRes);
          if (!granted) {
            setErrorMsg(t("dashboard.androidVpnNeedsPermission"));
            return;
          }
          await patchSettings({ tun_mode: true, system_proxy: false });
          setTunMode(true);
          setSystemProxy(false);
          if (isConnected || autoConnectAfter) {
            await startCoreInner();
          }
          return;
        }

        const wintun = await checkWintunStatus().catch(() => null);
        const readyNow = wintun ? wintun.ready : tunReady || isElevated;
        if (wintun) {
          setTunReady(wintun.ready);
          setIsElevated(wintun.elevated);
        }

        // B-09: Linux grants setcap once if !readyNow, then clears sysproxy and restarts core if running
        if (isLinux && !readyNow) {
          const postCap = await grantTunCapabilities();
          setTunReady(postCap.ready);
          setIsElevated(postCap.elevated);
          void getComponentsHealth().then(setHealth).catch(() => {});
          if (!postCap.ready) {
            setErrorMsg(postCap.message);
            return;
          }
        } else if (!isLinux && !readyNow) {
          if (isWindows || isMacos) {
            const hInfo = await getHelperServiceInfo().catch(() => null);
            if (hInfo) setHelperInfo(hInfo);
          }
          setElevationPrompt({
            open: true,
            autoConnect: autoConnectAfter || isConnected,
          });
          return;
        }

        await setSysproxy(false).catch(() => {});
        await patchSettings({ tun_mode: true, system_proxy: false });
        setTunMode(true);
        setSystemProxy(false);
        if (isConnected || autoConnectAfter) {
          await startCoreInner();
        }
      } catch (err) {
        setErrorMsg(String(err));
        void logFrontendEvent("error", "Dashboard.tun", String(err));
      }
    });
  };

  const currentTrafficMode: "direct" | "sysproxy" | "tun" = tunMode
    ? "tun"
    : !isAndroid && systemProxy
    ? "sysproxy"
    : "direct";

  const handleTrafficModeChange = async (mode: "direct" | "sysproxy" | "tun") => {
    if (mode === currentTrafficMode || opLockRef.current || busy) return;
    if (mode === "tun") {
      await activateTunMode(false);
      return;
    }
    await runSingleFlightOp(isConnected && tunMode ? "starting" : "updating", async () => {
      setErrorMsg(null);
      try {
        if (mode === "direct") {
          const wasTun = tunMode;
          if (!isAndroid) {
            await setSysproxy(false).catch(() => {});
          }
          await patchSettings({ system_proxy: false, tun_mode: false });
          setSystemProxy(false);
          setTunMode(false);
          if (isConnected && wasTun) {
            await startCoreInner();
          }
        } else if (mode === "sysproxy") {
          const wasTun = tunMode;
          await patchSettings({ system_proxy: true, tun_mode: false });
          setTunMode(false);
          if (isConnected) {
            if (wasTun) {
              await startCoreInner();
            } else {
              const snap = await setSysproxy(true);
              setSystemProxy(snap.enabled);
            }
          } else {
            setSystemProxy(true);
          }
        }
      } catch (err) {
        setErrorMsg(String(err));
        void logFrontendEvent("error", "Dashboard.trafficMode", String(err));
      }
    });
  };

  // F-07: Download ONLY components listed in `health.missing_components` with independent try/catch
  const handleDownloadMissingComponents = async () => {
    if (!health || downloadingComponents) return;
    setDownloadingComponents(true);
    setErrorMsg(null);
    const errors: string[] = [];
    try {
      const missingSet = new Set(health.missing_components.map((m) => m.toLowerCase()));
      const requiredMissingCores = health.cores.filter(
        (c) =>
          !c.installed &&
          (missingSet.has(c.core.toLowerCase()) ||
            missingSet.has(`${c.core.toLowerCase()}.exe`))
      );
      for (const coreInfo of requiredMissingCores) {
        try {
          await installCoreUpdate(coreInfo.core, isConnected);
        } catch (err) {
          errors.push(`${coreInfo.core}: ${String(err)}`);
        }
      }
      if (isWindows && !health.wintun.wintun_present && missingSet.has("wintun.dll")) {
        try {
          await installWintunDriver(isConnected);
        } catch (err) {
          errors.push(`wintun.dll: ${String(err)}`);
        }
      }
      const refreshed = await getComponentsHealth().catch(() => null);
      if (refreshed) {
        setHealth(refreshed);
        setTunReady(refreshed.wintun.ready);
      }
      if (errors.length > 0) {
        const msg = errors.join("; ");
        setErrorMsg(msg);
        void logFrontendEvent("error", "Dashboard.downloadComponents", msg);
      }
    } finally {
      setDownloadingComponents(false);
    }
  };

  // Change routing mode (serialized with single-flight lock + patchSettings, rolls back UI on failure)
  const handleRoutingModeChange = async (mode: "rule" | "global" | "direct") => {
    if (mode === routingMode || opLockRef.current || busy) return;
    const prevMode = routingMode;
    await runSingleFlightOp(isConnected ? "starting" : "updating", async () => {
      setErrorMsg(null);
      try {
        setRoutingMode(mode);
        await patchSettings({ routing_mode: mode });
        if (isConnected) {
          await startCoreInner();
        }
      } catch (err) {
        setRoutingMode(prevMode);
        setErrorMsg(String(err));
      }
    });
  };

  // Quick node switching from Dashboard bottom sheet
  const handleQuickSelectNode = async (node: ProxyNode) => {
    if (switchingNodeId) return;
    setSwitchingNodeId(node.id);
    setErrorMsg(null);
    try {
      await selectActiveNode(node.id);
      setActiveNode(node);
      const latestSettings = await getAppSettings().catch(() => null);
      if (latestSettings) {
        setAppSettings(latestSettings);
      }
      if (isConnected) {
        const s = await coreStatus().catch(() => null);
        if (s) {
          setStatus(s);
          setCoreStatus(s);
        }
      }
      setNodeSheetOpen(false);
    } catch (err) {
      const msg = String(err);
      setErrorMsg(msg);
      setNodeSheetOpen(false);
      toast.error(msg);
      void logFrontendEvent("error", "Dashboard.quickSelectNode", msg);
    } finally {
      setSwitchingNodeId(null);
    }
  };

  const handleQuickTestLatency = async (nodeId: string) => {
    setTestingNodeIds((prev) => new Set(prev).add(nodeId));
    try {
      const ms = await testNodeLatency(nodeId, "url");
      setAllNodes((prev) =>
        prev.map((n) => (n.id === nodeId ? { ...n, latency: ms ?? -1 } : n))
      );
      const latestActive = useAppStore.getState().activeNode;
      if (latestActive?.id === nodeId) {
        setActiveNode({ ...latestActive, latency: ms ?? -1 });
      }
    } catch {
      setAllNodes((prev) =>
        prev.map((n) => (n.id === nodeId ? { ...n, latency: -1 } : n))
      );
    } finally {
      setTestingNodeIds((prev) => {
        const next = new Set(prev);
        next.delete(nodeId);
        return next;
      });
    }
  };

  const handleQuickTestAllLatencies = async () => {
    if (testingAllNodes || allNodes.length === 0) return;
    setTestingAllNodes(true);
    try {
      const results = await testAllNodesLatency("url");
      const latencyMap = new Map<string, number | null>(results);
      setAllNodes((prev) =>
        prev.map((n) =>
          latencyMap.has(n.id) ? { ...n, latency: latencyMap.get(n.id) ?? -1 } : n
        )
      );
      const latestActive = useAppStore.getState().activeNode;
      if (latestActive && latencyMap.has(latestActive.id)) {
        setActiveNode({
          ...latestActive,
          latency: latencyMap.get(latestActive.id) ?? -1,
        });
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setTestingAllNodes(false);
    }
  };

  // Active protocol badge
  const protocolBadge = useMemo(() => {
    return activeNode ? getProtocolBadge(activeNode.protocol) : null;
  }, [activeNode]);

  // Latency badge
  const latencyBadge = useMemo(() => {
    return activeNode ? formatLatency(activeNode.latency) : null;
  }, [activeNode]);

  const activePort = status?.actual_mixed_port ?? appSettings?.mixed_port ?? 7890;
  const copyProxyPort = status?.local_sysproxy_port ?? activePort;
  const proxyUrl = `http://127.0.0.1:${copyProxyPort}`;
  const uptimeText = isConnected ? formatUptime(status?.started_at ?? null, nowMs) : null;

  const handleCopyProxyUrl = () => {
    void writeClipboardText(proxyUrl)
      .then(() => {
        setPortCopied(true);
        toast.success(t("dashboard.proxyUrlCopied", { url: proxyUrl }));
        if (portCopyTimerRef.current !== null) {
          window.clearTimeout(portCopyTimerRef.current);
        }
        portCopyTimerRef.current = window.setTimeout(() => {
          setPortCopied(false);
          portCopyTimerRef.current = null;
        }, 1800);
      })
      .catch(() => {
        toast.warn(t("common.clipboardUnavailable"));
      });
  };

  // Split formatted speeds into big serif value + small mono unit for the metric cells.
  const downSpeedParts = formatBytes(currentSpeed.down, 1).split(" ");
  const upSpeedParts = formatBytes(currentSpeed.up, 1).split(" ");
  const downSpeedValue = downSpeedParts[0] ?? "0";
  const downSpeedUnit = `${downSpeedParts[1] ?? "B"}/s`;
  const upSpeedValue = upSpeedParts[0] ?? "0";
  const upSpeedUnit = `${upSpeedParts[1] ?? "B"}/s`;
  const connectionPhase = resolveDashboardConnectionPhase({
    lifecycleState: status?.lifecycle.state,
    isConnected,
    pendingOp,
  });
  const isTransitioning =
    connectionPhase === "connecting" || connectionPhase === "stopping";
  const connectionLabel =
    connectionPhase === "connecting"
      ? t("dashboard.connecting")
      : connectionPhase === "stopping"
      ? t("dashboard.stopping")
      : connectionPhase === "connected"
      ? t("dashboard.connected")
      : t("dashboard.disconnected");
  const protocolFrame = getProtocolFrameVariant(activeNode?.protocol ?? "");
  const isTesting = testingAllNodes || testingNodeIds.size > 0;

  return (
    <div className="px-3.5 pt-0 pb-5 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-6 overflow-x-clip">
      {/* Top Alert if error exists */}
      {errorMsg && (
        <div
          role="alert"
          className="sketch-banner-danger relative z-20 first:mt-3.5 md:first:mt-0 p-3 md:p-4 text-xs items-center justify-between gap-2"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span className="break-words">{errorMsg}</span>
          </div>
          <button
            onClick={() => setErrorMsg(null)}
            className="text-xs font-semibold hover:underline shrink-0"
          >
            {t("common.close")}
          </button>
        </div>
      )}

      {/* Windows IPv4 Forwarding / Hotspot TUN Conflict Banner (runtime + pre-flight B-06) */}
      {(status?.tun_routing_warning ||
        (isWindows && tunMode && (health?.wintun.forwarding_interfaces?.length ?? 0) > 0)) &&
        !isAndroid && (
        <div className="sketch-banner-warn relative z-20 first:mt-3.5 md:first:mt-0 p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="font-semibold block">
                {t("dashboard.tunLoopWarningTitle")}
              </span>
              <span className="text-[11px] block">
                {t("dashboard.tunLoopWarningDesc")}
                {!status?.tun_routing_warning &&
                health?.wintun.forwarding_interfaces?.length
                  ? ` (${health.wintun.forwarding_interfaces.join(", ")})`
                  : ""}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void switchToSysproxyAndStart()}
            className="sketch-btn sketch-btn-primary shrink-0"
          >
            {t("dashboard.tunLoopSwitchSysproxy")}
          </button>
        </div>
      )}

      {/* Temporary Auto-Failover Active Banner */}
      {isConnected && status?.is_failover_active && (() => {
        const runtimeNode = allNodes.find((n) => n.id === status.runtime_active_node_id);
        const preferredNode = allNodes.find((n) => n.id === status.preferred_node_id);
        return (
          <div className="sketch-banner-warn relative z-20 first:mt-3.5 md:first:mt-0 p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <div className="min-w-0">
                <span className="font-semibold block">
                  {t("dashboard.failoverBannerTitle", {
                    current: runtimeNode?.name ?? status.runtime_active_node_id ?? "-",
                  })}
                </span>
                <span className="text-[11px] block">
                  {t("dashboard.failoverBannerDesc", {
                    preferred: preferredNode?.name ?? status.preferred_node_id ?? "-",
                  })}
                </span>
              </div>
            </div>
            {preferredNode && (
              <button
                type="button"
                disabled={busy || Boolean(switchingNodeId)}
                onClick={() => void handleQuickSelectNode(preferredNode)}
                className="sketch-btn sketch-btn-primary shrink-0"
              >
                {t("dashboard.failoverSwitchBack")}
              </button>
            )}
          </div>
        );
      })()}

      {/* Single-Stack IPv4-Only Egress Warning Banner */}
      {isConnected && status?.ipv6_egress_warning && (
        <div className="sketch-banner-warn relative z-20 first:mt-3.5 md:first:mt-0 p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="font-semibold block">
                {t("dashboard.ipv6EgressWarningTitle")}
              </span>
              <span className="text-[11px] block">
                {status.ipv6_egress_warning}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              void runSingleFlightOp("starting", async () => {
                await patchSettings({ ipv6: false });
                await startCoreInner();
              })
            }
            className="sketch-btn sketch-btn-primary shrink-0"
          >
            {t("dashboard.ipv6EgressSwitchIpv4Only")}
          </button>
        </div>
      )}

      {/* Missing Components Banner or App Update Banner */}
      {health && health.missing_components.length > 0 ? (
        <div className="sketch-banner-warn relative z-20 first:mt-3.5 md:first:mt-0 p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <div>
              <span className="font-semibold block">
                {t("dashboard.missingComponentsTitle")}
              </span>
              <span className="text-[11px] font-mono">
                {health.missing_components.join(", ")}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={downloadingComponents}
            onClick={handleDownloadMissingComponents}
            className="sketch-btn sketch-btn-primary shrink-0"
          >
            <Download
              className={`w-3.5 h-3.5 ${downloadingComponents ? "animate-bounce" : ""}`}
              aria-hidden="true"
            />
            <span>
              {downloadingComponents
                ? t("dashboard.downloadingComponents")
                : t("dashboard.downloadMissingComponents")}
            </span>
          </button>
        </div>
      ) : appUpdateInfo?.has_update ? (
        <AppUpdatePanel
          release={appUpdateInfo}
          useProxy={isConnected}
          onMessage={(msg) => {
            setErrorMsg(null);
            if (msg) {
              toast.show({ message: msg });
            }
          }}
        />
      ) : null}

      {/* Scheme 4 · Layered fixed background stage + scrolling foreground cards (all 4 themes) */}
      <div className="block lg:grid lg:grid-cols-[minmax(320px,42%)_minmax(0,1fr)] lg:gap-5 lg:items-start">
        <section
          aria-label={t("dashboard.coreInfo")}
          className={
            isMoonlit
              ? "moonlit-stage sticky top-0 z-0 pointer-events-none -mx-3.5 h-[clamp(350px,54vh,460px)] w-[calc(100%+1.75rem)] overflow-hidden sm:h-[min(460px,64vh)] md:-mx-8 md:w-[calc(100%+4rem)] lg:sticky lg:top-5 lg:pointer-events-auto lg:m-0 lg:flex lg:h-auto lg:min-h-[min(480px,calc(100dvh-3.5rem))] lg:max-h-[calc(100dvh-3.5rem)] lg:w-auto lg:flex-col lg:justify-between lg:rounded-[10px] lg:border lg:border-[color:var(--key-line)]"
              : "hero-stage sticky top-0 z-0 pointer-events-none overflow-hidden -mx-1 px-1 pt-3 pb-8 lg:sticky lg:top-5 lg:pointer-events-auto lg:draft-card lg:m-0 lg:flex lg:min-h-[min(480px,calc(100dvh-3.5rem))] lg:max-h-[calc(100dvh-3.5rem)] lg:flex-col lg:justify-between lg:p-0"
          }
        >
          {isMoonlit ? (
            <>
              <div className="absolute inset-0" aria-hidden="true">
                {theme === "dark" ? (
                  <img
                    src={MOONLIT_ASSETS.misc.darkHero}
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="moonlit-dark-hero absolute inset-0 h-full w-full object-cover object-right lg:object-[76%_28%]"
                  />
                ) : (
                  <picture aria-hidden="true">
                    <source
                      media="(max-width: 1023px)"
                      srcSet={MOONLIT_ASSETS.heroes.mobilePortrait}
                    />
                    <img
                      src={
                        isConnected
                          ? MOONLIT_ASSETS.heroes.desktopConnected
                          : MOONLIT_ASSETS.heroes.desktopIdle
                      }
                      alt=""
                      aria-hidden="true"
                      decoding="async"
                      draggable={false}
                      className="absolute inset-0 h-full w-full object-cover object-[50%_92%] sm:object-bottom sm:object-contain lg:object-cover lg:object-[78%_center]"
                    />
                  </picture>
                )}
              </div>

              <div
                className="pointer-events-none absolute inset-x-0 top-0 hidden h-20 bg-gradient-to-b from-[color:var(--canvas)] to-transparent lg:block"
                aria-hidden="true"
              />
              <div
                className="moonlit-mobile-fade pointer-events-none absolute inset-x-0 bottom-0 h-[32%] lg:hidden"
                aria-hidden="true"
              />
              <div
                className="moonlit-stage-fade pointer-events-none absolute inset-x-0 bottom-0 hidden h-32 lg:block"
                aria-hidden="true"
              />

              <SkinCornerOrnaments
                variant="lace"
                layer="front"
                className="moonlit-corners-lace hidden lg:block"
              />
              <SkinCornerOrnaments
                variant="ribbon"
                layer="front"
                className="moonlit-corners-ribbon hidden lg:block opacity-50"
              />

              <div className="relative z-20 hidden w-full items-start justify-between gap-3 p-5 lg:flex">
                <div>
                  <span className="sketch-section-kicker">PLATE / 04</span>
                  <p className="mt-1.5 font-serif text-sm text-muted-foreground">
                    {t("dashboard.stageCaption")}
                  </p>
                </div>
                <span
                  className={`mt-1 h-2 w-2 shrink-0 rounded-full ${
                    isConnected ? "bg-[color:var(--status)]" : "bg-[color:var(--down)]"
                  }`}
                  aria-hidden="true"
                />
              </div>

              {(errorMsg || isTesting) && (
                <div className="absolute left-4 top-20 z-20 hidden max-w-[154px] flex-col gap-2 lg:flex">
                  {errorMsg && (
                    <div className="moonlit-stage-badge flex items-center gap-2 rounded-lg border border-[color:var(--key-line)] p-2 shadow-sm backdrop-blur-md">
                      <img
                        src={MOONLIT_ASSETS.heroes.error}
                        alt=""
                        aria-hidden="true"
                        decoding="async"
                        draggable={false}
                        className="moonlit-ink-asset h-12 w-12 shrink-0 object-contain"
                      />
                      <span className="text-[10px] font-medium leading-tight text-muted-foreground">
                        {t("dashboard.errorBadge")}
                      </span>
                    </div>
                  )}
                  {isTesting && (
                    <div className="moonlit-stage-badge flex items-center gap-2 rounded-lg border border-[color:var(--key-line)] p-2 shadow-sm backdrop-blur-md">
                      <img
                        src={MOONLIT_ASSETS.heroes.testing}
                        alt=""
                        aria-hidden="true"
                        decoding="async"
                        draggable={false}
                        className="moonlit-ink-asset h-12 w-12 shrink-0 object-contain"
                      />
                      <span className="text-[10px] font-medium leading-tight text-muted-foreground">
                        {t("dashboard.testingBadge")}
                      </span>
                    </div>
                  )}
                </div>
              )}

              {isConnected && (
                <>
                  <div className="pointer-events-none absolute inset-0 hidden lg:block" aria-hidden="true">
                    <img
                      src={MOONLIT_ASSETS.ornaments.sparkleClusterLeft}
                      alt=""
                      aria-hidden="true"
                      decoding="async"
                      draggable={false}
                      className="moonlit-ink-asset moonlit-float absolute left-[5%] top-[18%] h-20 w-20 object-contain opacity-[0.45]"
                    />
                    <img
                      src={MOONLIT_ASSETS.ornaments.sparkleClusterRight}
                      alt=""
                      aria-hidden="true"
                      decoding="async"
                      draggable={false}
                      className="moonlit-ink-asset moonlit-float absolute right-[4%] top-[16%] h-20 w-20 object-contain opacity-[0.45]"
                    />
                    <img
                      src={MOONLIT_ASSETS.ornaments.featherLeft}
                      alt=""
                      aria-hidden="true"
                      decoding="async"
                      draggable={false}
                      className="moonlit-ink-asset absolute bottom-[25%] left-[8%] h-24 w-16 object-contain opacity-30"
                    />
                    <img
                      src={MOONLIT_ASSETS.ornaments.featherRight}
                      alt=""
                      aria-hidden="true"
                      decoding="async"
                      draggable={false}
                      className="moonlit-ink-asset absolute bottom-[27%] right-[6%] h-24 w-16 -scale-x-100 object-contain opacity-30"
                    />
                    <img
                      src={MOONLIT_ASSETS.ornaments.swirlBreezeWide}
                      alt=""
                      aria-hidden="true"
                      decoding="async"
                      draggable={false}
                      className="moonlit-ink-asset absolute bottom-[19%] left-[8%] w-[84%] object-contain opacity-25"
                    />
                  </div>
                  <img
                    src={MOONLIT_ASSETS.ornaments.sparkleClusterLeft}
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="moonlit-ink-asset moonlit-float pointer-events-none absolute left-4 top-14 z-10 h-14 w-14 object-contain opacity-[0.45] lg:hidden"
                  />
                  <img
                    src={MOONLIT_ASSETS.ornaments.sparkleClusterRight}
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="moonlit-ink-asset moonlit-float pointer-events-none absolute right-4 top-20 z-10 h-14 w-14 object-contain opacity-[0.45] lg:hidden"
                  />
                </>
              )}

              <div className="moonlit-dock absolute bottom-5 left-1/2 z-20 hidden w-[calc(100%-2rem)] max-w-[380px] -translate-x-1/2 items-center gap-3 rounded-xl p-3 lg:flex">
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleToggleConnect}
                  aria-pressed={isConnected}
                  aria-label={
                    isConnected
                      ? t("dashboard.clickToDisconnect")
                      : t("dashboard.clickToConnect")
                  }
                  className="moonlit-power-button h-16 w-16"
                >
                  <SkinPowerArtwork
                    connected={isConnected}
                    busy={isTransitioning}
                    className="h-16 w-16"
                  />
                </button>
                <div className="min-w-0 flex-1">
                  <div
                    className={`font-serif text-[17px] font-semibold leading-tight ${
                      isConnected ? "text-[color:var(--status)]" : "text-foreground"
                    }`}
                  >
                    {connectionLabel}
                  </div>
                  <p className="mt-1 truncate font-mono text-[9px] tabular-nums text-muted-foreground">
                    {isConnected
                      ? t("dashboard.listeningOnPort", { port: activePort })
                      : t("dashboard.readyToConnect")}
                  </p>
                  {isAndroid && (isAndroidRootTun || androidVpnStatus) && (
                    <span
                      className={`sketch-badge mt-1.5 text-[8px] ${
                        isAndroidRootTun || androidVpnStatus?.prepared
                          ? "sketch-badge-green"
                          : "sketch-badge-amber"
                      }`}
                    >
                      {isAndroidRootTun
                        ? t("dashboard.androidRootShort")
                        : androidVpnStatus?.prepared
                        ? t("dashboard.androidVpnShort")
                        : t("dashboard.grantVpnConsent")}
                    </span>
                  )}
                </div>
              </div>
            </>
          ) : (
            <>
              <div className="draft-registration hidden lg:block" aria-hidden="true">
                <i className="tl" />
                <i className="tr" />
                <i className="br" />
                <i className="bl" />
              </div>

              {/* Editorial header strip (desktop + mobile) */}
              <div className="relative z-10 flex w-full items-start justify-between gap-3 px-1 pt-0.5 lg:px-5 lg:pt-5">
                <div className="min-w-0">
                  <span className="block font-mono text-[9px] tracking-[1.2px] text-muted-foreground">
                    NOVAPROXY / SKETCHBOOK
                  </span>
                  <h2 className="mt-0.5 font-serif text-[16px] font-semibold leading-tight text-foreground lg:text-[18px]">
                    Structural study
                  </h2>
                </div>
                <span className="shrink-0 whitespace-nowrap font-mono text-[9px] tracking-[1px] text-muted-foreground">
                  PLATE — 04
                </span>
              </div>

              {/* Isometric compass sketch centerpiece */}
              <div className="relative z-0 flex min-h-0 flex-1 items-center justify-center -mt-3 -mb-4 lg:my-0 lg:px-4">
                <StructuralStudyArt
                  connected={isConnected}
                  className="h-[225px] w-auto max-w-full sm:h-[260px] lg:h-auto lg:max-h-[calc(100dvh-13rem)] lg:w-full lg:max-w-[390px]"
                />
              </div>

              {/* Mobile bottom gradient fade into canvas */}
              <div
                className="editorial-mobile-fade pointer-events-none absolute inset-x-0 bottom-0 h-16 lg:hidden"
                aria-hidden="true"
              />

              {/* Desktop bottom floating power dock (Scheme 4) */}
              <div className="editorial-dock relative z-20 mx-auto mb-5 hidden w-[calc(100%-2.5rem)] max-w-[380px] items-center justify-between gap-3 px-3.5 py-2.5 lg:flex">
                <div className="flex min-w-0 items-center gap-3">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleToggleConnect}
                    aria-pressed={isConnected}
                    aria-label={
                      isConnected
                        ? t("dashboard.clickToDisconnect")
                        : t("dashboard.clickToConnect")
                    }
                    className="editorial-power-ring h-12 w-12"
                  >
                    <Power className="h-4 w-4" aria-hidden="true" />
                  </button>
                  <div className="min-w-0">
                    <div
                      className={`truncate text-[13px] font-semibold leading-tight ${
                        isConnected ? "text-[color:var(--status)]" : "text-foreground"
                      }`}
                    >
                      {isTransitioning
                        ? connectionLabel
                        : isConnected
                        ? t("dashboard.clickToDisconnect")
                        : t("dashboard.clickToConnect")}
                    </div>
                    <span className="mt-0.5 block truncate text-[10px] text-muted-foreground">
                      {connectionLabel}
                    </span>
                  </div>
                </div>

                <div className="shrink-0 text-right font-mono text-[9px] leading-snug tabular-nums text-muted-foreground">
                  <span className="block tracking-[0.8px]">
                    {isConnected ? t("dashboard.listeningShort") : t("dashboard.standbyShort")}
                  </span>
                  <button
                    type="button"
                    onClick={handleCopyProxyUrl}
                    title={
                      portCopied
                        ? t("dashboard.proxyUrlCopied", { url: proxyUrl })
                        : t("dashboard.copyProxyUrl", { url: proxyUrl })
                    }
                    aria-label={
                      portCopied
                        ? t("dashboard.proxyUrlCopied", { url: proxyUrl })
                        : t("dashboard.copyProxyUrl", { url: proxyUrl })
                    }
                    className="inline-flex items-center gap-1 rounded-[1px] px-1 py-0.5 text-[10px] text-foreground/80 hover:bg-secondary/70 hover:text-foreground transition-colors cursor-pointer"
                  >
                    <span>127.0.0.1:{activePort}</span>
                    {portCopied ? (
                      <Check className="h-3 w-3 text-[color:var(--sketch-green-ink)]" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3 w-3 opacity-55" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>
            </>
          )}
        </section>

        <div className="dashboard-fg-layer relative z-10 flex min-w-0 flex-col gap-3.5 lg:gap-4">
          {/* Mobile floating Power + Active Node fusion capsule (all 4 themes) */}
          {!isMoonlit && (
            <section
              aria-label={t("dashboard.currentProxy")}
              className="editorial-fusion-card relative z-10 -mt-12 flex items-center gap-3 px-3.5 py-3 lg:hidden"
            >
              <button
                type="button"
                disabled={busy}
                onClick={handleToggleConnect}
                aria-pressed={isConnected}
                aria-label={
                  isConnected
                    ? t("dashboard.clickToDisconnect")
                    : t("dashboard.clickToConnect")
                }
                className="editorial-power-ring h-14 w-14 shrink-0"
              >
                <Power className="h-5 w-5" aria-hidden="true" />
              </button>

              <div className="min-w-0 shrink-0">
                <div
                  className={`text-[13px] font-semibold leading-tight ${
                    isConnected ? "text-[color:var(--status)]" : "text-foreground"
                  }`}
                >
                  {isTransitioning
                    ? connectionLabel
                    : isConnected
                    ? t("dashboard.clickToDisconnect")
                    : t("dashboard.clickToConnect")}
                </div>
                <span className="mt-0.5 block text-[10px] text-muted-foreground">
                  {connectionLabel}
                </span>
              </div>

              <span
                className="h-9 w-px shrink-0 bg-[color:var(--line-soft,var(--line))]"
                aria-hidden="true"
              />

              <button
                type="button"
                onClick={() => setNodeSheetOpen(true)}
                className="flex min-w-0 flex-1 flex-col items-start justify-center rounded-lg text-left transition-opacity active:opacity-70"
                aria-label={t("dashboard.selectProxy")}
              >
                <span className="w-full truncate font-serif text-[13.5px] font-semibold leading-tight text-foreground">
                  {activeNode?.name ?? t("dashboard.noProxySelected")}
                </span>
                <span className="mt-1 flex w-full min-w-0 items-center gap-1.5 text-[10px] font-medium text-[color:var(--accent-blue)]">
                  <span className="whitespace-nowrap">{t("dashboard.switchNode")} →</span>
                  {latencyBadge && (
                    <span className="truncate font-mono text-[9.5px] tabular-nums text-muted-foreground">
                      {latencyBadge.text}
                    </span>
                  )}
                </span>
              </button>
            </section>
          )}

          {/* Active node card (desktop for all themes; mobile fusion card for Moonlit Sketch) */}
          <section
            aria-label={t("dashboard.currentProxy")}
            className={`relative z-10 min-w-0 p-3 lg:p-4 ${
              isMoonlit
                ? "moonlit-fusion-card -mt-10 lg:mt-0"
                : "draft-card hidden lg:block"
            }`}
          >
            <div className="flex min-w-0 items-center gap-2.5 lg:gap-3">
              {isMoonlit && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleToggleConnect}
                  aria-pressed={isConnected}
                  aria-label={
                    isConnected
                      ? t("dashboard.clickToDisconnect")
                      : t("dashboard.clickToConnect")
                  }
                  className="moonlit-power-button h-14 w-14 lg:hidden"
                >
                  <SkinPowerArtwork
                    connected={isConnected}
                    busy={isTransitioning}
                    className="h-14 w-14"
                  />
                </button>
              )}

              <button
                type="button"
                onClick={() => setNodeSheetOpen(true)}
                className="flex min-w-0 flex-1 items-center gap-2.5 rounded-lg text-left lg:gap-3"
                aria-label={t("dashboard.selectProxy")}
              >
                <span
                  className={`${
                    isMoonlit ? "hidden lg:flex" : "flex"
                  } h-9 w-9 shrink-0 items-center justify-center rounded-sketch-control border border-ink/30 bg-secondary/60 text-foreground lg:h-10 lg:w-10`}
                >
                  <SkinIcon
                    asset={MOONLIT_ASSETS.nav.proxies}
                    fallback={<Server className="h-4 w-4 lg:h-5 lg:w-5" aria-hidden="true" />}
                    className="h-7 w-7"
                  />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="mb-1 hidden items-center justify-between gap-2 lg:flex">
                    <span className="sketch-section-kicker">ACTIVE ROUTE</span>
                    <span
                      className={`text-[10px] font-medium ${
                        isConnected ? "text-[color:var(--status)]" : "text-muted-foreground"
                      }`}
                    >
                      {connectionLabel}
                    </span>
                  </span>
                  <span className="mb-0.5 block truncate text-[10px] font-medium text-muted-foreground lg:hidden">
                    {connectionLabel}
                  </span>
                  <span className="block truncate font-serif text-[14px] font-semibold leading-tight text-foreground lg:text-[15px]">
                    {activeNode?.name ?? t("dashboard.noProxySelected")}
                  </span>
                  <span className="mt-1 flex min-w-0 items-center gap-1.5">
                    {protocolBadge && (
                      <span
                        data-frame={protocolFrame}
                        className={`shrink-0 whitespace-nowrap px-1.5 py-0.5 text-[9px] ${
                          isMoonlit
                            ? "moonlit-protocol-badge"
                            : `rounded-[1px] font-medium ${protocolBadge.bg} ${protocolBadge.text}`
                        }`}
                      >
                        {protocolBadge.label}
                      </span>
                    )}
                    <span className="hidden truncate font-mono text-[11px] tabular-nums text-muted-foreground lg:block">
                      {activeNode
                        ? `${activeNode.server}:${activeNode.port}`
                        : t("dashboard.tapToSelectNode")}
                    </span>
                    <span className="truncate font-mono text-[9px] tabular-nums text-muted-foreground lg:hidden">
                      {latencyBadge?.text ?? t("dashboard.tapToSelectNode")}
                    </span>
                  </span>
                  {isAndroid && (isAndroidRootTun || androidVpnStatus) && (
                    <span className="mt-1 block truncate text-[8px] text-muted-foreground lg:hidden">
                      {isAndroidRootTun
                        ? t("dashboard.androidRootShort")
                        : androidVpnStatus?.prepared
                        ? t("dashboard.androidVpnShort")
                        : t("dashboard.grantVpnConsent")}
                    </span>
                  )}
                </span>
              </button>

              <div className="flex shrink-0 items-center gap-1.5">
                {activeNode && latencyBadge && (
                  <button
                    type="button"
                    onClick={() => void handleQuickTestLatency(activeNode.id)}
                    disabled={testingNodeIds.has(activeNode.id)}
                    aria-label={t("proxies.latency")}
                    title={latencyBadge.text}
                    className={`inline-flex min-h-10 min-w-10 items-center justify-center gap-1 rounded-lg border px-1.5 font-mono text-[10px] tabular-nums transition-opacity hover:opacity-80 disabled:opacity-60 lg:px-2 ${latencyBadge.badgeClass}`}
                  >
                    <SkinIcon
                      asset={MOONLIT_ASSETS.buttons.latencyTest}
                      fallback={
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${
                            testingNodeIds.has(activeNode.id) ? "animate-spin" : ""
                          }`}
                          aria-hidden="true"
                        />
                      }
                      className="h-8 w-8"
                      imgClassName={
                        testingNodeIds.has(activeNode.id) ? "moonlit-spin-slow" : ""
                      }
                    />
                    <span className="hidden xl:inline">{latencyBadge.text}</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setNodeSheetOpen(true)}
                  className="inline-flex min-h-10 min-w-10 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg border border-[color:var(--control-line)] bg-secondary/70 px-1.5 text-xs font-medium transition-colors hover:bg-secondary lg:px-2.5"
                  aria-label={t("dashboard.switchNode")}
                >
                  <SkinIcon
                    asset={MOONLIT_ASSETS.buttons.switchNode}
                    fallback={
                      <ArrowLeftRight className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                    }
                    className="h-8 w-8"
                  />
                  <span className="hidden xl:inline">{t("dashboard.switchNode")}</span>
                </button>
              </div>
            </div>
          </section>

          {/* First-run / zero-node onboarding banner */}
          {allNodes.length === 0 && (
            <div className="sketch-banner-info dashboard-fg-card relative z-10 flex-wrap items-center justify-between gap-2.5 p-3 md:p-3.5 text-xs">
              <div className="flex items-center gap-2 min-w-0">
                <Sparkles className="h-4 w-4 shrink-0" aria-hidden="true" />
                <div className="min-w-0">
                  <span className="font-semibold block">
                    {t("dashboard.setupHintTitle")}
                  </span>
                  <span className="text-[11px] opacity-90 block">
                    {t("dashboard.setupHintDesc")}
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setCurrentTab("subscriptions")}
                  className="sketch-btn sketch-btn-primary px-3 py-1.5 text-xs"
                >
                  {t("dashboard.goToSubscriptions")}
                </button>
                <button
                  type="button"
                  onClick={() => setCurrentTab("proxies")}
                  className="sketch-btn px-3 py-1.5 text-xs"
                >
                  {t("dashboard.goToProxies")}
                </button>
              </div>
            </div>
          )}

          {/* Live telemetry */}
          <section className="draft-card dashboard-fg-card min-w-0 p-3.5 md:p-4" aria-label={t("dashboard.coreInfo")}>
            {isNoClashApi ? (
              <div className="sketch-banner-warn p-3 text-xs flex items-start gap-2.5" role="status">
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                <div className="min-w-0 space-y-0.5">
                  <span className="font-semibold block">
                    {t("dashboard.xrayTrafficUnsupportedTitle")}
                  </span>
                  <span className="text-[11px] block">
                    {t("dashboard.xrayTrafficUnsupportedDesc")}
                  </span>
                </div>
              </div>
            ) : (
              <>
                <div className="mb-3 grid grid-cols-2 gap-3">
                  <article className="sketch-metric-cell" aria-label={t("dashboard.downloadSpeed")}>
                    <div className="sketch-metric-head">
                      <span className="truncate">{t("dashboard.downloadSpeed")}</span>
                      <ArrowDown className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    </div>
                    <div className="sketch-metric-reading">
                      <strong className="sketch-metric-value">{downSpeedValue}</strong>
                      <span className="sketch-metric-unit">{downSpeedUnit}</span>
                    </div>
                  </article>
                  <article
                    className="sketch-metric-cell"
                    data-direction="up"
                    data-metric="up"
                    aria-label={t("dashboard.uploadSpeed")}
                  >
                    <div className="sketch-metric-head">
                      <span className="truncate">{t("dashboard.uploadSpeed")}</span>
                      <ArrowUp className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    </div>
                    <div className="sketch-metric-reading">
                      <strong className="sketch-metric-value">{upSpeedValue}</strong>
                      <span className="sketch-metric-unit">{upSpeedUnit}</span>
                    </div>
                  </article>
                </div>
                <figure className="m-0 min-w-0">
                  <figcaption className="mb-1.5 flex min-h-[16px] items-center justify-between gap-3">
                    <span className="sketch-section-kicker">LIVE / SPEED</span>
                    <span className="flex min-w-0 items-center gap-3 font-mono text-[9px] text-muted-foreground">
                      <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                        <i className="inline-block w-[14px] border-t-[1.5px] border-[color:var(--down)] sm:w-[18px]" aria-hidden="true" />
                        {t("dashboard.downloadSpeed")}
                      </span>
                      <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                        <i className="inline-block w-[14px] border-t-[1.5px] border-[color:var(--up)] sm:w-[18px]" aria-hidden="true" />
                        {t("dashboard.uploadSpeed")}
                      </span>
                    </span>
                  </figcaption>
                  <SpeedChart data={trafficHistory} heightClassName="h-28 md:h-44 lg:h-48" />
                </figure>
              </>
            )}
          </section>

          {/* Routing mode */}
          <section className="sketch-card dashboard-fg-card min-w-0 p-3.5 lg:px-4">
            <div className="mb-3 flex items-center justify-between gap-2 whitespace-nowrap">
              <div className="flex min-w-0 items-center gap-2">
                <Globe className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
                <h3 className="truncate text-[13px] font-semibold text-foreground">
                  {t("dashboard.routingMode")}
                </h3>
              </div>
              <span className="sketch-section-kicker shrink-0">ROUTE / 01</span>
            </div>
            <div
              className="sketch-mode-switch w-full"
              role="group"
              aria-label={t("dashboard.routingMode")}
            >
              <button
                type="button"
                onClick={() => handleRoutingModeChange("global")}
                aria-pressed={routingMode === "global"}
                className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                  routingMode === "global" ? "sketch-mode-btn-active" : ""
                }`}
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.buttons.modeGlobal}
                  fallback={<Globe className="hidden h-4 w-4 sm:block" aria-hidden="true" />}
                  className="h-5 w-5"
                />
                <span>{t("dashboard.modeGlobal")}</span>
              </button>
              <button
                type="button"
                onClick={() => handleRoutingModeChange("rule")}
                aria-pressed={routingMode === "rule"}
                className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                  routingMode === "rule" ? "sketch-mode-btn-active" : ""
                }`}
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.buttons.modeRule}
                  fallback={
                    <ArrowLeftRight className="hidden h-4 w-4 sm:block" aria-hidden="true" />
                  }
                  className="h-5 w-5"
                />
                <span>{t("dashboard.modeRule")}</span>
              </button>
              <button
                type="button"
                onClick={() => handleRoutingModeChange("direct")}
                aria-pressed={routingMode === "direct"}
                className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                  routingMode === "direct" ? "sketch-mode-btn-active" : ""
                }`}
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.buttons.modeDirect}
                  fallback={<Zap className="hidden h-4 w-4 sm:block" aria-hidden="true" />}
                  className="h-5 w-5"
                />
                <span>{t("dashboard.modeDirect")}</span>
              </button>
            </div>
          </section>

          {/* Desktop OS traffic interception (Android keeps its VPN flow above). */}
          {!isAndroid && (
            <section className="sketch-card dashboard-fg-card min-w-0 p-3.5 lg:px-4">
              <div className="mb-3 flex items-center justify-between gap-2 whitespace-nowrap">
                <div className="flex min-w-0 items-center gap-2">
                  <Network className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
                  <h3 className="truncate text-[13px] font-semibold text-foreground">
                    {t("dashboard.trafficModeTitle")}
                  </h3>
                </div>
                {!isElevated ? (
                  <button
                    type="button"
                    onClick={() => void activateTunMode(false)}
                    title={t("dashboard.relaunchAdminHint")}
                    className="sketch-badge sketch-badge-amber shrink-0 text-[10px] transition-opacity hover:opacity-80"
                  >
                    {isLinux ? "setcap" : "UAC"}
                  </button>
                ) : (
                  <span className="sketch-section-kicker shrink-0">INTAKE / 02</span>
                )}
              </div>
              <div
                className="sketch-mode-switch w-full"
                role="group"
                aria-label={t("dashboard.trafficModeTitle")}
              >
                <button
                  type="button"
                  onClick={() => void handleTrafficModeChange("direct")}
                  aria-pressed={currentTrafficMode === "direct"}
                  className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                    currentTrafficMode === "direct" ? "sketch-mode-btn-active" : ""
                  }`}
                >
                  <span>{t("dashboard.trafficDirectOnly")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleTrafficModeChange("sysproxy")}
                  aria-pressed={currentTrafficMode === "sysproxy"}
                  className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                    currentTrafficMode === "sysproxy" ? "sketch-mode-btn-active" : ""
                  }`}
                >
                  <SkinIcon
                    asset={MOONLIT_ASSETS.buttons.takeoverSysproxy}
                    fallback={<Zap className="hidden h-3 w-3 xl:block" aria-hidden="true" />}
                    className="h-5 w-5"
                  />
                  <span>{t("dashboard.systemProxy")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleTrafficModeChange("tun")}
                  aria-pressed={currentTrafficMode === "tun"}
                  data-capsule={isMoonlit && !isElevated ? "warning" : undefined}
                  className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                    currentTrafficMode === "tun" ? "sketch-mode-btn-active" : ""
                  }`}
                >
                  <SkinIcon
                    asset={MOONLIT_ASSETS.buttons.takeoverTun}
                    fallback={<Shield className="hidden h-3 w-3 xl:block" aria-hidden="true" />}
                    className="h-5 w-5"
                  />
                  <span>{t("dashboard.tunVirtualNic")}</span>
                </button>
              </div>
            </section>
          )}

          {/* Core runtime + component health */}
          {(status || health) && (
            <div>
              {isMoonlit && <SkinDivider variant="diamond" className="mb-1" />}
              <div className="sketch-card-flat dashboard-fg-card flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 font-mono text-xs tabular-nums text-muted-foreground md:gap-3 md:px-5">
                {status ? (
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5 md:gap-2">
                    <Cpu className="h-3.5 w-3.5 shrink-0 text-primary md:h-4 md:w-4" aria-hidden="true" />
                    <span className="whitespace-nowrap">
                      {t("dashboard.activeCore")}:{" "}
                      <strong className="font-semibold capitalize text-foreground">
                        {status.active_core ?? appSettings?.preferred_core ?? "sing-box"}
                      </strong>
                    </span>
                    {status.pid && (
                      <span className="hidden font-mono text-[11px] text-muted-foreground sm:inline">
                        (PID: {status.pid})
                      </span>
                    )}
                    {status.upstream_core && (
                      <span className="sketch-badge sketch-badge-blue text-[10px] md:text-[11px]">
                        +{status.upstream_core}
                      </span>
                    )}
                  </div>
                ) : (
                  <div />
                )}
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] md:gap-3">
                  {status && (
                    <>
                      {uptimeText && (
                        <span
                          title={t("dashboard.uptime")}
                          aria-label={`${t("dashboard.uptime")} ${uptimeText}`}
                          className="sketch-badge font-mono text-[10px] tabular-nums whitespace-nowrap md:text-[11px]"
                        >
                          {uptimeText}
                        </span>
                      )}
                      <button
                        type="button"
                        onClick={handleCopyProxyUrl}
                        title={
                          portCopied
                            ? t("dashboard.proxyUrlCopied", { url: proxyUrl })
                            : t("dashboard.copyProxyUrl", { url: proxyUrl })
                        }
                        aria-label={
                          portCopied
                            ? t("dashboard.proxyUrlCopied", { url: proxyUrl })
                            : t("dashboard.copyProxyUrl", { url: proxyUrl })
                        }
                        className="inline-flex items-center gap-1 rounded-[1px] px-1.5 py-0.5 whitespace-nowrap hover:bg-secondary/70 hover:text-foreground transition-colors cursor-pointer"
                      >
                        <span>:{activePort}</span>
                        {portCopied ? (
                          <Check className="h-3 w-3 text-[color:var(--sketch-green-ink)]" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3 w-3 opacity-60" aria-hidden="true" />
                        )}
                      </button>
                      {status.actual_clash_api_port && (
                        <span className="hidden whitespace-nowrap sm:inline">
                          API: {status.actual_clash_api_port}
                        </span>
                      )}
                      {status.port_reassigned && (
                        <span className="font-sans font-medium text-[color:var(--sketch-amber-ink)]">
                          {t("dashboard.portReassigned")}
                        </span>
                      )}
                    </>
                  )}
                  {health && (
                    <button
                      type="button"
                      onClick={() => setCurrentTab("settings")}
                      className={`sketch-badge font-sans text-[10px] transition-colors md:text-[11px] ${
                        health.missing_components.length > 0
                          ? "sketch-badge-amber hover:opacity-80"
                          : appUpdateInfo?.has_update
                          ? "sketch-badge-blue hover:opacity-80"
                          : "sketch-badge-green hover:opacity-80"
                      }`}
                    >
                      {health.missing_components.length > 0 ? (
                        <>
                          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                          <span>
                            {t("dashboard.healthMissingPill", {
                              count: health.missing_components.length,
                            })}
                          </span>
                        </>
                      ) : appUpdateInfo?.has_update ? (
                        <>
                          <Sparkles className="h-3 w-3" aria-hidden="true" />
                          <span>{t("dashboard.checkUpdatesPill")}</span>
                        </>
                      ) : (
                        <>
                          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                          <span>{t("dashboard.healthReadyPill")}</span>
                        </>
                      )}
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}

          <TrafficStatsCard
            isConnected={isConnected}
            supportsClashApi={!isNoClashApi}
            activeSubscriptionId={activeNode?.subscription_id ?? null}
          />
        </div>
      </div>

      {/* Quick Node Switcher Sheet */}
      <QuickNodeSheet
        isOpen={nodeSheetOpen}
        nodes={allNodes}
        activeNodeId={activeNode?.id ?? null}
        switchingId={switchingNodeId}
        testingIds={testingNodeIds}
        testingAll={testingAllNodes}
        onClose={() => setNodeSheetOpen(false)}
        onSelectNode={(node) => {
          void handleQuickSelectNode(node);
        }}
        onTestLatency={(nodeId) => {
          void handleQuickTestLatency(nodeId);
        }}
        onTestAllLatencies={() => {
          void handleQuickTestAllLatencies();
        }}
        onOpenAllProxies={() => {
          setNodeSheetOpen(false);
          setCurrentTab("proxies");
        }}
      />

      {/* Start Service Warning Sheet */}
      <MobileSheet
        isOpen={startWarningOpen}
        onClose={() => setStartWarningOpen(false)}
        title={t("dashboard.startWarningTitle")}
        icon={
          <span className="w-7 h-7 rounded-sketch-control border border-[color:var(--sketch-amber)] bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] flex items-center justify-center">
            <AlertTriangle className="w-4 h-4" aria-hidden="true" />
          </span>
        }
        size="md"
      >
        <div className="space-y-4">
          <p className="text-xs text-muted-foreground leading-relaxed">
            {t("dashboard.startWarningDesc", { port: activePort })}
          </p>

          <div className="flex flex-col gap-2">
            <button
              type="button"
              onClick={async () => {
                setStartWarningOpen(false);
                if (isAndroid) {
                  await activateTunMode(true);
                } else {
                  await switchToSysproxyAndStart();
                }
              }}
              className="sketch-btn sketch-btn-primary w-full min-h-[44px] text-xs"
            >
              {isAndroid
                ? t("dashboard.startWithAndroidVpn")
                : t("dashboard.startWithSysproxy")}
            </button>

            {!isAndroid && (
              <button
                type="button"
                onClick={() => {
                  setStartWarningOpen(false);
                  void activateTunMode(true);
                }}
                className="sketch-btn w-full min-h-[44px] text-xs"
              >
                {t("dashboard.startWithTun")}
              </button>
            )}

            <div className="flex items-center justify-between pt-1">
              <button
                type="button"
                onClick={() => {
                  setStartWarningOpen(false);
                  void startCoreNow();
                }}
                className="min-h-[36px] text-xs text-muted-foreground hover:text-foreground underline underline-offset-4"
              >
                {t("dashboard.startDirectPortsOnly")}
              </button>
              <button
                type="button"
                onClick={() => setStartWarningOpen(false)}
                className="min-h-[36px] text-xs text-muted-foreground hover:text-foreground px-2 py-1"
              >
                {t("common.cancel")}
              </button>
            </div>
          </div>
        </div>
      </MobileSheet>

      {/* Elevation Prompt Confirmation Sheet (Windows/macOS) */}
      <MobileSheet
        isOpen={elevationPrompt.open}
        onClose={() => {
          if (!installingHelper) {
            setElevationPrompt({ open: false, autoConnect: false });
          }
        }}
        title={
          canInstallTunHelper
            ? t("dashboard.tunServiceModalTitle")
            : t("dashboard.elevationModalTitle")
        }
        icon={
          <span className="w-7 h-7 rounded-sketch-control border border-[color:var(--sketch-amber)] bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] flex items-center justify-center">
            <Shield className="w-4 h-4" aria-hidden="true" />
          </span>
        }
        size="md"
        footer={
          <div className="flex flex-wrap items-center justify-between gap-2">
            {!isAndroid ? (
              <button
                type="button"
                disabled={installingHelper}
                onClick={() => {
                  setElevationPrompt({ open: false, autoConnect: false });
                  void switchToSysproxyAndStart();
                }}
                className="sketch-btn sketch-btn-ghost min-h-[36px] text-xs text-muted-foreground hover:text-foreground underline underline-offset-4 disabled:opacity-50"
              >
                {t("dashboard.elevationModalUseSysproxy")}
              </button>
            ) : (
              <span />
            )}
            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                disabled={installingHelper}
                onClick={() => setElevationPrompt({ open: false, autoConnect: false })}
                className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs disabled:opacity-50"
              >
                {t("common.cancel")}
              </button>
              {canInstallTunHelper && (
                <button
                  type="button"
                  disabled={installingHelper}
                  onClick={() => {
                    const autoConnect = elevationPrompt.autoConnect;
                    setElevationPrompt({ open: false, autoConnect: false });
                    requestAdminRelaunch(true, autoConnect).catch((err) => {
                      setErrorMsg(String(err));
                    });
                  }}
                  className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs disabled:opacity-50"
                >
                  {t("dashboard.tunServiceRelaunchFallback")}
                </button>
              )}
              {canInstallTunHelper ? (
                <button
                  type="button"
                  disabled={installingHelper}
                  onClick={async () => {
                    const autoConnect = elevationPrompt.autoConnect;
                    setInstallingHelper(true);
                    setErrorMsg(null);
                    try {
                      const nextStatus = await installTunService();
                      setTunReady(nextStatus.ready);
                      const refreshed = await getHelperServiceInfo().catch(() => null);
                      if (refreshed) setHelperInfo(refreshed);
                      if (!nextStatus.ready) {
                        setErrorMsg(nextStatus.message);
                        return;
                      }
                      setElevationPrompt({ open: false, autoConnect: false });
                      toast.success(t("dashboard.tunServiceInstalledToast"));
                      await runSingleFlightOp(
                        autoConnect ? "starting" : "updating",
                        async () => {
                          await setSysproxy(false).catch(() => {});
                          await patchSettings({ tun_mode: true, system_proxy: false });
                          setTunMode(true);
                          setSystemProxy(false);
                          if (autoConnect) {
                            await startCoreInner();
                          }
                        }
                      );
                    } catch (err) {
                      setErrorMsg(String(err));
                      void logFrontendEvent("error", "Dashboard.installTunService", String(err));
                    } finally {
                      setInstallingHelper(false);
                    }
                  }}
                  className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs disabled:opacity-50"
                >
                  {installingHelper
                    ? t("dashboard.tunServiceInstalling")
                    : t("dashboard.tunServiceInstallConfirm")}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    const autoConnect = elevationPrompt.autoConnect;
                    setElevationPrompt({ open: false, autoConnect: false });
                    requestAdminRelaunch(true, autoConnect).catch((err) => {
                      setErrorMsg(String(err));
                    });
                  }}
                  className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs"
                >
                  {t("dashboard.elevationModalConfirm")}
                </button>
              )}
            </div>
          </div>
        }
      >
        <p className="text-xs text-muted-foreground leading-relaxed">
          {canInstallTunHelper
            ? t("dashboard.tunServiceModalDesc")
            : t("dashboard.elevationModalDesc")}
        </p>
      </MobileSheet>
    </div>
  );
};
