import React, { useEffect, useState, useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import {
  Power,
  ArrowUp,
  ArrowDown,
  ArrowLeftRight,
  Globe,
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
} from "lucide-react";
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
  type ProxyNode,
} from "../lib/ipc";
import { formatSpeed, formatLatency, getProtocolBadge } from "../lib/utils";
import { SpeedChart } from "../components/SpeedChart";
import { QuickNodeSheet } from "../components/QuickNodeSheet";
import { MobileSheet } from "../components/MobileSheet";
import { AppUpdatePanel } from "../components/AppUpdatePanel";
import { usePageVisibility } from "../hooks/usePageVisibility";

let appUpdateCheckInFlight = false;

export const Dashboard: React.FC = () => {
  const { t } = useTranslation();
  const isPageVisible = usePageVisibility();
  const {
    isConnected,
    setCoreStatus,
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
  const [busy, setBusy] = useState<boolean>(false);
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
  const [currentSpeed, setCurrentSpeed] = useState<{ up: number; down: number }>({
    up: 0,
    down: 0,
  });
  const [allNodes, setAllNodes] = useState<ProxyNode[]>([]);
  const [nodeSheetOpen, setNodeSheetOpen] = useState<boolean>(false);
  const [switchingNodeId, setSwitchingNodeId] = useState<string | null>(null);
  const [testingNodeIds, setTestingNodeIds] = useState<Set<string>>(new Set());
  const [testingAllNodes, setTestingAllNodes] = useState<boolean>(false);
  const syncSeqRef = useRef<number>(0);
  const opLockRef = useRef<boolean>(false);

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
            const trimmedActive = activeId?.trim() || "";
            if (trimmedActive) {
              const found =
                nodes.find((n) => n.id === trimmedActive) ??
                nodes.find((n) => n.name.trim() === trimmedActive) ??
                null;
              setActiveNode(found);
            } else {
              setActiveNode(nodes[0]);
            }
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

    // NP-P2-02: Cache successful app update checks for 30 minutes per session so tab switches
    // don't spam GitHub API, while transient offline failures can retry on next visit.
    const LAST_CHECK_KEY = "novaproxy_last_app_update_check_ms";
    const lastCheckMs = Number(sessionStorage.getItem(LAST_CHECK_KEY) || "0");
    if (
      !appUpdateCheckInFlight &&
      (!Number.isFinite(lastCheckMs) || Date.now() - lastCheckMs > 30 * 60 * 1000)
    ) {
      appUpdateCheckInFlight = true;
      checkAppUpdate()
        .then((res) => {
          sessionStorage.setItem(LAST_CHECK_KEY, String(Date.now()));
          if (active) setAppUpdateInfo(res);
        })
        .catch(() => {})
        .finally(() => {
          appUpdateCheckInFlight = false;
        });
    }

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

  // Periodic traffic sampling (automatically pauses when app is backgrounded or hidden to tray)
  useEffect(() => {
    if (!isConnected) {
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
  }, [isConnected, isPageVisible, addTrafficPoint]);

  const isAndroid = platformInfo?.os === "android";
  const isWindows = !platformInfo || platformInfo.os === "windows";
  const isLinux = platformInfo?.os === "linux";

  const runSingleFlightOp = async (fn: () => Promise<void>) => {
    if (opLockRef.current) return;
    opLockRef.current = true;
    setBusy(true);
    try {
      await fn();
    } finally {
      opLockRef.current = false;
      setBusy(false);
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
      }
    } catch (err) {
      setErrorMsg(String(err));
      void logFrontendEvent("error", "Dashboard.connect", String(err));
    }
  };

  const startCoreNow = async () => {
    await runSingleFlightOp(startCoreInner);
  };

  // F-07: Persist sysproxy mode first and let backend apply OS proxy ONLY after core starts
  const switchToSysproxyAndStart = async () => {
    await runSingleFlightOp(async () => {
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
      await runSingleFlightOp(async () => {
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
    await runSingleFlightOp(async () => {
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
    await runSingleFlightOp(async () => {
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
    await runSingleFlightOp(async () => {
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
      setErrorMsg(String(err));
      void logFrontendEvent("error", "Dashboard.quickSelectNode", String(err));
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

  return (
    <div className="p-3 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-6">
      {/* Top Alert if error exists */}
      {errorMsg && (
        <div className="p-3 md:p-4 rounded-2xl bg-destructive/10 border border-destructive/20 text-destructive text-xs flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <AlertCircle className="w-4 h-4 shrink-0" />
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
        <div className="p-3.5 md:p-4 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <div className="min-w-0">
              <span className="font-semibold text-amber-300 block">
                {t("dashboard.tunLoopWarningTitle")}
              </span>
              <span className="text-[11px] text-amber-200/85 block">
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
            className="px-3.5 py-2 rounded-xl bg-amber-500 text-zinc-950 hover:bg-amber-400 font-semibold text-xs transition-colors disabled:opacity-50 shrink-0"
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
          <div className="p-3.5 md:p-4 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <div className="min-w-0">
                <span className="font-semibold text-amber-300 block">
                  {t("dashboard.failoverBannerTitle", {
                    current: runtimeNode?.name ?? status.runtime_active_node_id ?? "-",
                  })}
                </span>
                <span className="text-[11px] text-amber-200/85 block">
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
                className="px-3.5 py-2 rounded-xl bg-amber-500 text-zinc-950 hover:bg-amber-400 font-semibold text-xs transition-colors disabled:opacity-50 shrink-0"
              >
                {t("dashboard.failoverSwitchBack")}
              </button>
            )}
          </div>
        );
      })()}

      {/* Single-Stack IPv4-Only Egress Warning Banner */}
      {isConnected && status?.ipv6_egress_warning && (
        <div className="p-3.5 md:p-4 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <div className="min-w-0">
              <span className="font-semibold text-amber-300 block">
                {t("dashboard.ipv6EgressWarningTitle")}
              </span>
              <span className="text-[11px] text-amber-200/85 block">
                {status.ipv6_egress_warning}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              void runSingleFlightOp(async () => {
                await patchSettings({ ipv6: false });
                await startCoreInner();
              })
            }
            className="px-3.5 py-2 rounded-xl bg-amber-500 text-zinc-950 hover:bg-amber-400 font-semibold text-xs transition-colors disabled:opacity-50 shrink-0"
          >
            {t("dashboard.ipv6EgressSwitchIpv4Only")}
          </button>
        </div>
      )}

      {/* Missing Components Banner or App Update Banner */}
      {health && health.missing_components.length > 0 ? (
        <div className="p-3.5 md:p-4 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <div>
              <span className="font-semibold text-amber-300 block">
                {t("dashboard.missingComponentsTitle")}
              </span>
              <span className="text-[11px] text-amber-200/80 font-mono">
                {health.missing_components.join(", ")}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={downloadingComponents}
            onClick={handleDownloadMissingComponents}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-amber-500 text-zinc-950 hover:bg-amber-400 font-semibold text-xs transition-colors disabled:opacity-50 shrink-0"
          >
            <Download className={`w-3.5 h-3.5 ${downloadingComponents ? "animate-bounce" : ""}`} />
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
          onMessage={() => setErrorMsg(null)}
        />
      ) : null}

      {/* Hero Connect Switch & Speed Curves */}
      <div className="bg-card border border-border rounded-2xl p-4 md:p-6 shadow-sm relative overflow-hidden">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5 md:gap-6 items-center">
          {/* Left: Big Connect Button */}
          <div className="flex flex-col items-center justify-center text-center space-y-2 md:space-y-3">
            <button
              disabled={busy}
              onClick={handleToggleConnect}
              className={`w-24 h-24 md:w-28 md:h-28 rounded-full flex flex-col items-center justify-center transition-all duration-300 shadow-xl disabled:opacity-50 relative group ${
                isConnected
                  ? "bg-emerald-500 text-white shadow-emerald-500/25 ring-4 ring-emerald-500/20 scale-105"
                  : "bg-secondary text-muted-foreground hover:text-foreground hover:bg-secondary/80 ring-4 ring-transparent"
              }`}
            >
              <Power className={`w-8 h-8 md:w-9 md:h-9 transition-transform group-hover:scale-110 ${busy ? "animate-spin" : ""}`} />
              <span className="text-[11px] font-semibold mt-1">
                {isConnected ? t("dashboard.connected") : t("dashboard.clickToConnect")}
              </span>
            </button>
            <div className="flex items-center justify-center gap-2 flex-wrap">
              <span className="text-xs text-muted-foreground">
                {isConnected
                  ? t("dashboard.listeningOnPort", { port: activePort })
                  : t("dashboard.readyToConnect")}
              </span>
              {isAndroid && androidVpnStatus && (
                <span
                  className={`text-[10px] px-1.5 py-0.5 rounded-md font-medium ${
                    androidVpnStatus.prepared
                      ? "bg-emerald-500/10 text-emerald-400"
                      : "bg-amber-500/10 text-amber-500"
                  }`}
                >
                  {androidVpnStatus.prepared
                    ? t("dashboard.androidVpnShort")
                    : t("dashboard.grantVpnConsent")}
                </span>
              )}
            </div>
          </div>

          {/* Center: Live Speed & Traffic Stats */}
          <div className="md:col-span-2 space-y-2.5 md:space-y-4">
            <div className="grid grid-cols-2 gap-2.5 md:gap-4">
              <div className="p-2.5 md:p-4 rounded-xl bg-secondary/40 border border-border/50 flex items-center gap-2.5 md:gap-3 min-w-0">
                <div className="w-8 h-8 md:w-10 md:h-10 shrink-0 rounded-lg md:rounded-xl bg-sky-500/10 text-sky-400 flex items-center justify-center">
                  <ArrowDown className="w-4 h-4 md:w-5 md:h-5" />
                </div>
                <div className="min-w-0">
                  <span className="text-[10px] md:text-[11px] text-muted-foreground block truncate">
                    {t("dashboard.downloadSpeed")}
                  </span>
                  <span className="text-sm sm:text-base md:text-lg font-bold text-foreground whitespace-nowrap tabular-nums">
                    {formatSpeed(currentSpeed.down)}
                  </span>
                </div>
              </div>

              <div className="p-2.5 md:p-4 rounded-xl bg-secondary/40 border border-border/50 flex items-center gap-2.5 md:gap-3 min-w-0">
                <div className="w-8 h-8 md:w-10 md:h-10 shrink-0 rounded-lg md:rounded-xl bg-emerald-500/10 text-emerald-400 flex items-center justify-center">
                  <ArrowUp className="w-4 h-4 md:w-5 md:h-5" />
                </div>
                <div className="min-w-0">
                  <span className="text-[10px] md:text-[11px] text-muted-foreground block truncate">
                    {t("dashboard.uploadSpeed")}
                  </span>
                  <span className="text-sm sm:text-base md:text-lg font-bold text-foreground whitespace-nowrap tabular-nums">
                    {formatSpeed(currentSpeed.up)}
                  </span>
                </div>
              </div>
            </div>

            {/* Speed Curve Chart */}
            <div className="bg-secondary/20 border border-border/40 rounded-xl px-2 py-1 md:p-2">
              <SpeedChart data={trafficHistory} heightClassName="h-20 md:h-44" />
            </div>
          </div>
        </div>
      </div>

      {/* Active Node Quick-Switch Card (v2rayNG left status bar + inline quick ping) */}
      <div
        role="button"
        tabIndex={0}
        onClick={() => setNodeSheetOpen(true)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            setNodeSheetOpen(true);
          }
        }}
        className="relative overflow-hidden bg-card border border-border hover:border-primary/40 rounded-2xl p-3.5 pl-4 md:p-5 md:pl-5 shadow-sm flex items-center justify-between gap-2.5 cursor-pointer active:scale-[0.99] transition-all"
      >
        <span
          aria-hidden="true"
          className={`absolute left-0 top-2.5 bottom-2.5 w-[3px] rounded-r-full transition-colors ${
            isConnected
              ? "bg-emerald-500"
              : activeNode
              ? "bg-primary"
              : "bg-border"
          }`}
        />
        <div className="flex items-center gap-2.5 md:gap-3 min-w-0 flex-1">
          <div className="w-9 h-9 md:w-10 md:h-10 shrink-0 rounded-xl bg-secondary flex items-center justify-center text-foreground">
            <Server className="w-4 h-4 md:w-5 md:h-5" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 min-w-0">
              <span className="text-xs sm:text-sm font-semibold truncate">
                {activeNode?.name ?? t("dashboard.noProxySelected")}
              </span>
              {protocolBadge && (
                <span
                  className={`text-[10px] px-1.5 py-0.5 rounded-full font-medium shrink-0 ${protocolBadge.bg} ${protocolBadge.text}`}
                >
                  {protocolBadge.label}
                </span>
              )}
            </div>
            <p className="text-[11px] text-muted-foreground font-mono truncate mt-0.5">
              {activeNode ? `${activeNode.server}:${activeNode.port}` : t("dashboard.tapToSelectNode")}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-1.5 md:gap-2 shrink-0">
          {activeNode && latencyBadge && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                void handleQuickTestLatency(activeNode.id);
              }}
              disabled={testingNodeIds.has(activeNode.id)}
              aria-label={t("proxies.latency")}
              className={`inline-flex items-center gap-1 text-[11px] px-2 py-1 rounded-lg font-mono tabular-nums border whitespace-nowrap shrink-0 transition-opacity hover:opacity-80 disabled:opacity-60 ${latencyBadge.badgeClass}`}
            >
              <RefreshCw
                className={`w-2.5 h-2.5 shrink-0 ${
                  testingNodeIds.has(activeNode.id) ? "animate-spin" : "opacity-60"
                }`}
                aria-hidden="true"
              />
              <span>{latencyBadge.text}</span>
            </button>
          )}
          <span className="flex items-center gap-1 px-2.5 py-1.5 rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium whitespace-nowrap shrink-0 transition-colors">
            <ArrowLeftRight className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span>{t("dashboard.switchNode")}</span>
          </span>
        </div>
      </div>

      {/* Control Strip: Routing Mode (+ Desktop Traffic Interception Mode) */}
      <div className={`grid grid-cols-1 ${isAndroid ? "" : "md:grid-cols-2"} gap-3 md:gap-4`}>
        {/* 1. Routing Mode (Order: Global -> Rule -> Direct) */}
        <div className="bg-card border border-border rounded-2xl p-3.5 md:p-5 shadow-sm space-y-2.5 md:space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-primary" />
              <span className="text-xs font-semibold">{t("dashboard.routingMode")}</span>
            </div>
            <span className="text-[11px] text-muted-foreground capitalize">{routingMode}</span>
          </div>

          <div className="grid grid-cols-3 gap-1.5 p-1 bg-secondary/50 rounded-xl border border-border/50">
            <button
              onClick={() => handleRoutingModeChange("global")}
              className={`py-1.5 text-xs font-medium rounded-lg transition-all whitespace-nowrap ${
                routingMode === "global"
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {t("dashboard.modeGlobal")}
            </button>
            <button
              onClick={() => handleRoutingModeChange("rule")}
              className={`py-1.5 text-xs font-medium rounded-lg transition-all whitespace-nowrap ${
                routingMode === "rule"
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {t("dashboard.modeRule")}
            </button>
            <button
              onClick={() => handleRoutingModeChange("direct")}
              className={`py-1.5 text-xs font-medium rounded-lg transition-all whitespace-nowrap ${
                routingMode === "direct"
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {t("dashboard.modeDirect")}
            </button>
          </div>
        </div>

        {/* 2. Unified Traffic Interception Mode (Desktop only; Android defaults directly to VPN mode) */}
        {!isAndroid && (
          <div className="bg-card border border-border rounded-2xl p-3.5 md:p-5 shadow-sm space-y-2.5 md:space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Network className="w-4 h-4 text-primary" />
                <span className="text-xs font-semibold">{t("dashboard.trafficModeTitle")}</span>
              </div>
              {!isElevated && (
                <button
                  type="button"
                  onClick={() => void activateTunMode(false)}
                  title={t("dashboard.relaunchAdminHint")}
                  className="text-[10px] bg-amber-500/10 hover:bg-amber-500/20 text-amber-500 px-1.5 py-0.5 rounded font-medium transition-colors"
                >
                  {isLinux ? "setcap" : "UAC"}
                </button>
              )}
            </div>

            <div className="grid grid-cols-3 gap-1 sm:gap-1.5 p-1 bg-secondary/50 rounded-xl border border-border/50">
              <button
                type="button"
                onClick={() => void handleTrafficModeChange("direct")}
                className={`py-1.5 px-1 sm:px-2 text-[11px] sm:text-xs font-medium rounded-lg transition-all truncate min-w-0 ${
                  currentTrafficMode === "direct"
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                {t("dashboard.trafficDirectOnly")}
              </button>

              <button
                type="button"
                onClick={() => void handleTrafficModeChange("sysproxy")}
                className={`py-1.5 px-1 sm:px-2 text-[11px] sm:text-xs font-medium rounded-lg transition-all flex items-center justify-center gap-1 truncate min-w-0 ${
                  currentTrafficMode === "sysproxy"
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                <Zap className="w-3 h-3 shrink-0 hidden sm:inline" />
                <span className="truncate">{t("dashboard.systemProxy")}</span>
              </button>

              <button
                type="button"
                onClick={() => void handleTrafficModeChange("tun")}
                className={`py-1.5 px-1 sm:px-2 text-[11px] sm:text-xs font-medium rounded-lg transition-all flex items-center justify-center gap-1 truncate min-w-0 ${
                  currentTrafficMode === "tun"
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                <Shield className="w-3 h-3 shrink-0 hidden sm:inline" />
                <span className="truncate">{t("dashboard.tunVirtualNic")}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Core Runtime Status Pill & Component Health Pill */}
      {(status || health) && (
        <div className="bg-secondary/30 border border-border/50 rounded-2xl px-3.5 py-2.5 md:p-4 flex flex-wrap items-center justify-between gap-2 md:gap-3 text-xs text-muted-foreground">
          {status ? (
            <div className="flex flex-wrap items-center gap-1.5 md:gap-2">
              <Cpu className="w-3.5 h-3.5 md:w-4 md:h-4 text-primary shrink-0" />
              <span>
                {t("dashboard.activeCore")}:{" "}
                <strong className="text-foreground capitalize font-semibold">
                  {status.active_core ?? appSettings?.preferred_core ?? "sing-box"}
                </strong>
              </span>
              {status.pid && (
                <span className="hidden sm:inline font-mono text-[11px] text-muted-foreground/70">
                  (PID: {status.pid})
                </span>
              )}
              {status.upstream_core && (
                <span className="px-2 py-0.5 rounded-full bg-primary/10 text-primary border border-primary/20 font-medium text-[10px] md:text-[11px]">
                  +{status.upstream_core}
                </span>
              )}
            </div>
          ) : (
            <div />
          )}

          <div className="flex flex-wrap items-center gap-2 md:gap-3 font-mono text-[11px]">
            {status && (
              <>
                <span>:{activePort}</span>
                {status.actual_clash_api_port && (
                  <span className="hidden sm:inline">API: {status.actual_clash_api_port}</span>
                )}
                {status.port_reassigned && (
                  <span className="text-amber-500 font-sans font-medium">
                    {t("dashboard.portReassigned")}
                  </span>
                )}
              </>
            )}

            {health && (
              <button
                type="button"
                onClick={() => setCurrentTab("settings")}
                className={`font-sans text-[10px] md:text-[11px] px-2 py-0.5 rounded-full border font-medium flex items-center gap-1 transition-colors ${
                  health.missing_components.length > 0
                    ? "bg-amber-500/10 border-amber-500/30 text-amber-400 hover:bg-amber-500/20"
                    : appUpdateInfo?.has_update
                    ? "bg-primary/10 border-primary/30 text-primary hover:bg-primary/20"
                    : "bg-emerald-500/10 border-emerald-500/20 text-emerald-400 hover:bg-emerald-500/20"
                }`}
              >
                {health.missing_components.length > 0 ? (
                  <>
                    <AlertTriangle className="w-3 h-3" />
                    <span>
                      {t("dashboard.healthMissingPill", {
                        count: health.missing_components.length,
                      })}
                    </span>
                  </>
                ) : appUpdateInfo?.has_update ? (
                  <>
                    <Sparkles className="w-3 h-3" />
                    <span>{t("dashboard.checkUpdatesPill")}</span>
                  </>
                ) : (
                  <>
                    <CheckCircle2 className="w-3 h-3" />
                    <span>{t("dashboard.healthReadyPill")}</span>
                  </>
                )}
              </button>
            )}
          </div>
        </div>
      )}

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
          <span className="w-7 h-7 rounded-lg bg-amber-500/15 text-amber-500 flex items-center justify-center">
            <AlertTriangle className="w-4 h-4" />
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
              className="w-full min-h-[44px] py-2.5 px-4 rounded-xl bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-semibold transition-colors"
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
                className="w-full min-h-[44px] py-2.5 px-4 rounded-xl bg-secondary hover:bg-secondary/80 text-foreground text-xs font-semibold transition-colors"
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
        onClose={() => setElevationPrompt({ open: false, autoConnect: false })}
        title={t("dashboard.elevationModalTitle")}
        icon={
          <span className="w-7 h-7 rounded-lg bg-amber-500/15 text-amber-500 flex items-center justify-center">
            <Shield className="w-4 h-4" />
          </span>
        }
        size="md"
        footer={
          <div className="flex flex-wrap items-center justify-between gap-2">
            {!isAndroid ? (
              <button
                type="button"
                onClick={() => {
                  setElevationPrompt({ open: false, autoConnect: false });
                  void switchToSysproxyAndStart();
                }}
                className="min-h-[36px] text-xs text-muted-foreground hover:text-foreground underline underline-offset-4"
              >
                {t("dashboard.elevationModalUseSysproxy")}
              </button>
            ) : (
              <span />
            )}
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setElevationPrompt({ open: false, autoConnect: false })}
                className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium transition-colors"
              >
                {t("common.cancel")}
              </button>
              <button
                type="button"
                onClick={() => {
                  const autoConnect = elevationPrompt.autoConnect;
                  setElevationPrompt({ open: false, autoConnect: false });
                  requestAdminRelaunch(true, autoConnect).catch((err) => {
                    setErrorMsg(String(err));
                  });
                }}
                className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl bg-amber-500 text-zinc-950 hover:bg-amber-400 text-xs font-semibold transition-colors"
              >
                {t("dashboard.elevationModalConfirm")}
              </button>
            </div>
          </div>
        }
      >
        <p className="text-xs text-muted-foreground leading-relaxed">
          {t("dashboard.elevationModalDesc")}
        </p>
      </MobileSheet>
    </div>
  );
};
