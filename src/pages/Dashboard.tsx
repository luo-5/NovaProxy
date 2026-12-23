import React, { useEffect, useState, useMemo, useRef, useId } from "react";
import { useTranslation } from "react-i18next";
import {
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
import { formatBytes, formatLatency, getProtocolBadge } from "../lib/utils";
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

  // Scheme A drafting-sheet dial hatch pattern (unique id for safe SVG refs)
  const dialHatchId = `power-hatch-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;

  // Split formatted speeds into big serif value + small mono unit for the metric cells.
  const downSpeedParts = formatBytes(currentSpeed.down, 1).split(" ");
  const upSpeedParts = formatBytes(currentSpeed.up, 1).split(" ");
  const downSpeedValue = downSpeedParts[0] ?? "0";
  const downSpeedUnit = `${downSpeedParts[1] ?? "B"}/s`;
  const upSpeedValue = upSpeedParts[0] ?? "0";
  const upSpeedUnit = `${upSpeedParts[1] ?? "B"}/s`;

  return (
    <div className="px-3.5 py-3.5 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-6">
      {/* Top Alert if error exists */}
      {errorMsg && (
        <div
          role="alert"
          className="sketch-banner-danger p-3 md:p-4 text-xs items-center justify-between gap-2"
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
        <div className="sketch-banner-warn p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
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
          <div className="sketch-banner-warn p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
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
        <div className="sketch-banner-warn p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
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
              void runSingleFlightOp(async () => {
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
        <div className="sketch-banner-warn p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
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
          onMessage={() => setErrorMsg(null)}
        />
      ) : null}

      {/* Hero Connect Switch & Speed Curves (Scheme A · architectural drafting sheet) */}
      <div className="draft-card">
        <div className="draft-registration" aria-hidden="true">
          <i className="tl" />
          <i className="tr" />
          <i className="br" />
          <i className="bl" />
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-[240px_minmax(0,1fr)] min-w-0">
          {/* Left: architectural tick dial + 5-tone graphite power dial */}
          <div className="flex flex-col items-center justify-center text-center px-4 py-5 min-w-0 border-b lg:border-b-0 lg:border-r border-ink/30">
            <div className="w-full flex items-center justify-between font-mono text-[8px] tracking-[1.2px] text-muted-foreground whitespace-nowrap mb-1">
              <span>CORE / 01</span>
              <span aria-hidden="true">Ø 138</span>
            </div>
            <div className="sketch-connection-dial">
              <svg
                className="pointer-events-none absolute inset-0 h-full w-full overflow-visible"
                viewBox="0 0 220 220"
                aria-hidden="true"
              >
                <defs>
                  <pattern
                    id={dialHatchId}
                    width="4"
                    height="4"
                    patternUnits="userSpaceOnUse"
                    patternTransform="rotate(45)"
                  >
                    <line
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="4"
                      stroke="var(--ink-4b)"
                      strokeWidth="1"
                      opacity="0.14"
                    />
                  </pattern>
                </defs>
                {isConnected && (
                  <g>
                    <path
                      d="M44 166 A90 90 0 0 1 24 116"
                      fill="none"
                      stroke={`url(#${dialHatchId})`}
                      strokeWidth="14"
                      opacity="0.88"
                    />
                    <path
                      d="M176 166 A90 90 0 0 0 196 116"
                      fill="none"
                      stroke={`url(#${dialHatchId})`}
                      strokeWidth="14"
                      opacity="0.88"
                    />
                  </g>
                )}
                <circle
                  cx="110"
                  cy="110"
                  r="96"
                  fill="none"
                  stroke="var(--ink-hb)"
                  strokeWidth="1"
                  strokeDasharray="0.8 5.1"
                  pathLength="380"
                  opacity="0.48"
                />
                <path
                  d="M110 2v8M110 210v8M2 110h8M210 110h8"
                  fill="none"
                  stroke="var(--line)"
                  strokeWidth="0.7"
                  opacity="0.62"
                />
              </svg>
              <span className="sketch-dial-frame" aria-hidden="true" />
              <button
                type="button"
                disabled={busy}
                onClick={handleToggleConnect}
                aria-pressed={isConnected}
                className="sketch-power-dial"
              >
                <span className="font-mono text-[7px] tracking-[1.5px] leading-none opacity-70">
                  CORE SWITCH
                </span>
                <strong className="text-[12.5px] font-semibold tracking-[0.4px] leading-none">
                  {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
                </strong>
                <span className="pt-[5px] border-t border-current font-mono text-[7px] tracking-[1.25px] leading-none opacity-60">
                  {busy ? "···" : isConnected ? "CLICK TO STOP" : "CLICK TO START"}
                </span>
              </button>
            </div>
            {/* Connection meta — single centered line, never wraps on 390px */}
            <div className="flex items-center justify-center gap-2 mt-2 font-mono text-[9px] tabular-nums tracking-[0.3px] text-muted-foreground whitespace-nowrap min-w-0 max-w-full">
              <span className="truncate">
                {isConnected
                  ? t("dashboard.listeningOnPort", { port: activePort })
                  : t("dashboard.readyToConnect")}
              </span>
              {isAndroid && androidVpnStatus && (
                <span
                  className={`sketch-badge text-[9px] shrink-0 ${
                    androidVpnStatus.prepared
                      ? "sketch-badge-green"
                      : "sketch-badge-amber"
                  }`}
                >
                  {androidVpnStatus.prepared
                    ? t("dashboard.androidVpnShort")
                    : t("dashboard.grantVpnConsent")}
                </span>
              )}
            </div>
          </div>

          {/* Right: telemetry metric cells + embedded speed chart */}
          <div className="min-w-0 flex flex-col p-4 md:px-5 md:py-5">
            <div className="grid grid-cols-2 gap-3 mb-3.5">
              <article className="sketch-metric-cell" aria-label={t("dashboard.downloadSpeed")}>
                <div className="sketch-metric-head">
                  <span className="truncate">{t("dashboard.downloadSpeed")}</span>
                  <ArrowDown className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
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
                  <ArrowUp className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </div>
                <div className="sketch-metric-reading">
                  <strong className="sketch-metric-value">{upSpeedValue}</strong>
                  <span className="sketch-metric-unit">{upSpeedUnit}</span>
                </div>
              </article>
            </div>

            <figure className="min-w-0 flex-1 m-0">
              <figcaption className="flex items-center justify-between gap-3 mb-1.5 min-h-[16px]">
                <span className="sketch-section-kicker">SPEED / TIME</span>
                <div className="flex items-center gap-3 font-mono text-[9px] text-muted-foreground min-w-0">
                  <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                    <i
                      className="inline-block w-[18px] border-t-[1.5px] border-[color:var(--down)]"
                      aria-hidden="true"
                    />
                    {t("dashboard.downloadSpeed")}
                  </span>
                  <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                    <i
                      className="inline-block w-[14px] sm:w-[18px] border-t-[1.5px] border-[color:var(--up)]"
                      aria-hidden="true"
                    />
                    {t("dashboard.uploadSpeed")}
                  </span>
                </div>
              </figcaption>
              <SpeedChart data={trafficHistory} heightClassName="h-20 md:h-44" />
            </figure>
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
        className="draft-card flex items-center justify-between gap-2.5 cursor-pointer select-none border-l-[2.5px] border-l-[color:var(--status)] pl-[18px] pr-3.5 md:pl-[18px] md:pr-5 py-3.5 md:py-4 min-w-0 transition-colors hover:border-[color:var(--ink-hb)] hover:border-l-[color:var(--status)]"
      >
        <div className="flex items-center gap-2.5 md:gap-3 min-w-0 flex-1">
          <div className="w-9 h-9 md:w-10 md:h-10 shrink-0 rounded-sketch-control border border-ink/30 bg-secondary/60 flex items-center justify-center text-foreground">
            <Server className="w-4 h-4 md:w-5 md:h-5" aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 min-w-0">
              <span className="sketch-section-kicker shrink-0 hidden md:inline">
                ACTIVE ROUTE
              </span>
              <span className="font-serif text-[15px] leading-tight text-foreground truncate">
                {activeNode?.name ?? t("dashboard.noProxySelected")}
              </span>
              {protocolBadge && (
                <span
                  className={`hidden sm:inline-flex text-[10px] px-1.5 py-0.5 rounded-[1px] font-medium shrink-0 whitespace-nowrap ${protocolBadge.bg} ${protocolBadge.text}`}
                >
                  {protocolBadge.label}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5 min-w-0 mt-0.5">
              {protocolBadge && (
                <span
                  className={`inline-flex sm:hidden text-[9px] px-1.5 py-0.5 rounded-[1px] font-medium leading-none shrink-0 whitespace-nowrap ${protocolBadge.bg} ${protocolBadge.text}`}
                >
                  {protocolBadge.label}
                </span>
              )}
              <p className="text-[11px] text-muted-foreground font-mono tabular-nums truncate">
                {activeNode ? `${activeNode.server}:${activeNode.port}` : t("dashboard.tapToSelectNode")}
              </p>
            </div>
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
              className={`inline-flex items-center gap-1 text-[11px] px-2 py-1 rounded-[1px] font-mono tabular-nums border whitespace-nowrap shrink-0 transition-opacity hover:opacity-80 disabled:opacity-60 ${latencyBadge.badgeClass}`}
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
          <span className="flex items-center gap-1 px-2.5 py-1.5 rounded-sketch-control border border-[color:var(--control-line)] bg-secondary/70 hover:bg-secondary text-xs font-medium whitespace-nowrap shrink-0 transition-colors">
            <ArrowLeftRight className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span>{t("dashboard.switchNode")}</span>
          </span>
        </div>
      </div>

      {/* Control Strip: Routing Mode (+ Desktop Traffic Interception Mode) */}
      <div className={`grid grid-cols-1 ${isAndroid ? "" : "lg:grid-cols-2"} gap-4`}>
        {/* 1. Routing Mode (Order: Global -> Rule -> Direct) */}
        <div className="sketch-card p-3.5 xl:px-5 min-w-0">
          <div className="flex items-center justify-between gap-2 mb-3 whitespace-nowrap">
            <div className="flex items-center gap-2 min-w-0">
              <Globe className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
              <h3 className="text-[13px] font-semibold text-foreground truncate">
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
              className={`sketch-mode-btn ${
                routingMode === "global" ? "sketch-mode-btn-active" : ""
              }`}
            >
              {t("dashboard.modeGlobal")}
            </button>
            <button
              type="button"
              onClick={() => handleRoutingModeChange("rule")}
              aria-pressed={routingMode === "rule"}
              className={`sketch-mode-btn ${
                routingMode === "rule" ? "sketch-mode-btn-active" : ""
              }`}
            >
              {t("dashboard.modeRule")}
            </button>
            <button
              type="button"
              onClick={() => handleRoutingModeChange("direct")}
              aria-pressed={routingMode === "direct"}
              className={`sketch-mode-btn ${
                routingMode === "direct" ? "sketch-mode-btn-active" : ""
              }`}
            >
              {t("dashboard.modeDirect")}
            </button>
          </div>
        </div>

        {/* 2. Unified Traffic Interception Mode (Desktop only; Android defaults directly to VPN mode) */}
        {!isAndroid && (
          <div className="sketch-card p-3.5 xl:px-5 min-w-0">
            <div className="flex items-center justify-between gap-2 mb-3 whitespace-nowrap">
              <div className="flex items-center gap-2 min-w-0">
                <Network className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
                <h3 className="text-[13px] font-semibold text-foreground truncate">
                  {t("dashboard.trafficModeTitle")}
                </h3>
              </div>
              {!isElevated ? (
                <button
                  type="button"
                  onClick={() => void activateTunMode(false)}
                  title={t("dashboard.relaunchAdminHint")}
                  className="sketch-badge sketch-badge-amber text-[10px] hover:opacity-80 transition-opacity shrink-0"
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
                className={`sketch-mode-btn ${
                  currentTrafficMode === "direct" ? "sketch-mode-btn-active" : ""
                }`}
              >
                {t("dashboard.trafficDirectOnly")}
              </button>

              <button
                type="button"
                onClick={() => void handleTrafficModeChange("sysproxy")}
                aria-pressed={currentTrafficMode === "sysproxy"}
                className={`sketch-mode-btn ${
                  currentTrafficMode === "sysproxy" ? "sketch-mode-btn-active" : ""
                }`}
              >
                <Zap className="w-3 h-3 shrink-0 hidden xl:inline" aria-hidden="true" />
                <span>{t("dashboard.systemProxy")}</span>
              </button>

              <button
                type="button"
                onClick={() => void handleTrafficModeChange("tun")}
                aria-pressed={currentTrafficMode === "tun"}
                className={`sketch-mode-btn ${
                  currentTrafficMode === "tun" ? "sketch-mode-btn-active" : ""
                }`}
              >
                <Shield className="w-3 h-3 shrink-0 hidden xl:inline" aria-hidden="true" />
                <span>{t("dashboard.tunVirtualNic")}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Core Runtime Status Pill & Component Health Pill */}
      {(status || health) && (
        <div className="sketch-card-flat px-4 py-2.5 md:px-5 flex flex-wrap items-center justify-between gap-2 md:gap-3 text-xs text-muted-foreground font-mono tabular-nums">
          {status ? (
            <div className="flex flex-wrap items-center gap-1.5 md:gap-2 min-w-0">
              <Cpu className="w-3.5 h-3.5 md:w-4 md:h-4 text-primary shrink-0" aria-hidden="true" />
              <span className="whitespace-nowrap">
                {t("dashboard.activeCore")}:{" "}
                <strong className="text-foreground capitalize font-semibold">
                  {status.active_core ?? appSettings?.preferred_core ?? "sing-box"}
                </strong>
              </span>
              {status.pid && (
                <span className="hidden sm:inline font-mono text-[11px] text-muted-foreground">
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

          <div className="flex flex-wrap items-center gap-2 md:gap-3 font-mono text-[11px]">
            {status && (
              <>
                <span className="whitespace-nowrap">:{activePort}</span>
                {status.actual_clash_api_port && (
                  <span className="hidden sm:inline whitespace-nowrap">
                    API: {status.actual_clash_api_port}
                  </span>
                )}
                {status.port_reassigned && (
                  <span className="text-[color:var(--sketch-amber-ink)] font-sans font-medium">
                    {t("dashboard.portReassigned")}
                  </span>
                )}
              </>
            )}

            {health && (
              <button
                type="button"
                onClick={() => setCurrentTab("settings")}
                className={`sketch-badge font-sans text-[10px] md:text-[11px] transition-colors ${
                  health.missing_components.length > 0
                    ? "sketch-badge-amber hover:opacity-80"
                    : appUpdateInfo?.has_update
                    ? "sketch-badge-blue hover:opacity-80"
                    : "sketch-badge-green hover:opacity-80"
                }`}
              >
                {health.missing_components.length > 0 ? (
                  <>
                    <AlertTriangle className="w-3 h-3" aria-hidden="true" />
                    <span>
                      {t("dashboard.healthMissingPill", {
                        count: health.missing_components.length,
                      })}
                    </span>
                  </>
                ) : appUpdateInfo?.has_update ? (
                  <>
                    <Sparkles className="w-3 h-3" aria-hidden="true" />
                    <span>{t("dashboard.checkUpdatesPill")}</span>
                  </>
                ) : (
                  <>
                    <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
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
        onClose={() => setElevationPrompt({ open: false, autoConnect: false })}
        title={t("dashboard.elevationModalTitle")}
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
                onClick={() => {
                  setElevationPrompt({ open: false, autoConnect: false });
                  void switchToSysproxyAndStart();
                }}
                className="sketch-btn sketch-btn-ghost min-h-[36px] text-xs text-muted-foreground hover:text-foreground underline underline-offset-4"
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
                className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs"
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
                className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs"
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
