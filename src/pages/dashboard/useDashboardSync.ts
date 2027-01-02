import { useEffect, useState, useRef } from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import { useAppStore } from "../../stores/appStore";
import { useTrafficStore } from "../../stores/trafficStore";
import {
  coreStatus, getAppSettings, getSysproxyStatus, isProcessElevated, checkWintunStatus,
  getHelperServiceInfo, listNodes, getCoreTraffic, onCoreStatusChange, getAndroidVpnStatus,
  getComponentsHealth, checkAppUpdate, type AndroidVpnStatus, type ComponentsHealth,
  type CoreStatusInfo, type HelperServiceInfo, type ProxyNode,
} from "../../lib/ipc";
import { resolveActiveNode, type DashboardPendingOp } from "../../lib/listHelpers";
import { useIsMoonlitSketch } from "../../components/SkinDecor";
import {
  supportsInAppUpdate, createDashboardUpdateCheck, shouldRetryAppUpdateOnConnect,
} from "../../lib/appUpdater";
import { usePageVisibility, visibleInterval } from "../../hooks/usePageVisibility";

const requestUpdate = createDashboardUpdateCheck(() => checkAppUpdate());

function resolveIsAndroidRuntime(os?: string | null): boolean {
  if (os) return os === "android";
  return typeof window !== "undefined" && Boolean(window.NovaAndroidTheme);
}

export function useDashboardSync() {
  const { t } = useTranslation();
  const isPageVisible = usePageVisibility();
  const isMoonlit = useIsMoonlitSketch();
  const {
    isConnected,
    status,
    theme,
    systemProxy,
    tunMode,
    routingMode,
    activeNode,
    appSettings,
    platformInfo,
    appUpdateInfo,
  } = useAppStore(
    useShallow((s) => ({
      isConnected: s.isConnected,
      status: s.coreStatus,
      theme: s.theme,
      systemProxy: s.systemProxy,
      tunMode: s.tunMode,
      routingMode: s.routingMode,
      activeNode: s.activeNode,
      appSettings: s.appSettings,
      platformInfo: s.platformInfo,
      appUpdateInfo: s.appUpdateInfo,
    }))
  );
  const {
    setCoreStatus,
    setSystemProxy,
    setTunMode,
    setRoutingMode,
    setActiveNode,
    setAppSettings,
    patchSettings,
    setCurrentTab,
    setAppUpdateInfo,
  } = useAppStore(
    useShallow((s) => ({
      setCoreStatus: s.setCoreStatus,
      setSystemProxy: s.setSystemProxy,
      setTunMode: s.setTunMode,
      setRoutingMode: s.setRoutingMode,
      setActiveNode: s.setActiveNode,
      setAppSettings: s.setAppSettings,
      patchSettings: s.patchSettings,
      setCurrentTab: s.setCurrentTab,
      setAppUpdateInfo: s.setAppUpdateInfo,
    }))
  );

  const [pendingOp, setPendingOp] = useState<DashboardPendingOp>(null);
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
  const [allNodes, setAllNodes] = useState<ProxyNode[]>([]);
  const [nodeSheetOpen, setNodeSheetOpen] = useState<boolean>(false);
  const [switchingNodeId, setSwitchingNodeId] = useState<string | null>(null);
  const busy = pendingOp !== null || switchingNodeId !== null;
  const [portCopied, setPortCopied] = useState<boolean>(false);
  const portCopyTimerRef = useRef<number | null>(null);
  const syncSeqRef = useRef<number>(0);
  const opLockRef = useRef<boolean>(false);
  const mountedRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (portCopyTimerRef.current !== null) {
        window.clearTimeout(portCopyTimerRef.current);
      }
    };
  }, []);

  // Lightweight platform-specific probe decoupled from main dashboard resync so
  // `platformInfo` hydration never re-fetches settings, nodes, health, or rebinds events.
  useEffect(() => {
    if (!isPageVisible || !platformInfo?.os) return;
    let active = true;
    const os = platformInfo.os;
    if (os === "windows" || os === "macos") {
      void getHelperServiceInfo()
        .then((hInfo) => {
          if (active && hInfo) setHelperInfo(hInfo);
        })
        .catch(() => {});
    } else if (os === "android") {
      void getAndroidVpnStatus()
        .then((vpnRes) => {
          if (active && vpnRes) setAndroidVpnStatus(vpnRes);
        })
        .catch(() => {});
      const currentSettings = useAppStore.getState().appSettings;
      if (currentSettings?.system_proxy) {
        const normalized = { ...currentSettings, system_proxy: false };
        setAppSettings(normalized);
        setSystemProxy(false);
        void patchSettings({ system_proxy: false }).catch(() => {});
      }
    }
    return () => {
      active = false;
    };
  }, [isPageVisible, platformInfo?.os, setAppSettings, setSystemProxy, patchSettings]);

  // Initial load & live resync helper with monotonic seq guard against out-of-order overwrites (F-07)
  useEffect(() => {
    if (!isPageVisible) return;
    let active = true;

    const syncDashboardState = async (
      coreState?: CoreStatusInfo,
      includeEnvChecks = true
    ) => {
      const seq = ++syncSeqRef.current;
      // A command reply can advance either snapshot while an unrelated node
      // list is pending, without producing a new status event for this page.
      const before = useAppStore.getState();
      try {
        const os = before.platformInfo?.os;
        const isAndroid = resolveIsAndroidRuntime(os);
        const [settingsRes, elevatedRes, sysproxyRes, statusRes, nodesRes, wintunRes] =
          await Promise.allSettled([
            getAppSettings(),
            includeEnvChecks && !isAndroid ? isProcessElevated() : Promise.reject("skip"),
            !isAndroid ? getSysproxyStatus() : Promise.reject("skip"),
            coreState ? Promise.resolve(coreState) : coreStatus(),
            listNodes(),
            includeEnvChecks && !isAndroid ? checkWintunStatus() : Promise.reject("skip"),
          ]);
        if (!active || seq !== syncSeqRef.current) return;

        const current = useAppStore.getState();
        const readStatus = statusRes.status === "fulfilled" ? statusRes.value : null;
        const currentStatus =
          current.coreStatus === before.coreStatus ? readStatus : current.coreStatus;
        if (currentStatus && currentStatus !== current.coreStatus) {
          setCoreStatus(currentStatus);
        }
        const effectiveStatus = useAppStore.getState().coreStatus;
        const running = effectiveStatus?.lifecycle.state === "running";

        const readSettings = settingsRes.status === "fulfilled" ? settingsRes.value : null;
        const loadedSettings =
          current.appSettings === before.appSettings ? readSettings : current.appSettings;
        if (loadedSettings) {
          if (isAndroid && loadedSettings.system_proxy) {
            // NP-P1-03: Respect user's Android tun_mode toggle (allow local-port-only mode);
            // only clear desktop system_proxy flag on Android.
            const normalized = { ...loadedSettings, system_proxy: false };
            setAppSettings(normalized);
            setTunMode(normalized.tun_mode);
            setRoutingMode(normalized.routing_mode);
            void patchSettings({ system_proxy: false }).catch(() => {});
          } else if (loadedSettings !== current.appSettings) {
            setAppSettings(loadedSettings);
            setTunMode(loadedSettings.tun_mode);
            setRoutingMode(loadedSettings.routing_mode);
          }
        }

        if (isAndroid) {
          setSystemProxy(false);
        } else if (!running && loadedSettings) {
          setSystemProxy(loadedSettings.system_proxy);
        } else if (
          running &&
          effectiveStatus &&
          sysproxyRes.status === "fulfilled" &&
          readStatus?.lifecycle.state === "running" &&
          readStatus.instance_id === effectiveStatus.instance_id &&
          readStatus.pid === effectiveStatus.pid &&
          readStatus.started_at === effectiveStatus.started_at &&
          loadedSettings?.system_proxy === readSettings?.system_proxy
        ) {
          // Startup may hydrate a separate object for this same running session.
          setSystemProxy(sysproxyRes.value.enabled);
        }

        if (elevatedRes.status === "fulfilled") {
          setIsElevated(elevatedRes.value);
        }
        if (wintunRes.status === "fulfilled") {
          setTunReady(wintunRes.value.ready);
        }

        // Render active node & list immediately without waiting for secondary OS service probes.
        if (nodesRes.status === "fulfilled") {
          const nodes = nodesRes.value;
          setAllNodes(nodes);
          const latest = useAppStore.getState();
          setActiveNode(
            resolveActiveNode(nodes, latest.appSettings?.active_node_id, latest.coreStatus)
          );
        }

        const latestOs = useAppStore.getState().platformInfo?.os;
        if (includeEnvChecks && (latestOs === "windows" || latestOs === "macos")) {
          void getHelperServiceInfo()
            .then((hInfo) => {
              if (active && seq === syncSeqRef.current && hInfo) setHelperInfo(hInfo);
            })
            .catch(() => {});
        }
        if (latestOs === "android") {
          void getAndroidVpnStatus()
            .then((vpnRes) => {
              if (active && seq === syncSeqRef.current && vpnRes) setAndroidVpnStatus(vpnRes);
            })
            .catch(() => {});
        }
      } catch {
        // ignore transient fetch errors
      }
    };

    void syncDashboardState();

    const onNodesUpdated = () => {
      void syncDashboardState(undefined, false);
    };
    window.addEventListener("novaproxy:nodes-updated", onNodesUpdated);

    getComponentsHealth()
      .then((res) => {
        if (active) setHealth(res);
      })
      .catch(() => {});

    const triggerAppUpdateCheck = (force: boolean) => {
      if (!supportsInAppUpdate(useAppStore.getState().platformInfo)) return;
      const previous = useAppStore.getState().appUpdateInfo;
      requestUpdate(force, previous !== null)
        ?.then((result) => {
          // A manual Settings check may already have supplied a newer release.
          if (active && useAppStore.getState().appUpdateInfo === previous) {
            setAppUpdateInfo(result);
          }
        })
        .catch(() => {});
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
    let lastLifecycleState = useAppStore.getState().coreStatus?.lifecycle.state;
    let lastInstanceId = useAppStore.getState().coreStatus?.instance_id;
    onCoreStatusChange((newStatus) => {
      if (!active) return;
      // M-22: Invalidate any in-flight stale syncDashboardState response immediately
      syncSeqRef.current += 1;
      setCoreStatus(newStatus);
      const latest = useAppStore.getState().coreStatus;
      if (latest?.lifecycle.state === "running") {
        if (
          !retriedUpdateForRunning &&
          shouldRetryAppUpdateOnConnect(useAppStore.getState().appUpdateInfo)
        ) {
          retriedUpdateForRunning = true;
          triggerAppUpdateCheck(true);
        }
      } else if (
        latest?.lifecycle.state === "stopped" ||
        latest?.lifecycle.state === "crashed"
      ) {
        retriedUpdateForRunning = false;
      }
      const lifecycleOrSessionChanged =
        latest?.lifecycle.state !== lastLifecycleState ||
        latest?.instance_id !== lastInstanceId;
      lastLifecycleState = latest?.lifecycle.state;
      lastInstanceId = latest?.instance_id;
      if (statusSyncTimer !== null) {
        window.clearTimeout(statusSyncTimer);
      }
      statusSyncTimer = window.setTimeout(() => {
        statusSyncTimer = null;
        if (!active) return;
        const settled = useAppStore.getState().coreStatus;
        const phase = settled?.lifecycle.state;
        const terminal =
          lifecycleOrSessionChanged &&
          (phase === "running" || phase === "stopped" || phase === "crashed");
        void syncDashboardState(settled ?? undefined, terminal);
      }, 150);
    })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      syncSeqRef.current += 1;
      if (statusSyncTimer !== null) {
        window.clearTimeout(statusSyncTimer);
      }
      window.removeEventListener("novaproxy:nodes-updated", onNodesUpdated);
      if (unlisten) unlisten();
    };
  }, [isPageVisible, setAppSettings, patchSettings, setCoreStatus, setRoutingMode, setActiveNode, setSystemProxy, setTunMode, setAppUpdateInfo]);

  // Periodic traffic sampling (automatically pauses when app is backgrounded, hidden to tray, or core lacks Clash API).
  // Writes exclusively to the isolated `useTrafficStore` so 1 Hz ticks never re-render the Dashboard tree.
  const isNoClashApi = isConnected && status !== null && !status.supports_clash_api;
  useEffect(() => {
    if (!isConnected || !status?.supports_clash_api) {
      useTrafficStore.getState().resetSpeed();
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
          useTrafficStore.getState().pushSample(up, down);
        })
        .catch(() => {})
        .finally(() => {
          inFlight = false;
        });
    };

    sampleTraffic();
    const stop = visibleInterval(sampleTraffic, 1000);

    return () => {
      cancelled = true;
      stop();
    };
  }, [
    isConnected, status?.supports_clash_api, isPageVisible,
    status?.instance_id, status?.active_core, status?.pid, status?.started_at, status?.actual_clash_api_port,
  ]);

  return {
    t, isMoonlit, isConnected, setCoreStatus, theme, systemProxy, setSystemProxy, tunMode,
    setTunMode, routingMode, setRoutingMode, activeNode, setActiveNode, appSettings,
    setAppSettings, patchSettings, setCurrentTab, platformInfo,
    appUpdateInfo, status, pendingOp, setPendingOp, busy, isElevated,
    setIsElevated, tunReady, setTunReady, androidVpnStatus, setAndroidVpnStatus, errorMsg,
    setErrorMsg, health, setHealth, downloadingComponents, setDownloadingComponents,
    startWarningOpen, setStartWarningOpen, elevationPrompt, setElevationPrompt, helperInfo,
    setHelperInfo, installingHelper, setInstallingHelper, allNodes,
    setAllNodes, nodeSheetOpen, setNodeSheetOpen, switchingNodeId, setSwitchingNodeId,
    portCopied, setPortCopied, portCopyTimerRef, opLockRef, mountedRef, syncSeqRef, isNoClashApi,
    get currentSpeed() {
      return useTrafficStore.getState().currentSpeed;
    },
    get trafficHistory() {
      return useTrafficStore.getState().trafficHistory;
    },
  } as const;
}
