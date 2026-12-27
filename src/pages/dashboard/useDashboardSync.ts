import { useEffect, useState, useRef } from "react";
import { useTranslation } from "react-i18next";
import { useAppStore } from "../../stores/appStore";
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

export function useDashboardSync() {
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

  const [status, setStatus] = useState<CoreStatusInfo | null>(() => useAppStore.getState().coreStatus);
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
  const [currentSpeed, setCurrentSpeed] = useState<{ up: number; down: number }>({
    up: 0,
    down: 0,
  });
  const [allNodes, setAllNodes] = useState<ProxyNode[]>([]);
  const [nodeSheetOpen, setNodeSheetOpen] = useState<boolean>(false);
  const [switchingNodeId, setSwitchingNodeId] = useState<string | null>(null);
  const busy = pendingOp !== null || switchingNodeId !== null;
  const [portCopied, setPortCopied] = useState<boolean>(false);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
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

  useEffect(() => {
    if (!isConnected || !isPageVisible || !status?.started_at) {
      return;
    }
    setNowMs(Date.now());
    return visibleInterval(() => setNowMs(Date.now()), 1000);
  }, [isConnected, isPageVisible, status?.started_at]);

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

        const current = useAppStore.getState();
        const readStatus = statusRes.status === "fulfilled" ? statusRes.value : null;
        const currentStatus = current.coreStatus === before.coreStatus ? readStatus : current.coreStatus;
        if (currentStatus) {
          setStatus(currentStatus);
          if (currentStatus !== current.coreStatus) setCoreStatus(currentStatus);
        }
        const running = currentStatus?.lifecycle.state === "running";

        const readSettings = settingsRes.status === "fulfilled" ? settingsRes.value : null;
        const loadedSettings = current.appSettings === before.appSettings ? readSettings : current.appSettings;
        if (loadedSettings) {
          if (platformInfo?.os === "android" && loadedSettings.system_proxy) {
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
          running && sysproxyRes.status === "fulfilled" &&
          readStatus?.lifecycle.state === "running" &&
          readStatus.instance_id === currentStatus.instance_id && readStatus.pid === currentStatus.pid && readStatus.started_at === currentStatus.started_at &&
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
        if (includeEnvChecks && (platformInfo?.os === "windows" || platformInfo?.os === "macos")) {
          const hInfo = await getHelperServiceInfo().catch(() => null);
          if (active && seq === syncSeqRef.current && hInfo) setHelperInfo(hInfo);
        }

        if (!active || seq !== syncSeqRef.current) return;
        if (platformInfo?.os === "android") {
          const vpnRes = await getAndroidVpnStatus().catch(() => null);
          if (active && seq === syncSeqRef.current && vpnRes) setAndroidVpnStatus(vpnRes);
        }

        if (!active || seq !== syncSeqRef.current) return;
        if (nodesRes.status === "fulfilled") {
          const nodes = nodesRes.value;
          setAllNodes(nodes);
          const latest = useAppStore.getState();
          setActiveNode(resolveActiveNode(nodes, latest.appSettings?.active_node_id, latest.coreStatus));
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
      statusSyncTimer = window.setTimeout(() => {
        statusSyncTimer = null;
        if (!active) return;
        const latest = useAppStore.getState().coreStatus;
        const phase = latest?.lifecycle.state;
        const terminal = phase === "running" || phase === "stopped" || phase === "crashed";
        void syncDashboardState(latest ?? undefined, terminal);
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
  }, [isPageVisible, setAppSettings, patchSettings, setCoreStatus, setRoutingMode, setActiveNode, setSystemProxy, setTunMode, setAppUpdateInfo, platformInfo?.os]);

  // Periodic traffic sampling (automatically pauses when app is backgrounded, hidden to tray, or core lacks Clash API)
  const isNoClashApi = isConnected && status !== null && !status.supports_clash_api;
  useEffect(() => {
    if (!isConnected || !status?.supports_clash_api) {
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
    const stop = visibleInterval(sampleTraffic, 1000);

    return () => {
      cancelled = true;
      stop();
    };
  }, [
    isConnected, status?.supports_clash_api, isPageVisible, addTrafficPoint,
    status?.instance_id, status?.active_core, status?.pid, status?.started_at, status?.actual_clash_api_port,
  ]);

  return {
    t, isMoonlit, isConnected, setCoreStatus, theme, systemProxy, setSystemProxy, tunMode,
    setTunMode, routingMode, setRoutingMode, activeNode, setActiveNode, appSettings,
    setAppSettings, patchSettings, trafficHistory, setCurrentTab, platformInfo,
    appUpdateInfo, status, setStatus, pendingOp, setPendingOp, busy, isElevated,
    setIsElevated, tunReady, setTunReady, androidVpnStatus, setAndroidVpnStatus, errorMsg,
    setErrorMsg, health, setHealth, downloadingComponents, setDownloadingComponents,
    startWarningOpen, setStartWarningOpen, elevationPrompt, setElevationPrompt, helperInfo,
    setHelperInfo, installingHelper, setInstallingHelper, currentSpeed, allNodes,
    setAllNodes, nodeSheetOpen, setNodeSheetOpen, switchingNodeId, setSwitchingNodeId,
    portCopied, setPortCopied, nowMs, portCopyTimerRef, opLockRef, mountedRef, syncSeqRef, isNoClashApi,
  } as const;
}
