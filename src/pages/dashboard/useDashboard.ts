import { coreUpgradeMessage } from "../../lib/coreSelection";
import { useNodeLatency } from "../../hooks/useNodeLatency";
import { redactSensitiveText } from "../../lib/diagnosticText";
import { useMemo } from "react";
import { useAppStore } from "../../stores/appStore";
import {
  coreRestart, coreStart, coreStatus, coreStop, getAppSettings, getSysproxyStatus, setSysproxy,
  checkWintunStatus, getHelperServiceInfo, selectActiveNode,
  getAndroidVpnStatus, prepareAndroidVpn, grantTunCapabilities,
  getComponentsHealth, installCoreUpdate, installWintunDriver, logFrontendEvent,
  type CoreStatusInfo, type ProxyNode,
} from "../../lib/ipc";
import { formatBytes, formatLatency, getProtocolBadge } from "../../lib/utils";
import {
  formatUptime, resolveDashboardConnectionPhase, type DashboardPendingOp,
} from "../../lib/listHelpers";
import { writeClipboardText } from "../../lib/clipboard";
import { toast } from "../../lib/toastStore";
import { getProtocolFrameVariant } from "../../components/SkinDecor";
import { useDashboardSync } from "./useDashboardSync";

export function useDashboard() {
  const base = useDashboardSync();
  const {
    t, isConnected, setCoreStatus, systemProxy, setSystemProxy, tunMode, setTunMode,
    routingMode, setRoutingMode, activeNode, setActiveNode, appSettings, setAppSettings,
    patchSettings, platformInfo, status, setStatus, pendingOp, setPendingOp, busy,
    isElevated, setIsElevated, tunReady, setTunReady, setAndroidVpnStatus, setErrorMsg,
    health, setHealth, downloadingComponents, setDownloadingComponents,
    setStartWarningOpen, setElevationPrompt, helperInfo, setHelperInfo, currentSpeed,
    allNodes, setAllNodes, setNodeSheetOpen, setSwitchingNodeId,
    setPortCopied,
    nowMs, portCopyTimerRef, opLockRef, mountedRef, syncSeqRef,
  } = base;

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

  const startCoreInner = async (start = coreStart) => {
    setErrorMsg(null);
    const before = useAppStore.getState().coreStatus;
    try {
      const s = await start();
      if (!mountedRef.current) return;
      // Refill can finish and publish a newer status before the start IPC resolves.
      const current = useAppStore.getState().coreStatus;
      if (current === before || current?.lifecycle.state === "starting") {
        setStatus(s);
        setCoreStatus(s);
      } else if (current?.instance_id !== s.instance_id || current?.lifecycle.state !== "running") {
        return;
      }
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

  const applyRulesets = async () => {
    const current = useAppStore.getState().coreStatus;
    if (busy || !mountedRef.current || !status?.instance_id || current?.instance_id !== status.instance_id ||
        current.lifecycle.state !== "running" || current.ruleset_phase !== "refilled_pending_restart" ||
        !current.ruleset_requires_restart) return;
    await runSingleFlightOp("starting", () => startCoreInner(coreRestart));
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

  const isStaleStopStatus = (
    current: CoreStatusInfo | null,
    before: CoreStatusInfo | null,
    stopped: CoreStatusInfo
  ): boolean => {
    if (current === before || !current) return false;
    if (stopped.instance_id != null && current.instance_id != null) {
      return current.instance_id > stopped.instance_id;
    }
    return current.lifecycle.state === "running" || current.lifecycle.state === "starting";
  };

  // Handle hero connect toggle
  const handleToggleConnect = async () => {
    if (opLockRef.current || busy) return;
    if (isConnected) {
      await runSingleFlightOp("stopping", async () => {
        setErrorMsg(null);
        const before = useAppStore.getState().coreStatus;
        try {
          const s = await coreStop();
          if (!mountedRef.current) return;
          if (isStaleStopStatus(useAppStore.getState().coreStatus, before, s)) {
            return;
          }
          setStatus(s);
          setCoreStatus(s);
          const freshSettings = await getAppSettings().catch(() => null);
          if (!mountedRef.current) return;
          if (isStaleStopStatus(useAppStore.getState().coreStatus, before, s)) {
            return;
          }
          if (freshSettings) {
            setAppSettings(freshSettings);
            setSystemProxy(freshSettings.system_proxy);
          }
        } catch (err) {
          if (!mountedRef.current) return;
          setErrorMsg(String(err));
          void logFrontendEvent("error", "Dashboard.connect", String(err));
        }
      });
      return;
    }

    if (isAndroid && tunMode) {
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
          const useRootMode = Boolean(appSettings?.android_root_mode);
          if (!useRootMode) {
            const granted = await prepareAndroidVpn();
            const vpnRes = await getAndroidVpnStatus().catch(() => null);
            if (vpnRes) setAndroidVpnStatus(vpnRes);
            if (!granted) {
              setErrorMsg(t("dashboard.androidVpnNeedsPermission"));
              return;
            }
          }
          if (!tunMode || systemProxy) {
            await patchSettings({ tun_mode: true, system_proxy: false });
          }
          setTunMode(true);
          setSystemProxy(false);
          if (isConnected || autoConnectAfter) {
            await startCoreInner(isConnected ? coreRestart : coreStart);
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
            setErrorMsg(redactSensitiveText(postCap.message));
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
          await startCoreInner(isConnected ? coreRestart : coreStart);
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
            await startCoreInner(coreRestart);
          }
        } else if (mode === "sysproxy") {
          const wasTun = tunMode;
          await patchSettings({ system_proxy: true, tun_mode: false });
          setTunMode(false);
          if (isConnected) {
            if (wasTun) {
              await startCoreInner(coreRestart);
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
          errors.push(`${coreInfo.core}: ${coreUpgradeMessage(err, t)}`);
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
          await startCoreInner(coreRestart);
        }
      } catch (err) {
        setRoutingMode(prevMode);
        setErrorMsg(String(err));
      }
    });
  };

  // Quick node switching from Dashboard bottom sheet
  const handleQuickSelectNode = async (node: ProxyNode) => {
    if (opLockRef.current || busy) return;
    opLockRef.current = true;
    setSwitchingNodeId(node.id);
    setErrorMsg(null);
    try {
      await selectActiveNode(node.id);
      if (!mountedRef.current) {
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
        return;
      }
      setActiveNode(node);
      const previous = useAppStore.getState();
      const seq = syncSeqRef.current;
      const [latestSettings, latestStatus] = await Promise.all([
        getAppSettings().catch(() => null),
        isConnected ? coreStatus().catch(() => null) : null,
      ]);
      if (!mountedRef.current) return;
      const current = useAppStore.getState();
      if (latestSettings && current.appSettings === previous.appSettings) setAppSettings(latestSettings);
      if (latestStatus && seq === syncSeqRef.current && current.coreStatus === previous.coreStatus) {
        setStatus(latestStatus);
        setCoreStatus(latestStatus);
      }
      setNodeSheetOpen(false);
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = String(err);
      setErrorMsg(msg);
      setNodeSheetOpen(false);
      toast.error(msg);
      void logFrontendEvent("error", "Dashboard.quickSelectNode", msg);
    } finally {
      opLockRef.current = false;
      setSwitchingNodeId(null);
    }
  };

  const { testingIds: testingNodeIds, testingAll: testingAllNodes, measure } =
    useNodeLatency(setAllNodes, syncSeqRef);

  const handleQuickTestLatency = async (nodeId: string) => {
    try {
      await measure("url", nodeId);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleQuickTestAllLatencies = async () => {
    if (allNodes.length === 0) return;
    try {
      await measure("url");
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  // Active protocol badge
  const protocolBadge = useMemo(() => {
    return activeNode ? getProtocolBadge(activeNode.protocol) : null;
  }, [activeNode]);

  // Latency badge
  const latencyBadge = useMemo(() => {
    return activeNode ? formatLatency(activeNode.latency, t("proxies.pingFailed")) : null;
  }, [activeNode, t]);

  const activePort = status?.actual_mixed_port ?? status?.requested_port ?? appSettings?.mixed_port ?? 7890;
  const copyProxyPort = status?.local_sysproxy_port ?? activePort;
  // Match the Xray inbound generator. The dedicated loopback listener is always HTTP.
  const socksOnly = status?.active_core === "xray" && !status.local_sysproxy_port &&
    (isAndroid || !appSettings?.system_proxy || appSettings.http_port != null);
  const proxyUrl = `${socksOnly ? "socks5h" : "http"}://127.0.0.1:${copyProxyPort}`;
  const uptimeText = isConnected ? formatUptime(status?.started_at ?? null, nowMs) : null;

  const handleCopyProxyUrl = () => {
    void writeClipboardText(proxyUrl)
      .then(() => {
        if (!mountedRef.current) return;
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
        if (mountedRef.current) toast.warn(t("common.clipboardUnavailable"));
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

  return {
    ...base,
    isAndroid, isAndroidRootTun, isWindows, canInstallTunHelper, isLinux, runSingleFlightOp,
    applyRulesets, startCoreInner, startCoreNow, switchToSysproxyAndStart, handleToggleConnect,
    activateTunMode, currentTrafficMode, handleTrafficModeChange,
    handleDownloadMissingComponents, handleRoutingModeChange, handleQuickSelectNode,
    handleQuickTestLatency, handleQuickTestAllLatencies, testingNodeIds, testingAllNodes,
    protocolBadge, latencyBadge,
    activePort, copyProxyPort, proxyUrl, uptimeText, handleCopyProxyUrl, downSpeedValue, downSpeedUnit,
    upSpeedValue, upSpeedUnit, isTransitioning, connectionLabel, protocolFrame, isTesting,
  } as const;
}

export type DashboardState = ReturnType<typeof useDashboard>;
