import React, { useEffect, useState, useRef, useCallback } from "react";
import { usePageVisibility } from "../../hooks/usePageVisibility";
import { useTranslation } from "react-i18next";
import { useAppStore } from "../../stores/appStore";
import { readClipboardText, writeClipboardText } from "../../lib/clipboard";
import { toast } from "../../lib/toastStore";
import { importSmartPayload } from "../../lib/importPayload";
import {
  getAppSettings, listNodes, listSubscriptions, listGroups, deleteNode, selectActiveNode,
  testNodeLatency, testAllNodesLatency, exportNodeLink, importConfigContent, scanMobileQr,
  pickMobileQrImage, type LatencyTestMode, type NodeGroup, type ProxyNode,
  type Subscription,
} from "../../lib/ipc";
import { clearDeletedSelection, resolveActiveNode } from "../../lib/listHelpers";
import { useDraftingKicker, useIsMoonlitSketch } from "../../components/SkinDecor";
import { type SortOrderMode } from "./grid";

export function useProxyActions() {
  const { t } = useTranslation();
  const isPageVisible = usePageVisibility();
  const { activeNode, setActiveNode, isConnected, coreStatus, platformInfo, setCurrentTab, appSettings } = useAppStore();
  const exitCheckEnabled = Boolean(appSettings?.exit_check_enabled);
  const isNoClashApi = isConnected && coreStatus !== null && !coreStatus.supports_clash_api;
  const isMoonlit = useIsMoonlitSketch();
  const pageKicker = useDraftingKicker(t("art.proxies"), t("art.proxiesClean"));

  const [nodes, setNodes] = useState<ProxyNode[]>([]);
  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [managingGroups, setManagingGroups] = useState(false);
  const [groups, setGroups] = useState<NodeGroup[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [testingAll, setTestingAll] = useState<boolean>(false);
  const [testingIds, setTestingIds] = useState<Set<string>>(new Set());
  const [failedIds, setFailedIds] = useState<Set<string>>(new Set());
  const [testMode, setTestMode] = useState<LatencyTestMode>("url");

  // Filters & Search
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedSubId, setSelectedSubId] = useState<string>("all");
  const [selectedGroupId, setSelectedGroupId] = useState<string>("all");
  const [selectedProtocol, setSelectedProtocol] = useState<string>("all");
  const [sortBy, setSortBy] = useState<SortOrderMode>("order");

  // Selection, Mobile Sheets & Modals
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [mobileBatchMode, setMobileBatchMode] = useState<boolean>(false);
  const [isAddOpen, setIsAddOpen] = useState<boolean>(false);
  const [isQuickImportOpen, setIsQuickImportOpen] = useState<boolean>(false);
  const [actionNode, setActionNode] = useState<ProxyNode | null>(null);
  const [pendingDeleteNode, setPendingDeleteNode] = useState<ProxyNode | null>(null);
  const [batchDeleteOpen, setBatchDeleteOpen] = useState<boolean>(false);
  const [editNode, setEditNode] = useState<ProxyNode | null>(null);
  const [qrNode, setQrNode] = useState<ProxyNode | null>(null);
  const [exitCheckNode, setExitCheckNode] = useState<ProxyNode | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Desktop & Mobile Virtual Scroll State
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const mobileScrollRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState<number>(0);
  const [mobileScrollTop, setMobileScrollTop] = useState<number>(0);
  const [viewportHeight, setViewportHeight] = useState<number>(520);
  const [gridColumns, setGridColumns] = useState<number>(() =>
    typeof window !== "undefined" && window.innerWidth >= 768 ? 2 : 1
  );

  const fetchSeqRef = useRef<number>(0);
  const mountedRef = useRef(false);
  const switchingRef = useRef(false);
  const coalesceTimer = useRef<number | null>(null);
  const cancelQueuedRefresh = useCallback(() => {
    if (coalesceTimer.current !== null) {
      window.clearTimeout(coalesceTimer.current);
      coalesceTimer.current = null;
    }
  }, []);

  const fetchAll = useCallback(async () => {
    if (!mountedRef.current) return;
    // Imports also broadcast node/subscription events. An immediate reload covers both.
    cancelQueuedRefresh();
    const seq = ++fetchSeqRef.current;
    try {
      setLoadError(null);
      const previous = useAppStore.getState().appSettings;
      const [nList, sList, gList, freshSettings] = await Promise.all([
        listNodes(),
        listSubscriptions(),
        listGroups(true).catch(() => []),
        getAppSettings().catch(() => null),
      ]);
      if (!mountedRef.current || fetchSeqRef.current !== seq) return;
      setNodes(nList);
      setSubscriptions(sList);
      setGroups(gList);
      setSelectedSubId((id) =>
        id === "manual" || sList.some((sub) => sub.id === id) ? id : "all"
      );
      setSelectedGroupId((id) => gList.some((g) => g.id === id) ? id : "all");
      const current = useAppStore.getState().appSettings;
      if (current === previous && freshSettings) {
        useAppStore.getState().setAppSettings(freshSettings);
      }
    } catch (err) {
      if (!mountedRef.current || fetchSeqRef.current !== seq) return;
      setLoadError(String(err));
    } finally {
      if (mountedRef.current && fetchSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, [cancelQueuedRefresh]);

  // Status events can arrive independently of list refreshes, including when
  // switching succeeded but persisting the preference failed.
  useEffect(() => {
    if (!isPageVisible || loading || loadError) return;
    const latest = useAppStore.getState();
    const selected = resolveActiveNode(nodes, latest.appSettings?.active_node_id, latest.coreStatus);
    if (selected !== latest.activeNode) setActiveNode(selected);
  }, [
    isPageVisible, loading, loadError, nodes, appSettings?.active_node_id,
    coreStatus?.lifecycle.state, coreStatus?.runtime_active_node_id, setActiveNode,
  ]);

  useEffect(() => {
    if (!isPageVisible) return;
    mountedRef.current = true;
    void fetchAll();
    const onUpdated = () => {
      cancelQueuedRefresh();
      coalesceTimer.current = window.setTimeout(() => {
        coalesceTimer.current = null;
        void fetchAll();
      }, 50);
    };
    window.addEventListener("novaproxy:subscriptions-updated", onUpdated);
    window.addEventListener("novaproxy:nodes-updated", onUpdated);
    return () => {
      mountedRef.current = false;
      fetchSeqRef.current += 1;
      cancelQueuedRefresh();
      window.removeEventListener("novaproxy:subscriptions-updated", onUpdated);
      window.removeEventListener("novaproxy:nodes-updated", onUpdated);
    };
  }, [isPageVisible, fetchAll, cancelQueuedRefresh]);

  const [switchingNodeId, setSwitchingNodeId] = useState<string | null>(null);

  useEffect(() => {
    const el = scrollContainerRef.current;
    if (!el) return;

    const updateMetrics = () => {
      setViewportHeight(el.clientHeight || 520);
      // F-09: Match Tailwind `md:grid-cols-2` breakpoint (>= 768px) identically so virtual row math never drifts
      setGridColumns(window.innerWidth >= 768 ? 2 : 1);
    };
    updateMetrics();

    const ro = new ResizeObserver(updateMetrics);
    ro.observe(el);
    window.addEventListener("resize", updateMetrics);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", updateMetrics);
    };
  }, [loading, nodes.length, searchQuery, selectedSubId, selectedGroupId, selectedProtocol]);

  const showToast = (msg: string, tone: "info" | "success" | "warn" | "error" = "info") => {
    toast.show({ message: msg, tone });
  };

  const handleLocalFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (files.length === 0) return;
    let totalNodes = 0;
    let importedFiles = 0;
    let failedErr: unknown = null;
    try {
      for (const file of files) {
        const text = await file.text();
        const res = await importConfigContent(file.name, text);
        totalNodes += res.report.nodes.length;
        importedFiles += 1;
      }
    } catch (err) {
      failedErr = err;
    } finally {
      if (importedFiles > 0) {
        window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
        await fetchAll();
      }
    }
    if (failedErr) {
      showToast(t("subscriptions.importFailed", { err: String(failedErr) }), "error");
    } else if (importedFiles > 0) {
      showToast(t("subscriptions.importSuccess", { count: totalNodes }));
    }
  };

  const handleImportClipboard = async () => {
    setIsQuickImportOpen(false);
    try {
      const text = await readClipboardText();
      if (!text.trim()) {
        showToast(t("common.clipboardEmpty"));
        return;
      }
      const outcome = await importSmartPayload(text);
      if (outcome.kind === "pending_deep_link") {
        showToast(t("deepLink.pendingConfirmation"));
        return;
      }
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      await fetchAll();
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? t("proxies.defaultSubscriptionName"),
              count: outcome.count,
            })
          : t("subscriptions.importSuccess", { count: outcome.count })
      );
    } catch (err) {
      showToast(t("subscriptions.importFailed", { err: String(err) }));
    }
  };

  const handleScanMobileQr = async () => {
    setIsQuickImportOpen(false);
    try {
      const res = await scanMobileQr();
      if (res.cancelled || !res.content.trim()) {
        return;
      }
      const outcome = await importSmartPayload(res.content);
      if (outcome.kind === "pending_deep_link") {
        showToast(t("deepLink.pendingConfirmation"));
        return;
      }
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      await fetchAll();
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? t("proxies.defaultSubscriptionName"),
              count: outcome.count,
            })
          : t("subscriptions.importSuccess", { count: outcome.count })
      );
    } catch (err) {
      showToast(t("subscriptions.scanFailed", { err: String(err) }));
    }
  };

  const handlePickMobileQrImage = async () => {
    setIsQuickImportOpen(false);
    try {
      const res = await pickMobileQrImage();
      if (res.cancelled || !res.content.trim()) {
        return;
      }
      const outcome = await importSmartPayload(res.content);
      if (outcome.kind === "pending_deep_link") {
        showToast(t("deepLink.pendingConfirmation"));
        return;
      }
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      await fetchAll();
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? t("proxies.defaultSubscriptionName"),
              count: outcome.count,
            })
          : t("subscriptions.importSuccess", { count: outcome.count })
      );
    } catch (err) {
      showToast(t("subscriptions.scanFailed", { err: String(err) }));
    }
  };

  // Select active node with re-entrancy lock & appSettings sync (F-02, F-09)
  const handleSelectActive = async (
    node: ProxyNode,
    successToastOverride?: string
  ): Promise<boolean> => {
    if (switchingRef.current) return false;
    switchingRef.current = true;
    setSwitchingNodeId(node.id);
    try {
      await selectActiveNode(node.id);
      if (!mountedRef.current) {
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
        return false;
      }
      setActiveNode(node);
      const curSettings = useAppStore.getState().appSettings;
      if (curSettings) {
        useAppStore.getState().setAppSettings({ ...curSettings, active_node_id: node.id });
      }
      showToast(
        successToastOverride ??
          (isNoClashApi
            ? t("proxies.selectedRestartToast", { name: node.name })
            : t("proxies.selectedToast", { name: node.name }))
      );
      return true;
    } catch (err) {
      if (mountedRef.current) showToast(String(err));
      return false;
    } finally {
      switchingRef.current = false;
      setSwitchingNodeId(null);
    }
  };

  // Test single node latency
  const handleTestLatency = async (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    if (testingIds.has(id)) return;
    setTestingIds((prev) => new Set(prev).add(id));
    try {
      const ms = await testNodeLatency(id, testMode);
      setNodes((prev) =>
        prev.map((n) => (n.id === id ? { ...n, latency: ms } : n))
      );
      setFailedIds((prev) => {
        const next = new Set(prev);
        if (ms === null) next.add(id);
        else next.delete(id);
        return next;
      });
      const latestActive = useAppStore.getState().activeNode;
      if (latestActive?.id === id) {
        setActiveNode({ ...latestActive, latency: ms });
      }
      if (ms === null) {
        showToast(t("proxies.pingFailed"));
      }
    } catch (err) {
      setFailedIds((prev) => new Set(prev).add(id));
      showToast(String(err));
    } finally {
      setTestingIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  // Test all nodes latency
  const handleTestAll = async () => {
    if (testingAll || nodes.length === 0) return;
    setTestingAll(true);
    try {
      const results = await testAllNodesLatency(testMode);
      const map = new Map<string, number | null>(results);
      setNodes((prev) =>
        prev.map((n) => (map.has(n.id) ? { ...n, latency: map.get(n.id)! } : n))
      );
      setFailedIds((prev) => {
        const next = new Set(prev);
        for (const [id, ms] of map.entries()) {
          if (ms === null) next.add(id);
          else next.delete(id);
        }
        return next;
      });
      // F-09: Read latest activeNode from store instead of stale closure from before batch test
      const latestActive = useAppStore.getState().activeNode;
      if (latestActive && map.has(latestActive.id)) {
        setActiveNode({ ...latestActive, latency: map.get(latestActive.id)! });
      }
      const modeLabel =
        testMode === "url"
          ? t("proxies.testModeUrlLabel")
          : t("proxies.testModeTcpLabel");
      showToast(
        t("proxies.testCompleted", {
          mode: modeLabel,
          defaultValue: `${modeLabel} 测速完成`,
        })
      );
    } catch (err) {
      showToast(String(err));
    } finally {
      setTestingAll(false);
    }
  };

  // Copy share link
  const copyShareLink = async (node: ProxyNode) => {
    try {
      const link = await exportNodeLink(node);
      await writeClipboardText(link);
      showToast(t("common.copied"));
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleCopyLink = async (e: React.MouseEvent, node: ProxyNode) => {
    e.stopPropagation();
    await copyShareLink(node);
  };

  const applyDeletedNodes = (deleted: ReadonlySet<string>) => {
    setNodes((current) => current.filter((node) => !deleted.has(node.id)));
    const { appSettings: settings, setAppSettings } = useAppStore.getState();
    if (settings) {
      const next = clearDeletedSelection(settings, deleted);
      if (next !== settings) setAppSettings(next);
    }
    // Supersede reads started before deletion, including their group membership.
    void fetchAll();
  };

  // Delete single node (confirmed via ConfirmSheet)
  const executeDeleteNode = async (id: string) => {
    try {
      await deleteNode(id);
      applyDeletedNodes(new Set([id]));
      setSelectedIds((prev) => {
        if (!prev.has(id)) return prev;
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
      showToast(t("proxies.nodeDeleted"));
    } catch (err) {
      showToast(String(err), "error");
    } finally {
      setPendingDeleteNode(null);
    }
  };

  return {
    t, activeNode, setActiveNode, isConnected, platformInfo, setCurrentTab,
    exitCheckEnabled, isNoClashApi, isMoonlit, pageKicker, nodes, setNodes, subscriptions,
    managingGroups, setManagingGroups, groups, setGroups, loading, loadError, testingAll,
    testingIds, failedIds, testMode, setTestMode, searchQuery, setSearchQuery,
    selectedSubId, setSelectedSubId, selectedGroupId, setSelectedGroupId, selectedProtocol,
    setSelectedProtocol, sortBy, setSortBy, selectedIds, setSelectedIds, mobileBatchMode,
    setMobileBatchMode, isAddOpen, setIsAddOpen, isQuickImportOpen, setIsQuickImportOpen,
    actionNode, setActionNode, pendingDeleteNode, setPendingDeleteNode, batchDeleteOpen,
    setBatchDeleteOpen, editNode, setEditNode, qrNode, setQrNode, exitCheckNode,
    setExitCheckNode, fileInputRef, scrollContainerRef, mobileScrollRef, scrollTop,
    setScrollTop, mobileScrollTop, setMobileScrollTop, viewportHeight, gridColumns,
    fetchAll, switchingNodeId, showToast, handleLocalFileChange,
    handleImportClipboard, handleScanMobileQr, handlePickMobileQrImage, handleSelectActive,
    handleTestLatency, handleTestAll, copyShareLink, handleCopyLink, executeDeleteNode, applyDeletedNodes,
  } as const;
}
