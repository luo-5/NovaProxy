import React, { lazy, useEffect, useState, useMemo, useRef, useCallback } from "react";
import { usePageVisibility } from "../hooks/usePageVisibility";
import { useTranslation } from "react-i18next";
import {
  Server,
  Plus,
  Zap,
  Search,
  Check,
  QrCode,
  Copy,
  Trash2,
  RefreshCw,
  CheckSquare,
  Square,
  Layers,
  Pencil,
  FileUp,
  Clipboard,
  MoreVertical,
  ArrowUpDown,
  X,
  AlertTriangle,
  Crosshair,
  Image as ImageIcon,
} from "../components/icons/SketchIcons";
import { useAppStore } from "../stores/appStore";
import { readClipboardText, writeClipboardText } from "../lib/clipboard";
import { toast } from "../lib/toastStore";
import { importSmartPayload } from "../lib/importPayload";
import {
  getAppSettings,
  listNodes,
  listSubscriptions,
  listGroups,
  deleteNode,
  selectActiveNode,
  testNodeLatency,
  testAllNodesLatency,
  exportNodeLink,
  importConfigContent,
  scanMobileQr,
  pickMobileQrImage,
  type LatencyTestMode,
  type NodeGroup,
  type ProxyNode,
  type Subscription,
} from "../lib/ipc";
import { formatLatency, getProtocolBadge } from "../lib/utils";
import {
  computeVirtualGridWindow,
  getNodeCapabilityHints,
  pickFastestNode,
  resolveActiveNode,
} from "../lib/listHelpers";
import { ALL_PROTOCOLS, countNodesByProtocol } from "../lib/protocols";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { ConfirmSheet, MobileSheet } from "../components/MobileSheet";
import { LazyModalBoundary } from "../components/LazyModalBoundary";
import {
  SkinActiveNodeDecor,
  SkinCornerOrnaments,
  SkinDivider,
  SkinEmptyIllustration,
  SkinIcon,
  SkinOrnament,
  getProtocolFrameVariant,
  useDraftingKicker,
  useIsMoonlitSketch,
} from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";

const PolicyGroupSheet = lazy(() => import("../components/PolicyGroupSheet"));
const AddNodeModal = lazy(() =>
  import("../components/AddNodeModal").then((m) => ({ default: m.AddNodeModal }))
);
const QrCodeModal = lazy(() =>
  import("../components/QrCodeModal").then((m) => ({ default: m.QrCodeModal }))
);
const NodeExitCheckModal = lazy(() =>
  import("../components/NodeExitCheckModal").then((m) => ({ default: m.NodeExitCheckModal }))
);

const CARD_ROW_HEIGHT = 108; // h-[96px] card + 12px gap-3
const MOBILE_CARD_ROW_HEIGHT = 72; // min-h-[64px] card + 8px gap

type SortOrderMode = "order" | "latency" | "name";
const SORT_CYCLE: SortOrderMode[] = ["order", "latency", "name"];

export const Proxies: React.FC = () => {
  const { t } = useTranslation();
  const isPageVisible = usePageVisibility();
  const { activeNode, setActiveNode, isConnected, coreStatus, platformInfo, setCurrentTab, appSettings } = useAppStore();
  const exitCheckEnabled = Boolean(appSettings?.exit_check_enabled);
  const isNoClashApi = isConnected && coreStatus !== null && !coreStatus.supports_clash_api;
  const isMoonlit = useIsMoonlitSketch();
  const pageKicker = useDraftingKicker("FIG. 02 / NODE STUDIES", "PLATE — 02 · PROXY NODES");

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
  const mountedRef = useRef<boolean>(true);
  const jumpTimerRef = useRef<number | null>(null);

  const fetchAll = useCallback(async () => {
    const seq = ++fetchSeqRef.current;
    try {
      setLoadError(null);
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
      setSelectedGroupId((id) => gList.some((g) => g.id === id) ? id : "all");
      if (freshSettings) {
        useAppStore.getState().setAppSettings(freshSettings);
        setActiveNode(resolveActiveNode(nList, freshSettings.active_node_id));
      }
    } catch (err) {
      if (!mountedRef.current || fetchSeqRef.current !== seq) return;
      setLoadError(String(err));
    } finally {
      if (mountedRef.current && fetchSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, [setActiveNode]);

  useEffect(() => {
    if (!isPageVisible) return;
    mountedRef.current = true;
    void fetchAll();
    let coalesceTimer: number | null = null;
    const onUpdated = () => {
      if (coalesceTimer !== null) {
        window.clearTimeout(coalesceTimer);
      }
      coalesceTimer = window.setTimeout(() => {
        coalesceTimer = null;
        void fetchAll();
      }, 50);
    };
    window.addEventListener("novaproxy:subscriptions-updated", onUpdated);
    window.addEventListener("novaproxy:nodes-updated", onUpdated);
    return () => {
      mountedRef.current = false;
      fetchSeqRef.current += 1;
      if (coalesceTimer !== null) {
        window.clearTimeout(coalesceTimer);
      }
      if (jumpTimerRef.current !== null) {
        window.clearTimeout(jumpTimerRef.current);
        jumpTimerRef.current = null;
      }
      window.removeEventListener("novaproxy:subscriptions-updated", onUpdated);
      window.removeEventListener("novaproxy:nodes-updated", onUpdated);
    };
  }, [isPageVisible, fetchAll]);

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
    if (switchingNodeId) return false;
    setSwitchingNodeId(node.id);
    try {
      await selectActiveNode(node.id);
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
      showToast(String(err));
      return false;
    } finally {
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

  // Delete single node (confirmed via ConfirmSheet)
  const executeDeleteNode = async (id: string) => {
    try {
      await deleteNode(id);
      const remaining = nodes.filter((n) => n.id !== id);
      setNodes(remaining);
      setSelectedIds((prev) => {
        if (!prev.has(id)) return prev;
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
      const latestActive = useAppStore.getState().activeNode;
      if (latestActive?.id === id) {
        setActiveNode(resolveActiveNode(remaining, null));
        const curSettings = useAppStore.getState().appSettings;
        if (curSettings?.active_node_id === id) {
          useAppStore.getState().setAppSettings({ ...curSettings, active_node_id: null });
        }
      }
      listGroups(true).then(setGroups).catch(() => {});
      showToast(t("proxies.nodeDeleted"));
    } catch (err) {
      showToast(String(err), "error");
    } finally {
      setPendingDeleteNode(null);
    }
  };

  // Batch delete selected (strictly intersected with currently visible filteredNodes, F-13)
  const executeBatchDelete = async () => {
    const visibleIdSet = new Set(filteredNodes.map((n) => n.id));
    const targetIds = Array.from(selectedIds).filter((id) => visibleIdSet.has(id));
    if (targetIds.length === 0) {
      setBatchDeleteOpen(false);
      return;
    }
    const deleted = new Set<string>();
    for (const id of targetIds) {
      const ok = await deleteNode(id).catch(() => false);
      if (ok) deleted.add(id);
    }
    const failedCount = targetIds.length - deleted.size;
    if (deleted.size > 0) {
      const remaining = nodes.filter((n) => !deleted.has(n.id));
      setNodes(remaining);
      const latestActive = useAppStore.getState().activeNode;
      if (latestActive && deleted.has(latestActive.id)) {
        setActiveNode(resolveActiveNode(remaining, null));
        const curSettings = useAppStore.getState().appSettings;
        if (curSettings?.active_node_id && deleted.has(curSettings.active_node_id)) {
          useAppStore.getState().setAppSettings({ ...curSettings, active_node_id: null });
        }
      }
      listGroups(true).then(setGroups).catch(() => {});
    }
    setSelectedIds(new Set());
    setMobileBatchMode(false);
    setBatchDeleteOpen(false);
    if (deleted.size === 0) {
      showToast(t("proxies.batchDeleteFailed"), "error");
    } else if (failedCount > 0) {
      showToast(
        t("proxies.batchDeletePartial", { deleted: deleted.size, failed: failedCount }),
        "warn"
      );
    } else {
      showToast(t("proxies.batchDeleted"));
    }
  };

  // Toggle selection
  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectedGroup = useMemo(
    () => groups.find((g) => g.id === selectedGroupId) ?? null,
    [groups, selectedGroupId]
  );

  const groupOrder = useMemo(
    () => new Map(selectedGroup?.node_ids.map((id, index) => [id, index])),
    [selectedGroup]
  );

  // Reuse normalized search strings across keystrokes and sort changes.
  const searching = Boolean(searchQuery.trim());
  const searchTerms = useMemo(
    () => searching ? nodes.map((n) => [n.name.toLowerCase(), n.server.toLowerCase(), n.protocol.toLowerCase()]) : null,
    [nodes, searching]
  );

  const nodesBeforeProtocolFilter = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();

    if (!q && selectedSubId === "all" && !selectedGroup) return nodes;
    return nodes.filter((node, index) => {
      // 1. Subscription filter
      if (selectedSubId !== "all") {
        if (selectedSubId === "manual" && node.subscription_id !== null) return false;
        if (selectedSubId !== "manual" && node.subscription_id !== selectedSubId) return false;
      }
      // 2. Clash Group filter
      if (selectedGroup && !groupOrder.has(node.id)) {
        return false;
      }
      return !searchTerms || searchTerms[index].some((field) => field.includes(q));
    });
  }, [nodes, selectedSubId, selectedGroup, searchQuery, searchTerms, groupOrder]);

  // Filtered & sorted nodes
  const filteredNodes = useMemo(() => {
    const protocol = selectedProtocol.toLowerCase();
    const matching = protocol === "all"
      ? nodesBeforeProtocolFilter
      : nodesBeforeProtocolFilter.filter((node) => node.protocol.toLowerCase() === protocol);
    // SQLite supplies sort_order already, and filtering cannot change that order.
    if (sortBy === "order" && !selectedGroup) return matching;
    const sortable = matching === nodesBeforeProtocolFilter ? matching.slice() : matching;
    return sortable.sort((a, b) => {
        if (sortBy === "latency") {
          const latA = a.latency === null || a.latency === undefined ? 999999 : a.latency < 0 ? 999998 : a.latency;
          const latB = b.latency === null || b.latency === undefined ? 999999 : b.latency < 0 ? 999998 : b.latency;
          return latA - latB;
        }
        if (sortBy === "name") {
          return a.name.localeCompare(b.name);
        }
        if (selectedGroup) {
          return (groupOrder.get(a.id) ?? 999999) - (groupOrder.get(b.id) ?? 999999);
        }
        return a.sort_order - b.sort_order;
      });
  }, [nodesBeforeProtocolFilter, selectedGroup, selectedProtocol, sortBy, groupOrder]);

  const virtualWindow = useMemo(
    () =>
      computeVirtualGridWindow({
        totalItems: filteredNodes.length,
        columns: gridColumns,
        rowHeight: CARD_ROW_HEIGHT,
        scrollTop,
        viewportHeight,
        overscanRows: 4,
      }),
    [filteredNodes.length, gridColumns, scrollTop, viewportHeight]
  );

  const visibleNodes = useMemo(
    () => filteredNodes.slice(virtualWindow.startIndex, virtualWindow.endIndex),
    [filteredNodes, virtualWindow.startIndex, virtualWindow.endIndex]
  );

  const mobileVirtualWindow = useMemo(
    () =>
      computeVirtualGridWindow({
        totalItems: filteredNodes.length,
        columns: 1,
        rowHeight: MOBILE_CARD_ROW_HEIGHT,
        scrollTop: mobileScrollTop,
        viewportHeight: Math.max(480, viewportHeight),
        overscanRows: 6,
      }),
    [filteredNodes.length, mobileScrollTop, viewportHeight]
  );

  const mobileVisibleNodes = useMemo(
    () => filteredNodes.slice(mobileVirtualWindow.startIndex, mobileVirtualWindow.endIndex),
    [filteredNodes, mobileVirtualWindow.startIndex, mobileVirtualWindow.endIndex]
  );

  // Reset desktop virtual scroll offset when filters shrink list past current scroll position
  useEffect(() => {
    const totalRows = Math.ceil(filteredNodes.length / Math.max(1, gridColumns));
    if (scrollContainerRef.current && scrollTop > 0 && totalRows * CARD_ROW_HEIGHT < scrollTop) {
      scrollContainerRef.current.scrollTop = 0;
      setScrollTop(0);
    }
  }, [filteredNodes.length, gridColumns, scrollTop]);

  // Reset mobile virtual scroll offset when filters shrink list past current scroll position (M-43)
  useEffect(() => {
    if (
      mobileScrollRef.current &&
      mobileScrollTop > 0 &&
      filteredNodes.length * MOBILE_CARD_ROW_HEIGHT < mobileScrollTop
    ) {
      mobileScrollRef.current.scrollTop = 0;
      setMobileScrollTop(0);
    }
  }, [filteredNodes.length, mobileScrollTop]);

  // Pick the fastest measured node in the current filtered view; if none measured yet, run batch test.
  const handlePickFastest = () => {
    const fastest = pickFastestNode(filteredNodes);
    if (fastest) {
      if (switchingNodeId) return;
      void handleSelectActive(
        fastest,
        isNoClashApi
          ? undefined
          : t("proxies.fastestSelected", {
              name: fastest.name,
              ms: Math.round(fastest.latency as number),
            })
      );
    } else if (filteredNodes.length > 0 && !testingAll) {
      showToast(t("proxies.noLatencyForFastest"));
      void handleTestAll();
    }
  };

  // Single-pass O(N) protocol counts scoped to active subscription/group/search filters (M-43)
  const protocolCounts = useMemo(
    () => countNodesByProtocol(nodesBeforeProtocolFilter),
    [nodesBeforeProtocolFilter]
  );
  const availableProtocols = useMemo(() => {
    const order = new Map<string, number>(ALL_PROTOCOLS.map((p, idx) => [p.value, idx]));
    return Array.from(protocolCounts.keys()).sort(
      (a, b) => (order.get(a) ?? 999) - (order.get(b) ?? 999) || a.localeCompare(b)
    );
  }, [protocolCounts]);

  // F-13: Prune hidden selections whenever the filtered list changes so users never delete unseen nodes
  useEffect(() => {
    setSelectedIds((prev) => {
      if (!prev.size) return prev;
      const visibleSet = new Set(filteredNodes.map((n) => n.id));
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (visibleSet.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [filteredNodes]);

  const selectAll = () => {
    const filteredIds = filteredNodes.map((n) => n.id);
    const allFilteredSelected =
      filteredIds.length > 0 && filteredIds.every((id) => selectedIds.has(id));
    if (allFilteredSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filteredIds));
    }
  };

  const cycleSortBy = () => {
    const idx = SORT_CYCLE.indexOf(sortBy);
    setSortBy(SORT_CYCLE[(idx + 1) % SORT_CYCLE.length]);
  };

  const sortShortLabel =
    sortBy === "latency"
      ? t("proxies.latency")
      : sortBy === "name"
      ? "A-Z"
      : t("common.all");

  const hasActiveFilters =
    selectedSubId !== "all" ||
    selectedGroupId !== "all" ||
    selectedProtocol !== "all" ||
    searchQuery.trim().length > 0;

  const clearAllChipFilters = () => {
    setSelectedSubId("all");
    setSelectedGroupId("all");
    setSelectedProtocol("all");
    setSearchQuery("");
  };

  const scrollToNodeByIndex = (index: number) => {
    if (index < 0) return;
    if (scrollContainerRef.current && scrollContainerRef.current.getClientRects().length > 0) {
      const cols = Math.max(1, gridColumns);
      const row = Math.floor(index / cols);
      const top = Math.max(0, row * CARD_ROW_HEIGHT - CARD_ROW_HEIGHT);
      scrollContainerRef.current.scrollTo({ top, behavior: "smooth" });
      setScrollTop(top);
    }
    if (mobileScrollRef.current && mobileScrollRef.current.getClientRects().length > 0) {
      const top = Math.max(0, index * MOBILE_CARD_ROW_HEIGHT - MOBILE_CARD_ROW_HEIGHT);
      mobileScrollRef.current.scrollTo({ top, behavior: "smooth" });
      setMobileScrollTop(top);
    }
  };

  const handleJumpToActiveNode = () => {
    if (!activeNode) return;
    const idx = filteredNodes.findIndex((n) => n.id === activeNode.id);
    if (idx >= 0) {
      scrollToNodeByIndex(idx);
      return;
    }
    const fullIdx = nodes.findIndex((n) => n.id === activeNode.id);
    if (fullIdx >= 0) {
      clearAllChipFilters();
      showToast(t("proxies.activeNodeFilteredOut"), "info");
      if (jumpTimerRef.current !== null) {
        window.clearTimeout(jumpTimerRef.current);
      }
      jumpTimerRef.current = window.setTimeout(() => {
        jumpTimerRef.current = null;
        scrollToNodeByIndex(fullIdx);
      }, 60);
    }
  };

  return (
    <div className="p-3 md:p-8 max-w-5xl mx-auto space-y-2.5 md:space-y-6 pb-8 md:pb-8">
      {/* Hidden local config file input shared by desktop & mobile quick import */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".yaml,.yml,.json,.conf,.txt"
        multiple
        onChange={handleLocalFileChange}
        className="hidden"
      />

      {/* Mobile Top App Bar Context Actions */}
      <MobileHeaderActions>
        {mobileBatchMode ? (
          <button
            type="button"
            onClick={() => {
              setMobileBatchMode(false);
              setSelectedIds(new Set());
            }}
            className="sketch-btn icon-hit-expand px-2.5 h-8 min-h-0 text-xs"
          >
            {t("proxies.exitBatchManage")}
          </button>
        ) : (
          <>
            <button
              type="button"
              disabled={testingAll || nodes.length === 0}
            onClick={handleTestAll}
            aria-label={t("proxies.testAll")}
            title={t("proxies.testAll")}
            className="icon-hit-expand inline-flex items-center justify-center w-8 h-8 rounded-sketch-control text-sketch-amber hover:bg-secondary/80 disabled:opacity-40 transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.speedTest}
                fallback={<Zap className={`w-4 h-4 ${testingAll ? "animate-spin" : ""}`} />}
                className="h-4 w-4"
              />
            </button>
            <button
              type="button"
            onClick={() => setIsQuickImportOpen(true)}
            aria-label={t("proxies.addNode")}
            title={t("proxies.addNode")}
            className="sketch-btn sketch-btn-primary icon-hit-expand w-8 h-8 min-h-0 p-0"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.add}
                fallback={<Plus className="w-4 h-4" />}
                className="h-4 w-4"
                imgClassName="moonlit-ink-on-accent"
              />
            </button>
          </>
        )}
      </MobileHeaderActions>

      {loadError && (
        <div
          role="alert"
          className="sketch-banner-danger p-3 text-xs items-center justify-between gap-3"
        >
          <span>{t("common.loadFailed", { err: loadError })}</span>
          <button
            type="button"
            onClick={() => void fetchAll()}
            className="sketch-btn sketch-btn-danger px-2.5 py-1 text-xs shrink-0"
          >
            {t("common.retry")}
          </button>
        </div>
      )}

      {isNoClashApi && (
        <div
          role="status"
          className="sketch-banner-warn p-3 text-xs flex items-start gap-2.5"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0 space-y-0.5">
            <span className="font-semibold block">{t("proxies.xrayRestartBannerTitle")}</span>
            <span className="text-[11px] block">{t("proxies.xrayRestartBannerDesc")}</span>
          </div>
        </div>
      )}

      {/* Desktop Header (hidden on mobile; title lives in Top App Bar) */}
      <div className={`hidden md:flex flex-wrap items-end justify-between gap-4 ${isMoonlit ? "relative isolate overflow-x-clip" : ""}`}>
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.swirlBreezeWide}
          className="absolute -bottom-3 left-[43%] h-12 w-16 opacity-[0.2]"
        />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.sparkleClusterRight}
          className="absolute right-1 top-0 h-10 w-10 opacity-[0.24]"
        />
        <div className="min-w-0 relative z-10">
          <p className="sketch-section-kicker mb-1.5">{pageKicker}</p>
          <h2 className="text-2xl">{t("proxies.title")}</h2>
          <p className="text-xs text-muted-foreground font-mono mt-1">
            {t("proxies.subtitle")}
            <span className="ml-2 tabular-nums">
              {filteredNodes.length}/{nodes.length}
            </span>
          </p>
        </div>

        <div className="relative z-10 flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => setManagingGroups(true)} className="sketch-btn text-xs gap-1.5">
            <Layers className="w-3.5 h-3.5" aria-hidden="true" />
            {t("policy.title")}
          </button>
          {/* Moonlit Sketch only: the stopwatch companion peeks above the toolbar while a batch test runs. */}
          {isMoonlit && testingAll && (
            <div
              className="pointer-events-none absolute bottom-[calc(100%+4px)] left-0 flex items-end gap-0.5"
              aria-hidden="true"
            >
              <img
                src={MOONLIT_ASSETS.heroes.testing}
                alt=""
                aria-hidden="true"
                decoding="async"
                draggable={false}
                className="moonlit-ink-asset moonlit-float h-14 w-14 object-contain"
              />
              <img
                src={MOONLIT_ASSETS.ornaments.swirlBreezeSmall}
                alt=""
                aria-hidden="true"
                decoding="async"
                draggable={false}
                className="moonlit-ink-asset mb-2 h-5 w-7 object-contain opacity-[0.38]"
              />
            </div>
          )}
          {/* Latency Test Mode Toggle: TCP Ping vs Real Proxy URL Delay */}
          <div className="sketch-segment">
            <button
              type="button"
              onClick={() => setTestMode("tcp")}
              title={t("proxies.testModeTcpHint")}
              className={`sketch-segment-item px-2.5 py-1 text-[11px] ${
                testMode === "tcp" ? "sketch-segment-active" : ""
              }`}
            >
              {t("proxies.testModeTcpLabel")}
            </button>
            <button
              type="button"
              onClick={() => setTestMode("url")}
              title={t("proxies.testModeUrlHint")}
              className={`sketch-segment-item px-2.5 py-1 text-[11px] ${
                testMode === "url" ? "sketch-segment-active" : ""
              }`}
            >
              {t("proxies.testModeUrlLabel")}
            </button>
          </div>

          <button
            type="button"
            disabled={testingAll || nodes.length === 0}
            onClick={handleTestAll}
            className="sketch-btn px-3 py-1.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.actions.speedTest}
              fallback={<Zap className={`w-3.5 h-3.5 text-sketch-amber ${testingAll ? "animate-spin" : ""}`} />}
              className="h-3.5 w-3.5"
            />
            <span>{testingAll ? t("proxies.testing") : t("proxies.testAll")}</span>
          </button>

          <button
            type="button"
            disabled={filteredNodes.length === 0 || Boolean(switchingNodeId)}
            onClick={handlePickFastest}
            className="sketch-btn px-3 py-1.5 text-xs"
          >
            <Zap className="w-3.5 h-3.5 text-[color:var(--sketch-green-ink)]" aria-hidden="true" />
            <span>{t("proxies.pickFastest")}</span>
          </button>

          {activeNode && nodes.length > 0 && (
            <button
              type="button"
              onClick={handleJumpToActiveNode}
              title={t("proxies.jumpToActive")}
              className="sketch-btn px-3 py-1.5 text-xs"
            >
              <Crosshair className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
              <span>{t("proxies.jumpToActive")}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="sketch-btn px-3 py-1.5 text-xs"
          >
            <FileUp className="w-3.5 h-3.5" />
            <span>{t("subscriptions.importLocalFile")}</span>
          </button>

          {platformInfo?.is_mobile && (
            <button
              type="button"
              onClick={() => setIsQuickImportOpen(true)}
              className="sketch-btn px-3 py-1.5 text-xs"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.scanQr}
                fallback={<QrCode className="w-3.5 h-3.5 text-sketch-blue" />}
                className="h-3.5 w-3.5"
              />
              <span>{t("proxies.scanQrImport")}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setIsAddOpen(true)}
            className="sketch-btn sketch-btn-primary px-3.5 py-1.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.actions.add}
              fallback={<Plus className="w-4 h-4" />}
              className="h-4 w-4"
              imgClassName="moonlit-ink-on-accent"
            />
            <span>{t("proxies.addNode")}</span>
          </button>
        </div>
      </div>

      {/* Mobile Compact 2-Row Utility Bar */}
      <div className="md:hidden space-y-2">
        {/* Row 1: Search + TCP/URL toggle + Sort Cycle + Batch Toggle */}
        <div className="flex items-center gap-1.5">
          <div className="relative flex-1 min-w-0">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none" />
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
              placeholder={t("proxies.searchPlaceholder")}
              className="sketch-input w-full h-9 pl-8 pr-7 text-xs"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery("")}
                aria-label={t("common.close")}
                className="absolute right-1.5 top-1/2 -translate-y-1/2 p-1 text-muted-foreground hover:text-foreground"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <button
            type="button"
            onClick={() => {
              const nextMode: LatencyTestMode = testMode === "url" ? "tcp" : "url";
              setTestMode(nextMode);
              showToast(
                nextMode === "url"
                  ? t("proxies.testModeUrlLabel")
                  : t("proxies.testModeTcpLabel")
              );
            }}
            title={testMode === "url" ? t("proxies.testModeUrlHint") : t("proxies.testModeTcpHint")}
            className="sketch-btn h-9 px-2.5 text-[11px] shrink-0 active:bg-secondary"
          >
            {testMode === "url" ? t("proxies.testModeUrlShort") : t("proxies.testModeTcpShort")}
          </button>

          <button
            type="button"
            onClick={cycleSortBy}
            title={
              sortBy === "latency"
                ? t("proxies.sortLatency")
                : sortBy === "name"
                ? t("proxies.sortName")
                : t("proxies.sortOrder")
            }
            className={`sketch-btn h-9 px-2.5 text-[11px] inline-flex items-center gap-1 shrink-0 ${
              sortBy !== "order"
                ? "bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]"
                : "text-muted-foreground"
            }`}
          >
            <ArrowUpDown className="w-3.5 h-3.5" />
            <span>{sortShortLabel}</span>
          </button>

          {nodes.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setMobileBatchMode((v) => {
                  if (v) setSelectedIds(new Set());
                  return !v;
                });
              }}
              aria-label={mobileBatchMode ? t("proxies.exitBatchManage") : t("proxies.batchManage")}
              title={mobileBatchMode ? t("proxies.exitBatchManage") : t("proxies.batchManage")}
              className={`sketch-btn h-9 w-9 p-0 shrink-0 ${
                mobileBatchMode
                  ? "bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]"
                  : "text-muted-foreground"
              }`}
            >
              <CheckSquare className="w-4 h-4" />
            </button>
          )}
        </div>

        {/* Row 2: Single Horizontal Scrollable Filter Chip Strip */}
        <div className="flex items-center gap-1.5 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden pb-0.5">
          {activeNode && nodes.length > 0 && (
            <button
              type="button"
              onClick={handleJumpToActiveNode}
              className="sketch-pill h-7 px-2.5 text-[11px] shrink-0 inline-flex items-center gap-1 text-primary border-primary/40"
            >
              <Crosshair className="w-3 h-3" aria-hidden="true" />
              <span>{t("proxies.jumpToActive")}</span>
            </button>
          )}
          {filteredNodes.length > 0 && (
            <button
              type="button"
              disabled={Boolean(switchingNodeId)}
              onClick={handlePickFastest}
              className="sketch-pill h-7 px-2.5 text-[11px] shrink-0 inline-flex items-center gap-1 border-[color:var(--sketch-green)] bg-[color:var(--sketch-green-soft)] text-[color:var(--sketch-green-ink)] font-semibold transition-colors disabled:opacity-50"
            >
              <Zap className="w-3 h-3" aria-hidden="true" />
              <span>{t("proxies.pickFastest")}</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setManagingGroups(true)}
            className="sketch-pill h-7 px-2.5 text-[11px] shrink-0 inline-flex items-center gap-1"
          >
            <Layers className="w-3 h-3" aria-hidden="true" />
            {t("policy.title")}
          </button>
          <button
            type="button"
            onClick={clearAllChipFilters}
            className={`sketch-pill h-7 px-2.5 text-[11px] shrink-0 transition-colors ${
              !hasActiveFilters
                ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                : "text-muted-foreground"
            }`}
          >
            {t("common.all")} ({nodes.length})
          </button>

          {subscriptions.map((sub) => (
            <button
              key={`sub-${sub.id}`}
              type="button"
              onClick={() =>
                setSelectedSubId((curr) => (curr === sub.id ? "all" : sub.id))
              }
              className={`sketch-pill h-7 px-2.5 text-[11px] shrink-0 transition-colors ${
                selectedSubId === sub.id
                  ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                  : "text-muted-foreground"
              }`}
            >
              {sub.name}
            </button>
          ))}

          {groups.map((grp) => (
            <button
              key={`grp-${grp.id}`}
              type="button"
              onClick={() =>
                setSelectedGroupId((curr) => (curr === grp.id ? "all" : grp.id))
              }
              className={`sketch-pill h-7 px-2.5 text-[11px] shrink-0 inline-flex items-center gap-1 transition-colors ${
                selectedGroupId === grp.id
                  ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                  : "text-muted-foreground"
              }`}
            >
              <Layers className="w-3 h-3 opacity-75" />
              <span>{grp.name}</span>
              <span className="text-[10px] opacity-70 font-mono">
                {grp.node_ids.length}
              </span>
            </button>
          ))}

          {availableProtocols.map((p) => {
            const count = protocolCounts.get(p) ?? 0;
            const badge = getProtocolBadge(p);
            const active = selectedProtocol === p;
            return (
              <button
                key={`proto-${p}`}
                type="button"
                onClick={() => setSelectedProtocol((curr) => (curr === p ? "all" : p))}
                className={`sketch-pill h-7 px-2.5 text-[11px] shrink-0 transition-colors ${
                  active
                    ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                    : `${badge.bg} ${badge.text}`
                }`}
              >
                {badge.label} ({count})
              </button>
            );
          })}
        </div>
      </div>

      {/* Desktop Search & Filter Toolbar (100% preserved) */}
      <div className="hidden md:block sketch-card relative isolate p-4 space-y-3">
        <SkinCornerOrnaments variant="dotted" positions="diagonal" />
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
          {/* Search Input */}
          <div className="relative md:col-span-2">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none" />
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
              placeholder={t("proxies.searchPlaceholder")}
              className="sketch-input w-full pl-9 pr-8 py-1.5 text-xs"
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

          {/* Subscription Filter */}
          <div>
            <select
              value={selectedSubId}
              onChange={(e) => setSelectedSubId(e.target.value)}
              className="sketch-input w-full px-3 !pr-8 py-1.5 text-xs whitespace-nowrap"
            >
              <option value="all">{t("proxies.allSubscriptions")}</option>
              <option value="manual">{t("proxies.manualClipboard")}</option>
              {subscriptions.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </div>

          {/* Protocol Filter (All 23 protocols) */}
          <div>
            <select
              value={selectedProtocol}
              onChange={(e) => setSelectedProtocol(e.target.value)}
              className="sketch-input w-full px-3 !pr-8 py-1.5 text-xs whitespace-nowrap"
            >
              <option value="all">{t("proxies.allProtocols")}</option>
              {ALL_PROTOCOLS.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          {/* Sort By */}
          <div className="md:col-span-2 lg:col-span-1">
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as SortOrderMode)}
              className="sketch-input w-full px-3 !pr-8 py-1.5 text-xs whitespace-nowrap"
            >
              <option value="order">{t("proxies.sortOrder")}</option>
              <option value="latency">{t("proxies.sortLatency")}</option>
              <option value="name">{t("proxies.sortName")}</option>
            </select>
          </div>
        </div>

        {/* Clash Strategy Groups Bar (shown when Clash YAML imported groups) */}
        {groups.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-ink/30">
            <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground mr-1">
              <Layers className="w-3.5 h-3.5 text-primary" />
              <span>{t("proxies.groupsLabel")}:</span>
            </span>
            <button
              type="button"
              onClick={() => setSelectedGroupId("all")}
              className={`sketch-pill px-2.5 py-1 text-[11px] transition-all ${
                selectedGroupId === "all"
                  ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {t("common.all")}
            </button>
            {groups.map((grp) => (
              <button
                key={grp.id}
                type="button"
                onClick={() => setSelectedGroupId(grp.id)}
                className={`sketch-pill px-2.5 py-1 text-[11px] transition-all flex items-center gap-1.5 ${
                  selectedGroupId === grp.id
                    ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                <span>{grp.name}</span>
                <span className="text-[10px] opacity-75 font-mono uppercase">
                  {grp.group_type} ({grp.node_ids.length})
                </span>
              </button>
            ))}
          </div>
        )}

        {/* Protocol Filter Pills */}
        <div className="flex flex-wrap items-center gap-1.5 pt-1 border-t border-ink/30">
          <button
            type="button"
            onClick={() => setSelectedProtocol("all")}
            className={`sketch-pill px-2.5 py-1 text-[11px] transition-all ${
              selectedProtocol === "all"
                ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            {t("common.all")} ({nodesBeforeProtocolFilter.length})
          </button>
          {availableProtocols.map((p) => {
            const count = protocolCounts.get(p) ?? 0;
            const badge = getProtocolBadge(p);
            return (
              <button
                key={p}
                type="button"
                onClick={() => setSelectedProtocol(p)}
                className={`sketch-pill px-2.5 py-1 text-[11px] transition-all ${
                  selectedProtocol === p
                    ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                    : `${badge.bg} ${badge.text} hover:opacity-80`
                }`}
              >
                {badge.label} ({count})
              </button>
            );
          })}
          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearAllChipFilters}
              className="sketch-btn sketch-btn-ghost ml-auto min-h-[26px] px-2 py-0.5 text-[11px] text-muted-foreground hover:text-foreground"
            >
              <X className="w-3 h-3" aria-hidden="true" />
              <span>{t("common.resetFilters")}</span>
            </button>
          )}
        </div>
      </div>

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />

      {/* Batch Action Bar if any selected (or active mobile batch mode) */}
      {(selectedIds.size > 0 || mobileBatchMode) && (
        <div className="sketch-card-flat px-3 md:px-4 py-2 flex items-center justify-between gap-2 text-xs">
          <button
            type="button"
            onClick={selectAll}
            className="min-h-[36px] flex items-center gap-1.5 font-semibold text-primary hover:underline"
          >
            <CheckSquare className="w-4 h-4 shrink-0" />
            <span>{t("proxies.selectedCount", { count: selectedIds.size })}</span>
          </button>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setSelectedIds(new Set());
                setMobileBatchMode(false);
              }}
              className="sketch-btn min-h-[36px] px-3 py-1 text-xs text-muted-foreground hover:text-foreground"
            >
              {t("common.cancelSelection")}
            </button>
            <button
              type="button"
              disabled={selectedIds.size === 0}
              onClick={() => setBatchDeleteOpen(true)}
              className="sketch-btn min-h-[36px] px-3 py-1 text-xs bg-[color:var(--sketch-red-soft)] text-[color:var(--sketch-red-ink)] border-[color:var(--sketch-red)] disabled:opacity-40"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.delete}
                fallback={<Trash2 className="w-3.5 h-3.5" />}
                className="h-3.5 w-3.5"
              />
              <span>{t("proxies.deleteBatch")}</span>
            </button>
          </div>
        </div>
      )}

      {/* Moonlit Sketch only: testing companion strip while a batch latency test runs. */}
      {isMoonlit && testingAll && (
        <div className="flex items-center gap-2.5 px-1 py-1.5 md:hidden">
          <img
            src={MOONLIT_ASSETS.heroes.testing}
            alt=""
            aria-hidden="true"
            decoding="async"
            draggable={false}
            className="moonlit-ink-asset moonlit-float h-10 w-10 shrink-0 object-contain"
          />
          <span className="text-[11px] font-medium text-muted-foreground">{t("proxies.testing")}</span>
          <img
            src={MOONLIT_ASSETS.ornaments.swirlBreezeSmall}
            alt=""
            aria-hidden="true"
            decoding="async"
            draggable={false}
            className="moonlit-ink-asset ml-auto h-4 w-6 object-contain opacity-[0.38]"
          />
        </div>
      )}
      {/* Nodes Grid / List */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3" aria-busy="true">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="sketch-skeleton h-[76px] md:h-[96px]" />
          ))}
        </div>
      ) : loadError && nodes.length === 0 ? null : nodes.length === 0 ? (
        <div className="sketch-card sketch-hatch-soft p-10 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center gap-3">
          {isMoonlit ? (
            <SkinEmptyIllustration src={MOONLIT_ASSETS.heroes.empty} className="mb-1 max-w-[260px]" />
          ) : (
            <Server className="w-10 h-10 md:w-12 md:h-12 text-muted-foreground" />
          )}
          <div className="space-y-1">
            <p className="text-sm font-medium text-foreground">{t("proxies.noNodes")}</p>
            <p className="text-xs text-muted-foreground max-w-sm">
              {t("proxies.noNodesHint")}
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => setCurrentTab("subscriptions")}
              className="sketch-btn sketch-btn-primary text-xs"
            >
              {t("proxies.goToSubs")}
            </button>
            <button
              type="button"
              onClick={() => void handleImportClipboard()}
              className="sketch-btn text-xs"
            >
              <Clipboard className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("proxies.importFromClipboard")}</span>
            </button>
            <button
              type="button"
              onClick={() => setIsAddOpen(true)}
              className="sketch-btn text-xs"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("proxies.addNode")}</span>
            </button>
          </div>
        </div>
      ) : filteredNodes.length === 0 ? (
        <div className="sketch-card sketch-hatch-soft p-10 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center gap-3">
          <Search className="w-9 h-9 text-muted-foreground" aria-hidden="true" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-foreground">{t("proxies.noMatchingNodes")}</p>
            <p className="text-xs text-muted-foreground max-w-sm">
              {t("proxies.noMatchingNodesHint")}
            </p>
          </div>
          <button
            type="button"
            onClick={clearAllChipFilters}
            className="sketch-btn sketch-btn-primary text-xs"
          >
            {t("common.resetFilters")}
          </button>
        </div>
      ) : (
        <>
          {/* Mobile High-Density Virtualized Card List (NP-P2-02) */}
          <div
            ref={mobileScrollRef}
            onScroll={(e) => setMobileScrollTop(e.currentTarget.scrollTop)}
            className="md:hidden max-h-[calc(100dvh-210px)] overflow-y-auto pr-0.5"
          >
            <div
              className="space-y-1.5"
              style={{
                paddingTop: mobileVirtualWindow.paddingTop,
                paddingBottom: mobileVirtualWindow.paddingBottom,
              }}
            >
            {mobileVisibleNodes.map((node) => {
              const isActive = activeNode?.id === node.id;
              const isSelected = selectedIds.has(node.id);
              const isTesting = testingIds.has(node.id);
              const isTimeout = node.latency !== null && node.latency < 0;
              const badge = getProtocolBadge(node.protocol);
              const lat = formatLatency(
                node.latency !== null
                  ? node.latency
                  : failedIds.has(node.id)
                  ? -1
                  : null
              );
              const hints = getNodeCapabilityHints(
                node as unknown as Parameters<typeof getNodeCapabilityHints>[0]
              );

              return (
                <div
                  key={node.id}
                  role="button"
                  tabIndex={0}
                  aria-pressed={isActive}
                  onClick={() =>
                    mobileBatchMode ? toggleSelect(node.id) : handleSelectActive(node)
                  }
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      if (mobileBatchMode) toggleSelect(node.id);
                      else void handleSelectActive(node);
                    }
                  }}
                  className={`sketch-card-flat relative transition-colors select-none border-l-[2.5px] pl-3.5 pr-1.5 py-2 min-h-[64px] flex items-center gap-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                    isActive
                      ? "border-l-[color:var(--status)] after:content-[''] after:absolute after:inset-y-0 after:left-0 after:w-[5px] after:pointer-events-none after:opacity-10 after:[background:repeating-linear-gradient(45deg,var(--ink-hb)_0_1px,transparent_1px_4px)]"
                      : "border-l-[color:var(--control-line)]"
                  } ${isActive && isMoonlit ? "moonlit-active-node isolate" : ""} ${
                    isTimeout ? "border-dashed" : "active:bg-secondary/40"
                  }`}
                >
                  {isActive && <SkinActiveNodeDecor />}
                  {/* Batch Mode Checkbox (hidden in normal mode to preserve name width) */}
                  {mobileBatchMode && (
                    <div className="relative z-[1] shrink-0 pl-0.5 text-muted-foreground">
                      {isSelected ? (
                        <CheckSquare className="w-4 h-4 text-primary" />
                      ) : (
                        <Square className="w-4 h-4 text-muted-foreground" />
                      )}
                    </div>
                  )}

                  {/* 2-Line High-Density Content */}
                  <div className="relative z-[1] min-w-0 flex-1 space-y-1">
                    {/* Line 1: Full Name + Protocol Pill + Latency Pill */}
                    <div className="flex items-center justify-between gap-1.5">
                      <div className="flex items-center gap-1.5 min-w-0 flex-1">
                        {isActive && (
                          <SkinIcon
                            asset={MOONLIT_ASSETS.actions.favorite}
                            fallback={
                              <span
                                className={`inline-flex items-center justify-center w-3.5 h-3.5 rounded-full shrink-0 ${
                                  isConnected
                                    ? "bg-[color:var(--status)] text-primary-foreground"
                                    : "bg-primary text-primary-foreground"
                                }`}
                              >
                                <Check className="w-2.5 h-2.5" />
                              </span>
                            }
                            className="h-4 w-4 shrink-0"
                            imgClassName="opacity-90"
                          />
                        )}
                        <span className="font-medium text-xs text-foreground truncate">
                          {node.name}
                        </span>
                      </div>

                      <div className="flex items-center gap-1 shrink-0">
                        <span
                          data-frame={isMoonlit ? getProtocolFrameVariant(node.protocol) : undefined}
                          className={`text-[10px] px-1.5 py-0.5 rounded-[1px] font-medium leading-none whitespace-nowrap ${
                            isMoonlit ? "moonlit-protocol-badge" : `${badge.bg} ${badge.text}`
                          }`}
                        >
                          {badge.label}
                        </span>
                        <button
                          type="button"
                          onClick={(e) => handleTestLatency(e, node.id)}
                          aria-label={t("proxies.latency")}
                          className={`min-h-[26px] px-1.5 py-0.5 rounded-[1px] border font-mono tabular-nums text-[11px] leading-none inline-flex items-center gap-1 whitespace-nowrap ${lat.badgeClass}`}
                        >
                          <SkinIcon
                            asset={MOONLIT_ASSETS.actions.speedTest}
                            fallback={<RefreshCw className={`w-2.5 h-2.5 ${isTesting ? "animate-spin text-primary" : "opacity-60"}`} />}
                            className="h-3.5 w-3.5"
                            imgClassName={isTesting ? "moonlit-spin-slow" : "opacity-60"}
                          />
                          <span>{lat.text}</span>
                        </button>
                      </div>
                    </div>

                    {/* Line 2: server:port + capability hints */}
                    <div className="flex items-center justify-between gap-1.5 min-w-0">
                      <p className="text-[11px] text-muted-foreground font-mono tabular-nums truncate min-w-0">
                        {node.server}:{node.port}
                      </p>
                      {(hints.hoppingPorts || hints.engineLabel) && (
                        <div className="flex items-center gap-1 shrink-0">
                          {hints.hoppingPorts && (
                            <span className="sketch-badge sketch-badge-amber text-[9px] px-1.5 py-0.5 font-mono leading-none">
                              :{hints.hoppingPorts}
                            </span>
                          )}
                          {hints.engineLabel && (
                            <span className="sketch-badge sketch-badge-blue text-[9px] px-1.5 py-0.5 font-medium leading-none">
                              {hints.isRelayRequired
                                ? `${hints.engineLabel} ${t("proxies.relaySuffix")}`
                                : hints.engineLabel}
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Single 44px Touch Action Menu Button */}
                  {!mobileBatchMode && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setActionNode(node);
                      }}
                      aria-label={t("proxies.moreActions")}
                      className="touch-target relative z-[1] w-9 h-9 -mr-0.5 rounded-sketch-control inline-flex items-center justify-center text-muted-foreground hover:text-foreground active:bg-secondary shrink-0"
                    >
                      <MoreVertical className="w-4 h-4" />
                    </button>
                  )}
                </div>
              );
            })}
            </div>
          </div>

          {/* Desktop Virtualized 2-Column Grid (100% preserved) */}
          <div
            ref={scrollContainerRef}
            onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
            className="hidden md:block h-[calc(100vh-340px)] min-h-[340px] overflow-y-auto pr-1"
          >
            <div style={{ paddingTop: virtualWindow.paddingTop, paddingBottom: virtualWindow.paddingBottom }}>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {visibleNodes.map((node) => {
                  const isActive = activeNode?.id === node.id;
                  const isSelected = selectedIds.has(node.id);
                  const isTesting = testingIds.has(node.id);
                  const isTimeout = node.latency !== null && node.latency < 0;
                  const badge = getProtocolBadge(node.protocol);
                  const lat = formatLatency(
                    node.latency !== null
                      ? node.latency
                      : failedIds.has(node.id)
                      ? -1
                      : null
                  );
                  const hints = getNodeCapabilityHints(
                    node as unknown as Parameters<typeof getNodeCapabilityHints>[0]
                  );

                  return (
                    <div
                      key={node.id}
                      role="button"
                      tabIndex={0}
                      aria-pressed={isActive}
                      onClick={() => handleSelectActive(node)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          void handleSelectActive(node);
                        }
                      }}
                      className={`sketch-node-card h-[96px] cursor-pointer select-none group flex flex-col justify-between focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                        isActive ? "sketch-node-card-selected" : ""
                      } ${isActive && isMoonlit ? "moonlit-active-node isolate" : ""} ${
                        isTimeout ? "border-dashed" : ""
                      }`}
                    >
                      {isActive && <SkinActiveNodeDecor />}
                      <div className="relative z-[1] flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div
                            onClick={(e) => {
                              e.stopPropagation();
                              toggleSelect(node.id);
                            }}
                            className="text-muted-foreground hover:text-foreground shrink-0"
                          >
                            {isSelected ? (
                              <CheckSquare className="w-4 h-4 text-primary" />
                            ) : (
                              <Square className="w-4 h-4 text-muted-foreground/75 group-hover:text-muted-foreground" />
                            )}
                          </div>

                          <div className="flex items-center gap-1.5 min-w-0">
                            {isActive && (
                              <SkinIcon
                                asset={MOONLIT_ASSETS.actions.favorite}
                                fallback={
                                  <span
                                    title={t("proxies.activeNodeBadge")}
                                    className="inline-flex items-center justify-center w-4 h-4 rounded-full bg-[color:var(--status)] text-primary-foreground shrink-0"
                                  >
                                    <Check className="w-2.5 h-2.5" />
                                  </span>
                                }
                                className="h-4 w-4 shrink-0"
                                imgClassName="opacity-90"
                              />
                            )}
                            <span className="font-medium text-xs truncate" title={node.name}>
                              {node.name}
                            </span>
                            <span
                              data-frame={isMoonlit ? getProtocolFrameVariant(node.protocol) : undefined}
                              className={`text-[10px] px-2 py-0.5 rounded-[1px] font-medium shrink-0 whitespace-nowrap ${
                              isMoonlit ? "moonlit-protocol-badge" : `${badge.bg} ${badge.text}`
                              }`}
                            >
                              {badge.label}
                            </span>
                          </div>
                        </div>

                        {/* Latency badge */}
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={(e) => handleTestLatency(e, node.id)}
                            className={`text-[11px] px-2 py-0.5 rounded-[1px] border font-mono tabular-nums transition-colors flex items-center gap-1 whitespace-nowrap ${lat.badgeClass}`}
                          >
                            <SkinIcon
                              asset={MOONLIT_ASSETS.actions.speedTest}
                              fallback={<RefreshCw className={`w-2.5 h-2.5 ${isTesting ? "animate-spin text-primary" : "opacity-60"}`} />}
                              className="h-3.5 w-3.5"
                              imgClassName={isTesting ? "moonlit-spin-slow" : "opacity-60"}
                            />
                            <span>{lat.text}</span>
                          </button>
                        </div>
                      </div>

                      {/* Bottom Meta Row: server:port + badges + action icons */}
                      <div className="relative z-[1] flex items-center justify-between gap-2 pl-6 min-w-0">
                        <p className="text-[11px] text-muted-foreground font-mono tabular-nums truncate min-w-0">
                          {node.server}:{node.port}
                        </p>
                        <div className="flex items-center gap-1 shrink-0">
                          {hints.hoppingPorts && (
                            <span
                              title={t("proxies.hysteriaPortHopping", { ports: hints.hoppingPorts })}
                              className="sketch-badge sketch-badge-amber text-[10px] px-1.5 py-0.5 font-mono"
                            >
                              :{hints.hoppingPorts}
                            </span>
                          )}
                          {hints.engineLabel && (
                            <span className="sketch-badge sketch-badge-blue text-[10px] px-1.5 py-0.5 font-medium">
                              {hints.isRelayRequired
                                ? `${hints.engineLabel} ${t("proxies.relaySuffix")}`
                                : hints.engineLabel}
                            </span>
                          )}
                          <div className="flex items-center opacity-100 md:opacity-0 md:group-hover:opacity-100 md:group-focus-within:opacity-100 transition-opacity ml-0.5">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setEditNode(node);
                              }}
                              title={t("proxies.editNode")}
                              aria-label={t("proxies.editNode")}
                              className="p-1 rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary"
                            >
                              <SkinIcon
                                asset={MOONLIT_ASSETS.actions.edit}
                                fallback={<Pencil className="w-3.5 h-3.5" />}
                                className="h-3.5 w-3.5"
                              />
                            </button>
                            {exitCheckEnabled && (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setExitCheckNode(node);
                                }}
                                title={t("exitCheck.actionBtn")}
                                aria-label={t("exitCheck.actionBtn")}
                                className="p-1 rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary"
                              >
                                <Crosshair className="w-3.5 h-3.5" />
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setQrNode(node);
                              }}
                              title={t("proxies.showQr")}
                              aria-label={t("proxies.showQr")}
                              className="p-1 rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary"
                            >
                              <SkinIcon
                                asset={MOONLIT_ASSETS.actions.showQr}
                                fallback={<QrCode className="w-3.5 h-3.5" />}
                                className="h-3.5 w-3.5"
                              />
                            </button>
                            <button
                              type="button"
                              onClick={(e) => handleCopyLink(e, node)}
                              title={t("proxies.copyLink")}
                              aria-label={t("proxies.copyLink")}
                              className="p-1 rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary"
                            >
                              <SkinIcon
                                asset={MOONLIT_ASSETS.actions.copy}
                                fallback={<Copy className="w-3.5 h-3.5" />}
                                className="h-3.5 w-3.5"
                              />
                            </button>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setPendingDeleteNode(node);
                              }}
                              title={t("proxies.deleteNode")}
                              aria-label={t("proxies.deleteNode")}
                              className="p-1 rounded-sketch-control text-muted-foreground hover:text-destructive hover:bg-destructive/10"
                            >
                              <SkinIcon
                                asset={MOONLIT_ASSETS.actions.delete}
                                fallback={<Trash2 className="w-3.5 h-3.5" />}
                                className="h-3.5 w-3.5"
                              />
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </>
      )}

      {/* Mobile Quick Import Bottom Sheet */}
      <MobileSheet
        isOpen={isQuickImportOpen}
        onClose={() => setIsQuickImportOpen(false)}
        title={t("proxies.quickImportTitle")}
        size="sm"
        bodyClassName="p-2.5"
      >
        <div className="space-y-1.5">
          <button
            type="button"
            onClick={handleImportClipboard}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] flex items-center justify-center shrink-0">
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.clipboardImport}
                fallback={<Clipboard className="w-4 h-4" />}
                className="h-4 w-4"
              />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("proxies.importFromClipboard")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.importFromClipboardDesc")}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={handleScanMobileQr}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] flex items-center justify-center shrink-0">
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.scanQr}
                fallback={<QrCode className="w-4 h-4" />}
                className="h-4 w-4"
              />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("proxies.scanQrImport")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.scanQrImportDesc")}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={handlePickMobileQrImage}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] flex items-center justify-center shrink-0">
              <ImageIcon className="w-4 h-4" />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("proxies.pickQrImageImport")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.pickQrImageImportDesc")}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setIsQuickImportOpen(false);
              setIsAddOpen(true);
            }}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-green-soft)] text-[color:var(--sketch-green-ink)] flex items-center justify-center shrink-0">
                          <SkinIcon
              asset={MOONLIT_ASSETS.actions.add}
              fallback={<Plus className="w-4 h-4" />}
              className="h-4 w-4"
            />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("proxies.manualOrLink")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.manualOrLinkDesc")}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setIsQuickImportOpen(false);
              fileInputRef.current?.click();
            }}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] flex items-center justify-center shrink-0">
              <FileUp className="w-4 h-4" />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("subscriptions.importLocalFile")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.importLocalFileDesc")}
              </span>
            </span>
          </button>
        </div>
      </MobileSheet>

      {/* Mobile Node Action Bottom Sheet */}
      <MobileSheet
        isOpen={Boolean(actionNode)}
        onClose={() => setActionNode(null)}
        title={actionNode?.name ?? t("proxies.moreActions")}
        subtitle={actionNode ? `${actionNode.server}:${actionNode.port}` : undefined}
        size="sm"
        bodyClassName="p-2.5"
      >
        {actionNode && (
          <div className="space-y-1">
            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                setEditNode(target);
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.edit}
                fallback={<Pencil className="w-4 h-4 text-muted-foreground" />}
                className="h-4 w-4"
              />
              <span>{t("proxies.editNode")}</span>
            </button>

            {exitCheckEnabled && (
              <button
                type="button"
                onClick={() => {
                  const target = actionNode;
                  setActionNode(null);
                  setExitCheckNode(target);
                }}
                className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
              >
                <Crosshair className="w-4 h-4 text-muted-foreground" />
                <span>{t("exitCheck.actionBtn")}</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                setQrNode(target);
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.showQr}
                fallback={<QrCode className="w-4 h-4 text-muted-foreground" />}
                className="h-4 w-4"
              />
              <span>{t("proxies.showQr")}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                void copyShareLink(target);
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.copy}
                fallback={<Copy className="w-4 h-4 text-muted-foreground" />}
                className="h-4 w-4"
              />
              <span>{t("proxies.copyLink")}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                setMobileBatchMode(true);
                setSelectedIds(new Set([target.id]));
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
            >
              <CheckSquare className="w-4 h-4 text-muted-foreground" />
              <span>{t("proxies.batchManage")}</span>
            </button>

            <div className="sketch-divider my-1" />

            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                setPendingDeleteNode(target);
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-destructive hover:bg-destructive/10 active:bg-destructive/15 transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.delete}
                fallback={<Trash2 className="w-4 h-4" />}
                className="h-4 w-4"
              />
              <span>{t("proxies.deleteNode")}</span>
            </button>
          </div>
        )}
      </MobileSheet>

      {/* Single Node Delete Confirm Sheet */}
      <ConfirmSheet
        isOpen={Boolean(pendingDeleteNode)}
        title={t("proxies.deleteNodeTitle")}
        description={
          pendingDeleteNode
            ? `${t("proxies.deleteConfirm")} (${pendingDeleteNode.name})`
            : t("proxies.deleteConfirm")
        }
        confirmLabel={t("common.delete")}
        destructive
        onCancel={() => setPendingDeleteNode(null)}
        onConfirm={async () => {
          if (pendingDeleteNode) {
            await executeDeleteNode(pendingDeleteNode.id);
          }
        }}
      />

      {/* Batch Delete Confirm Sheet */}
      <ConfirmSheet
        isOpen={batchDeleteOpen}
        title={t("proxies.batchDeleteTitle")}
        description={t("proxies.batchDeleteConfirm", { count: selectedIds.size })}
        confirmLabel={t("proxies.deleteBatch")}
        destructive
        onCancel={() => setBatchDeleteOpen(false)}
        onConfirm={executeBatchDelete}
      />

      {managingGroups && (
        <LazyModalBoundary onClose={() => setManagingGroups(false)}>
          <PolicyGroupSheet
            nodes={nodes}
            subscriptions={subscriptions}
            onClose={() => setManagingGroups(false)}
            onChange={() => void fetchAll()}
          />
        </LazyModalBoundary>
      )}

      {/* Add / Edit Node Modal (lazy-loaded on first open) */}
      {(isAddOpen || Boolean(editNode)) && (
        <LazyModalBoundary
          onClose={() => {
            setIsAddOpen(false);
            setEditNode(null);
          }}
        >
          <AddNodeModal
            isOpen={isAddOpen || Boolean(editNode)}
            editNode={editNode}
            existingNodes={nodes}
            onClose={() => {
              setIsAddOpen(false);
              setEditNode(null);
            }}
            onSuccess={(savedNode) => {
              const wasEdit = Boolean(editNode);
              const latestActive = useAppStore.getState().activeNode;
              if (wasEdit && savedNode && latestActive?.id === savedNode.id) {
                setActiveNode(savedNode);
              }
              fetchAll();
              showToast(wasEdit ? t("proxies.nodeUpdated") : t("common.success"));
            }}
          />
        </LazyModalBoundary>
      )}

      {/* QR Code Modal (lazy-loaded on first open) */}
      {Boolean(qrNode) && (
        <LazyModalBoundary onClose={() => setQrNode(null)}>
          <QrCodeModal
            node={qrNode}
            isOpen={Boolean(qrNode)}
            onClose={() => setQrNode(null)}
          />
        </LazyModalBoundary>
      )}

      {/* Opt-in Node Exit Health Check Modal (lazy-loaded) */}
      {Boolean(exitCheckNode) && (
        <LazyModalBoundary onClose={() => setExitCheckNode(null)}>
          <NodeExitCheckModal
            node={exitCheckNode}
            isOpen={Boolean(exitCheckNode)}
            onClose={() => setExitCheckNode(null)}
          />
        </LazyModalBoundary>
      )}
    </div>
  );
};
