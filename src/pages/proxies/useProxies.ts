import { useEffect, useMemo } from "react";
import { useAppStore } from "../../stores/appStore";
import { listGroups, deleteNode } from "../../lib/ipc";
import {
  computeVirtualGridWindow, pickFastestNode, resolveActiveNode,
} from "../../lib/listHelpers";
import { ALL_PROTOCOLS, countNodesByProtocol } from "../../lib/protocols";
import { CARD_ROW_HEIGHT, MOBILE_CARD_ROW_HEIGHT, SORT_CYCLE } from "./grid";
import { useProxyActions } from "./useProxyActions";

export function useProxies() {
  const base = useProxyActions();
  const {
    t, activeNode, setActiveNode, isNoClashApi, nodes, setNodes, groups, setGroups,
    testingAll, searchQuery, setSearchQuery, selectedSubId, setSelectedSubId,
    selectedGroupId, setSelectedGroupId, selectedProtocol, setSelectedProtocol, sortBy,
    setSortBy, selectedIds, setSelectedIds, setMobileBatchMode, setBatchDeleteOpen,
    scrollContainerRef, mobileScrollRef, scrollTop, setScrollTop, mobileScrollTop,
    setMobileScrollTop, viewportHeight, gridColumns, jumpTimerRef, switchingNodeId,
    showToast, handleSelectActive, handleTestAll,
  } = base;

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

  return {
    ...base,
    executeBatchDelete, toggleSelect, nodesBeforeProtocolFilter, filteredNodes,
    virtualWindow, visibleNodes, mobileVirtualWindow, mobileVisibleNodes, handlePickFastest,
    protocolCounts, availableProtocols, selectAll, cycleSortBy, sortShortLabel,
    hasActiveFilters, clearAllChipFilters, handleJumpToActiveNode,
  } as const;
}

export type ProxiesState = ReturnType<typeof useProxies>;
