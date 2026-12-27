import { isImeComposing, isRowActivation } from "../lib/shortcuts";
import React, { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  X,
  Search,
  Check,
  RefreshCw,
  Zap,
  SlidersHorizontal,
  Server,
  Loader2,
  ArrowUpDown,
} from "./icons/SketchIcons";
import type { ProxyNode } from "../lib/ipc";
import { formatLatency, getProtocolBadge } from "../lib/utils";
import { pickFastestNode } from "../lib/listHelpers";
import { MobileSheet } from "./MobileSheet";
import {
  SkinIcon,
  getProtocolFrameVariant,
  useIsMoonlitSketch,
} from "./SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";

const PAGE_SIZE = 60;

export interface QuickNodeSheetProps {
  isOpen: boolean;
  nodes: ProxyNode[];
  activeNodeId: string | null;
  switchingId: string | null;
  testingIds: Set<string>;
  testingAll: boolean;
  onClose: () => void;
  onSelectNode: (node: ProxyNode) => void;
  onTestLatency: (nodeId: string) => void;
  onTestAllLatencies: () => void;
  onOpenAllProxies: () => void;
}

export const QuickNodeSheet: React.FC<QuickNodeSheetProps> = ({
  isOpen,
  nodes,
  activeNodeId,
  switchingId,
  testingIds,
  testingAll,
  onClose,
  onSelectNode,
  onTestLatency,
  onTestAllLatencies,
  onOpenAllProxies,
}) => {
  const { t } = useTranslation();
  const isMoonlit = useIsMoonlitSketch();
  const [searchQuery, setSearchQuery] = useState("");
  const [sortByLatency, setSortByLatency] = useState(false);
  const [page, setPage] = useState<number | null>(null);
  const filtersRef = useRef<HTMLDivElement | null>(null);
  const activeRowRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setSearchQuery("");
    setPage(null);
  }, [isOpen]);

  const filteredNodes = useMemo(() => {
    if (!isOpen) return [];
    const query = searchQuery.trim().toLowerCase();
    const base = !query
      ? nodes
      : nodes.filter(
          (node) =>
            node.name.toLowerCase().includes(query) ||
            node.server.toLowerCase().includes(query) ||
            node.protocol.toLowerCase().includes(query)
        );
    if (!sortByLatency) return base;
    return [...base].sort((a, b) => {
      const latA =
        a.latency === null || a.latency === undefined
          ? 999999
          : a.latency <= 0
          ? 999998
          : a.latency;
      const latB =
        b.latency === null || b.latency === undefined
          ? 999999
          : b.latency <= 0
          ? 999998
          : b.latency;
      if (latA !== latB) return latA - latB;
      return a.sort_order - b.sort_order;
    });
  }, [isOpen, nodes, searchQuery, sortByLatency]);

  useEffect(() => {
    if (!isOpen || !activeNodeId) return;
    const raf = window.requestAnimationFrame(() => {
      const el = activeRowRef.current;
      if (el && typeof el.scrollIntoView === "function") {
        el.scrollIntoView({ block: "nearest" });
      }
    });
    return () => window.cancelAnimationFrame(raf);
  }, [isOpen, activeNodeId]);

  const fastestNode = useMemo(() => pickFastestNode(filteredNodes), [filteredNodes]);

  const activeIndex = useMemo(
    () => isOpen && activeNodeId ? nodes.findIndex((node) => node.id === activeNodeId) : -1,
    [isOpen, nodes, activeNodeId]
  );

  // Dashboard traffic updates continue while the sheet is closed. Skip the
  // active-node scan and row construction, keeping sort state for reopening.
  if (!isOpen) return null;

  const isSwitching = switchingId !== null;
  const testing = testingAll || testingIds.size > 0;
  const activeNode = nodes[activeIndex];
  const pages = Math.max(1, Math.ceil(filteredNodes.length / PAGE_SIZE));
  const initialPage = sortByLatency || searchQuery ? 0 : Math.floor(Math.max(activeIndex, 0) / PAGE_SIZE);
  const current = Math.min(page ?? initialPage, pages - 1);
  const pageNodes = filteredNodes.slice(current * PAGE_SIZE, (current + 1) * PAGE_SIZE);
  const timeoutLabel = t("proxies.pingFailed");

  const goToPage = (next: number) => {
    setPage(next);
    const body = filtersRef.current?.parentElement;
    if (body) body.scrollTop = 0;
  };

  const updateSearch = (query: string) => {
    setSearchQuery(query);
    goToPage(0);
  };

  const handleSelectFastest = () => {
    if (isSwitching) return;
    if (fastestNode) {
      onSelectNode(fastestNode);
    } else if (!testing && nodes.length > 0) {
      onTestAllLatencies();
    }
  };

  return (
    <MobileSheet
      isOpen={isOpen}
      onClose={onClose}
      title={t("dashboard.quickSwitchTitle")}
      subtitle={t("dashboard.quickSwitchCount", { count: nodes.length })}
      size="lg"
      bodyClassName="p-3 space-y-2"
      headerActions={
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => {
              setSortByLatency((v) => !v);
              goToPage(0);
            }}
            aria-pressed={sortByLatency}
            title={t("proxies.sortLatency")}
            className={`sketch-btn text-xs px-2 ${
              sortByLatency
                ? "bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]"
                : "text-muted-foreground"
            }`}
          >
            <ArrowUpDown className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">{t("proxies.sortByLatencyShort")}</span>
          </button>
          <button
            type="button"
            onClick={handleSelectFastest}
            disabled={isSwitching || testing || filteredNodes.length === 0}
            title={t("proxies.pickFastest")}
            className="sketch-btn text-xs px-2 disabled:pointer-events-none"
          >
            <Zap className="w-3.5 h-3.5 text-[color:var(--sketch-green-ink)]" aria-hidden="true" />
            <span className="hidden sm:inline">{t("proxies.pickFastest")}</span>
          </button>
          <button
            type="button"
            onClick={onTestAllLatencies}
            disabled={testing || nodes.length === 0}
            className="sketch-btn text-xs disabled:pointer-events-none"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.actions.speedTest}
              fallback={
                testingAll ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-primary" aria-hidden="true" />
                ) : (
                  <Zap className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                )
              }
              className="h-3.5 w-3.5"
              imgClassName={testingAll ? "moonlit-spin-slow" : ""}
            />
            <span>
              {testingAll ? t("proxies.testing") : t("proxies.testAll")}
            </span>
          </button>
        </div>
      }
      footer={
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0 text-[11px] text-muted-foreground truncate">
            {activeNode
              ? activeNode.name
              : t("dashboard.quickSwitchCount", { count: nodes.length })}
          </div>
          <button
            type="button"
            onClick={onOpenAllProxies}
            className="sketch-btn shrink-0 text-xs"
          >
            <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("dashboard.manageAllNodes")}</span>
          </button>
        </div>
      }
    >
      {/* Compact search input when > 5 nodes */}
      {nodes.length > 5 && (
        <div ref={filtersRef} className="sticky top-0 z-10 -mx-3 -mt-3 px-3 pt-3 pb-2 bg-[color:var(--paper)]">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => updateSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Escape" && !isImeComposing(e) && searchQuery) {
                  e.preventDefault();
                  e.stopPropagation();
                  updateSearch("");
                }
              }}
              aria-label={t("proxies.searchPlaceholder")}
              placeholder={t("proxies.searchPlaceholder")}
              className="sketch-input min-h-[40px] md:min-h-[36px] pl-8 pr-8 py-2 text-xs"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => updateSearch("")}
                aria-label={t("common.clearSearch")}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
          {pages > 1 && (
            <div className="flex items-center justify-between gap-2 pt-1.5 text-xs">
              <button type="button" className="sketch-btn" disabled={current === 0}
                onClick={() => goToPage(current - 1)}>{t("policy.previous")}</button>
              <span role="status" className="tabular-nums">{current + 1} / {pages}</span>
              <button type="button" className="sketch-btn" disabled={current + 1 >= pages}
                onClick={() => goToPage(current + 1)}>{t("policy.next")}</button>
            </div>
          )}
        </div>
      )}

      {filteredNodes.length === 0 ? (
        <div className="py-10 px-4 flex flex-col items-center justify-center text-center gap-3">
          <div className="w-10 h-10 rounded-[1px] sketch-hatch-soft border border-ink/40 flex items-center justify-center text-muted-foreground">
            <Server className="w-5 h-5" aria-hidden="true" />
          </div>
          <p className="text-xs text-muted-foreground max-w-xs">
            {t("dashboard.quickSwitchEmpty")}
          </p>
          <button
            type="button"
            onClick={onOpenAllProxies}
            className="sketch-btn sketch-btn-primary text-xs"
          >
            <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("dashboard.manageAllNodes")}</span>
          </button>
        </div>
      ) : (
        pageNodes.map((node) => {
          const isActive = node.id === activeNodeId;
          const isNodeSwitching = node.id === switchingId;
          const isTesting = testingIds.has(node.id);
          const protocolBadge = getProtocolBadge(node.protocol);
          const latencyInfo = formatLatency(node.latency, timeoutLabel);

          return (
            <div
              key={node.id}
              ref={isActive ? activeRowRef : undefined}
              role="button"
              tabIndex={isSwitching ? -1 : 0}
              aria-disabled={isSwitching}
              onClick={() => {
                if (!isSwitching) {
                  onSelectNode(node);
                }
              }}
              onKeyDown={(e) => {
                if (isSwitching) return;
                if (isRowActivation(e)) {
                  e.preventDefault();
                  onSelectNode(node);
                }
              }}
              className={`sketch-card-flat w-full text-left p-3 transition-colors flex items-center justify-between gap-2.5 border-l-[2.5px] ${
                isActive
                  ? "border-l-[color:var(--status)]"
                  : "border-l-[color:var(--control-line)]"
              } ${
                isSwitching
                  ? "opacity-70 cursor-not-allowed"
                  : "cursor-pointer hover:bg-secondary/50"
              }`}
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 min-w-0">
                  {isNodeSwitching ? (
                    <Loader2 className="w-3.5 h-3.5 text-primary animate-spin shrink-0" aria-hidden="true" />
                  ) : isActive ? (
                    <SkinIcon
                      asset={MOONLIT_ASSETS.actions.favorite}
                      fallback={
                        <Check className="w-3.5 h-3.5 text-[color:var(--status)] shrink-0" aria-hidden="true" />
                      }
                      className="h-3.5 w-3.5 shrink-0"
                      imgClassName="opacity-90"
                    />
                  ) : null}
                  <span className="font-semibold text-xs text-foreground truncate">
                    {node.name}
                  </span>
                  <span
                    data-frame={isMoonlit ? getProtocolFrameVariant(node.protocol) : undefined}
                    className={`shrink-0 px-1.5 py-0.5 rounded-[1px] text-[10px] font-medium whitespace-nowrap ${
                      isMoonlit
                        ? "moonlit-protocol-badge"
                        : `${protocolBadge.bg} ${protocolBadge.text}`
                    }`}
                  >
                    {protocolBadge.label}
                  </span>
                </div>
                <p className="text-[11px] text-muted-foreground font-mono truncate mt-0.5">
                  {node.server}:{node.port}
                </p>
              </div>

              <div className="shrink-0">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onTestLatency(node.id);
                  }}
                  aria-label={t("proxies.testNodeLatency", { name: node.name, value: latencyInfo.text })}
                  disabled={isTesting || testingAll}
                  className={`inline-flex items-center gap-1 px-2 py-1 rounded-[1px] border text-[11px] font-mono tabular-nums whitespace-nowrap transition-colors hover:opacity-80 disabled:pointer-events-none ${latencyInfo.badgeClass}`}
                >
                  {isTesting && (
                    <RefreshCw className="w-3 h-3 animate-spin shrink-0" aria-hidden="true" />
                  )}
                  <span>{latencyInfo.text}</span>
                </button>
              </div>
            </div>
          );
        })
      )}
    </MobileSheet>
  );
};
