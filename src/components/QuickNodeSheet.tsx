import React, { useEffect, useMemo, useState } from "react";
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
} from "lucide-react";
import type { ProxyNode } from "../lib/ipc";
import { formatLatency, getProtocolBadge } from "../lib/utils";
import { MobileSheet } from "./MobileSheet";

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
  const [searchQuery, setSearchQuery] = useState("");

  useEffect(() => {
    setSearchQuery("");
  }, [isOpen]);

  const filteredNodes = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) return nodes;
    return nodes.filter(
      (node) =>
        node.name.toLowerCase().includes(query) ||
        node.server.toLowerCase().includes(query) ||
        node.protocol.toLowerCase().includes(query)
    );
  }, [nodes, searchQuery]);

  const isSwitching = switchingId !== null;
  const activeNode = activeNodeId
    ? nodes.find((node) => node.id === activeNodeId) ?? null
    : null;

  return (
    <MobileSheet
      isOpen={isOpen}
      onClose={onClose}
      title={t("dashboard.quickSwitchTitle")}
      subtitle={t("dashboard.quickSwitchCount", { count: nodes.length })}
      size="lg"
      bodyClassName="p-3 space-y-2"
      headerActions={
        <button
          type="button"
          onClick={onTestAllLatencies}
          disabled={testingAll || nodes.length === 0}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-secondary hover:bg-secondary/80 text-foreground border border-border/60 transition-colors disabled:opacity-50 disabled:pointer-events-none"
        >
          {testingAll ? (
            <RefreshCw className="w-3.5 h-3.5 animate-spin text-primary" />
          ) : (
            <Zap className="w-3.5 h-3.5 text-primary" />
          )}
          <span>
            {testingAll ? t("proxies.testing") : t("proxies.testAll")}
          </span>
        </button>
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
            className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-secondary hover:bg-secondary/80 text-foreground border border-border/60 transition-colors"
          >
            <SlidersHorizontal className="w-3.5 h-3.5" />
            <span>{t("dashboard.manageAllNodes")}</span>
          </button>
        </div>
      }
    >
      {/* Compact search input when > 5 nodes */}
      {nodes.length > 5 && (
        <div className="sticky top-0 z-10 bg-card pb-1">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={t("proxies.searchPlaceholder")}
              className="w-full min-h-[40px] md:min-h-[36px] pl-8 pr-8 py-2 text-xs rounded-xl bg-secondary/50 border border-border/70 text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 focus:border-primary/60 transition-all"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery("")}
                aria-label={t("common.close")}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      )}

      {filteredNodes.length === 0 ? (
        <div className="py-10 px-4 flex flex-col items-center justify-center text-center gap-3">
          <div className="w-10 h-10 rounded-full bg-secondary/60 border border-border/60 flex items-center justify-center text-muted-foreground">
            <Server className="w-5 h-5" />
          </div>
          <p className="text-xs text-muted-foreground max-w-xs">
            {t("dashboard.quickSwitchEmpty")}
          </p>
          <button
            type="button"
            onClick={onOpenAllProxies}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-primary text-primary-foreground hover:bg-primary/90 transition-colors"
          >
            <SlidersHorizontal className="w-3.5 h-3.5" />
            <span>{t("dashboard.manageAllNodes")}</span>
          </button>
        </div>
      ) : (
        filteredNodes.map((node) => {
          const isActive = node.id === activeNodeId;
          const isNodeSwitching = node.id === switchingId;
          const isTesting = testingIds.has(node.id);
          const protocolBadge = getProtocolBadge(node.protocol);
          const latencyInfo = formatLatency(node.latency);

          return (
            <div
              key={node.id}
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
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onSelectNode(node);
                }
              }}
              className={`w-full text-left p-3 rounded-xl border transition-all flex items-center justify-between gap-2.5 ${
                isActive
                  ? "border-primary/60 bg-primary/10 ring-1 ring-primary/20"
                  : "border-border/70 bg-secondary/30 hover:bg-secondary/60"
              } ${
                isSwitching
                  ? "opacity-70 cursor-not-allowed"
                  : "cursor-pointer"
              }`}
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 min-w-0">
                  {isNodeSwitching ? (
                    <Loader2 className="w-3.5 h-3.5 text-primary animate-spin shrink-0" />
                  ) : isActive ? (
                    <Check className="w-3.5 h-3.5 text-primary shrink-0" />
                  ) : null}
                  <span className="font-semibold text-xs text-foreground truncate">
                    {node.name}
                  </span>
                  <span
                    className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-medium ${protocolBadge.bg} ${protocolBadge.text}`}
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
                  disabled={isTesting}
                  className={`inline-flex items-center gap-1 px-2 py-1 rounded-lg border text-[11px] font-mono whitespace-nowrap transition-colors hover:opacity-80 disabled:pointer-events-none ${latencyInfo.badgeClass}`}
                >
                  {isTesting && (
                    <RefreshCw className="w-3 h-3 animate-spin shrink-0" />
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
