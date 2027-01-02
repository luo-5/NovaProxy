import { isImeComposing } from "../lib/shortcuts";
import React, { useEffect, useState, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import {
  Activity,
  Search,
  Trash2,
  X,
  ArrowUp,
  ArrowDown,
  ArrowUpDown,
  Pause,
  Play,
  Radio,
} from "../components/icons/SketchIcons";
import { writeClipboardText } from "../lib/clipboard";
import { toast } from "../lib/toastStore";
import { useAppStore } from "../stores/appStore";
import { listNodes } from "../lib/ipc";
import { connectionAddress, connectionPage, useConnectionFeed, useConnectionTable } from "./useConnectionFeed";
import { formatConnectionChains } from "../lib/listHelpers";
import { formatBytes } from "../lib/utils";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { ConfirmSheet } from "../components/MobileSheet";
import { usePageVisibility } from "../hooks/usePageVisibility";
import {
  SkinCornerOrnaments,
  SkinDivider,
  SkinEmptyIllustration,
  SkinOrnament,
  useIsMoonlitSketch,
  useHasIllustrations,
} from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";

function formatConnDuration(startIso?: string): string {
  if (!startIso) return "";
  const startMs = Date.parse(startIso);
  if (Number.isNaN(startMs)) return "";
  const totalSec = Math.max(0, Math.floor((Date.now() - startMs) / 1000));
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return `${mins}m${secs}s`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hours}h${remMins}m`;
}

export const Connections: React.FC = () => {
  const { t } = useTranslation();
  const { isConnected, coreStatus, activeNode } = useAppStore(
    useShallow((s) => ({
      isConnected: s.isConnected,
      coreStatus: s.coreStatus,
      activeNode: s.activeNode,
    }))
  );
  const showTable = useConnectionTable();
  const isPageVisible = usePageVisibility();
  const isStandaloneXray = isConnected && coreStatus !== null && !coreStatus.supports_clash_api;
  const isMoonlit = useIsMoonlitSketch();
  const hasIllustrations = useHasIllustrations();

  const session = isConnected && !isStandaloneXray
    ? [coreStatus?.instance_id, coreStatus?.active_core, coreStatus?.pid, coreStatus?.started_at, coreStatus?.actual_clash_api_port].join("/")
    : null;
  const {
    connections, downloadTotal, uploadTotal, refreshFailed, paused, setPaused, closeDisabled, close,
    hasSnapshot, staleSeconds, retry,
    confirmCloseAllOpen, setConfirmCloseAllOpen,
  } = useConnectionFeed(session, isPageVisible, coreStatus?.instance_id);
  const [nodeNameEntries, setNodeNameEntries] = useState<Array<[string, string]>>([]);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedNetwork, setSelectedNetwork] = useState<string>("all");
  const [sortMode, setSortMode] = useState<"newest" | "traffic">("newest");
  const [requestedPage, setPage] = useState(1);
  useEffect(() => setPage(1), [session, searchQuery, selectedNetwork, sortMode]);

  useEffect(() => {
    if (!isConnected || !isPageVisible || isStandaloneXray) return;
    let cancelled = false;
    listNodes()
      .then((nodes) => {
        if (cancelled) return;
        const entries: Array<[string, string]> = [];
        for (const node of nodes) {
          const name = node.name.trim();
          if (node.id && name) {
            entries.push([node.id, name]);
          }
        }
        setNodeNameEntries(entries);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isConnected, isPageVisible, isStandaloneXray, activeNode?.id, coreStatus?.instance_id]);

  const nodeNameById = useMemo(() => {
    const map = new Map<string, string>(nodeNameEntries);
    if (activeNode?.id && activeNode.name.trim()) {
      map.set(activeNode.id, activeNode.name.trim());
    }
    return map;
  }, [nodeNameEntries, activeNode?.id, activeNode?.name]);

  const handleCopyHost = (hostText: string) => {
    const selection = window.getSelection()?.toString();
    if (selection) return;
    void writeClipboardText(hostText)
      .then(() => toast.show({ message: t("connections.hostCopied", { host: hostText }) }))
      .catch(() => {});
  };

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const network = selectedNetwork.toLowerCase();
    const list = connections.filter((c) => {
      if (selectedNetwork !== "all") {
        if (c.metadata.network?.toLowerCase() !== network) {
          return false;
        }
      }
      if (q) {
        const readableChain = formatConnectionChains(c.chains, nodeNameById);
        const haystack = [
          c.metadata.host || "",
          c.metadata.destinationIP || "",
          c.metadata.sourceIP || "",
          c.metadata.process || "",
          c.metadata.processPath || "",
          c.rule || "",
          readableChain,
          (c.chains || []).join(" "),
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(q)) {
          return false;
        }
      }
      return true;
    });

    // Each snapshot can contain thousands of rows. Parse each timestamp once.
    const starts = new Map<string, number>();
    if (sortMode === "newest") {
      for (const row of list) starts.set(row.id, Date.parse(row.start) || 0);
    }
    return list.sort((a, b) => {
      if (sortMode === "traffic") {
        const totalA = (a.download || 0) + (a.upload || 0);
        const totalB = (b.download || 0) + (b.upload || 0);
        if (totalB !== totalA) return totalB - totalA;
        return a.id.localeCompare(b.id);
      }
      return (starts.get(b.id) ?? 0) - (starts.get(a.id) ?? 0);
    });
  }, [connections, selectedNetwork, searchQuery, sortMode, nodeNameById]);

  const { page, count, rows } = connectionPage(filtered, requestedPage);

  return (
    <div className="p-3 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-6">
      <MobileHeaderActions>
        <button
          type="button"
          disabled={closeDisabled || connections.length === 0}
          onClick={() => setConfirmCloseAllOpen(true)}
          aria-label={t("connections.closeAll")}
          className="icon-hit-expand sketch-btn sketch-btn-danger px-2.5 text-xs"
        >
          <Trash2 className="w-3.5 h-3.5 shrink-0" />
          <span>{t("connections.closeAll")}</span>
        </button>
      </MobileHeaderActions>

      {/* Header (Desktop) */}
      <div className={`hidden md:flex flex-wrap items-end justify-between gap-4 ${isMoonlit ? "relative isolate overflow-x-clip" : ""}`}>
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.sparkleClusterLeft}
          className="absolute bottom-0 right-[36%] h-10 w-10 opacity-[0.22]"
        />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.swirlBreezeSmall}
          className="absolute right-1 top-0 h-10 w-12 opacity-[0.24]"
        />
        <div className="min-w-0 relative z-10">
          <h2 className="text-2xl">{t("connections.title")}</h2>
          <p className="text-xs text-muted-foreground font-mono mt-1">
            {t("connections.subtitle")}
            <span className="ml-2 tabular-nums">{hasSnapshot ? connections.length : "—"}</span>
          </p>
        </div>

        <div className="relative z-10 flex items-center gap-3">
          <div className="flex items-center gap-4 text-xs font-mono tabular-nums bg-secondary/50 px-4 py-1.5 rounded-sketch-control border border-ink/30">
            <span className="flex items-center gap-1 text-[color:var(--sketch-blue-ink)]">
              <ArrowDown className="w-3.5 h-3.5" />
              <span>{hasSnapshot ? formatBytes(downloadTotal) : "—"}</span>
            </span>
            <span className="flex items-center gap-1 text-[color:var(--sketch-green-ink)]">
              <ArrowUp className="w-3.5 h-3.5" />
              <span>{hasSnapshot ? formatBytes(uploadTotal) : "—"}</span>
            </span>
          </div>

          <button
            type="button"
            disabled={closeDisabled || connections.length === 0}
            onClick={() => setConfirmCloseAllOpen(true)}
            className="sketch-btn sketch-btn-danger px-3 py-1.5 text-xs"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>{t("connections.closeAll")}</span>
          </button>
        </div>
      </div>

      {/* Filter toolbar */}
      <div className="sketch-card p-3 md:p-4 flex flex-col md:flex-row md:flex-wrap md:items-center md:justify-between gap-2.5 md:gap-3">
        {/* Mobile compact stats line */}
        <div className="flex md:hidden items-center justify-between gap-2 pb-2 border-b border-border/60 text-xs">
          <span className="text-muted-foreground font-medium">
            {t("connections.activeCount")}:{" "}
            <span className="font-mono font-semibold text-foreground">{hasSnapshot ? connections.length : "—"}</span>
          </span>
          <div className="flex items-center gap-3 font-mono tabular-nums text-[11px]">
            <span className="flex items-center gap-0.5 text-[color:var(--sketch-blue-ink)]">
              <ArrowDown className="w-3 h-3" />
              <span>{hasSnapshot ? formatBytes(downloadTotal) : "—"}</span>
            </span>
            <span className="flex items-center gap-0.5 text-[color:var(--sketch-green-ink)]">
              <ArrowUp className="w-3 h-3" />
              <span>{hasSnapshot ? formatBytes(uploadTotal) : "—"}</span>
            </span>
          </div>
        </div>

        <div className="relative w-full md:flex-1 md:min-w-[240px]">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none" />
          <input
            type="text"
            data-page-search="true"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape" && !isImeComposing(e)) {
                if (searchQuery) {
                  e.preventDefault();
                  setSearchQuery("");
                } else {
                  e.currentTarget.blur();
                }
              }
            }}
            aria-label={t("connections.searchPlaceholder")}
            placeholder={t("connections.searchPlaceholder")}
            className="sketch-input w-full pl-9 pr-8 min-h-[40px] md:min-h-0 py-1.5 text-xs"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              aria-label={t("common.clearSearch")}
              className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-muted-foreground hover:text-foreground transition-colors"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="sketch-segment grid grid-cols-3 md:flex flex-1 md:flex-initial">
            <button
              type="button"
              onClick={() => setSelectedNetwork("all")}
              className={`sketch-segment-item min-h-[36px] md:min-h-0 px-3 py-1 text-xs ${
                selectedNetwork === "all" ? "sketch-segment-active" : ""
              }`}
            >
              {t("common.all")}{showTable && hasSnapshot && ` (${connections.length})`}
            </button>
            <button
              type="button"
              onClick={() => setSelectedNetwork("tcp")}
              className={`sketch-segment-item min-h-[36px] md:min-h-0 px-3 py-1 text-xs ${
                selectedNetwork === "tcp" ? "sketch-segment-active" : ""
              }`}
            >
              TCP
            </button>
            <button
              type="button"
              onClick={() => setSelectedNetwork("udp")}
              className={`sketch-segment-item min-h-[36px] md:min-h-0 px-3 py-1 text-xs ${
                selectedNetwork === "udp" ? "sketch-segment-active" : ""
              }`}
            >
              UDP
            </button>
          </div>

          <button
            type="button"
            onClick={() =>
              setSortMode((prev) => (prev === "newest" ? "traffic" : "newest"))
            }
            className={`sketch-btn min-h-[36px] md:min-h-0 px-2.5 py-1 text-xs ${
              sortMode === "traffic"
                ? "bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]"
                : "text-muted-foreground"
            }`}
          >
            <ArrowUpDown className="w-3.5 h-3.5" aria-hidden="true" />
            <span>
              {sortMode === "traffic"
                ? t("connections.sortTraffic")
                : t("connections.sortNewest")}
            </span>
          </button>

          <button
            type="button"
            disabled={!isConnected || isStandaloneXray}
            onClick={() => {
              const next = !paused;
              setPaused(next);
              if (next) toast.show({ message: t("connections.pollingPaused") });
            }}
            className={`sketch-btn min-h-[36px] md:min-h-0 px-2.5 py-1 text-xs ${
              paused
                ? "bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)]"
                : "text-muted-foreground"
            }`}
          >
            {paused ? (
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Pause className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>
              {paused ? t("connections.resumePolling") : t("connections.pausePolling")}
            </span>
          </button>
        </div>
      </div>

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />

      {paused && isConnected && !isStandaloneXray && (
        <div
          role="status"
          className="sketch-banner-warn items-center justify-between gap-3 px-3.5 py-2.5 text-xs"
        >
          <span>{t("connections.pausedBanner")}</span>
          <button
            type="button"
            onClick={() => setPaused(false)}
            className="sketch-btn px-2.5 py-1 text-xs shrink-0"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("connections.resumePolling")}</span>
          </button>
        </div>
      )}

      {refreshFailed && session && (
        <div role="status" className="sketch-banner-warn items-center justify-between gap-3 text-xs p-3">
          <span>{staleSeconds === null
            ? t("connections.refreshFailed")
            : t("connections.refreshStale", { seconds: staleSeconds })}</span>
          <button type="button" className="sketch-btn shrink-0 px-3 py-1 text-xs" onClick={retry}>
            {t("common.retry")}
          </button>
        </div>
      )}

      {/* Connections List / Table */}
      {!isConnected ? (
        <div className="sketch-hatch-soft border border-ink/30 rounded-sketch p-8 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center">
          {hasIllustrations ? (
            <SkinEmptyIllustration kind="emptyConnections" className="mb-4 max-w-[260px]" />
          ) : (
            <Radio className="w-10 h-10 md:w-12 md:h-12 stroke-[1.5] mb-3 text-muted-foreground" />
          )}
          <p className="text-sm font-medium text-foreground">{t("connections.notConnectedTitle")}</p>
          <p className="text-xs text-muted-foreground mt-1">
            {t("connections.notConnectedDesc")}
          </p>
        </div>
      ) : isStandaloneXray ? (
        <div className="sketch-hatch-soft border border-ink/30 rounded-sketch p-8 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center">
          <Radio className="w-10 h-10 md:w-12 md:h-12 stroke-[1.5] mb-3 text-sketch-amber" />
          <p className="text-sm font-medium text-foreground">{t("connections.xrayUnsupportedTitle")}</p>
          <p className="text-xs text-muted-foreground mt-1 max-w-md">
            {t("connections.xrayUnsupportedDesc")}
          </p>
        </div>
      ) : refreshFailed && !connections.length ? null : !hasSnapshot ? (
        <p role="status" className="text-center text-xs text-muted-foreground">{t("common.loading")}</p>
      ) : connections.length === 0 ? (
        <div className="sketch-hatch-soft border border-ink/30 rounded-sketch p-8 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center">
          {hasIllustrations ? (
            <SkinEmptyIllustration kind="emptyConnections" className="mb-4 max-w-[260px]" />
          ) : (
            <Activity className="w-10 h-10 md:w-12 md:h-12 stroke-[1.5] mb-3 text-muted-foreground" />
          )}
          <p className="text-sm font-medium text-foreground">{t("connections.noActiveTitle")}</p>
          <p className="text-xs text-muted-foreground mt-1">
            {t("connections.noActiveDesc")}
          </p>
        </div>
      ) : filtered.length === 0 ? (
        <div className="sketch-hatch-soft border border-ink/30 rounded-sketch p-8 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center gap-3">
          <Search className="w-9 h-9 text-muted-foreground" aria-hidden="true" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-foreground">{t("connections.noMatchingTitle")}</p>
            <p className="text-xs text-muted-foreground">
              {t("connections.noMatchingDesc")}
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setSearchQuery("");
              setSelectedNetwork("all");
            }}
            className="sketch-btn sketch-btn-primary text-xs"
          >
            {t("common.resetFilters")}
          </button>
        </div>
      ) : (
        <>
          {count > 1 && (
            <nav aria-label={t("connections.title")} className="flex items-center justify-end gap-3 text-xs">
              <button type="button" className="sketch-btn min-h-[40px] px-3" disabled={page === 1}
                onClick={() => setPage(page - 1)}>{t("policy.previous")}</button>
              <span className="tabular-nums">{page} / {count}</span>
              <button type="button" className="sketch-btn min-h-[40px] px-3" disabled={page === count}
                onClick={() => setPage(page + 1)}>{t("policy.next")}</button>
            </nav>
          )}
          {!showTable ? <div className="sketch-card mobile-connection-list relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="dotted" positions="diagonal" />
            {rows.map((c) => {
              const targetHost =
                c.metadata.host || c.metadata.destinationIP || t("settings.versionUnknown");
              const targetPort = c.metadata.destinationPort || "";
              const net = (c.metadata.network || "tcp").toUpperCase();
              const chain = formatConnectionChains(c.chains, nodeNameById);
              const proc = c.metadata.process;
              const duration = formatConnDuration(c.start);

              return (
                <div key={c.id} className="px-3 py-2 flex items-center gap-2 min-w-0">
                  <div className="flex-1 min-w-0 space-y-1">
                    {/* Line 1: target host + protocol pill + rule badge */}
                    <div className="flex items-center gap-1.5 min-w-0">
                      <button
                        type="button"
                        onClick={() => handleCopyHost(connectionAddress(targetHost, targetPort))}
                        className="min-w-0 font-mono text-xs text-left font-medium text-foreground truncate cursor-pointer hover:underline decoration-dotted"
                        title={t("connections.copyHostHint", { host: connectionAddress(targetHost, targetPort) })}
                      >
                        {connectionAddress(targetHost, targetPort)}
                      </button>
                      <span className="sketch-badge font-mono text-[10px] shrink-0 max-w-[56px] truncate">
                        {net}
                      </span>
                      <span className="shrink-0 max-w-[96px] truncate px-1.5 py-0.5 rounded-sketch-control text-[10px] font-semibold bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border border-[color:var(--sketch-blue)]">
                        {c.rule || t("diagnosis.labels.default_outbound")}
                      </span>
                    </div>

                    {/* Line 2: process / chain + right-aligned traffic & duration */}
                    <div className="flex items-center justify-between gap-2 min-w-0 text-[11px] text-muted-foreground">
                      <span className="truncate min-w-0">
                        {proc ? `${proc} · ${chain}` : chain}
                      </span>
                      <span className="shrink-0 max-w-full truncate font-mono text-[11px]">
                        ↓{formatBytes(c.download)} ↑{formatBytes(c.upload)}
                        {duration ? ` · ${duration}` : ""}
                      </span>
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={closeDisabled}
                    onClick={() => void close(c.id)}
                    aria-label={t("connections.closeConn")}
                    title={t("connections.closeConn")}
                    className="touch-target shrink-0 flex items-center justify-center w-11 h-11 -mr-1.5 rounded-sketch-control text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              );
            })}
          </div> : <div className="sketch-card relative isolate">
            <SkinCornerOrnaments variant="dotted" positions="diagonal" />
            <div
              role="region"
              tabIndex={0}
              aria-label={t("connections.title")}
              className="overflow-x-auto overflow-y-auto max-h-[calc(100vh-260px)] rounded-[inherit]"
            >
              <table className="np-ledger w-full text-left text-xs">
                <thead className="sticky top-0 z-10 bg-secondary border-b border-border text-muted-foreground uppercase text-[10px] tracking-wider">
                  <tr>
                    <th className="py-3 px-4">{t("connections.host")}</th>
                    <th className="py-3 px-3">{t("connections.network")}</th>
                    <th className="py-3 px-3">{t("connections.chains")}</th>
                    <th className="py-3 px-3">{t("connections.rule")}</th>
                    <th className="py-3 px-3">{t("connections.traffic")}</th>
                    <th className="py-3 px-4 text-right">{t("connections.action")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {rows.map((c) => {
                    const targetHost =
                      c.metadata.host || c.metadata.destinationIP || t("settings.versionUnknown");
                    const targetPort = c.metadata.destinationPort || "";
                    const net = (c.metadata.network || "tcp").toUpperCase();
                    const chain = formatConnectionChains(c.chains, nodeNameById);
                    const proc = c.metadata.process;
                    const duration = formatConnDuration(c.start);
                    const hostValue = connectionAddress(targetHost, targetPort);

                    return (
                      <tr
                        key={c.id}
                        className="hover:bg-secondary/20 group"
                      >
                        <td className="py-2.5 px-4 font-mono font-medium max-w-[260px]">
                          <button type="button" onClick={() => handleCopyHost(hostValue)}
                            className="block text-left w-full truncate cursor-pointer hover:underline decoration-dotted"
                            title={t("connections.copyHostHint", { host: hostValue })}>
                            {hostValue}
                          </button>
                          {proc && (
                            <span className="block truncate font-sans text-[10px] font-normal text-muted-foreground mt-0.5">
                              {proc}
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-3">
                          <span className="sketch-badge font-mono text-[10px]">
                            {net}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-muted-foreground truncate max-w-[280px]" title={chain}>
                          {chain}
                        </td>
                        <td className="py-2.5 px-3">
                          <span className="sketch-badge sketch-badge-blue text-[10px]">
                            {c.rule || t("diagnosis.labels.default_outbound")}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-muted-foreground whitespace-nowrap">
                          <span>↓ {formatBytes(c.download)} / ↑ {formatBytes(c.upload)}</span>
                          {duration && (
                            <span className="block text-[10px]">{duration}</span>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            disabled={closeDisabled}
                            onClick={() => void close(c.id)}
                            title={t("connections.closeConn")}
                            aria-label={t("connections.closeConn")}
                            className="p-1 rounded-sketch-control text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors"
                          >
                            <X className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>}
        </>
      )}

      <ConfirmSheet
        isOpen={confirmCloseAllOpen}
        title={t("connections.closeAllTitle")}
        description={t("connections.closeAllConfirm", { count: connections.length })}
        confirmLabel={t("connections.closeAll")}
        destructive
        onConfirm={() => {
          setConfirmCloseAllOpen(false);
          void close();
        }}
        onCancel={() => setConfirmCloseAllOpen(false)}
      />
    </div>
  );
};
