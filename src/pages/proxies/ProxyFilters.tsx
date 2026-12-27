import { isImeComposing } from "../../lib/shortcuts";
import {
  Zap, Search, CheckSquare, Layers, ArrowUpDown, X, Crosshair,
} from "../../components/icons/SketchIcons";
import { type LatencyTestMode } from "../../lib/ipc";
import { getProtocolBadge } from "../../lib/utils";
import { ALL_PROTOCOLS } from "../../lib/protocols";
import { SkinCornerOrnaments, SkinDivider } from "../../components/SkinDecor";
import { type SortOrderMode } from "./grid";
import type { ProxiesState } from "./useProxies";

export function ProxyFilters({ state }: { state: ProxiesState }) {
  const {
    t, activeNode, nodes, subscriptions, setManagingGroups, groups, testing, testMode, setTestMode,
    searchQuery, setSearchQuery, selectedSubId, setSelectedSubId, selectedGroupId,
    setSelectedGroupId, selectedProtocol, setSelectedProtocol, sortBy, setSortBy,
    setSelectedIds, mobileBatchMode, setMobileBatchMode, switchingNodeId, showToast,
    nodesBeforeProtocolFilter, filteredNodes, handlePickFastest, protocolCounts,
    availableProtocols, cycleSortBy, sortShortLabel, hasActiveFilters, clearAllChipFilters,
    handleJumpToActiveNode,
  } = state;
  return (
    <>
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
                if (e.key === "Escape" && !isImeComposing(e)) {
                  if (searchQuery) {
                    e.preventDefault();
                    setSearchQuery("");
                  } else {
                    e.currentTarget.blur();
                  }
                }
              }}
              aria-label={t("proxies.searchPlaceholder")}
              placeholder={t("proxies.searchPlaceholder")}
              className="sketch-input w-full h-9 pl-8 pr-7 text-xs"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery("")}
                aria-label={t("common.clearSearch")}
                className="absolute right-1.5 top-1/2 -translate-y-1/2 p-1 text-muted-foreground hover:text-foreground"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <button
            type="button"
            disabled={testing}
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
              disabled={testing || Boolean(switchingNodeId)}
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
                if (e.key === "Escape" && !isImeComposing(e)) {
                  if (searchQuery) {
                    e.preventDefault();
                    setSearchQuery("");
                  } else {
                    e.currentTarget.blur();
                  }
                }
              }}
              aria-label={t("proxies.searchPlaceholder")}
              placeholder={t("proxies.searchPlaceholder")}
              className="sketch-input w-full pl-9 pr-8 py-1.5 text-xs"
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
    </>
  );
}
