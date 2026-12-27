import { isRowActivation } from "../../lib/shortcuts";
import {
  Server, Plus, Search, Check, QrCode, Copy, Trash2, RefreshCw, CheckSquare, Square,
  Pencil, Clipboard, MoreVertical, Crosshair,
} from "../../components/icons/SketchIcons";
import { formatLatency, getProtocolBadge } from "../../lib/utils";
import { getNodeCapabilityHints } from "../../lib/listHelpers";
import {
  SkinActiveNodeDecor, SkinEmptyIllustration, SkinIcon, getProtocolFrameVariant,
} from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { ProxiesState } from "./useProxies";

export function NodeGrid({ state }: { state: ProxiesState }) {
  const {
    t, activeNode, isConnected, setCurrentTab, exitCheckEnabled, isMoonlit, nodes, loading,
    loadError, testingIds, failedIds, selectedIds, mobileBatchMode, setIsAddOpen,
    setActionNode, setPendingDeleteNode, setEditNode, setQrNode, setExitCheckNode,
    scrollContainerRef, mobileScrollRef, setScrollTop, setMobileScrollTop,
    handleImportClipboard, handleSelectActive, handleTestLatency, handleCopyLink,
    toggleSelect, filteredNodes, virtualWindow, visibleNodes, mobileVirtualWindow,
    mobileVisibleNodes, clearAllChipFilters,
  } = state;
  const timeoutLabel = t("proxies.pingFailed");
  return (
    <>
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
                  : null,
                timeoutLabel
              );
              const hints = getNodeCapabilityHints(
                node as unknown as Parameters<typeof getNodeCapabilityHints>[0]
              );

              return (
                <div
                  key={node.id}
                  role="button"
                  tabIndex={0}
                  aria-pressed={mobileBatchMode ? isSelected : isActive}
                  onClick={() =>
                    mobileBatchMode ? toggleSelect(node.id) : handleSelectActive(node)
                  }
                  onKeyDown={(e) => {
                    if (isRowActivation(e)) {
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
                          aria-label={t("proxies.testNodeLatency", { name: node.name, value: lat.text })}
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
                      : null,
                    timeoutLabel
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
                        if (isRowActivation(e)) {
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
                          <button
                            type="button"
                            aria-label={t("proxies.batchSelectNode", { name: node.name })}
                            aria-pressed={isSelected}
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
                          </button>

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
                            aria-label={t("proxies.testNodeLatency", { name: node.name, value: lat.text })}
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
    </>
  );
}
