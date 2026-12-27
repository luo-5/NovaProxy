import { SubscriptionRefreshSheet } from "../components/SubscriptionRefreshSheet";
import React from "react";
import { Trash2, CheckSquare } from "../components/icons/SketchIcons";
import { SkinIcon } from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { ProxyToolbar } from "./proxies/ProxyToolbar";
import { ProxyFilters } from "./proxies/ProxyFilters";
import { NodeGrid } from "./proxies/NodeGrid";
import { NodeSheets } from "./proxies/NodeSheets";
import { useProxies } from "./proxies/useProxies";

export const Proxies: React.FC = () => {
  const state = useProxies();
  const {
    t, isMoonlit, testingAll, selectedIds, setSelectedIds, mobileBatchMode,
    setMobileBatchMode, setBatchDeleteOpen, selectAll,
  } = state;

  return (
    <div className="p-3 md:p-8 max-w-5xl mx-auto space-y-2.5 md:space-y-6 pb-8 md:pb-8">
      <ProxyToolbar state={state} />
      <ProxyFilters state={state} />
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
      <NodeGrid state={state} />

      <NodeSheets state={state} />
      {state.review && <SubscriptionRefreshSheet review={state.review} />}
    </div>
  );
};
