import React, { lazy } from "react";
import { Plus } from "../components/icons/SketchIcons";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { ConfirmSheet } from "../components/MobileSheet";
import { LazyModalBoundary } from "../components/LazyModalBoundary";
import { SkinDivider, SkinIcon, SkinOrnament, SkinPageBanner } from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { BuiltinRules } from "./rules/BuiltinRules";
import { CustomRules } from "./rules/CustomRules";
import { DnsSettingsPanel } from "./rules/DnsSettingsPanel";
import { useRules } from "./rules/useRules";

const AddRuleModal = lazy(() =>
  import("../components/AddRuleModal").then((m) => ({ default: m.AddRuleModal }))
);

export const Rules: React.FC = () => {
  const state = useRules();
  const {
    t, isConnected, isMoonlit, pageKicker, routingSettings, rules, activeTab, setActiveTab,
    isAddOpen, setIsAddOpen, editingRule, setEditingRule, pendingDeleteRuleId,
    setPendingDeleteRuleId, loadError, fetchAll, showToast, handleDeleteRule,
  } = state;

  return (
    <div className="p-3.5 md:p-8 max-w-5xl mx-auto space-y-4 md:space-y-6">
      <MobileHeaderActions>
        <button
          type="button"
          onClick={() => {
            setActiveTab("routing");
            setIsAddOpen(true);
          }}
          className="icon-hit-expand sketch-btn sketch-btn-primary px-2.5 text-xs"
        >
          <SkinIcon
            asset={MOONLIT_ASSETS.actions.add}
            fallback={<Plus className="w-3.5 h-3.5" />}
            className="h-3.5 w-3.5"
            imgClassName="moonlit-ink-on-accent"
          />
          <span>{t("rules.addRule")}</span>
        </button>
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

      {/* Header & Tabs */}
      <div
        className={`flex flex-col md:flex-row md:flex-wrap md:items-end md:justify-between gap-3 md:gap-4 ${
          isMoonlit ? "relative overflow-x-clip md:min-h-[120px]" : ""
        }`}
      >
        {/* Moonlit Sketch only: paper-plane banner drifts above the tabs, fading into the page. */}
        <SkinPageBanner src={MOONLIT_ASSETS.misc.headerRules} className="bottom-10 hidden md:block" />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.featherLeft}
          className="absolute right-[21%] top-0 hidden h-20 w-16 opacity-[0.2] md:block"
        />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.featherRight}
          className="absolute right-[2%] top-1 hidden h-20 w-16 opacity-[0.2] md:block"
        />
        <div className="hidden md:block min-w-0 relative z-10">
          <p className="sketch-section-kicker mb-1.5">{pageKicker}</p>
          <h2 className="text-2xl">{t("rules.title")}</h2>
          <p className="text-xs text-muted-foreground font-mono mt-1">
            {t("rules.subtitle")}
            <span className="ml-2 tabular-nums">{rules.length}</span>
          </p>
        </div>

        <div
          role="tablist"
          aria-label={t("rules.title")}
          className="sketch-segment relative z-10 grid grid-cols-2 w-full md:inline-flex md:w-auto"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "routing"}
            onClick={() => setActiveTab("routing")}
            className={`sketch-segment-item min-w-0 min-h-[40px] md:min-h-0 px-2.5 md:px-3 py-1.5 text-xs ${
              activeTab === "routing" ? "sketch-segment-active" : ""
            }`}
          >
            <span className="truncate">{t("rules.tabRouting")}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "dns"}
            onClick={() => setActiveTab("dns")}
            className={`sketch-segment-item min-w-0 min-h-[40px] md:min-h-0 px-2.5 md:px-3 py-1.5 text-xs ${
              activeTab === "dns" ? "sketch-segment-active" : ""
            }`}
          >
            <span className="truncate">{t("rules.tabDnsFull")}</span>
          </button>
        </div>
      </div>

      {/* Moonlit Sketch only: ribbon-bow divider under the page header. */}
      {isMoonlit && <SkinDivider variant="bow" className="h-5 md:-my-1" />}

      {activeTab === "routing" ? (
        <div className="space-y-4 md:space-y-6">
          <BuiltinRules state={state} />
          <CustomRules state={state} />
        </div>
      ) : (
        <DnsSettingsPanel state={state} />
      )}

      {/* Add / Edit Rule Modal (lazy-loaded on first open) */}
      {isAddOpen && (
        <LazyModalBoundary
          onClose={() => {
            setIsAddOpen(false);
            setEditingRule(null);
          }}
        >
          <AddRuleModal
            isOpen={isAddOpen}
            initialRule={editingRule}
            sceneGroups={
              routingSettings?.scene_routing_enabled ? routingSettings.scene_groups : []
            }
            onClose={() => {
              setIsAddOpen(false);
              setEditingRule(null);
            }}
            nextSortOrder={
              rules.reduce((max, r) => Math.max(max, r.sort_order), -1) + 1
            }
            onSuccess={(_saved, isEdit) => {
              fetchAll();
              showToast(
                isConnected
                  ? t("settings.restartNeededHint")
                  : isEdit
                  ? t("rules.ruleUpdated")
                  : t("rules.ruleAdded"),
                "success"
              );
            }}
          />
        </LazyModalBoundary>
      )}

      <ConfirmSheet
        isOpen={pendingDeleteRuleId !== null}
        title={t("rules.deleteRuleTitle")}
        description={t("rules.deleteRuleConfirm")}
        confirmLabel={t("common.delete")}
        destructive
        onConfirm={() => {
          const id = pendingDeleteRuleId;
          setPendingDeleteRuleId(null);
          if (id) void handleDeleteRule(id);
        }}
        onCancel={() => setPendingDeleteRuleId(null)}
      />
    </div>
  );
};
