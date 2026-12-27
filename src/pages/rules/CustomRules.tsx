import { ruleTypeLabel } from "../../lib/rulePresentation";
import { isImeComposing } from "../../lib/shortcuts";
import {
  Plus, ArrowUp, ArrowDown, GripVertical, Trash2, Pencil, Search, X,
} from "../../components/icons/SketchIcons";
import { SkinCornerOrnaments, SkinIcon } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { RulesState } from "./useRules";

export function CustomRules({ state }: { state: RulesState }) {
  const {
    t, rules, setIsAddOpen, setEditingRule, searchQuery, setSearchQuery,
    setPendingDeleteRuleId, draggingId, setDraggingId, dragOverId, setDragOverId,
    handleToggleRuleEnabled, getRuleActionPresentation, isSearchingRules, filteredRules,
    handleMoveRule, handleDropOnRule,
  } = state;
  return (
    <>
      {/* Custom Rules List */}
      <div className="sketch-card relative isolate p-4 md:p-6 space-y-3 md:space-y-4">
        <SkinCornerOrnaments variant="lace" positions="diagonal" />
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-sm">{t("rules.customRules")}</h3>
            <p className="text-xs text-muted-foreground">{t("rules.customRulesHint")}</p>
          </div>

          <button
            type="button"
            onClick={() => setIsAddOpen(true)}
            className="sketch-btn sketch-btn-primary hidden md:flex px-3 py-1.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.actions.add}
              fallback={<Plus className="w-4 h-4" />}
              className="h-4 w-4"
              imgClassName="moonlit-ink-on-accent"
            />
            <span>{t("rules.addRule")}</span>
          </button>
        </div>

        {rules.length > 0 && (
          <div className="relative">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none" aria-hidden="true" />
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
              aria-label={t("rules.searchPlaceholder")}
              placeholder={t("rules.searchPlaceholder")}
              className="sketch-input w-full pl-9 pr-8 py-2 text-xs"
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
        )}

        {rules.length === 0 ? (
          <div className="sketch-hatch-soft border border-dashed border-ink/40 rounded-sketch p-8 text-center text-xs text-muted-foreground">
            {t("rules.noCustomRules")}
          </div>
        ) : filteredRules.length === 0 ? (
          <div className="sketch-hatch-soft border border-dashed border-ink/40 rounded-sketch p-8 text-center space-y-2.5 text-xs text-muted-foreground">
            <p>{t("rules.noMatchingRules")}</p>
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              className="sketch-btn text-xs"
            >
              {t("common.clearSearch")}
            </button>
          </div>
        ) : (
          <div className="space-y-2">
            {filteredRules.map((rule, idx) => {
              const actionInfo = getRuleActionPresentation(rule);

              const isDragging = draggingId === rule.id;
              const isDragOver = dragOverId === rule.id && draggingId !== rule.id;
              const reorderDisabled = isSearchingRules;

              return (
                <div
                  key={rule.id}
                  draggable={!reorderDisabled}
                  onDragStart={(e) => {
                    if (reorderDisabled) return;
                    setDraggingId(rule.id);
                    e.dataTransfer.effectAllowed = "move";
                    e.dataTransfer.setData("text/plain", rule.id);
                  }}
                  onDragOver={(e) => {
                    if (reorderDisabled) return;
                    e.preventDefault();
                    e.dataTransfer.dropEffect = "move";
                    if (dragOverId !== rule.id) {
                      setDragOverId(rule.id);
                    }
                  }}
                  onDragLeave={() => {
                    if (dragOverId === rule.id) setDragOverId(null);
                  }}
                  onDrop={(e) => {
                    if (reorderDisabled) return;
                    e.preventDefault();
                    handleDropOnRule(rule.id);
                  }}
                  onDragEnd={() => {
                    setDraggingId(null);
                    setDragOverId(null);
                  }}
                  className={`sketch-card-flat p-3 flex flex-col md:flex-row md:items-center md:justify-between gap-2 md:gap-4 text-xs group transition-all ${
                    !rule.enabled ? "opacity-60" : ""
                  } ${
                    isDragging
                      ? "opacity-50 border-primary/50"
                      : isDragOver
                      ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)]"
                      : "hover:border-primary"
                  }`}
                >
                  <div className="flex items-center gap-2 md:gap-3 min-w-0">
                    {/* Drag handle & accessible up/down buttons (desktop) */}
                    <div className="hidden md:flex items-center gap-1 text-muted-foreground">
                      <span
                        title={
                          reorderDisabled
                            ? t("rules.reorderDisabledWhileSearching")
                            : t("rules.dragHint", { defaultValue: "拖拽调整优先级顺序" })
                        }
                        className={`p-1 ${
                          reorderDisabled
                            ? "opacity-30 cursor-not-allowed"
                            : "cursor-grab active:cursor-grabbing hover:text-foreground"
                        }`}
                      >
                        <GripVertical className="w-3.5 h-3.5" />
                      </span>
                      <button
                        type="button"
                        disabled={reorderDisabled || idx === 0}
                        onClick={() => handleMoveRule(idx, "up")}
                        title={
                          reorderDisabled
                            ? t("rules.reorderDisabledWhileSearching")
                            : t("rules.moveUp")
                        }
                        aria-label={t("rules.moveUp")}
                        className="p-1 hover:text-foreground disabled:opacity-30"
                      >
                        <ArrowUp className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={reorderDisabled || idx === filteredRules.length - 1}
                        onClick={() => handleMoveRule(idx, "down")}
                        title={
                          reorderDisabled
                            ? t("rules.reorderDisabledWhileSearching")
                            : t("rules.moveDown")
                        }
                        aria-label={t("rules.moveDown")}
                        className="p-1 hover:text-foreground disabled:opacity-30"
                      >
                        <ArrowDown className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    {/* Rule Type */}
                    <span className="sketch-badge font-mono text-[11px] shrink-0">
                      {ruleTypeLabel(rule.rule_type, t)}
                    </span>

                    {/* Match Pattern */}
                    <span
                      className={`font-mono text-xs font-medium text-foreground truncate ${
                        !rule.enabled ? "line-through text-muted-foreground" : ""
                      }`}
                      title={rule.pattern}
                    >
                      {rule.pattern}
                    </span>
                  </div>

                  <div className="flex items-center justify-between md:justify-end gap-2 md:gap-2.5 shrink-0">
                    {/* Action Badge */}
                    <span className={`sketch-badge text-[11px] max-w-[160px] truncate ${actionInfo.style}`}>
                      {actionInfo.label}
                    </span>

                    <div className="flex items-center gap-1">
                      {/* Mobile up/down controls */}
                      <button
                        type="button"
                        disabled={reorderDisabled || idx === 0}
                        onClick={() => handleMoveRule(idx, "up")}
                        aria-label={t("rules.moveUp")}
                        className="md:hidden touch-target min-w-[40px] min-h-[40px] flex items-center justify-center rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary/60 disabled:opacity-30"
                      >
                        <ArrowUp className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={reorderDisabled || idx === filteredRules.length - 1}
                        onClick={() => handleMoveRule(idx, "down")}
                        aria-label={t("rules.moveDown")}
                        className="md:hidden touch-target min-w-[40px] min-h-[40px] flex items-center justify-center rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary/60 disabled:opacity-30"
                      >
                        <ArrowDown className="w-3.5 h-3.5" />
                      </button>

                      {/* Per-rule enable toggle */}
                      <button
                        type="button"
                        role="switch"
                        aria-checked={rule.enabled}
                        aria-label={rule.enabled ? t("common.enabled") : t("common.disabled")}
                        onClick={() => void handleToggleRuleEnabled(rule)}
                        className="min-h-[40px] min-w-[40px] md:min-h-0 md:min-w-0 flex items-center justify-center px-1"
                      >
                        <span
                          aria-hidden="true"
                          className="sketch-toggle"
                          data-state={rule.enabled ? "checked" : "unchecked"}
                        />
                      </button>

                      {/* Edit button */}
                      <button
                        type="button"
                        onClick={() => {
                          setEditingRule(rule);
                          setIsAddOpen(true);
                        }}
                        aria-label={t("common.edit")}
                        title={t("common.edit")}
                        className="touch-target min-w-[40px] min-h-[40px] md:min-w-0 md:min-h-0 flex items-center justify-center md:p-1 rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary/60 transition-colors"
                      >
                        <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>

                      {/* Delete button */}
                      <button
                        type="button"
                        onClick={() => setPendingDeleteRuleId(rule.id)}
                        aria-label={t("common.delete")}
                        title={t("common.delete")}
                        className="touch-target min-w-[44px] min-h-[44px] md:min-w-0 md:min-h-0 flex items-center justify-center md:p-1 rounded-sketch-control text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors"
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
              );
            })}
          </div>
        )}
      </div>
    </>
  );
}
