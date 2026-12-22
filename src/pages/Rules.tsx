import React, { lazy, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Plus,
  ArrowUp,
  ArrowDown,
  GripVertical,
  Trash2,
  Database,
  Sliders,
  Check,
} from "lucide-react";
import {
  getRoutingSettings,
  saveRoutingSettings,
  listRoutingRules,
  deleteRoutingRule,
  reorderRoutingRules,
  getDnsSettings,
  saveDnsSettings,
  type RoutingSettings,
  type RuleItem,
  type DnsSettings,
  type DnsStrategy,
} from "../lib/ipc";
import { reorderItemsById, reorderItemsByIndex } from "../lib/listHelpers";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { ConfirmSheet } from "../components/MobileSheet";
import { LazyModalBoundary } from "../components/LazyModalBoundary";
import { useAppStore } from "../stores/appStore";

const AddRuleModal = lazy(() =>
  import("../components/AddRuleModal").then((m) => ({ default: m.AddRuleModal }))
);

export const Rules: React.FC = () => {
  const { t } = useTranslation();
  const { isConnected } = useAppStore();

  const [routingSettings, setRoutingSettings] = useState<RoutingSettings | null>(null);
  const [dnsSettings, setDnsSettings] = useState<DnsSettings | null>(null);
  const dnsSettingsRef = useRef<DnsSettings | null>(null);
  const dnsSaveQueueRef = useRef<Promise<void>>(Promise.resolve());
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [activeTab, setActiveTab] = useState<"routing" | "dns">("routing");
  const [isAddOpen, setIsAddOpen] = useState<boolean>(false);
  const [pendingDeleteRuleId, setPendingDeleteRuleId] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [dragOverId, setDragOverId] = useState<string | null>(null);
  const [domesticDnsInput, setDomesticDnsInput] = useState<string>("");
  const [remoteDnsInput, setRemoteDnsInput] = useState<string>("");
  const [rulesetMirrorInput, setRulesetMirrorInput] = useState<string>("");
  const toastTimerRef = useRef<number | null>(null);

  const fetchAll = async () => {
    try {
      setLoadError(null);
      const [rSettings, dSettings, rRules] = await Promise.all([
        getRoutingSettings(),
        getDnsSettings(),
        listRoutingRules(),
      ]);
      setRoutingSettings(rSettings);
      setRulesetMirrorInput(rSettings.ruleset_mirror_base ?? "");
      dnsSettingsRef.current = dSettings;
      setDnsSettings(dSettings);
      setDomesticDnsInput(dSettings.domestic_dns.join(", "));
      setRemoteDnsInput(dSettings.remote_dns.join(", "));
      setRules(rRules);
    } catch (err) {
      setLoadError(String(err));
    }
  };

  useEffect(() => {
    fetchAll();
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const showToast = (msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg(null);
      toastTimerRef.current = null;
    }, 2500);
  };

  // Toggle built-in rules
  const handleToggleBuiltin = async (key: "private_direct" | "cn_direct" | "ads_block") => {
    if (!routingSettings) return;
    const updated = { ...routingSettings, [key]: !routingSettings[key] };
    try {
      const saved = await saveRoutingSettings(updated);
      setRoutingSettings(saved);
      showToast(
        isConnected ? t("settings.restartNeededHint") : t("rules.routingSaved")
      );
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleSaveRulesetMirror = async () => {
    if (!routingSettings) return;
    const trimmed = rulesetMirrorInput.trim().replace(/\/+$/, "");
    if (trimmed) {
      try {
        const parsed = new URL(trimmed);
        if (
          (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
          !parsed.hostname ||
          parsed.search ||
          parsed.hash ||
          /\s/.test(trimmed)
        ) {
          showToast(t("rules.rulesetMirrorInvalid"));
          return;
        }
      } catch {
        showToast(t("rules.rulesetMirrorInvalid"));
        return;
      }
    }
    const updated: RoutingSettings = {
      ...routingSettings,
      ruleset_mirror_base: trimmed || null,
    };
    try {
      const saved = await saveRoutingSettings(updated);
      setRoutingSettings(saved);
      setRulesetMirrorInput(saved.ruleset_mirror_base ?? "");
      showToast(
        isConnected ? t("settings.restartNeededHint") : t("rules.routingSaved")
      );
    } catch (err) {
      showToast(String(err));
    }
  };

  // Persist reordered rules with optimistic update & rollback on failure
  const persistRuleOrder = async (nextRules: RuleItem[], previousRules: RuleItem[]) => {
    setRules(nextRules);
    try {
      await reorderRoutingRules(nextRules.map((r) => r.id));
    } catch (err) {
      setRules(previousRules);
      showToast(String(err));
    }
  };

  // Move rule up or down (keyboard / button accessible fallback)
  const handleMoveRule = async (index: number, direction: "up" | "down") => {
    const targetIdx = direction === "up" ? index - 1 : index + 1;
    if (targetIdx < 0 || targetIdx >= rules.length) return;
    const previous = rules;
    const next = reorderItemsByIndex(rules, index, targetIdx);
    await persistRuleOrder(next, previous);
  };

  // Drag-and-drop drop handler
  const handleDropOnRule = async (targetId: string) => {
    const sourceId = draggingId;
    setDraggingId(null);
    setDragOverId(null);
    if (!sourceId || sourceId === targetId) return;
    const previous = rules;
    const next = reorderItemsById(rules, sourceId, targetId);
    await persistRuleOrder(next, previous);
  };

  // Delete rule
  const handleDeleteRule = async (id: string) => {
    try {
      await deleteRoutingRule(id);
      setRules((prev) => prev.filter((r) => r.id !== id));
      showToast(t("rules.ruleDeleted"));
    } catch (err) {
      showToast(String(err));
    }
  };

  // Save DNS settings (serialized through dnsSettingsRef to prevent blur + click races)
  const handleSaveDns = (partial: Partial<DnsSettings>) => {
    const run = async () => {
      const base = dnsSettingsRef.current;
      if (!base) return;
      const updated = { ...base, ...partial };
      dnsSettingsRef.current = updated;
      setDnsSettings(updated);
      try {
        const saved = await saveDnsSettings(updated);
        dnsSettingsRef.current = saved;
        setDnsSettings(saved);
        setDomesticDnsInput(saved.domestic_dns.join(", "));
        setRemoteDnsInput(saved.remote_dns.join(", "));
        showToast(
          isConnected ? t("settings.restartNeededHint") : t("rules.dnsSaved")
        );
      } catch (err) {
        dnsSettingsRef.current = base;
        setDnsSettings(base);
        setDomesticDnsInput(base.domestic_dns.join(", "));
        setRemoteDnsInput(base.remote_dns.join(", "));
        showToast(String(err));
      }
    };
    dnsSaveQueueRef.current = dnsSaveQueueRef.current.then(run, run);
    return dnsSaveQueueRef.current;
  };

  const commitDnsField = (field: "domestic_dns" | "remote_dns") => {
    const current = dnsSettingsRef.current;
    if (!current) return;
    const raw = field === "domestic_dns" ? domesticDnsInput : remoteDnsInput;
    const list = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (list.length === 0) {
      showToast(t("rules.dnsRequiredError"));
      setDomesticDnsInput(current.domestic_dns.join(", "));
      setRemoteDnsInput(current.remote_dns.join(", "));
      return;
    }
    const prevList = current[field];
    if (
      prevList.length === list.length &&
      prevList.every((v, idx) => v === list[idx])
    ) {
      return;
    }
    void handleSaveDns({ [field]: list } as Partial<DnsSettings>);
  };

  return (
    <div className="p-3.5 md:p-8 max-w-5xl mx-auto space-y-4 md:space-y-6">
      <MobileHeaderActions>
        <button
          type="button"
          onClick={() => {
            setActiveTab("routing");
            setIsAddOpen(true);
          }}
          className="icon-hit-expand flex items-center gap-1 px-2.5 h-8 rounded-lg bg-primary text-primary-foreground text-xs font-medium hover:bg-primary/90 transition-colors shadow-sm"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>{t("rules.addRule")}</span>
        </button>
      </MobileHeaderActions>

      {/* Toast Notification */}
      {toastMsg && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-16 md:bottom-6 right-4 md:right-6 z-50 px-4 py-2.5 rounded-xl bg-card border border-border text-foreground shadow-2xl text-xs font-medium animate-in fade-in slide-in-from-bottom-2"
        >
          {toastMsg}
        </div>
      )}

      {loadError && (
        <div
          role="alert"
          className="p-3 rounded-xl bg-destructive/10 border border-destructive/25 text-destructive text-xs flex items-center justify-between gap-3"
        >
          <span>{t("common.loadFailed", { err: loadError })}</span>
          <button
            type="button"
            onClick={() => void fetchAll()}
            className="px-2.5 py-1 rounded-lg bg-destructive/15 hover:bg-destructive/25 font-medium shrink-0"
          >
            {t("common.retry")}
          </button>
        </div>
      )}

      {/* Header & Tabs */}
      <div className="flex flex-col md:flex-row md:flex-wrap md:items-center md:justify-between gap-3 md:gap-4">
        <div className="hidden md:block">
          <h2 className="text-xl font-bold">{t("rules.title")}</h2>
          <p className="text-xs text-muted-foreground">{t("rules.subtitle")}</p>
        </div>

        <div
          role="tablist"
          aria-label={t("rules.title")}
          className="grid grid-cols-2 w-full md:inline-flex md:w-auto items-center gap-1.5 p-1 bg-secondary/60 rounded-xl border border-border/50"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "routing"}
            onClick={() => setActiveTab("routing")}
            className={`min-h-[40px] md:min-h-0 px-3 py-1.5 text-xs font-medium rounded-lg transition-all text-center ${
              activeTab === "routing"
                ? "bg-primary text-primary-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            {t("rules.tabRouting")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "dns"}
            onClick={() => setActiveTab("dns")}
            className={`min-h-[40px] md:min-h-0 px-3 py-1.5 text-xs font-medium rounded-lg transition-all text-center ${
              activeTab === "dns"
                ? "bg-primary text-primary-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            {t("rules.tabDnsFull")}
          </button>
        </div>
      </div>

      {activeTab === "routing" ? (
        <div className="space-y-4 md:space-y-6">
          {/* Built-in Presets Card */}
          {routingSettings && (
            <div className="bg-card border border-border rounded-2xl p-4 md:p-6 shadow-sm space-y-3 md:space-y-4">
              <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
                <Sliders className="w-4 h-4 text-primary" />
                <span>{t("rules.systemRules")}</span>
              </h3>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 md:gap-4">
                {/* 1. Bypass Private IPs */}
                <button
                  type="button"
                  onClick={() => handleToggleBuiltin("private_direct")}
                  className={`min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 rounded-xl border cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                    routingSettings.private_direct
                      ? "bg-primary/5 border-primary/40 ring-1 ring-primary/20"
                      : "bg-secondary/30 border-border opacity-70"
                  }`}
                >
                  <div className="min-w-0 space-y-0.5 md:space-y-1">
                    <span className="text-xs font-semibold block text-foreground truncate md:whitespace-normal">
                      {t("rules.privateIpBypass")}
                    </span>
                    <span className="text-[11px] text-muted-foreground hidden md:block">
                      {t("rules.privateIpDesc")}
                    </span>
                  </div>
                  <div
                    className={`w-5 h-5 rounded-md flex items-center justify-center shrink-0 md:mt-0.5 ${
                      routingSettings.private_direct
                        ? "bg-primary text-primary-foreground"
                        : "bg-secondary border border-border"
                    }`}
                  >
                    {routingSettings.private_direct && <Check className="w-3.5 h-3.5" />}
                  </div>
                </button>

                {/* 2. Direct Mainland */}
                <button
                  type="button"
                  onClick={() => handleToggleBuiltin("cn_direct")}
                  className={`min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 rounded-xl border cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                    routingSettings.cn_direct
                      ? "bg-primary/5 border-primary/40 ring-1 ring-primary/20"
                      : "bg-secondary/30 border-border opacity-70"
                  }`}
                >
                  <div className="min-w-0 space-y-0.5 md:space-y-1">
                    <span className="text-xs font-semibold block text-foreground truncate md:whitespace-normal">
                      {t("rules.mainlandDirect")}
                    </span>
                    <span className="text-[11px] text-muted-foreground hidden md:block">
                      {t("rules.mainlandDirectDesc")}
                    </span>
                  </div>
                  <div
                    className={`w-5 h-5 rounded-md flex items-center justify-center shrink-0 md:mt-0.5 ${
                      routingSettings.cn_direct
                        ? "bg-primary text-primary-foreground"
                        : "bg-secondary border border-border"
                    }`}
                  >
                    {routingSettings.cn_direct && <Check className="w-3.5 h-3.5" />}
                  </div>
                </button>

                {/* 3. Block Ads */}
                <button
                  type="button"
                  onClick={() => handleToggleBuiltin("ads_block")}
                  className={`min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 rounded-xl border cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                    routingSettings.ads_block
                      ? "bg-primary/5 border-primary/40 ring-1 ring-primary/20"
                      : "bg-secondary/30 border-border opacity-70"
                  }`}
                >
                  <div className="min-w-0 space-y-0.5 md:space-y-1">
                    <span className="text-xs font-semibold block text-foreground truncate md:whitespace-normal">
                      {t("rules.adBlock")}
                    </span>
                    <span className="text-[11px] text-muted-foreground hidden md:block">
                      {t("rules.adBlockDesc")}
                    </span>
                  </div>
                  <div
                    className={`w-5 h-5 rounded-md flex items-center justify-center shrink-0 md:mt-0.5 ${
                      routingSettings.ads_block
                        ? "bg-primary text-primary-foreground"
                        : "bg-secondary border border-border"
                    }`}
                  >
                    {routingSettings.ads_block && <Check className="w-3.5 h-3.5" />}
                  </div>
                </button>
              </div>

              {routingSettings.cn_direct && (
                <div className="pt-3 border-t border-border/60 space-y-1.5">
                  <label className="block text-xs font-medium text-foreground">
                    {t("rules.rulesetMirrorLabel")}
                  </label>
                  <p className="text-[11px] text-muted-foreground">
                    {t("rules.rulesetMirrorHint")}
                  </p>
                  <div className="flex items-center gap-2">
                    <input
                      type="url"
                      value={rulesetMirrorInput}
                      onChange={(e) => setRulesetMirrorInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void handleSaveRulesetMirror();
                        }
                      }}
                      placeholder="https://example.com/hy2-panel/rulesets"
                      className="flex-1 min-w-0 rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                    <button
                      type="button"
                      onClick={handleSaveRulesetMirror}
                      className="px-3.5 py-2 rounded-xl bg-primary text-primary-foreground text-xs font-medium hover:bg-primary/90 transition-colors shrink-0"
                    >
                      {t("rules.saveMirror")}
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Custom Rules List */}
          <div className="bg-card border border-border rounded-2xl p-4 md:p-6 shadow-sm space-y-3 md:space-y-4">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h3 className="font-semibold text-sm">{t("rules.customRules")}</h3>
                <p className="text-xs text-muted-foreground">{t("rules.customRulesHint")}</p>
              </div>

              <button
                type="button"
                onClick={() => setIsAddOpen(true)}
                className="hidden md:flex items-center gap-1.5 px-3 py-1.5 bg-primary text-primary-foreground text-xs font-medium rounded-xl hover:bg-primary/90 transition-colors shadow-sm"
              >
                <Plus className="w-4 h-4" />
                <span>{t("rules.addRule")}</span>
              </button>
            </div>

            {rules.length === 0 ? (
              <div className="p-8 text-center text-xs text-muted-foreground border border-dashed border-border rounded-xl">
                {t("rules.noCustomRules")}
              </div>
            ) : (
              <div className="space-y-2">
                {rules.map((rule, idx) => {
                  const actionType = rule.action.type;
                  const actionStyle =
                    actionType === "proxy"
                      ? "bg-primary/10 text-primary border-primary/20"
                      : actionType === "direct"
                      ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                      : "bg-rose-500/10 text-rose-400 border-rose-500/20";

                  const isDragging = draggingId === rule.id;
                  const isDragOver = dragOverId === rule.id && draggingId !== rule.id;

                  return (
                    <div
                      key={rule.id}
                      draggable
                      onDragStart={(e) => {
                        setDraggingId(rule.id);
                        e.dataTransfer.effectAllowed = "move";
                        e.dataTransfer.setData("text/plain", rule.id);
                      }}
                      onDragOver={(e) => {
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
                        e.preventDefault();
                        handleDropOnRule(rule.id);
                      }}
                      onDragEnd={() => {
                        setDraggingId(null);
                        setDragOverId(null);
                      }}
                      className={`p-3 bg-secondary/30 border rounded-xl flex flex-col md:flex-row md:items-center md:justify-between gap-2 md:gap-4 text-xs group transition-all ${
                        isDragging
                          ? "opacity-50 border-primary/50"
                          : isDragOver
                          ? "border-primary ring-2 ring-primary/30 bg-primary/5"
                          : "border-border/60 hover:border-primary/40"
                      }`}
                    >
                      <div className="flex items-center gap-2 md:gap-3 min-w-0">
                        {/* Drag handle & accessible up/down buttons (desktop) */}
                        <div className="hidden md:flex items-center gap-1 text-muted-foreground">
                          <span
                            title={t("rules.dragHint", { defaultValue: "拖拽调整优先级顺序" })}
                            className="cursor-grab active:cursor-grabbing p-1 hover:text-foreground"
                          >
                            <GripVertical className="w-3.5 h-3.5" />
                          </span>
                          <button
                            type="button"
                            disabled={idx === 0}
                            onClick={() => handleMoveRule(idx, "up")}
                            className="p-1 hover:text-foreground disabled:opacity-30"
                          >
                            <ArrowUp className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={idx === rules.length - 1}
                            onClick={() => handleMoveRule(idx, "down")}
                            className="p-1 hover:text-foreground disabled:opacity-30"
                          >
                            <ArrowDown className="w-3.5 h-3.5" />
                          </button>
                        </div>

                        {/* Rule Type */}
                        <span className="font-mono text-[11px] px-2 py-0.5 rounded-md bg-secondary text-foreground shrink-0 border border-border">
                          {rule.rule_type}
                        </span>

                        {/* Match Pattern */}
                        <span className="font-mono text-xs font-medium text-foreground truncate" title={rule.pattern}>
                          {rule.pattern}
                        </span>
                      </div>

                      <div className="flex items-center justify-between md:justify-end gap-2 md:gap-3 shrink-0">
                        {/* Action Badge */}
                        <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold border capitalize ${actionStyle}`}>
                          {actionType}
                        </span>

                        <div className="flex items-center gap-1">
                          {/* Mobile up/down controls */}
                          <button
                            type="button"
                            disabled={idx === 0}
                            onClick={() => handleMoveRule(idx, "up")}
                            aria-label={t("rules.moveUp")}
                            className="md:hidden touch-target min-w-[40px] min-h-[40px] flex items-center justify-center rounded-lg text-muted-foreground hover:text-foreground hover:bg-secondary/60 disabled:opacity-30"
                          >
                            <ArrowUp className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={idx === rules.length - 1}
                            onClick={() => handleMoveRule(idx, "down")}
                            aria-label={t("rules.moveDown")}
                            className="md:hidden touch-target min-w-[40px] min-h-[40px] flex items-center justify-center rounded-lg text-muted-foreground hover:text-foreground hover:bg-secondary/60 disabled:opacity-30"
                          >
                            <ArrowDown className="w-3.5 h-3.5" />
                          </button>

                          {/* Delete button */}
                          <button
                            type="button"
                            onClick={() => setPendingDeleteRuleId(rule.id)}
                            aria-label={t("common.delete")}
                            className="touch-target min-w-[44px] min-h-[44px] md:min-w-0 md:min-h-0 flex items-center justify-center md:p-1 rounded-lg text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      ) : (
        /* DNS & Anti-Leak Tab */
        dnsSettings && (
          <div className="bg-card border border-border rounded-2xl p-4 md:p-6 shadow-sm space-y-4 md:space-y-6">
            <h3 className="font-semibold text-sm flex items-center gap-2">
              <Database className="w-4 h-4 text-primary" />
              <span>{t("rules.dnsTitle")}</span>
            </h3>

            {/* Auto Adapt DNS by Node Region Switch */}
            <div className="p-3.5 md:p-4 min-h-[48px] rounded-xl bg-secondary/30 border border-border flex items-center justify-between gap-3">
              <div className="min-w-0">
                <span className="text-xs font-semibold block">
                  {t("rules.autoAdaptNodeDns")}
                </span>
                <span className="text-[11px] text-muted-foreground">
                  {t("rules.autoAdaptNodeDnsDesc")}
                </span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={dnsSettings.auto_adapt_node_dns}
                onClick={() =>
                  void handleSaveDns({
                    auto_adapt_node_dns: !dnsSettings.auto_adapt_node_dns,
                  })
                }
                aria-label={t("rules.autoAdaptNodeDns")}
                className="min-h-[44px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
              >
                <span
                  className={`w-11 h-6 rounded-full transition-colors relative flex items-center p-0.5 ${
                    dnsSettings.auto_adapt_node_dns ? "bg-primary" : "bg-secondary"
                  }`}
                >
                  <span
                    className={`w-5 h-5 rounded-full bg-white transition-transform ${
                      dnsSettings.auto_adapt_node_dns ? "translate-x-5" : "translate-x-0"
                    }`}
                  />
                </span>
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5 md:gap-4">
              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1.5 md:mb-1">
                  {t("rules.dnsStrategy")}
                </label>
                <select
                  value={dnsSettings.strategy}
                  onChange={(e) =>
                    handleSaveDns({ strategy: e.target.value as DnsStrategy })
                  }
                  className="w-full min-h-[44px] md:min-h-0 px-3 py-2 rounded-xl bg-secondary/50 border border-border text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                >
                  <option value="prefer_ipv4">Prefer IPv4 (Recommended)</option>
                  <option value="ipv4_only">IPv4 Only</option>
                  <option value="prefer_ipv6">Prefer IPv6</option>
                  <option value="ipv6_only">IPv6 Only</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1.5 md:mb-1">
                  {t("rules.domesticDns")}
                </label>
                <input
                  type="text"
                  value={domesticDnsInput}
                  onChange={(e) => setDomesticDnsInput(e.target.value)}
                  onBlur={() => commitDnsField("domestic_dns")}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.currentTarget.blur();
                    }
                  }}
                  placeholder="223.5.5.5, 119.29.29.29"
                  className="w-full min-h-[44px] md:min-h-0 px-3 py-2 rounded-xl bg-secondary/50 border border-border text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                />
              </div>

              <div className="md:col-span-2">
                <label className="block text-xs font-medium text-muted-foreground mb-1.5 md:mb-1">
                  {t("rules.remoteDns")}
                </label>
                <input
                  type="text"
                  value={remoteDnsInput}
                  onChange={(e) => setRemoteDnsInput(e.target.value)}
                  onBlur={() => commitDnsField("remote_dns")}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.currentTarget.blur();
                    }
                  }}
                  placeholder="https://1.1.1.1/dns-query, https://dns.google/dns-query"
                  className="w-full min-h-[44px] md:min-h-0 px-3 py-2 rounded-xl bg-secondary/50 border border-border text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                />
                {dnsSettings.auto_adapt_node_dns ? (
                  <p className="mt-1.5 text-[11px] text-muted-foreground">
                    {t("rules.remoteDnsAutoHint")}
                  </p>
                ) : (
                  <div className="mt-1.5 flex flex-wrap items-center gap-2">
                    <span className="text-[11px] text-muted-foreground">
                      {t("rules.remoteDnsCnHint")}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        void handleSaveDns({
                          remote_dns: [
                            "https://223.5.5.5/dns-query",
                            "https://1.12.12.12/dns-query",
                          ],
                        })
                      }
                      className="px-2.5 py-1 rounded-lg text-[11px] bg-secondary/60 border border-border hover:bg-secondary transition-colors"
                    >
                      {t("rules.remoteDnsPresetCn")}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void handleSaveDns({
                          remote_dns: [
                            "https://8.8.8.8/dns-query",
                            "https://1.1.1.1/dns-query",
                          ],
                        })
                      }
                      className="px-2.5 py-1 rounded-lg text-[11px] bg-secondary/60 border border-border hover:bg-secondary transition-colors"
                    >
                      {t("rules.remoteDnsPresetGlobal")}
                    </button>
                  </div>
                )}
              </div>
            </div>

            {/* Fake-IP Switch */}
            <div className="p-3.5 md:p-4 min-h-[48px] rounded-xl bg-secondary/30 border border-border flex items-center justify-between gap-3">
              <div className="min-w-0">
                <span className="text-xs font-semibold block">{t("rules.fakeIp")}</span>
                <span className="text-[11px] text-muted-foreground">
                  Address Range: {dnsSettings.fake_ip_range}
                </span>
              </div>
              <button
                type="button"
                onClick={() => handleSaveDns({ fake_ip: !dnsSettings.fake_ip })}
                aria-label={t("rules.fakeIp")}
                className="min-h-[44px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
              >
                <span
                  className={`w-11 h-6 rounded-full transition-colors relative flex items-center p-0.5 ${
                    dnsSettings.fake_ip ? "bg-primary" : "bg-secondary"
                  }`}
                >
                  <span
                    className={`w-5 h-5 rounded-full bg-white transition-transform ${
                      dnsSettings.fake_ip ? "translate-x-5" : "translate-x-0"
                    }`}
                  />
                </span>
              </button>
            </div>

            {/* IPv4-Only Egress Switch */}
            {(() => {
              const ipv4OnlyActive =
                dnsSettings.disable_ipv6 || dnsSettings.strategy === "ipv4_only";
              return (
                <div className="p-3.5 md:p-4 min-h-[48px] rounded-xl bg-secondary/30 border border-border flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <span className="text-xs font-semibold block">
                      {t("rules.ipv4OnlyEgress")}
                    </span>
                    <span className="text-[11px] text-muted-foreground">
                      {t("rules.ipv4OnlyEgressDesc")}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      const next = !ipv4OnlyActive;
                      void handleSaveDns({
                        disable_ipv6: next,
                        strategy: next ? "ipv4_only" : "prefer_ipv4",
                      });
                    }}
                    aria-label={t("rules.ipv4OnlyEgress")}
                    className="min-h-[44px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
                  >
                    <span
                      className={`w-11 h-6 rounded-full transition-colors relative flex items-center p-0.5 ${
                        ipv4OnlyActive ? "bg-primary" : "bg-secondary"
                      }`}
                    >
                      <span
                        className={`w-5 h-5 rounded-full bg-white transition-transform ${
                          ipv4OnlyActive ? "translate-x-5" : "translate-x-0"
                        }`}
                      />
                    </span>
                  </button>
                </div>
              );
            })()}
          </div>
        )
      )}

      {/* Add Rule Modal (lazy-loaded on first open) */}
      {isAddOpen && (
        <LazyModalBoundary onClose={() => setIsAddOpen(false)}>
          <AddRuleModal
            isOpen={isAddOpen}
            onClose={() => setIsAddOpen(false)}
            nextSortOrder={
              rules.reduce((max, r) => Math.max(max, r.sort_order), -1) + 1
            }
            onSuccess={() => {
              fetchAll();
              showToast(
                isConnected ? t("settings.restartNeededHint") : t("rules.ruleAdded")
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
