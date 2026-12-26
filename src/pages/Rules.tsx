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
  Pencil,
  Search,
  X,
} from "../components/icons/SketchIcons";
import {
  getRoutingSettings,
  saveRoutingSettings,
  listRoutingRules,
  upsertRoutingRule,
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
import { SceneRoutingPanel, getSceneDisplayName } from "../components/SceneRoutingPanel";
import { RuleSimulatorPanel } from "../components/RuleSimulatorPanel";
import { toast } from "../lib/toastStore";
import { isImeComposing } from "../lib/shortcuts";
import {
  SkinCornerOrnaments,
  SkinDivider,
  SkinIcon,
  SkinOrnament,
  SkinPageBanner,
  useDraftingKicker,
  useIsMoonlitSketch,
} from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";

const AddRuleModal = lazy(() =>
  import("../components/AddRuleModal").then((m) => ({ default: m.AddRuleModal }))
);

export const Rules: React.FC = () => {
  const { t } = useTranslation();
  const { isConnected, coreStatus, appSettings } = useAppStore();
  const ruleSimulatorEnabled = Boolean(appSettings?.rule_simulator_enabled);
  const supportsClashApi = !isConnected || (coreStatus?.supports_clash_api ?? true);
  const isMoonlit = useIsMoonlitSketch();
  const pageKicker = useDraftingKicker("FIG. 04 / FLOW CHART", "PLATE — 04 · ROUTING RULES");

  const [routingSettings, setRoutingSettings] = useState<RoutingSettings | null>(null);
  const routingSettingsRef = useRef<RoutingSettings | null>(null);
  const routingSaveQueueRef = useRef<Promise<void>>(Promise.resolve());
  const [dnsSettings, setDnsSettings] = useState<DnsSettings | null>(null);
  const dnsSettingsRef = useRef<DnsSettings | null>(null);
  const dnsSaveQueueRef = useRef<Promise<void>>(Promise.resolve());
  const prevNonIpv4StrategyRef = useRef<DnsStrategy>("prefer_ipv4");
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [activeTab, setActiveTab] = useState<"routing" | "dns">("routing");
  const [isAddOpen, setIsAddOpen] = useState<boolean>(false);
  const [editingRule, setEditingRule] = useState<RuleItem | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [pendingDeleteRuleId, setPendingDeleteRuleId] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [dragOverId, setDragOverId] = useState<string | null>(null);
  const [domesticDnsInput, setDomesticDnsInput] = useState<string>("");
  const [remoteDnsInput, setRemoteDnsInput] = useState<string>("");
  const [rulesetMirrorInput, setRulesetMirrorInput] = useState<string>("");

  const fetchAll = async () => {
    try {
      setLoadError(null);
      const [rSettings, dSettings, rRules] = await Promise.all([
        getRoutingSettings(),
        getDnsSettings(),
        listRoutingRules(),
      ]);
      routingSettingsRef.current = rSettings;
      setRoutingSettings(rSettings);
      setRulesetMirrorInput(rSettings.ruleset_mirror_base ?? "");
      dnsSettingsRef.current = dSettings;
      if (dSettings.strategy !== "ipv4_only") {
        prevNonIpv4StrategyRef.current = dSettings.strategy;
      }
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
  }, []);

  const showToast = (msg: string, tone: "info" | "success" | "warn" | "error" = "info") => {
    toast.show({ message: msg, tone });
  };

  const handleToggleRuleEnabled = async (rule: RuleItem) => {
    const next = { ...rule, enabled: !rule.enabled };
    setRules((prev) => prev.map((r) => (r.id === rule.id ? next : r)));
    try {
      await upsertRoutingRule(next);
      showToast(
        next.enabled ? t("rules.ruleEnabled") : t("rules.ruleDisabled"),
        "success"
      );
    } catch (err) {
      setRules((prev) => prev.map((r) => (r.id === rule.id ? rule : r)));
      showToast(String(err), "error");
    }
  };

  const getRuleActionPresentation = (rule: RuleItem): { label: string; style: string; searchText: string } => {
    if (rule.action.type === "proxy") {
      return {
        label: t("rules.actionProxy"),
        style: "sketch-badge-blue",
        searchText: `proxy ${t("rules.actionProxy")}`,
      };
    }
    if (rule.action.type === "direct") {
      return {
        label: t("rules.actionDirect"),
        style: "sketch-badge-green",
        searchText: `direct ${t("rules.actionDirect")}`,
      };
    }
    if (rule.action.type === "block") {
      return {
        label: t("rules.actionBlock"),
        style: "sketch-badge-red",
        searchText: `block reject ${t("rules.actionBlock")}`,
      };
    }
    const targetId = rule.action.target ?? "";
    const matchedScene = routingSettings?.scene_groups?.find((g) => g.id === targetId);
    const sceneActive = Boolean(routingSettings?.scene_routing_enabled && matchedScene?.enabled);
    if (matchedScene) {
      const displayName = getSceneDisplayName(matchedScene, t);
      return {
        label: sceneActive
          ? displayName
          : `${displayName} (${t("rules.inactiveSceneSuffix")})`,
        style: sceneActive ? "sketch-badge-blue" : "sketch-badge-amber",
        searchText: `tag scene ${targetId} ${matchedScene.name} ${displayName}`,
      };
    }
    return {
      label: targetId
        ? `${targetId} (${t("rules.inactiveSceneSuffix")})`
        : t("rules.actionProxy"),
      style: targetId ? "sketch-badge-amber" : "sketch-badge-blue",
      searchText: `tag scene ${targetId}`,
    };
  };

  const isSearchingRules = searchQuery.trim().length > 0;
  const filteredRules = isSearchingRules
    ? rules.filter((r) => {
        const q = searchQuery.trim().toLowerCase();
        const actionInfo = getRuleActionPresentation(r);
        return (
          r.pattern.toLowerCase().includes(q) ||
          r.rule_type.toLowerCase().includes(q) ||
          actionInfo.searchText.toLowerCase().includes(q)
        );
      })
    : rules;

  const isDomesticDirty = Boolean(
    dnsSettings && domesticDnsInput.trim() !== dnsSettings.domestic_dns.join(", ")
  );
  const isRemoteDirty = Boolean(
    dnsSettings && remoteDnsInput.trim() !== dnsSettings.remote_dns.join(", ")
  );

  // Serialize full-object routing saves against routingSettingsRef so rapid toggles never clobber
  const enqueueRoutingSave = (
    updater: (base: RoutingSettings) => RoutingSettings,
    onSaved?: (saved: RoutingSettings) => void
  ) => {
    const run = async () => {
      const base = routingSettingsRef.current;
      if (!base) return;
      const updated = updater(base);
      routingSettingsRef.current = updated;
      setRoutingSettings(updated);
      try {
        const saved = await saveRoutingSettings(updated);
        routingSettingsRef.current = saved;
        setRoutingSettings(saved);
        onSaved?.(saved);
        showToast(
          isConnected ? t("settings.restartNeededHint") : t("rules.routingSaved")
        );
      } catch (err) {
        routingSettingsRef.current = base;
        setRoutingSettings(base);
        showToast(String(err), "error");
      }
    };
    routingSaveQueueRef.current = routingSaveQueueRef.current.then(run, run);
    return routingSaveQueueRef.current;
  };

  // Toggle built-in rules
  const handleToggleBuiltin = async (key: "private_direct" | "cn_direct" | "ads_block") => {
    if (!routingSettingsRef.current) return;
    await enqueueRoutingSave((base) => ({ ...base, [key]: !base[key] }));
  };

  const handleSaveRulesetMirror = async () => {
    if (!routingSettingsRef.current) return;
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
    await enqueueRoutingSave(
      (base) => ({
        ...base,
        ruleset_mirror_base: trimmed || null,
      }),
      (saved) => setRulesetMirrorInput(saved.ruleset_mirror_base ?? "")
    );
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
          {/* Built-in Presets Card */}
          {routingSettings && (
            <div className="sketch-card relative isolate p-4 md:p-6 space-y-3 md:space-y-4">
              <SkinCornerOrnaments variant="lace" positions="diagonal" />
              <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
                <Sliders className="w-4 h-4 text-primary" />
                <span>{t("rules.systemRules")}</span>
              </h3>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 md:gap-4">
                {/* 1. Bypass Private IPs */}
                <button
                  type="button"
                  aria-pressed={routingSettings.private_direct}
                  onClick={() => handleToggleBuiltin("private_direct")}
                  className={`sketch-card-flat min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                    routingSettings.private_direct
                      ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)]"
                      : "bg-secondary/45 border-[color:var(--control-line)]"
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
                    className={`w-5 h-5 rounded-sketch-control border flex items-center justify-center shrink-0 md:mt-0.5 ${
                      routingSettings.private_direct
                        ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)]"
                        : "bg-secondary border-[color:var(--control-line)] text-transparent"
                    }`}
                  >
                    {routingSettings.private_direct && <Check className="w-3.5 h-3.5" />}
                  </div>
                </button>

                {/* 2. Direct Mainland */}
                <button
                  type="button"
                  aria-pressed={routingSettings.cn_direct}
                  onClick={() => handleToggleBuiltin("cn_direct")}
                  className={`sketch-card-flat min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                    routingSettings.cn_direct
                      ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)]"
                      : "bg-secondary/45 border-[color:var(--control-line)]"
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
                    className={`w-5 h-5 rounded-sketch-control border flex items-center justify-center shrink-0 md:mt-0.5 ${
                      routingSettings.cn_direct
                        ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)]"
                        : "bg-secondary border-[color:var(--control-line)] text-transparent"
                    }`}
                  >
                    {routingSettings.cn_direct && <Check className="w-3.5 h-3.5" />}
                  </div>
                </button>

                {/* 3. Block Ads */}
                <button
                  type="button"
                  aria-pressed={routingSettings.ads_block}
                  onClick={() => handleToggleBuiltin("ads_block")}
                  className={`sketch-card-flat min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                    routingSettings.ads_block
                      ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)]"
                      : "bg-secondary/45 border-[color:var(--control-line)]"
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
                    className={`w-5 h-5 rounded-sketch-control border flex items-center justify-center shrink-0 md:mt-0.5 ${
                      routingSettings.ads_block
                        ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)]"
                        : "bg-secondary border-[color:var(--control-line)] text-transparent"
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
                        if (e.key === "Enter" && !isImeComposing(e)) {
                          e.preventDefault();
                          void handleSaveRulesetMirror();
                        }
                      }}
                      placeholder="https://example.com/hy2-panel/rulesets"
                      className="sketch-input flex-1 min-w-0 px-3 py-2 text-xs font-mono"
                    />
                    <button
                      type="button"
                      onClick={handleSaveRulesetMirror}
                      className="sketch-btn sketch-btn-primary px-3.5 py-2 text-xs shrink-0"
                    >
                      {t("rules.saveMirror")}
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Moonlit Sketch only: ribbon-bow divider between the two rule sections. */}
          {isMoonlit && <SkinDivider variant="bow" className="h-5 -my-1 md:-my-2" />}
          {routingSettings && (
            <SceneRoutingPanel
              routingSettings={routingSettings}
              onChange={(next) => {
                routingSettingsRef.current = next;
                setRoutingSettings(next);
              }}
              isConnected={isConnected}
              supportsClashApi={supportsClashApi}
            />
          )}
          {ruleSimulatorEnabled && <RuleSimulatorPanel />}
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
                    if (e.key === "Escape") {
                      if (searchQuery) {
                        e.preventDefault();
                        setSearchQuery("");
                      } else {
                        e.currentTarget.blur();
                      }
                    }
                  }}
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
                          {rule.rule_type}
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
        </div>
      ) : (
        /* DNS & Anti-Leak Tab */
        dnsSettings && (
          <div className="sketch-card p-4 md:p-6 space-y-4 md:space-y-6">
            <h3 className="font-semibold text-sm flex items-center gap-2">
              <Database className="w-4 h-4 text-primary" />
              <span>{t("rules.dnsTitle")}</span>
            </h3>

            {/* Auto Adapt DNS by Node Region Switch */}
            <div className="sketch-card-flat p-3.5 md:p-4 min-h-[48px] flex items-center justify-between gap-3">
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
                  aria-hidden="true"
                  className="sketch-toggle"
                  data-state={dnsSettings.auto_adapt_node_dns ? "checked" : "unchecked"}
                />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5 md:gap-4">
              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1.5 md:mb-1">
                  {t("rules.dnsStrategy")}
                </label>
                <select
                  value={dnsSettings.disable_ipv6 ? "ipv4_only" : dnsSettings.strategy}
                  disabled={dnsSettings.disable_ipv6}
                  onChange={(e) => {
                    const nextStrategy = e.target.value as DnsStrategy;
                    if (nextStrategy !== "ipv4_only") {
                      prevNonIpv4StrategyRef.current = nextStrategy;
                    }
                    void handleSaveDns({ strategy: nextStrategy });
                  }}
                  className="sketch-input w-full min-h-[44px] md:min-h-0 px-3 pr-7 py-2 text-xs whitespace-nowrap disabled:opacity-60 disabled:cursor-not-allowed"
                >
                  <option value="prefer_ipv4">{t("rules.dnsStrategyPreferIpv4")}</option>
                  <option value="ipv4_only">{t("rules.dnsStrategyIpv4Only")}</option>
                  <option value="prefer_ipv6">{t("rules.dnsStrategyPreferIpv6")}</option>
                  <option value="ipv6_only">{t("rules.dnsStrategyIpv6Only")}</option>
                </select>
              </div>

              <div>
                <div className="flex items-center justify-between gap-2 mb-1.5 md:mb-1">
                  <label className="block text-xs font-medium text-muted-foreground">
                    {t("rules.domesticDns")}
                  </label>
                  {isDomesticDirty && (
                    <span className="text-[10px] text-[color:var(--sketch-amber-ink)] font-medium">
                      {t("rules.dnsDirtyHint")}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={domesticDnsInput}
                    onChange={(e) => setDomesticDnsInput(e.target.value)}
                    onBlur={() => commitDnsField("domestic_dns")}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !isImeComposing(e)) {
                        e.currentTarget.blur();
                      }
                    }}
                    placeholder="223.5.5.5, 119.29.29.29"
                    className="sketch-input flex-1 min-w-0 min-h-[44px] md:min-h-0 px-3 py-2 text-xs font-mono"
                  />
                  {isDomesticDirty && (
                    <button
                      type="button"
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => commitDnsField("domestic_dns")}
                      className="sketch-btn sketch-btn-primary px-2.5 py-2 text-xs shrink-0"
                    >
                      {t("rules.saveDns")}
                    </button>
                  )}
                </div>
              </div>

              <div className="md:col-span-2">
                <div className="flex items-center justify-between gap-2 mb-1.5 md:mb-1">
                  <label className="block text-xs font-medium text-muted-foreground">
                    {t("rules.remoteDns")}
                  </label>
                  {isRemoteDirty && (
                    <span className="text-[10px] text-[color:var(--sketch-amber-ink)] font-medium">
                      {t("rules.dnsDirtyHint")}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={remoteDnsInput}
                    onChange={(e) => setRemoteDnsInput(e.target.value)}
                    onBlur={() => commitDnsField("remote_dns")}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !isImeComposing(e)) {
                        e.currentTarget.blur();
                      }
                    }}
                    placeholder="https://1.1.1.1/dns-query, https://dns.google/dns-query"
                    className="sketch-input flex-1 min-w-0 min-h-[44px] md:min-h-0 px-3 py-2 text-xs font-mono"
                  />
                  {isRemoteDirty && (
                    <button
                      type="button"
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => commitDnsField("remote_dns")}
                      className="sketch-btn sketch-btn-primary px-2.5 py-2 text-xs shrink-0"
                    >
                      {t("rules.saveDns")}
                    </button>
                  )}
                </div>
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
                      className="sketch-btn px-2.5 py-1 text-[11px]"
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
                      className="sketch-btn px-2.5 py-1 text-[11px]"
                    >
                      {t("rules.remoteDnsPresetGlobal")}
                    </button>
                  </div>
                )}
              </div>
            </div>

            {/* Fake-IP Switch */}
            <div className="sketch-card-flat p-3.5 md:p-4 min-h-[48px] flex items-center justify-between gap-3">
              <div className="min-w-0">
                <span className="text-xs font-semibold block">{t("rules.fakeIp")}</span>
                <span className="text-[11px] text-muted-foreground">
                  {t("rules.fakeIpRangeLabel", { range: dnsSettings.fake_ip_range })}
                </span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={dnsSettings.fake_ip}
                onClick={() => handleSaveDns({ fake_ip: !dnsSettings.fake_ip })}
                aria-label={t("rules.fakeIp")}
                className="min-h-[44px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
              >
                <span
                  aria-hidden="true"
                  className="sketch-toggle"
                  data-state={dnsSettings.fake_ip ? "checked" : "unchecked"}
                />
              </button>
            </div>

            {/* IPv4-Only Egress Switch */}
            {(() => {
              const ipv4OnlyActive =
                dnsSettings.disable_ipv6 || dnsSettings.strategy === "ipv4_only";
              return (
                <div className="sketch-card-flat p-3.5 md:p-4 min-h-[48px] flex items-center justify-between gap-3">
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
                    role="switch"
                    aria-checked={ipv4OnlyActive}
                    onClick={() => {
                      const next = !ipv4OnlyActive;
                      if (next && dnsSettings.strategy !== "ipv4_only") {
                        prevNonIpv4StrategyRef.current = dnsSettings.strategy;
                      }
                      const restoredStrategy =
                        prevNonIpv4StrategyRef.current !== "ipv4_only"
                          ? prevNonIpv4StrategyRef.current
                          : "prefer_ipv4";
                      void handleSaveDns({
                        disable_ipv6: next,
                        strategy: next ? "ipv4_only" : restoredStrategy,
                      });
                    }}
                    aria-label={t("rules.ipv4OnlyEgress")}
                    className="min-h-[44px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
                  >
                    <span
                      aria-hidden="true"
                      className="sketch-toggle"
                      data-state={ipv4OnlyActive ? "checked" : "unchecked"}
                    />
                  </button>
                </div>
              );
            })()}
          </div>
        )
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
