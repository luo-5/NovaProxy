import { ruleTypeLabel } from "../../lib/rulePresentation";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import {
  getRoutingSettings, saveRoutingSettings, listRoutingRules, upsertRoutingRule,
  deleteRoutingRule, reorderRoutingRules, getDnsSettings, saveDnsSettings,
  listGroups, listNodes,
  type RoutingSettings, type RuleItem, type DnsSettings, type DnsStrategy,
  type NodeGroup, type ProxyNode,
} from "../../lib/ipc";
import { reorderItemsById, reorderItemsByIndex } from "../../lib/listHelpers";
import { useAppStore } from "../../stores/appStore";
import { getSceneDisplayName } from "../../components/SceneRoutingPanel";
import { toast } from "../../lib/toastStore";
import { useIsMoonlitSketch } from "../../components/SkinDecor";

export function useRules() {
  const { t } = useTranslation();
  const { isConnected, coreStatus, appSettings } = useAppStore(
    useShallow((s) => ({
      isConnected: s.isConnected,
      coreStatus: s.coreStatus,
      appSettings: s.appSettings,
    }))
  );
  const ruleSimulatorEnabled = Boolean(appSettings?.rule_simulator_enabled);
  const supportsClashApi = !isConnected || (coreStatus?.supports_clash_api ?? true);
  const isMoonlit = useIsMoonlitSketch();

  const [routingSettings, setRoutingSettings] = useState<RoutingSettings | null>(null);
  const routingSettingsRef = useRef<RoutingSettings | null>(null);
  const routingSaveQueueRef = useRef<Promise<void>>(Promise.resolve());
  const [dnsSettings, setDnsSettings] = useState<DnsSettings | null>(null);
  const dnsSettingsRef = useRef<DnsSettings | null>(null);
  const dnsSaveQueueRef = useRef<Promise<void>>(Promise.resolve());
  const prevNonIpv4StrategyRef = useRef<DnsStrategy>("prefer_ipv4");
  const [rules, setRules] = useState<RuleItem[]>([]);
  // Each write starts from the last committed list, even if an optimistic move failed.
  const ruleQueue = useRef(Promise.resolve<RuleItem[]>([]));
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
  const [policyGroupMap, setPolicyGroupMap] = useState<Map<string, NodeGroup>>(() => new Map());
  const [nodeMap, setNodeMap] = useState<Map<string, ProxyNode>>(() => new Map());

  const computePolicyGroupTag = async (groupId: string): Promise<string | null> => {
    try {
      if (!globalThis.crypto?.subtle) return null;
      const digest = await globalThis.crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(groupId)
      );
      const hex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      return `grp-${hex}`;
    } catch {
      return null;
    }
  };

  const fetchSeq = useRef(0);
  const fetchAll = async () => {
    const seq = ++fetchSeq.current;
    try {
      setLoadError(null);
      const writes = ruleQueue.current;
      const [rSettings, dSettings, rRules, fetchedGroups, fetchedNodes] = await Promise.all([
        getRoutingSettings(),
        getDnsSettings(),
        writes.then(() => listRoutingRules()),
        listGroups(true).catch(() => [] as NodeGroup[]),
        listNodes().catch(() => [] as ProxyNode[]),
      ]);
      if (seq !== fetchSeq.current) return;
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
      if (writes === ruleQueue.current) {
        ruleQueue.current = Promise.resolve(rRules);
        setRules(rRules);
      }

      const nextNodes = new Map<string, ProxyNode>();
      for (const n of fetchedNodes) {
        nextNodes.set(n.id, n);
      }
      setNodeMap(nextNodes);

      const nextGroups = new Map<string, NodeGroup>();
      await Promise.all(
        fetchedGroups.map(async (g) => {
          nextGroups.set(g.id, g);
          if (g.is_user_defined) {
            const tag = await computePolicyGroupTag(g.id);
            if (tag) nextGroups.set(tag, g);
          }
        })
      );
      if (seq === fetchSeq.current) setPolicyGroupMap(nextGroups);
    } catch (err) {
      if (seq === fetchSeq.current) setLoadError(String(err));
    }
  };

  useEffect(() => {
    void fetchAll();
    return () => { fetchSeq.current += 1; };
  }, []);

  const showToast = (msg: string, tone: "info" | "success" | "warn" | "error" = "info") => {
    toast.show({ message: msg, tone });
  };

  const enqueueRuleWrite = async (write: (current: RuleItem[]) => Promise<RuleItem[]>) => {
    const seq = fetchSeq.current;
    const operation = ruleQueue.current.then(async (current) => {
      try {
        return await write(current);
      } catch (err) {
        if (seq === fetchSeq.current) showToast(String(err), "error");
        return current;
      }
    });
    ruleQueue.current = operation;
    const committed = await operation;
    if (seq === fetchSeq.current && operation === ruleQueue.current) setRules(committed);
  };

  const handleToggleRuleEnabled = (rule: RuleItem) => {
    const enabled = !rule.enabled;
    setRules((prev) => prev.map((r) => r.id === rule.id ? { ...r, enabled } : r));
    return enqueueRuleWrite(async (current) => {
      const target = current.find((r) => r.id === rule.id);
      if (!target) return current;
      const saved = await upsertRoutingRule({ ...target, enabled });
      showToast(enabled ? t("rules.ruleEnabled") : t("rules.ruleDisabled"), "success");
      return current.map((r) => r.id === rule.id ? saved : r);
    });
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
    const targetId = (rule.action.target ?? "").trim();
    const lowerTarget = targetId.toLowerCase();
    if (lowerTarget === "direct") {
      return {
        label: t("rules.actionDirect"),
        style: "sketch-badge-green",
        searchText: `direct ${t("rules.actionDirect")}`,
      };
    }
    if (lowerTarget === "block" || lowerTarget === "reject") {
      return {
        label: t("rules.actionBlock"),
        style: "sketch-badge-red",
        searchText: `block reject ${t("rules.actionBlock")}`,
      };
    }
    if (lowerTarget === "auto") {
      return {
        label: t("common.auto"),
        style: "sketch-badge-blue",
        searchText: `tag auto ${t("common.auto")}`,
      };
    }
    if (!targetId || lowerTarget === "proxy") {
      return {
        label: t("rules.actionProxy"),
        style: "sketch-badge-blue",
        searchText: `proxy ${t("rules.actionProxy")}`,
      };
    }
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
    const matchedGroup = policyGroupMap.get(targetId);
    if (matchedGroup) {
      const groupHasMembers = !matchedGroup.is_user_defined || matchedGroup.node_ids.length > 0;
      return {
        label: matchedGroup.name,
        style: groupHasMembers ? "sketch-badge-blue" : "sketch-badge-amber",
        searchText: `tag group ${targetId} ${matchedGroup.id} ${matchedGroup.name}`,
      };
    }
    const matchedNode = nodeMap.get(targetId);
    if (matchedNode) {
      return {
        label: matchedNode.name,
        style: "sketch-badge-blue",
        searchText: `tag node ${targetId} ${matchedNode.name}`,
      };
    }
    return {
      label: `${targetId} (${t("rules.inactiveSceneSuffix")})`,
      style: "sketch-badge-amber",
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
          ruleTypeLabel(r.rule_type, t).toLowerCase().includes(q) ||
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
      (saved) => setRulesetMirrorInput((current) =>
        current === rulesetMirrorInput ? saved.ruleset_mirror_base ?? "" : current
      )
    );
  };

  const persistRuleOrder = (nextRules: RuleItem[]) => {
    const ordered = nextRules.map((rule, sort_order) => ({ ...rule, sort_order }));
    setRules(ordered);
    return enqueueRuleWrite(async (current) => {
      await reorderRoutingRules(ordered.map((r) => r.id));
      const committed = new Map(current.map((r) => [r.id, r]));
      return ordered.map((rule) => ({
        ...(committed.get(rule.id) ?? rule), sort_order: rule.sort_order,
      }));
    });
  };

  // Move rule up or down (keyboard / button accessible fallback)
  const handleMoveRule = async (index: number, direction: "up" | "down") => {
    const targetIdx = direction === "up" ? index - 1 : index + 1;
    if (targetIdx < 0 || targetIdx >= rules.length) return;
    const next = reorderItemsByIndex(rules, index, targetIdx);
    await persistRuleOrder(next);
  };

  // Drag-and-drop drop handler
  const handleDropOnRule = async (targetId: string) => {
    const sourceId = draggingId;
    setDraggingId(null);
    setDragOverId(null);
    if (!sourceId || sourceId === targetId) return;
    const next = reorderItemsById(rules, sourceId, targetId);
    await persistRuleOrder(next);
  };

  // Delete rule
  const handleDeleteRule = (id: string) => enqueueRuleWrite(async (current) => {
    await deleteRoutingRule(id);
    showToast(t("rules.ruleDeleted"));
    return current.filter((r) => r.id !== id);
  });

  // Save DNS settings (serialized through dnsSettingsRef to prevent blur + click races)
  const handleSaveDns = (partial: Partial<DnsSettings>) => {
    // A blur can save one field while the user is already typing into either field.
    const syncSubmittedFields = (settings: DnsSettings) => {
      if (partial.domestic_dns) {
        setDomesticDnsInput((current) =>
          current === domesticDnsInput ? settings.domestic_dns.join(", ") : current
        );
      }
      if (partial.remote_dns) {
        setRemoteDnsInput((current) =>
          current === remoteDnsInput ? settings.remote_dns.join(", ") : current
        );
      }
    };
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
        syncSubmittedFields(saved);
        const nextIpv6 = !(saved.disable_ipv6 || saved.strategy === "ipv4_only");
        const latestApp = useAppStore.getState().appSettings;
        if (latestApp && latestApp.ipv6 !== nextIpv6) {
          useAppStore.getState().setAppSettings({ ...latestApp, ipv6: nextIpv6 });
        }
        showToast(
          isConnected ? t("settings.restartNeededHint") : t("rules.dnsSaved")
        );
      } catch (err) {
        dnsSettingsRef.current = base;
        setDnsSettings(base);
        syncSubmittedFields(base);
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
      if (field === "domestic_dns") setDomesticDnsInput(current.domestic_dns.join(", "));
      else setRemoteDnsInput(current.remote_dns.join(", "));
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

  return {
    t, isConnected, ruleSimulatorEnabled, supportsClashApi, isMoonlit,
    routingSettings, setRoutingSettings, routingSettingsRef, dnsSettings,
    prevNonIpv4StrategyRef, rules, activeTab, setActiveTab, isAddOpen, setIsAddOpen,
    editingRule, setEditingRule, searchQuery, setSearchQuery, pendingDeleteRuleId,
    setPendingDeleteRuleId, loadError, draggingId, setDraggingId, dragOverId,
    setDragOverId, domesticDnsInput, setDomesticDnsInput, remoteDnsInput,
    setRemoteDnsInput, rulesetMirrorInput, setRulesetMirrorInput, fetchAll, showToast,
    handleToggleRuleEnabled, getRuleActionPresentation, isSearchingRules, filteredRules,
    isDomesticDirty, isRemoteDirty, handleToggleBuiltin, handleSaveRulesetMirror,
    handleMoveRule, handleDropOnRule, handleDeleteRule, handleSaveDns, commitDnsField,
  } as const;
}

export type RulesState = ReturnType<typeof useRules>;
