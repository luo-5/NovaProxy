import { act } from "react";
import { mountHook, deferred, unmountHook } from "../test/mountHook";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import * as ipc from "../lib/ipc";
import { writeClipboardText } from "../lib/clipboard";
import { useTrafficStats } from "../components/TrafficStatsCard";
import { useLogs } from "./logs/useLogs";
import { useRuleSimulation } from "../components/RuleSimulatorPanel";
import { useRules } from "./rules/useRules";

vi.mock("../lib/clipboard", () => ({ writeClipboardText: vi.fn() }));
vi.mock("../lib/ipc", () => ({
  coreStatus: vi.fn(async () => null),
  getAppSettings: async () => null,
  getAppVersion: async () => "",
  getCoreDefaultConfig: vi.fn(async () => ""),
  getEffectiveRuntimeConfig: vi.fn(),
  getLogFiles: async () => [],
  getTelemetrySummary: async () => null,
  coreLogs: async () => [],
  setLiveLogStreamEnabled: async () => undefined,
  onCoreLog: async () => vi.fn(),
  onCoreStatusChange: vi.fn(async () => vi.fn()),
  getRoutingSettings: async () => ({ scene_groups: [] }),
  getDnsSettings: async () => ({
    strategy: "ipv4_only", domestic_dns: ["1.1.1.1"], remote_dns: ["9.9.9.9"],
  }),
  simulateRoutingRule: vi.fn(),
  listRoutingRules: vi.fn(async () => []),
  reorderRoutingRules: vi.fn(),
  upsertRoutingRule: vi.fn(async (rule) => rule),
  deleteRoutingRule: vi.fn(async () => true),
  listGroups: async () => [],
  listNodes: async () => [],
  saveDnsSettings: vi.fn(),
  saveRoutingSettings: vi.fn(),
  sanitizeFrontendDiagnosticText: () => "[redacted]",
  clearTrafficStats: vi.fn(),
  getTrafficStats: vi.fn(),
}));

describe("page IPC response ordering", () => {
  it("reloads the selected time window after clearing without showing a mismatched chart", async () => {
    const clear = deferred<void>();
    const totals = { proxy_up: 0, proxy_down: 0, direct_up: 0, direct_down: 0 };
    vi.mocked(ipc.getTrafficStats).mockImplementation(async (days = 7) => ({
      days: Array.from({ length: days }, (_, i) => ({
        ...totals, date: `2026-12-${String(i + 1).padStart(2, "0")}`,
      })),
      month_key: "2026-12", month_totals: totals, all_time_totals: totals,
    }));
    vi.mocked(ipc.clearTrafficStats).mockReturnValueOnce(clear.promise);
    const state = await mountHook(() => useTrafficStats({ isConnected: false, supportsClashApi: true }));
    expect(state().chart?.days).toHaveLength(7);
    await act(async () => { void state().handleClear(); });
    await act(async () => state().setWindowDays(30));
    expect(state().chart).toBeNull();
    await act(async () => clear.resolve());
    expect(ipc.getTrafficStats).toHaveBeenLastCalledWith(30);
    expect(state().chart?.days).toHaveLength(30);
  });

  it("never displays the previous runtime config after closing and reopening its sheet", async () => {
    const old = deferred<string>();
    vi.mocked(ipc.getEffectiveRuntimeConfig).mockReturnValueOnce(old.promise).mockResolvedValueOnce("new");
    const state = await mountHook(useLogs);
    await act(async () => { void state().handleToggleEffectiveConfig(); });
    await act(async () => state().setShowEffectiveConfig(false));
    await act(async () => { void state().handleToggleEffectiveConfig(); });
    expect(state().effectiveConfigText).toBe("new");
    await act(async () => old.resolve("old"));
    expect(state().effectiveConfigText).toBe("new");
  });

  it("does not copy error text as a configuration", async () => {
    vi.mocked(ipc.getEffectiveRuntimeConfig).mockRejectedValueOnce(new Error("failed"));
    const state = await mountHook(useLogs);
    await act(async () => state().handleToggleEffectiveConfig());
    expect(state().effectiveConfigError).toBe("[redacted]");
    expect(state().effectiveConfigText).toBe("");
    expect(state().loadingEffectiveConfig).toBe(false);
  });

  it("does not arm clipboard feedback timers after unmount", async () => {
    const copied = deferred<void>();
    vi.mocked(writeClipboardText).mockReturnValueOnce(copied.promise);
    const state = await mountHook(useLogs);
    state().handleCopyLogs();
    await unmountHook();
    copied.resolve();
    await copied.promise;
    expect(window.setTimeout).not.toHaveBeenCalled();
  });

  it("keeps the launch core and port edited before the initial status arrives", async () => {
    const initial = deferred<ipc.CoreStatusInfo>();
    vi.mocked(ipc.coreStatus).mockReturnValueOnce(initial.promise);
    const state = await mountHook(useLogs);
    await act(() => {
      state().setSelectedCore("xray");
      state().setCoreManuallySelected(true);
      state().setMixedPortInput("8123");
      state().setMixedPort(8123);
    });
    await act(async () => initial.resolve({
      lifecycle: { state: "running" }, active_core: "mihomo", actual_mixed_port: 9091,
    } as ipc.CoreStatusInfo));
    expect(state().status?.active_core).toBe("mihomo");
    expect([state().selectedCore, state().mixedPortInput, state().mixedPort]).toEqual(["xray", "8123", 8123]);
  });

  it("keeps edits on a status refresh but follows a replacement instance", async () => {
    const current = {
      lifecycle: { state: "running" }, instance_id: 11, active_core: "mihomo", actual_mixed_port: 7891,
    } as ipc.CoreStatusInfo;
    vi.mocked(ipc.coreStatus).mockResolvedValueOnce(current);
    const state = await mountHook(useLogs);
    const notify = vi.mocked(ipc.onCoreStatusChange).mock.lastCall![0];
    expect(state().mixedPortInput).toBe("7891");
    await act(() => {
      state().setSelectedCore("xray");
      state().setCoreManuallySelected(true);
      state().setMixedPortInput("8123");
      state().setMixedPort(8123);
    });
    await act(() => notify({ ...current }));
    expect([state().selectedCore, state().mixedPortInput]).toEqual(["xray", "8123"]);
    await act(() => notify({ ...current, instance_id: 12, actual_mixed_port: 8124 }));
    expect([state().selectedCore, state().mixedPortInput]).toEqual(["mihomo", "8124"]);
    await act(() => notify(current));
    expect([state().status?.instance_id, state().mixedPortInput]).toEqual([12, "8124"]);
  });

  it("keeps an editor draft typed before the default config arrives", async () => {
    const initial = deferred<string>();
    vi.mocked(ipc.getCoreDefaultConfig).mockReturnValueOnce(initial.promise);
    const state = await mountHook(useLogs);
    await act(async () => {
      state().setConfigText("draft");
      state().setConfigEdited(true);
    });
    await act(async () => initial.resolve("default"));
    expect(state().configText).toBe("draft");
  });

  it("invalidates pending and completed simulations when any input changes", async () => {
    const old = deferred<ipc.RuleSimulationResult>();
    const sample: ipc.RuleSimulationResult = {
      normalized_host: "new.test", detected_kind: "domain", resolved_port: null,
      final_action: "direct", resolved_target_label: "DIRECT", matched_rule_source: "mode",
      matched_rule_summary: "Global Direct Mode", matched_rule_id: null, ruleset_caveats: [], trace: [],
    };
    vi.mocked(ipc.simulateRoutingRule).mockReturnValueOnce(old.promise).mockResolvedValue(sample);
    const state = await mountHook(useRuleSimulation);
    await act(async () => state().setQuery("old.test"));
    await act(async () => { void state().handleSimulate(); });
    expect(state().running).toBe(true);
    await act(async () => state().setQuery("new.test"));
    expect(state().running).toBe(false);
    await act(async () => state().handleSimulate());
    await act(async () => old.resolve({ ...sample, normalized_host: "old.test" }));
    expect(state().simulation?.result.normalized_host).toBe("new.test");
    await act(async () => state().setProcessName("browser"));
    expect(state().simulation).toBeNull();
    await act(async () => state().handleSimulate());
    await act(async () => state().setPortInput("443"));
    expect(state().simulation).toBeNull();
  });

  const orderedRules = (): ipc.RuleItem[] => ["a", "b", "c"].map((id, sort_order) => ({
    id, sort_order, enabled: true, description: null, pattern: id + ".test",
    rule_type: "domain", action: { type: "block" },
  }));

  it("keeps the SQLite priority when toggling a rule after a move", async () => {
    vi.mocked(ipc.listRoutingRules).mockResolvedValueOnce(orderedRules());
    const state = await mountHook(useRules);
    await act(() => state().handleMoveRule(1, "up"));
    await act(() => state().handleToggleRuleEnabled(state().rules[0]));
    expect(ipc.upsertRoutingRule).toHaveBeenCalledWith(expect.objectContaining({
      id: "b", enabled: false, sort_order: 0,
    }));
  });

  it("a failed move cannot undo a later deletion or write a speculative priority", async () => {
    const pending = deferred<void>();
    vi.mocked(ipc.listRoutingRules).mockResolvedValueOnce(orderedRules());
    vi.mocked(ipc.reorderRoutingRules).mockReturnValueOnce(pending.promise.then(() => {
      throw new Error("order rejected");
    }));
    const state = await mountHook(useRules);
    await act(() => { void state().handleMoveRule(1, "up"); });
    await act(() => {
      void state().handleToggleRuleEnabled(state().rules[0]);
      void state().handleDeleteRule("c");
    });
    await act(async () => pending.resolve());
    expect(state().rules.map((rule) => [rule.id, rule.enabled])).toEqual([["a", true], ["b", false]]);
    expect(ipc.upsertRoutingRule).toHaveBeenCalledWith(expect.objectContaining({
      id: "b", enabled: false, sort_order: 1,
    }));
  });

  it("finds rule types by their translated labels or original codes", async () => {
    vi.mocked(ipc.listRoutingRules).mockResolvedValueOnce([{
      id: "geo", rule_type: "geo_site", pattern: "cn", action: { type: "block" },
      enabled: true, description: null, sort_order: 0,
    }]);
    const state = await mountHook(useRules);
    for (const q of ["域名规则集", "geo_site"]) {
      await act(async () => state().setSearchQuery(q));
      expect(state().filteredRules.map((r) => r.id)).toEqual(["geo"]);
    }
  });

  it("ignores an old rules snapshot after a newer reload completes", async () => {
    const initial = deferred<ipc.RuleItem[]>();
    vi.mocked(ipc.listRoutingRules).mockReturnValueOnce(initial.promise);
    const state = await mountHook(useRules);
    await act(async () => state().fetchAll());
    await act(async () => initial.resolve([{
      id: "deleted", rule_type: "domain", pattern: "example.org", action: { type: "block" },
      enabled: true, description: null, sort_order: 0,
    }]));
    expect(state().rules).toEqual([]);
  });

  it("does not replace a new mirror address with the previous save response", async () => {
    const saved = deferred<ipc.RoutingSettings>();
    vi.mocked(ipc.saveRoutingSettings).mockReturnValueOnce(saved.promise);
    const state = await mountHook(useRules);
    await act(async () => state().setRulesetMirrorInput("https://old.example.org"));
    await act(async () => { void state().handleSaveRulesetMirror(); });
    await act(async () => state().setRulesetMirrorInput("https://new.example.org"));
    await act(async () => saved.resolve(state().routingSettings!));
    expect(state().rulesetMirrorInput).toBe("https://new.example.org");
  });

  it("keeps DNS field edits made while a save is in flight", async () => {
    const saved = deferred<ipc.DnsSettings>();
    vi.mocked(ipc.saveDnsSettings).mockReturnValueOnce(saved.promise);
    const state = await mountHook(useRules);
    await act(async () => state().setDomesticDnsInput("8.8.8.8"));
    await act(async () => state().commitDnsField("domestic_dns"));
    await act(async () => {
      state().setDomesticDnsInput("8.8.4.4");
      state().setRemoteDnsInput("1.0.0.1");
    });
    await act(async () => saved.resolve(state().dnsSettings!));
    expect(state().domesticDnsInput).toBe("8.8.4.4");
    expect(state().remoteDnsInput).toBe("1.0.0.1");
  });
});
