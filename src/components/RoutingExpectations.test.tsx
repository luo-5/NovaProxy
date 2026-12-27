import { act, useState } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import { mountHook, deferred, unmountHook } from "../test/mountHook";
import type { RoutingExpectation, RoutingExpectationResult, RuleItem } from "../lib/ipc";
import { RuleSimulatorPanel, useRuleSimulation } from "./RuleSimulatorPanel";
import { useRoutingExpectations } from "./RoutingExpectations";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke, addPluginListener: vi.fn() }));

const sample: RoutingExpectation = {
  id: "first", target: "corp.example", port: 443, proto: "tcp",
  expected_action: "proxy", expected_target_group: "Office", note: "Work",
};
const match: RoutingExpectationResult = {
  id: sample.id, expectation: sample, verdict: "matched", actual_action: "proxy",
  actual_source: "custom_rule", actual_group: "Office", offline_only: true, reason: "matched",
};

describe("local routing expectations", () => {
  it("opens only on demand and does not list, simulate or diagnose on render", async () => {
    const panel = renderToStaticMarkup(<RuleSimulatorPanel />);
    expect(panel).not.toContain("corp.example");
    expect(invoke).not.toHaveBeenCalled();
    const state = await mountHook(() => useRoutingExpectations({}));
    expect(invoke).not.toHaveBeenCalled();
    invoke.mockResolvedValueOnce([sample]);
    await act(async () => state().toggle());
    expect(invoke.mock.calls).toEqual([["list_routing_expectations"]]);
    expect(state().items).toEqual([sample]);
    expect(state().results).toBeNull();
  });

  it("validates port and trims form inputs, serializes submissions and clears results on removal", async () => {
    const state = await mountHook(() => useRoutingExpectations({}));
    const data = new FormData();
    for (const [name, value] of Object.entries({
      target: " corp.example ", port: "443x", proto: "tcp", action: "proxy", group: " Office ", note: " Work ",
    })) data.set(name, value);
    await act(async () => state().add(data));
    expect(state().error).toBe("ruleSimulator.invalidPort");
    expect(invoke).not.toHaveBeenCalled();
    data.set("port", "443");
    const waiting = deferred<RoutingExpectation[]>();
    invoke.mockReturnValueOnce(waiting.promise);
    await act(async () => {
      void state().add(data);
      void state().add(data);
    });
    expect(invoke.mock.calls).toEqual([["add_routing_expectation", { input: { ...sample, id: "" } }]]);
    await act(async () => waiting.resolve([sample]));
    invoke.mockResolvedValueOnce([match]);
    await act(() => state().check());
    expect(invoke).toHaveBeenLastCalledWith("check_routing_expectations");
    expect(state().results).toEqual([match]);
    invoke.mockResolvedValueOnce([]);
    await act(() => state().remove(sample.id));
    expect(invoke).toHaveBeenLastCalledWith("remove_routing_expectation", { id: sample.id });
    expect(state().items).toEqual([]);
    expect(state().results).toBeNull();
  });

  it("pairs results with the backend snapshot and discards verdicts after rule changes, including in flight", async () => {
    const state = await mountHook(() => {
      const [rules, setRules] = useState<RuleItem[]>([]);
      return { ...useRoutingExpectations({ rules }), setRules };
    });
    invoke.mockResolvedValueOnce([{ ...sample, id: "old", target: "previous.example" }]);
    await act(async () => state().toggle());
    const check = deferred<RoutingExpectationResult[]>();
    invoke.mockReturnValueOnce(check.promise);
    await act(async () => { void state().check(); });
    await act(async () => state().setRules([]));
    await act(async () => check.resolve([match]));
    expect(state().items).toEqual([sample]);
    expect(state().results).toBeNull();
    invoke.mockResolvedValueOnce([match]);
    await act(() => state().check());
    expect(state().results).toEqual([match]);
    await act(async () => state().setRules([]));
    expect(state().results).toBeNull();
    expect(invoke).toHaveBeenCalledTimes(3);
  });

  it("drops single and batch verdicts when a subscription changes group membership during or after a check", async () => {
    const state = await mountHook(() => {
      const single = useRuleSimulation();
      return { single, batch: useRoutingExpectations({ inventory: single.inventory }) };
    });
    const update = vi.mocked(window.addEventListener).mock.calls
      .find(([name]) => name === "novaproxy:nodes-updated")?.[1] as EventListener;
    await act(async () => state().single.setQuery(sample.target));
    const simulate = () => Promise.all([state().single.handleSimulate(), state().batch.check()]);
    invoke.mockResolvedValueOnce({ final_action: "proxy" }).mockResolvedValueOnce([match]);
    await act(async () => { await simulate(); });
    expect(state().single.simulation).not.toBeNull();
    expect(state().batch.results).toEqual([match]);
    await act(async () => update(new Event("novaproxy:nodes-updated")));
    expect(state().single.simulation).toBeNull();
    expect(state().batch.results).toBeNull();
    const pending = deferred<RoutingExpectationResult[]>();
    invoke.mockReturnValueOnce(pending.promise.then(() => ({ final_action: "proxy" })))
      .mockReturnValueOnce(pending.promise);
    await act(async () => { void simulate(); });
    await act(async () => update(new Event("novaproxy:nodes-updated")));
    await act(async () => pending.resolve([match]));
    expect(state().single.simulation).toBeNull();
    expect(state().batch.results).toBeNull();
    expect(state().single.query).toBe(sample.target);
    expect(state().batch.items).toEqual([sample]);
    expect(state().batch.busy).toBe(false);
    expect(invoke).toHaveBeenCalledTimes(4);
    await unmountHook();
    expect(window.removeEventListener).toHaveBeenCalledWith("novaproxy:nodes-updated", update);
  });

  it("does not expose IPC details on failure or start another check after unmount", async () => {
    const state = await mountHook(() => useRoutingExpectations({}));
    invoke.mockRejectedValueOnce("expect:invalid").mockRejectedValueOnce("internal detail");
    await act(() => state().load());
    expect(state().error).toBe("ruleSimulator.expectations.invalid");
    await act(() => state().load());
    expect(state().error).toBe("ruleSimulator.expectations.failed");
    const waiting = deferred<RoutingExpectationResult[]>();
    invoke.mockReturnValueOnce(waiting.promise);
    let done: Promise<void>;
    await act(async () => { done = state().check(); });
    await unmountHook();
    waiting.resolve([match]);
    await done!;
    expect(state().results).toBeNull();
    expect(invoke).toHaveBeenCalledTimes(3);
  });
});
