import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  getCoreConnections, getPolicySelections, listGroups, patchAppSettings, previewPolicyMembers,
  removePolicyGroup, savePolicyGroup, simulateRoutingRule, switchSceneGroupTarget,
  type NodeGroup, type RuleSimulationInput,
} from "../ipc";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke, addPluginListener: vi.fn() }));
beforeEach(() => { invoke.mockReset(); });

const group: NodeGroup = {
  id: "group", name: "线路 🌐", group_type: "urltest", is_user_defined: true,
  node_ids: ["b", "a"], filter_regex: "^CN", exclude_regex: "backup", subscription_id: "feed",
  interval_secs: 300, tolerance_ms: 50, sort_order: 0, test_url: null,
};

describe("policy group contracts", () => {
  it("keeps lazy member resolution as the default", async () => {
    invoke.mockResolvedValue([group]);
    expect(await listGroups()).toEqual([group]);
    expect(invoke).toHaveBeenCalledWith("list_groups", { resolveMembers: false });
  });
  it("requests resolved membership for the proxy grid", async () => {
    invoke.mockResolvedValue([{ ...group, node_ids: ["a"] }]);
    expect((await listGroups(true))[0].node_ids).toEqual(["a"]);
    expect(invoke).toHaveBeenCalledWith("list_groups", { resolveMembers: true });
  });
  it("passes include, exclude and subscription constraints to preview without saving", async () => {
    invoke.mockResolvedValue(["a"]);
    expect(await previewPolicyMembers(group)).toEqual(["a"]);
    expect(invoke).toHaveBeenCalledTimes(1);
    expect(invoke).toHaveBeenCalledWith("preview_node_group_members", { group });
  });
  it.each(["urltest", "selector", "fallback", "loadbalance"] as const)(
    "keeps the explicit node order and group type for %s", async (group_type) => {
      const draft = { ...group, group_type };
      invoke.mockResolvedValue(draft);
      expect(await savePolicyGroup(draft)).toEqual(draft);
      expect(invoke).toHaveBeenCalledWith("upsert_node_group", {
        group: { ...group, group_type, node_ids: ["b", "a"] },
      });
    }
  );
  it("deletes by stable ID only", async () => {
    await removePolicyGroup(group.id);
    expect(invoke).toHaveBeenCalledWith("delete_node_group", { id: group.id });
  });
  it("distinguishes a zero latency from an unmeasured latency", async () => {
    invoke.mockResolvedValue({ primary: { now: "a", delay: 0 }, other: { now: "b", delay: null } });
    const selected = await getPolicySelections();
    expect(selected.primary.delay).toBe(0);
    expect(selected.other.delay).toBeNull();
  });
  it("clears a previous node when switching a scene to a group", async () => {
    await switchSceneGroupTarget("scene", "auto", undefined, group.id);
    expect(invoke).toHaveBeenCalledWith("switch_scene_group_target", {
      sceneId: "scene", targetMode: "auto", targetNodeId: null, targetGroupId: "group",
    });
  });
});

describe("routing and recovery", () => {
  const simulations: RuleSimulationInput[] = [
    { query: "", process_name: "client.exe", port: null },
    { query: "https://example.test/path", process_name: null, port: 443 },
    { query: "2001:db8::1", process_name: "client", port: 65535 },
  ];
  it.each(simulations)("sends $query / $process_name to local simulation only", async (input) => {
    invoke.mockResolvedValue({ final_action: "direct" });
    expect((await simulateRoutingRule(input)).final_action).toBe("direct");
    expect(invoke).toHaveBeenCalledTimes(1);
    expect(invoke).toHaveBeenCalledWith("simulate_routing_rule", { input });
  });
  it("accepts an empty core snapshot before startup", async () => {
    invoke.mockResolvedValue(null);
    expect(await getCoreConnections()).toEqual({ connections: [], uploadTotal: 0, downloadTotal: 0 });
  });
  it("keeps known counter values and normalizes missing report metadata", async () => {
    invoke.mockResolvedValue({
      downloadTotal: 400, connections: [{ id: "row", upload: 3, rule: "DIRECT", chains: ["edge"] }],
    });
    const report = await getCoreConnections();
    expect(report.downloadTotal).toBe(400);
    expect(report.connections[0]).toMatchObject({ upload: 3, download: 0, metadata: {}, chains: ["edge"] });
  });
  it("continues the patch queue after a failed write", async () => {
    invoke.mockRejectedValueOnce("temporarily unavailable").mockResolvedValueOnce({ theme: "light" });
    const first = patchAppSettings({ theme: "dark" });
    const second = patchAppSettings({ theme: "light" });
    await expect(first).rejects.toBe("temporarily unavailable");
    await expect(second).resolves.toEqual({ theme: "light" });
    expect(invoke).toHaveBeenCalledTimes(2);
  });
});
