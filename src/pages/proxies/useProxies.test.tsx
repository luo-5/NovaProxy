import { act } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "../../i18n";
import { useAppStore } from "../../stores/appStore";
import { deferred, mountHook, unmountHook } from "../../test/mountHook";
import * as ipc from "../../lib/ipc";
import { useProxies } from "./useProxies";
import { MOBILE_CARD_ROW_HEIGHT } from "./grid";

vi.mock("../../lib/ipc", () => ({
  listNodes: vi.fn(), listSubscriptions: vi.fn(), listGroups: async () => [],
  selectActiveNode: vi.fn(), getAppSettings: vi.fn(), deleteNode: vi.fn(),
  testNodeLatency: vi.fn(), testAllNodesLatency: vi.fn(),
}));

const nodes = Array.from({ length: 120 }, (_, i) => ({
  id: String(i), name: "节点" + i, protocol: "vless", server: "example.test",
  sort_order: i, latency: 120 - i, subscription_id: "sub",
} as ipc.ProxyNode));
const settings = { active_node_id: nodes[0].id } as ipc.AppSettings;
const event = { stopPropagation: vi.fn() } as unknown as React.MouseEvent;

beforeEach(() => {
  useAppStore.setState({ appSettings: settings, coreStatus: null, activeNode: null });
  vi.mocked(ipc.getAppSettings).mockResolvedValue(settings);
  vi.mocked(ipc.listNodes).mockResolvedValue(nodes);
  vi.mocked(ipc.listSubscriptions).mockResolvedValue([{ id: "sub" } as ipc.Subscription]);
  vi.mocked(ipc.deleteNode).mockResolvedValue(true);
  vi.mocked(ipc.testAllNodesLatency).mockResolvedValue([]);
});

describe("node table", () => {
  it("locates a filtered-out active node using the restored sort order", async () => {
    const page = await mountHook(useProxies);
    await act(() => {
      page().setSortBy("latency");
      page().setSearchQuery("节点9");
    });
    const scrollTo = vi.fn();
    page().mobileScrollRef.current = { getClientRects: () => [1], scrollTo } as unknown as HTMLDivElement;
    await act(() => page().handleJumpToActiveNode());
    expect(page().filteredNodes[nodes.length - 1].id).toBe(nodes[0].id);
    expect(scrollTo).toHaveBeenCalledWith({ top: 118 * MOBILE_CARD_ROW_HEIGHT, behavior: "smooth" });
  });

  it("recovers when the last subscription matching the filter disappears", async () => {
    const page = await mountHook(useProxies);
    await act(() => page().setSelectedSubId("sub"));
    vi.mocked(ipc.listNodes).mockResolvedValue([{ ...nodes[0], subscription_id: null }]);
    vi.mocked(ipc.listSubscriptions).mockResolvedValue([]);
    await act(() => page().fetchAll());
    expect(page().selectedSubId).toBe("all");
    expect(page().filteredNodes).toHaveLength(1);
  });

  it("does not restore deleted nodes from an earlier refresh", async () => {
    const page = await mountHook(useProxies);
    const pending = deferred<ipc.ProxyNode[]>();
    vi.mocked(ipc.listNodes).mockReturnValueOnce(pending.promise).mockResolvedValue(nodes.slice(1));
    await act(async () => {
      void page().fetchAll();
      await page().executeDeleteNode(nodes[0].id);
    });
    await act(async () => pending.resolve(nodes));
    expect(page().nodes[0].id).toBe(nodes[1].id);
  });

  it("reserves a switch before React renders and ignores completion after unmount", async () => {
    const selection = deferred<void>();
    vi.mocked(ipc.selectActiveNode).mockReturnValue(selection.promise);
    const page = await mountHook(useProxies);
    await act(() => {
      void page().handleSelectActive(nodes[1]);
      void page().handleSelectActive(nodes[2]);
    });
    await unmountHook();
    await act(async () => selection.resolve());
    expect(ipc.selectActiveNode).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().activeNode?.id).toBe(nodes[0].id);
  });

  it("keeps duplicate or batch tests from racing a single probe and discards stale latency", async () => {
    const result = deferred<number>();
    vi.mocked(ipc.testNodeLatency).mockReturnValue(result.promise);
    const page = await mountHook(useProxies);
    await act(async () => {
      void page().handleTestLatency(event, nodes[0].id);
      void page().handleTestLatency(event, nodes[0].id);
      await page().handleTestAll();
    });
    vi.mocked(ipc.listNodes).mockResolvedValue([{ ...nodes[0], latency: null }]);
    await act(() => page().fetchAll());
    await act(async () => result.resolve(45));
    expect(ipc.testNodeLatency).toHaveBeenCalledTimes(1);
    expect(ipc.testAllNodesLatency).not.toHaveBeenCalled();
    expect(page().testingIds.size).toBe(0);
    expect(page().nodes[0].latency).toBeNull();
    expect(page().activeNode?.latency).toBeNull();
  });

  it("does not resurrect a removed switch target when its IPC reply arrives after a reload", async () => {
    const selection = deferred<void>();
    vi.mocked(ipc.selectActiveNode).mockReturnValueOnce(selection.promise);
    const page = await mountHook(useProxies);
    await act(() => { void page().handleSelectActive(nodes[1]); });
    vi.mocked(ipc.listNodes).mockResolvedValue(nodes.slice(2));
    vi.mocked(ipc.getAppSettings).mockResolvedValue({ ...settings, active_node_id: nodes[2].id });
    await act(() => page().fetchAll());
    await act(async () => selection.resolve());
    expect(useAppStore.getState().appSettings?.active_node_id).toBe(nodes[2].id);
    expect(useAppStore.getState().activeNode?.id).toBe(nodes[2].id);
    expect(page().switchingNodeId).toBeNull();
  });

  it("keeps only failed visible rows selected for retry after a partial batch delete", async () => {
    const page = await mountHook(useProxies);
    await act(() => {
      page().setMobileBatchMode(true);
      page().toggleSelect("1");
      page().toggleSelect("2");
      page().toggleSelect("3");
    });
    vi.mocked(ipc.deleteNode).mockRejectedValueOnce(new Error("busy"));
    vi.mocked(ipc.listNodes).mockResolvedValue(nodes.filter(({ id }) => id !== "2" && id !== "3"));
    await act(() => page().executeBatchDelete());
    expect([...page().selectedIds]).toEqual(["1"]);
    expect(page().mobileBatchMode).toBe(true);
    expect(page().batchDeleteOpen).toBe(false);
    vi.mocked(ipc.listNodes).mockResolvedValue(nodes.slice(4));
    await act(() => page().executeBatchDelete());
    expect(vi.mocked(ipc.deleteNode).mock.calls.flat()).toEqual(["1", "2", "3", "1"]);
    expect(page().selectedIds.size).toBe(0);
    expect(page().mobileBatchMode).toBe(false);
  });
});
