import { act } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "../../i18n";
import { deferred, mountHook, unmountHook } from "../../test/mountHook";
import { useSubscriptions } from "./useSubscriptions";
import { useToastStore } from "../../lib/toastStore";
import { SubscriptionRefreshSheet } from "../../components/SubscriptionRefreshSheet";
import { SubscriptionCards } from "./SubscriptionCards";
import * as ipc from "../../lib/ipc";

vi.mock("../../lib/ipc", () => ({
  listSubscriptions: vi.fn(),
  previewSubscriptionRefresh: vi.fn(),
  applySubscriptionRefresh: vi.fn(),
  discardSubscriptionRefresh: vi.fn(),
  upsertSubscription: vi.fn(),
  deleteSubscription: vi.fn(),
  getAppSettings: async () => null,
  listNodes: async () => [],
}));

const source = {
  id: "sub", name: "本地测试", url: "https://guest:demo@feed.example.test/private-key?token=sensitive#part",
  enabled: true, update_interval_mins: 60,
} as ipc.Subscription;
const result: ipc.SubscriptionParseReport = { nodes: [], groups: [], warnings: [], format: "plain_links" };

const simple: ipc.SubscriptionRefreshTicket = {
  ticket: "ticket-A",
  preview: {
    added_count: 1, removed_count: 0, updated_count: 2, unchanged_count: 3,
    active_node_removed: false, active_node_name: null, replacement_node_name: null,
    affected_policy_groups: [], affected_relay_chains: 0, high_impact: false, source_revision: "revision-A",
  },
};
const impact: ipc.SubscriptionRefreshTicket = {
  ticket: "ticket-B",
  preview: {
    ...simple.preview,
    removed_count: 4, high_impact: true, source_revision: "revision-B", active_node_removed: true,
    active_node_name: "旧线路", replacement_node_name: "新线路",
    affected_policy_groups: ["自动选择", "流媒体"], affected_relay_chains: 2,
  },
};

beforeEach(() => {
  useToastStore.getState().clearToasts();
  vi.mocked(ipc.listSubscriptions).mockResolvedValue([source]);
  vi.mocked(ipc.previewSubscriptionRefresh).mockResolvedValue(simple);
  vi.mocked(ipc.applySubscriptionRefresh).mockResolvedValue(result);
  vi.mocked(ipc.discardSubscriptionRefresh).mockResolvedValue(true);
  vi.mocked(ipc.deleteSubscription).mockResolvedValue(true);
});

describe("subscriptions", () => {
  it("keeps the full URL for editing and copying, out of card text and tooltips", async () => {
    const state = await mountHook(useSubscriptions);
    const html = renderToStaticMarkup(<SubscriptionCards state={state()} />);
    expect(html).toContain("https://feed.example.test");
    expect(html).toContain("尚未更新");
    expect(html).not.toMatch(/sensitive|private-key|guest|demo|#part/);
    expect(state().subscriptions[0].url).toBe(source.url);
  });

  it("reserves the batch synchronously so neither repeat clicks nor a per-card refresh can overlap", async () => {
    const refresh = deferred<ipc.SubscriptionParseReport>();
    vi.mocked(ipc.applySubscriptionRefresh).mockReturnValueOnce(refresh.promise);
    const state = await mountHook(useSubscriptions);
    await act(async () => {
      void state().handleUpdateAll();
      void state().handleUpdateAll();
      void state().handleRefreshSub(source.id);
    });
    expect(ipc.previewSubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledWith("ticket-A", "revision-A");
    expect(state().review).toBeNull();
    await act(async () => refresh.resolve(result));
    expect(state().updatingIds.size).toBe(0);
  });

  it("presents exact impacts, then applies the original ticket and revision at most once", async () => {
    vi.mocked(ipc.previewSubscriptionRefresh).mockResolvedValueOnce(impact);
    const state = await mountHook(useSubscriptions);
    await act(async () => { void state().handleRefreshSub(source.id); });
    expect(ipc.applySubscriptionRefresh).not.toHaveBeenCalled();
    const review = state().review!;
    const html = renderToStaticMarkup(<SubscriptionRefreshSheet review={review} />);
    for (const label of ["本地测试", "旧线路", "新线路", "自动选择", "流媒体", "2 条中继链", "确认更新"]) {
      expect(html).toContain(label);
    }
    expect(html).not.toMatch(/ticket-B|revision-B|private-key|sensitive/);
    await act(async () => {
      review.decide(true);
      review.decide(true);
    });
    expect(ipc.previewSubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledWith("ticket-B", "revision-B");
    expect(ipc.discardSubscriptionRefresh).not.toHaveBeenCalled();
    expect(state().review).toBeNull();
    expect(state().updatingIds.size).toBe(0);
  });

  it("skips only a declined batch item and obtains a new plan for the next one", async () => {
    vi.mocked(ipc.listSubscriptions).mockResolvedValue([source, { ...source, id: "other", name: "乙" }]);
    vi.mocked(ipc.previewSubscriptionRefresh).mockResolvedValueOnce(impact);
    const state = await mountHook(useSubscriptions);
    await act(async () => { void state().handleUpdateAll(); });
    expect(ipc.previewSubscriptionRefresh).toHaveBeenCalledTimes(1);
    const first = state().review!;
    await act(async () => first.decide(false));
    expect(ipc.discardSubscriptionRefresh).toHaveBeenCalledWith("ticket-B");
    expect(ipc.previewSubscriptionRefresh).toHaveBeenLastCalledWith("other");
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledWith("ticket-A", "revision-A");
    expect(useToastStore.getState().items[0].message).toContain("已跳过 1 个订阅");
  });

  it.each([true, false])("invalidates the inventory on leaving a batch only if a commit succeeded (%s)", async (approved) => {
    vi.mocked(ipc.listSubscriptions).mockResolvedValue([source, { ...source, id: "other" }]);
    vi.mocked(ipc.previewSubscriptionRefresh).mockResolvedValueOnce(impact);
    const commit = deferred<ipc.SubscriptionParseReport>();
    if (approved) vi.mocked(ipc.applySubscriptionRefresh).mockReturnValueOnce(commit.promise);
    const state = await mountHook(useSubscriptions);
    let done!: Promise<void>;
    await act(async () => { done = state().handleUpdateAll(); });
    if (approved) await act(async () => state().review!.decide(true));
    await unmountHook();
    commit.resolve(result);
    await done;
    expect(ipc.previewSubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledTimes(Number(approved));
    const changes = vi.mocked(window.dispatchEvent).mock.calls.filter(([event]) => event.type === "novaproxy:nodes-updated");
    expect(changes).toHaveLength(Number(approved));
  });

  it("serializes independent card decisions and ignores a stale callback on the next sheet", async () => {
    vi.mocked(ipc.listSubscriptions).mockResolvedValue([source, { ...source, id: "other", name: "乙" }]);
    vi.mocked(ipc.previewSubscriptionRefresh).mockResolvedValueOnce(impact)
      .mockResolvedValueOnce({ ...impact, ticket: "ticket-C" });
    const state = await mountHook(useSubscriptions);
    await act(async () => {
      void state().handleRefreshSub(source.id);
      void state().handleRefreshSub("other");
    });
    expect(ipc.previewSubscriptionRefresh).toHaveBeenCalledTimes(1);
    const first = state().review!;
    await act(async () => first.decide(false));
    expect(state().review?.name).toBe("乙");
    await act(async () => first.decide(true));
    expect(ipc.applySubscriptionRefresh).not.toHaveBeenCalled();
    await act(async () => state().review!.decide(true));
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledWith("ticket-C", "revision-B");
  });

  it("rejects a stale confirmation without downloading or applying again", async () => {
    vi.mocked(ipc.previewSubscriptionRefresh).mockResolvedValueOnce(impact);
    vi.mocked(ipc.applySubscriptionRefresh).mockRejectedValueOnce("订阅或关联设置已更改，请重新预览");
    const state = await mountHook(useSubscriptions);
    await act(async () => { void state().handleRefreshSub(source.id); });
    await act(async () => state().review!.decide(true));
    expect(ipc.previewSubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(ipc.applySubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(useToastStore.getState().items[0].message).toContain("请重新预览");
    expect(state().updatingIds.size).toBe(0);
  });

  it("retains the inventory when the response has no usable nodes", async () => {
    vi.mocked(ipc.previewSubscriptionRefresh).mockResolvedValueOnce({
      ...impact, preview: { ...impact.preview, added_count: 0, updated_count: 0, unchanged_count: 0 },
    });
    const state = await mountHook(useSubscriptions);
    await act(() => state().handleRefreshSub(source.id));
    expect(state().review).toBeNull();
    expect(ipc.discardSubscriptionRefresh).toHaveBeenCalledWith("ticket-B");
    expect(ipc.applySubscriptionRefresh).not.toHaveBeenCalled();
    expect(useToastStore.getState().items[0].message).toContain("已保留原有节点");
  });

  it.each([true, false])("discards pending decisions and late previews on navigation, already visible %s", async (shown) => {
    const waiting = deferred<ipc.SubscriptionRefreshTicket>();
    vi.mocked(ipc.previewSubscriptionRefresh).mockReturnValueOnce(waiting.promise);
    const state = await mountHook(useSubscriptions);
    let done!: Promise<void>;
    await act(async () => { done = state().handleRefreshSub(source.id); });
    if (shown) await act(async () => waiting.resolve(impact));
    const review = state().review;
    await unmountHook();
    if (!shown) waiting.resolve(simple);
    review?.decide(true);
    await done;
    expect(ipc.discardSubscriptionRefresh).toHaveBeenCalledTimes(1);
    expect(ipc.applySubscriptionRefresh).not.toHaveBeenCalled();
  });

  it("discards a stale list after a confirmed deletion and ignores a second submit", async () => {
    const state = await mountHook(useSubscriptions);
    const stale = deferred<ipc.Subscription[]>();
    vi.mocked(ipc.listSubscriptions).mockReturnValueOnce(stale.promise).mockResolvedValue([]);
    await act(async () => {
      void state().fetchSubs();
      state().setPendingDeleteId(source.id);
    });
    await act(async () => {
      await Promise.all([state().handleConfirmDeleteSub(), state().handleConfirmDeleteSub()]);
    });
    await act(async () => stale.resolve([source]));
    expect(state().subscriptions).toHaveLength(0);
    expect(ipc.deleteSubscription).toHaveBeenCalledTimes(1);
  });

  it("uses the canonical toggle result and does not rewind it to an older snapshot", async () => {
    const state = await mountHook(useSubscriptions);
    const saved = { ...source, enabled: false, upload: 1234 };
    vi.mocked(ipc.upsertSubscription).mockResolvedValue(saved);
    const stale = deferred<ipc.Subscription[]>();
    vi.mocked(ipc.listSubscriptions).mockReturnValueOnce(stale.promise).mockResolvedValue([saved]);
    await act(async () => {
      void state().fetchSubs();
      await state().handleToggleSubEnabled(source);
    });
    await act(async () => stale.resolve([source]));
    expect(state().subscriptions).toEqual([saved]);
  });
});
