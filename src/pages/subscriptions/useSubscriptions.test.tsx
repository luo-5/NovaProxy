import { act } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "../../i18n";
import { deferred, mountHook } from "../../test/mountHook";
import { useSubscriptions } from "./useSubscriptions";
import { SubscriptionCards } from "./SubscriptionCards";
import * as ipc from "../../lib/ipc";

vi.mock("../../lib/ipc", () => ({
  listSubscriptions: vi.fn(),
  refreshSubscription: vi.fn(),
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

beforeEach(() => {
  vi.mocked(ipc.listSubscriptions).mockResolvedValue([source]);
  vi.mocked(ipc.refreshSubscription).mockResolvedValue(result);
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
    vi.mocked(ipc.refreshSubscription).mockReturnValueOnce(refresh.promise);
    const state = await mountHook(useSubscriptions);
    await act(async () => {
      void state().handleUpdateAll();
      void state().handleUpdateAll();
      void state().handleRefreshSub(source.id);
    });
    expect(ipc.refreshSubscription).toHaveBeenCalledTimes(1);
    await act(async () => refresh.resolve(result));
    expect(state().updatingIds.size).toBe(0);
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
