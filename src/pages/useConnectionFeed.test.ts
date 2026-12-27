import { act, useState } from "react";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import { deferred, mountHook, unmountHook } from "../test/mountHook";
import { closeCoreConnection, getCoreConnections, type CoreConnectionsReport } from "../lib/ipc";
import { visibleInterval } from "../hooks/usePageVisibility";
import { toast } from "../lib/toastStore";
import { useConnectionFeed, useConnectionTable, connectionAddress, connectionPage } from "./useConnectionFeed";

vi.mock("../lib/ipc", () => ({ closeCoreConnection: vi.fn(), getCoreConnections: vi.fn() }));
vi.mock("../lib/toastStore", () => ({ toast: { show: vi.fn(), error: vi.fn() } }));
vi.mock("../hooks/usePageVisibility", () => ({ visibleInterval: vi.fn(() => vi.fn()) }));

function sample(...ids: string[]): CoreConnectionsReport {
  return {
    uploadTotal: 50, downloadTotal: 100,
    connections: ids.map((id) => ({
      id, metadata: {}, start: "", upload: 0, download: 0, chains: [], rule: "",
    })),
  };
}

function mountFeed() {
  return mountHook(() => {
    const [session, setSession] = useState("a");
    const [visible, setVisible] = useState(true);
    return { ...useConnectionFeed(session, visible), setSession, setVisible };
  });
}

describe("live connection snapshots", () => {
  it("ignores a pending close-all after a core restart and prevents duplicate submissions", async () => {
    const old = deferred<void>();
    vi.mocked(closeCoreConnection).mockReturnValueOnce(old.promise);
    vi.mocked(getCoreConnections).mockResolvedValueOnce(sample("old")).mockResolvedValueOnce(sample("new"));
    const state = await mountFeed();
    await act(async () => { void state().close(); void state().close(); });
    expect(closeCoreConnection).toHaveBeenCalledTimes(1);
    await act(async () => state().setSession("b"));
    await act(async () => old.resolve());
    expect(state().connections.map((r) => r.id)).toEqual(["new"]);
    expect(state().closing).toBe(false);
    expect(toast.show).not.toHaveBeenCalled();
  });

  it("does not resurrect a closed row or rearm a timer while paused or hidden", async () => {
    const pending = deferred<CoreConnectionsReport>();
    vi.mocked(getCoreConnections).mockResolvedValueOnce(sample("1", "2")).mockReturnValueOnce(pending.promise)
      .mockResolvedValueOnce(sample("3"));
    vi.mocked(closeCoreConnection).mockResolvedValueOnce();
    const state = await mountFeed();
    const interval = vi.mocked(visibleInterval);
    interval.mock.calls[0][0]();
    await act(async () => state().close("1"));
    await act(async () => pending.resolve(sample("1", "2")));
    expect(state().connections.map((r) => r.id)).toEqual(["2"]);
    await act(async () => state().setPaused(true));
    expect(interval.mock.results[0].value).toHaveBeenCalledOnce();
    await act(async () => state().setVisible(false));
    await act(async () => state().setPaused(false));
    expect(getCoreConnections).toHaveBeenCalledTimes(2);
    await act(async () => state().setVisible(true));
    expect(state().connections[0].id).toBe("3");
    await unmountHook();
    expect(interval.mock.results[1].value).toHaveBeenCalledOnce();
  });

  it("refuses an empty single ID and shows a localized failure without clearing healthy rows", async () => {
    vi.mocked(getCoreConnections).mockResolvedValueOnce(sample("one"));
    vi.mocked(closeCoreConnection).mockRejectedValueOnce(new Error("private detail"));
    const state = await mountFeed();
    await act(async () => state().close(" "));
    expect(closeCoreConnection).not.toHaveBeenCalled();
    await act(async () => state().close("one"));
    expect(toast.error).toHaveBeenCalledWith(expect.stringContaining("断开"));
    expect(state().connections).toHaveLength(1);
  });

  it("marks failed snapshots, retains healthy rows and clears the warning after recovery", async () => {
    const fetch = vi.mocked(getCoreConnections);
    fetch.mockRejectedValueOnce("offline").mockResolvedValueOnce(sample("ok"))
      .mockRejectedValueOnce("offline").mockResolvedValueOnce(sample());
    const state = await mountFeed();
    expect(state().refreshFailed).toBe(true);
    const refresh = vi.mocked(visibleInterval).mock.calls[0][0];
    await act(async () => refresh());
    expect(state().refreshFailed).toBe(false);
    await act(async () => refresh());
    expect(state().refreshFailed).toBe(true);
    expect(state().connections[0].id).toBe("ok");
    await act(async () => refresh());
    expect(state().refreshFailed).toBe(false);
    expect(state().connections).toEqual([]);
  });

  it("separates stop, no first sample, healthy empty and stale rows with a working retry", async () => {
    const time = vi.spyOn(Date, "now").mockReturnValue(1000);
    try {
      const fetch = vi.mocked(getCoreConnections);
      fetch.mockRejectedValueOnce("offline").mockResolvedValueOnce(sample())
        .mockResolvedValueOnce(sample("ok")).mockRejectedValueOnce("unavailable")
        .mockResolvedValueOnce(sample("recovered"));
      const state = await mountHook(() => {
        const [session, setSession] = useState<string | null>(null);
        return { ...useConnectionFeed(session, true, 17), setSession };
      });
      expect(fetch).not.toHaveBeenCalled();
      expect(state()).toMatchObject({ hasSnapshot: false, refreshFailed: false, closeDisabled: true });
      await act(async () => state().setSession("same"));
      expect(fetch).toHaveBeenCalledWith(17);
      expect(state()).toMatchObject({ hasSnapshot: false, refreshFailed: true, staleSeconds: null });
      await act(async () => state().retry());
      expect(state()).toMatchObject({ hasSnapshot: true, refreshFailed: false, connections: [] });
      const refresh = vi.mocked(visibleInterval).mock.calls[0][0];
      await act(async () => refresh());
      const oldClose = state().close;
      await act(async () => state().setConfirmCloseAllOpen(true));
      time.mockReturnValue(9150);
      await act(async () => refresh());
      expect(state()).toMatchObject({
        hasSnapshot: true, staleSeconds: 8, refreshFailed: true,
        closeDisabled: true, confirmCloseAllOpen: false,
      });
      expect(state().connections.map((row) => row.id)).toEqual(["ok"]);
      await act(async () => {
        await state().close();
        await state().close("ok");
        await oldClose("ok");
      });
      expect(closeCoreConnection).not.toHaveBeenCalled();
      await act(async () => state().retry());
      expect(state()).toMatchObject({ hasSnapshot: true, closeDisabled: false, staleSeconds: null });
      expect(state().connections[0].id).toBe("recovered");
      await act(async () => state().setSession(null));
      expect(state()).toMatchObject({ hasSnapshot: false, connections: [], refreshFailed: false });
    } finally {
      time.mockRestore();
    }
  });

  it("clears old rows on the very first render of a new instance even when PID and port repeat", async () => {
    const old = deferred<CoreConnectionsReport>();
    const fresh = deferred<CoreConnectionsReport>();
    vi.mocked(getCoreConnections).mockResolvedValueOnce(sample("old"))
      .mockReturnValueOnce(old.promise).mockReturnValueOnce(fresh.promise);
    const afterRestart: number[] = [];
    const state = await mountHook(() => {
      const [instance, restart] = useState(5);
      const feed = useConnectionFeed("sing-box/42/200/9090", true, instance);
      if (instance === 6) afterRestart.push(feed.connections.length);
      return { ...feed, restart };
    });
    const oldClose = state().close;
    vi.mocked(visibleInterval).mock.calls[0][0]();
    await act(async () => state().restart(6));
    expect(afterRestart[0]).toBe(0);
    expect(state()).toMatchObject({ hasSnapshot: false, connections: [], closeDisabled: true });
    await act(async () => fresh.resolve(sample("new")));
    await act(async () => old.resolve(sample("late")));
    expect(state().connections.map((row) => row.id)).toEqual(["new"]);
    await act(async () => oldClose("old"));
    expect(closeCoreConnection).not.toHaveBeenCalled();
    vi.mocked(closeCoreConnection).mockResolvedValueOnce();
    await act(async () => state().close("new"));
    expect(closeCoreConnection).toHaveBeenCalledTimes(1);
    expect(closeCoreConnection).toHaveBeenCalledWith("new", 6);
  });

  it("switches row layouts at md without retaining media listeners after unmount", async () => {
    const media = { matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() };
    const matchMedia = vi.fn(() => media);
    const table = await mountHook(() => {
      Object.assign(window, { matchMedia });
      return useConnectionTable();
    });
    expect(matchMedia).toHaveBeenCalledWith("(min-width: 768px)");
    expect(table()).toBe(false);
    const sync = media.addEventListener.mock.calls[0][1];
    media.matches = true;
    await act(async () => sync());
    expect(table()).toBe(true);
    await unmountHook();
    expect(media.removeEventListener).toHaveBeenCalledWith("change", sync);
  });

  it("bounds live rows, clamps a shrinking last page and keeps IPv6 copies unambiguous", () => {
    const list = sample(...Array.from({ length: 5000 }, (_, i) => String(i))).connections;
    expect(connectionPage(list, 1).rows).toHaveLength(80);
    expect(connectionPage(list, 99).rows[0].id).toBe("4960");
    expect(connectionPage(list.slice(0, 2), 63).page).toBe(1);
    expect(connectionAddress("::1", "8080")).toBe("[::1]:8080");
    expect(connectionAddress("[::1]", "8080")).toBe("[::1]:8080");
  });
});
