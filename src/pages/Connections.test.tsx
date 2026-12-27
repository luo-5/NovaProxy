import { act } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it, vi } from "vitest";
import "../i18n";
import { getCoreConnections } from "../lib/ipc";
import { mountHook } from "../test/mountHook";
import { Connections } from "./Connections";
import * as feeds from "./useConnectionFeed";

const state = vi.hoisted(() => ({ isConnected: false, coreStatus: { supports_clash_api: true, instance_id: 17 }, uiTheme: "architectural-sketch" }));
vi.mock("../stores/appStore", () => ({
  useAppStore: (select?: (s: typeof state) => unknown) => select ? select(state) : state,
}));
vi.mock("../lib/ipc", () => ({ getCoreConnections: vi.fn() }));
vi.mock("../hooks/usePageVisibility", () => ({ usePageVisibility: () => true, visibleInterval: () => vi.fn() }));

it("only labels a healthy empty read as empty and disables all stale row actions in both layouts", async () => {
  const render = () => renderToStaticMarkup(<Connections />);
  expect(render()).toContain("代理服务未启动");
  state.isConnected = true;
  const empty = { uploadTotal: 0, downloadTotal: 0, connections: [] };
  vi.mocked(getCoreConnections).mockRejectedValueOnce("offline").mockResolvedValueOnce(empty)
    .mockResolvedValueOnce({ ...empty, connections: [{
      id: "one", upload: 0, download: 0, metadata: { host: "edge.example" }, start: "", chains: [], rule: "",
    }] }).mockRejectedValueOnce("offline");
  // Render the page with snapshots from the real hook and its retry path.
  const useFeed = feeds.useConnectionFeed;
  const current = await mountHook(() => useFeed("running", true, 17));
  vi.spyOn(feeds, "useConnectionFeed").mockImplementation(current);
  expect(render()).toContain("连接列表刷新失败");
  expect(render()).toContain("重试");
  expect(render()).not.toContain("当前无活跃连接");
  await act(async () => current().retry());
  expect(render()).toContain("当前无活跃连接");
  await act(async () => current().retry());
  expect(render()).toContain("edge.example");
  await act(async () => current().retry());
  const layout = vi.spyOn(feeds, "useConnectionTable");
  for (const desktop of [true, false]) {
    layout.mockReturnValue(desktop);
    const html = render();
    expect(html).toMatch(/当前显示 \d+ 秒前的数据/);
    expect(html).toContain("edge.example");
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*aria-label="断开"/);
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*sketch-btn-danger/);
  }
});
