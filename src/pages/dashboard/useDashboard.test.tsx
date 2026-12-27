import { act } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "../../i18n";
import { useAppStore } from "../../stores/appStore";
import { deferred, mountHook, unmountHook } from "../../test/mountHook";
import * as ipc from "../../lib/ipc";
import { writeClipboardText } from "../../lib/clipboard";
import { useDashboard } from "./useDashboard";

vi.mock("../../lib/ipc", () => ({
  coreStatus: vi.fn(), coreStop: vi.fn(), getAppSettings: vi.fn(), listNodes: vi.fn(),
  selectActiveNode: vi.fn(), getCoreTraffic: vi.fn(), onCoreStatusChange: async () => vi.fn(),
  getSysproxyStatus: async () => ({ enabled: false }), checkWintunStatus: async () => ({ ready: true }),
  getComponentsHealth: async () => null, isProcessElevated: async () => false,
  checkAppUpdate: async () => null, logFrontendEvent: vi.fn(),
  testNodeLatency: vi.fn(), testAllNodesLatency: vi.fn(),
}));
vi.mock("../../lib/clipboard", () => ({ writeClipboardText: vi.fn() }));

const status = {
  lifecycle: { state: "running" }, active_core: "xray", supports_clash_api: false,
  actual_mixed_port: 8111, runtime_active_node_id: "a",
} as ipc.CoreStatusInfo;
const settings = {
  active_node_id: "a", routing_mode: "rule", system_proxy: false, tun_mode: false, mixed_port: 7890,
} as ipc.AppSettings;
const nodes = ["a", "b"].map((id) => ({ id, protocol: "vless", name: id, latency: 12 } as ipc.ProxyNode));

beforeEach(() => {
  useAppStore.setState({ appSettings: settings, coreStatus: status, isConnected: true, activeNode: nodes[0] });
  vi.mocked(ipc.getAppSettings).mockResolvedValue(settings);
  vi.mocked(ipc.coreStatus).mockResolvedValue(status);
  vi.mocked(ipc.coreStop).mockResolvedValue(status);
  vi.mocked(ipc.listNodes).mockResolvedValue(nodes);
  vi.mocked(ipc.getCoreTraffic).mockResolvedValue({ up: 1, down: 2 });
});

describe("dashboard runtime", () => {
  it("copies the SOCKS endpoint for Xray without exposing LAN credentials or probing the Clash API", async () => {
    vi.mocked(ipc.getAppSettings).mockResolvedValue({
      ...settings, allow_lan: true, allow_lan_username: "guest", allow_lan_password: "demo",
    });
    const page = await mountHook(useDashboard);
    expect(page().proxyUrl).toBe("socks5h://127.0.0.1:8111");
    expect(ipc.getCoreTraffic).not.toHaveBeenCalled();
  });

  it("prefers the HTTP loopback listener and leaves the actual mixed port intact", async () => {
    vi.mocked(ipc.coreStatus).mockResolvedValue({ ...status, local_sysproxy_port: 8888 });
    const page = await mountHook(useDashboard);
    expect(page().proxyUrl).toBe("http://127.0.0.1:8888");
    expect(page().activePort).toBe(8111);
    expect(page().copyProxyPort).toBe(8888);
  });

  it("does not create a late feedback timer after navigation", async () => {
    const copy = deferred<void>();
    vi.mocked(writeClipboardText).mockReturnValue(copy.promise);
    const page = await mountHook(useDashboard);
    page().handleCopyProxyUrl();
    await unmountHook();
    vi.mocked(window.setTimeout).mockClear();
    await act(async () => copy.resolve());
    expect(window.setTimeout).not.toHaveBeenCalled();
  });

  it("serializes node switches with core operations and ignores completion after navigation", async () => {
    const selection = deferred<void>();
    vi.mocked(ipc.selectActiveNode).mockReturnValue(selection.promise);
    const page = await mountHook(useDashboard);
    await act(async () => {
      void page().handleQuickSelectNode(nodes[1]);
      void page().handleQuickSelectNode(nodes[1]);
      await page().handleToggleConnect();
    });
    await unmountHook();
    await act(async () => selection.resolve());
    expect(ipc.selectActiveNode).toHaveBeenCalledTimes(1);
    expect(ipc.coreStop).not.toHaveBeenCalled();
    expect(useAppStore.getState().activeNode?.id).toBe("a");
  });

  it("keeps newer settings and status while finishing a quick switch", async () => {
    vi.mocked(ipc.selectActiveNode).mockResolvedValueOnce(undefined);
    const page = await mountHook(useDashboard);
    const read = deferred<ipc.CoreStatusInfo>();
    vi.mocked(ipc.coreStatus).mockReturnValueOnce(read.promise);
    await act(async () => { void page().handleQuickSelectNode(nodes[1]); });
    const newer = { ...settings, mixed_port: 8123 };
    const stopped = { ...status, lifecycle: { state: "stopped" as const } };
    await act(async () => {
      useAppStore.getState().setAppSettings(newer);
      useAppStore.getState().setCoreStatus(stopped);
      read.resolve(status);
    });
    expect(useAppStore.getState().appSettings).toBe(newer);
    expect(useAppStore.getState().coreStatus).toBe(stopped);
  });

  it("prevents concurrent batch and single tests and ignores a batch after navigation", async () => {
    const result = deferred<[string, number | null][]>();
    vi.mocked(ipc.testAllNodesLatency).mockReturnValue(result.promise);
    vi.mocked(ipc.testNodeLatency).mockResolvedValue(null);
    const page = await mountHook(useDashboard);
    await act(async () => {
      void page().handleQuickTestAllLatencies();
      void page().handleQuickTestAllLatencies();
      await page().handleQuickTestLatency("a");
    });
    await unmountHook();
    await act(async () => result.resolve([["a", 5]]));
    expect(ipc.testAllNodesLatency).toHaveBeenCalledTimes(1);
    expect(ipc.testNodeLatency).not.toHaveBeenCalled();
    expect(useAppStore.getState().activeNode?.latency).toBe(12);
  });

  it("shows a measured timeout but preserves latency if a later probe is cancelled", async () => {
    const page = await mountHook(useDashboard);
    vi.mocked(ipc.testNodeLatency).mockResolvedValueOnce(17).mockRejectedValueOnce(new Error("取消"))
      .mockResolvedValueOnce(null);
    await act(() => page().handleQuickTestLatency("a"));
    await act(() => page().handleQuickTestLatency("a"));
    expect(page().allNodes[0].latency).toBe(17);
    expect(page().activeNode?.latency).toBe(17);
    await act(() => page().handleQuickTestLatency("a"));
    expect(page().allNodes[0].latency).toBe(-1);
    expect(page().activeNode?.latency).toBe(-1);
  });
});
