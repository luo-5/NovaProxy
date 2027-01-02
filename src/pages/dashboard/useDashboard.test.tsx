import { act } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "../../i18n";
import { useAppStore } from "../../stores/appStore";
import { deferred, mountHook, unmountHook } from "../../test/mountHook";
import * as ipc from "../../lib/ipc";
import { writeClipboardText } from "../../lib/clipboard";
import { useDashboard } from "./useDashboard";

vi.mock("../../lib/ipc", () => ({
  coreStatus: vi.fn(), coreStart: vi.fn(), coreRestart: vi.fn(), coreStop: vi.fn(), getAppSettings: vi.fn(),
  patchAppSettings: vi.fn(), listNodes: vi.fn(),
  selectActiveNode: vi.fn(), getCoreTraffic: vi.fn(), onCoreStatusChange: vi.fn().mockResolvedValue(vi.fn()),
  getSysproxyStatus: vi.fn().mockResolvedValue({ enabled: false }), setSysproxy: vi.fn().mockResolvedValue({ enabled: false }),
  checkWintunStatus: async () => ({ ready: true }),
  prepareAndroidVpn: vi.fn(), getAndroidVpnStatus: vi.fn().mockResolvedValue(null),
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
  useAppStore.setState({
    platformInfo: null,
    appSettings: settings,
    coreStatus: status,
    isConnected: true,
    activeNode: nodes[0],
    tunMode: false,
    systemProxy: false,
    routingMode: "rule",
  });
  vi.mocked(ipc.getAppSettings).mockResolvedValue(settings);
  vi.mocked(ipc.patchAppSettings).mockImplementation(async (patch) => ({ ...settings, ...patch } as ipc.AppSettings));
  vi.mocked(ipc.coreStatus).mockResolvedValue(status);
  vi.mocked(ipc.coreStart).mockResolvedValue(status);
  vi.mocked(ipc.coreRestart).mockResolvedValue(status);
  vi.mocked(ipc.coreStop).mockResolvedValue(status);
  vi.mocked(ipc.listNodes).mockResolvedValue(nodes);
  vi.mocked(ipc.getCoreTraffic).mockResolvedValue({ up: 1, down: 2 });
  vi.mocked(ipc.prepareAndroidVpn).mockResolvedValue(true);
});

describe("dashboard runtime", () => {
  it("applies a verified refill only on request, once, and keeps newer events", async () => {
    const pending = {
      ...status, instance_id: 7, ruleset_phase: "refilled_pending_restart" as const, ruleset_requires_restart: true,
    };
    vi.mocked(ipc.coreStatus).mockResolvedValueOnce(pending);
    const reply = deferred<ipc.CoreStatusInfo>();
    vi.mocked(ipc.coreRestart).mockReturnValueOnce(reply.promise);
    const page = await mountHook(useDashboard);
    expect(ipc.coreRestart).not.toHaveBeenCalled();
    const apply = page().applyRulesets;
    let result: Promise<void>;
    await act(async () => {
      result = apply();
      await apply();
    });
    expect(page().busy).toBe(true);
    expect(ipc.coreRestart).toHaveBeenCalledTimes(1);
    const emit = vi.mocked(ipc.onCoreStatusChange).mock.calls[0][0];
    const latest = { ...pending, instance_id: 8 };
    await act(async () => emit(latest));
    await act(async () => {
      reply.resolve({ ...latest, ruleset_phase: "fallback_refilling", ruleset_requires_restart: false });
      await result;
    });
    expect(page().status).toBe(latest);
    expect(useAppStore.getState().coreStatus).toBe(latest);
    expect(page().busy).toBe(false);
    await act(apply); // The original button belonged to instance 7.
    expect(ipc.coreRestart).toHaveBeenCalledTimes(1);
  });

  it("keeps a completed stop when the initial node list returns late", async () => {
    const slowList = deferred<ipc.ProxyNode[]>();
    const stopped = { ...status, lifecycle: { state: "stopped" as const } };
    const newer = { ...settings, active_node_id: "b", mixed_port: 8888 };
    vi.mocked(ipc.listNodes).mockReturnValueOnce(slowList.promise);
    vi.mocked(ipc.coreStop).mockResolvedValueOnce(stopped);
    const page = await mountHook(useDashboard);
    vi.mocked(ipc.getAppSettings).mockResolvedValueOnce(newer);
    await act(() => page().handleToggleConnect());
    expect(page().isConnected).toBe(false);
    await act(async () => slowList.resolve(nodes));
    expect(page().isConnected).toBe(false);
    expect(page().status).toBe(stopped);
    expect(page().appSettings).toBe(newer);
    expect(page().activeNode?.id).toBe("b");
  });

  it("discards a stale stop result when a newer running session replaces it in flight", async () => {
    const initial = { ...status, instance_id: 7 };
    const replacement = { ...status, instance_id: 8, actual_mixed_port: 8112 };
    const staleStopped = { ...initial, lifecycle: { state: "stopped" as const } };
    useAppStore.setState({ coreStatus: initial, isConnected: true });
    vi.mocked(ipc.coreStatus).mockResolvedValueOnce(initial);
    const stopReply = deferred<ipc.CoreStatusInfo>();
    vi.mocked(ipc.coreStop).mockReturnValueOnce(stopReply.promise);

    const page = await mountHook(useDashboard);
    const emit = vi.mocked(ipc.onCoreStatusChange).mock.calls[0][0];
    let stopTask!: Promise<void>;
    await act(async () => {
      stopTask = page().handleToggleConnect();
    });
    expect(page().busy).toBe(true);

    // Another tab, tray action, or auto-heal starts a newer session while stop is in flight.
    await act(async () => emit(replacement));
    await act(async () => {
      stopReply.resolve(staleStopped);
      await stopTask;
    });

    expect(page().status).toBe(replacement);
    expect(useAppStore.getState().coreStatus).toBe(replacement);
    expect(page().isConnected).toBe(true);
    expect(page().connectionLabel).toBe("服务已启动");
    expect(page().busy).toBe(false);
  });

  it("uses actual proxy state when global startup and dashboard observe the same session", async () => {
    const slowList = deferred<ipc.ProxyNode[]>();
    useAppStore.setState({ coreStatus: null, appSettings: null, systemProxy: false });
    vi.mocked(ipc.listNodes).mockReturnValueOnce(slowList.promise);
    vi.mocked(ipc.getSysproxyStatus).mockResolvedValueOnce({ enabled: true } as ipc.SysProxySnapshot);
    const page = await mountHook(useDashboard);
    await act(async () => {
      useAppStore.getState().setAppSettings({ ...settings });
      useAppStore.getState().setCoreStatus({ ...status });
      slowList.resolve(nodes);
    });
    expect(page().systemProxy).toBe(true);
  });

  it("does not replay a debounced running event after the stop reply", async () => {
    const stopped = { ...status, lifecycle: { state: "stopped" as const } };
    vi.mocked(ipc.coreStop).mockResolvedValueOnce(stopped);
    const page = await mountHook(useDashboard);
    const emit = vi.mocked(ipc.onCoreStatusChange).mock.calls[0][0];
    await act(async () => emit({ ...status }));
    const timer = vi.mocked(window.setTimeout).mock.calls.find(([, ms]) => ms === 150)![0];
    await act(() => page().handleToggleConnect());
    await act(async () => { if (typeof timer === "function") timer(); });
    expect(page().isConnected).toBe(false);
    expect(page().status).toBe(stopped);
  });

  it("ignores late start replies from Logs or Settings after refill and after replacement", () => {
    const { setCoreStatus } = useAppStore.getState();
    const filling = { ...status, instance_id: 4, ruleset_phase: "fallback_refilling" as const };
    const done = { ...filling, ruleset_phase: "fallback_failed" as const };
    setCoreStatus(done);
    setCoreStatus(filling);
    expect(useAppStore.getState().coreStatus).toBe(done);
    const next = { ...filling, instance_id: 5 };
    setCoreStatus(next);
    setCoreStatus(done);
    expect(useAppStore.getState().coreStatus).toBe(next);
  });

  it.each([{ pid: 101 }, { instance_id: 2 }])("discards samples across running events with a changed %j", async (change) => {
    const first = { ...status, active_core: "sing-box" as const, supports_clash_api: true, pid: 100, instance_id: 1 };
    const delayed = deferred<ipc.CoreTraffic>();
    useAppStore.setState({ coreStatus: first });
    vi.mocked(ipc.coreStatus).mockResolvedValueOnce(first);
    vi.mocked(ipc.getCoreTraffic).mockReturnValueOnce(delayed.promise);
    const page = await mountHook(useDashboard);
    const emit = vi.mocked(ipc.onCoreStatusChange).mock.calls[0][0];
    await act(async () => emit({ ...first, ...change }));
    await act(async () => delayed.resolve({ up: 101, down: 202 }));
    expect(page().currentSpeed).toEqual({ up: 1, down: 2 });
    expect(ipc.getCoreTraffic).toHaveBeenCalledTimes(2);
    expect(page().trafficHistory.at(-1)).toMatchObject({ up: 1, down: 2 });
  });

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

  it("respects Android direct local-port mode, skips VpnService consent in Root mode, and restarts cleanly on live mode changes", async () => {
    const stopped = { ...status, lifecycle: { state: "stopped" as const } };
    const androidDirect = { ...settings, tun_mode: false, system_proxy: false, android_root_mode: false };
    useAppStore.setState({
      platformInfo: { os: "android", arch: "aarch64" } as ipc.PlatformInfo,
      appSettings: androidDirect,
      coreStatus: stopped,
      isConnected: false,
      tunMode: false,
      systemProxy: false,
    });
    vi.mocked(ipc.coreStatus).mockResolvedValue(stopped);
    vi.mocked(ipc.getAppSettings).mockResolvedValue(androidDirect);

    const page = await mountHook(useDashboard);
    await act(() => page().handleToggleConnect());
    expect(page().startWarningOpen).toBe(true);
    expect(ipc.prepareAndroidVpn).not.toHaveBeenCalled();
    expect(ipc.coreStart).not.toHaveBeenCalled();

    // Switch to Android Root TUN mode while stopped: connecting must skip VpnService consent
    const androidRoot = { ...settings, tun_mode: true, system_proxy: false, android_root_mode: true };
    vi.mocked(ipc.getAppSettings).mockResolvedValue(androidRoot);
    await act(async () => {
      page().setStartWarningOpen(false);
      useAppStore.setState({ appSettings: androidRoot, tunMode: true });
    });
    await act(() => page().handleToggleConnect());
    expect(ipc.prepareAndroidVpn).not.toHaveBeenCalled();
    expect(ipc.coreStart).toHaveBeenCalledTimes(1);
    expect(page().isConnected).toBe(true);

    // Changing routing mode while connected must invoke coreRestart (preserving failover) rather than coreStart
    await act(() => page().handleRoutingModeChange("global"));
    expect(ipc.coreRestart).toHaveBeenCalledTimes(1);
    expect(ipc.coreStart).toHaveBeenCalledTimes(1);
  });

  it("uses monotonic status_seq so mid-stop running events never snap UI back and stale stops never clobber restarts", async () => {
    const initial = { ...status, instance_id: 7, status_seq: 10 };
    const midStopWarning = { ...initial, status_seq: 11, tun_routing_warning: "warn" };
    const stopped = { ...status, lifecycle: { state: "stopped" as const }, instance_id: null, status_seq: 12 };
    useAppStore.setState({ coreStatus: initial, isConnected: true });
    vi.mocked(ipc.coreStatus).mockResolvedValueOnce(initial);
    const stopReply = deferred<ipc.CoreStatusInfo>();
    vi.mocked(ipc.coreStop).mockReturnValueOnce(stopReply.promise);

    const page = await mountHook(useDashboard);
    const emit = vi.mocked(ipc.onCoreStatusChange).mock.calls[0][0];
    let stopTask!: Promise<void>;
    await act(async () => {
      stopTask = page().handleToggleConnect();
    });
    // A warning/refill running event arrives while stop is in flight.
    await act(async () => emit(midStopWarning));
    await act(async () => {
      stopReply.resolve(stopped);
      await stopTask;
    });
    // Stopped has higher status_seq (12 > 11) even with instance_id: null -> must settle as stopped!
    expect(page().status).toBe(stopped);
    expect(page().isConnected).toBe(false);

    // Conversely, a late lower-seq stopped snapshot cannot overwrite a newer running session.
    const newerRunning = { ...status, instance_id: 8, status_seq: 13 };
    await act(async () => emit(newerRunning));
    await act(async () => emit(stopped));
    expect(page().status).toBe(newerRunning);
    expect(page().isConnected).toBe(true);
  });

  it("rolls back routing mode in UI and persisted settings when live coreRestart fails", async () => {
    vi.mocked(ipc.coreRestart).mockRejectedValueOnce(new Error("restart failed"));
    const page = await mountHook(useDashboard);
    expect(page().routingMode).toBe("rule");

    await act(() => page().handleRoutingModeChange("global"));
    expect(page().routingMode).toBe("rule");
    expect(page().errorMsg).toContain("restart failed");
    expect(ipc.patchAppSettings).toHaveBeenCalledWith({ routing_mode: "global" });
    expect(ipc.patchAppSettings).toHaveBeenLastCalledWith({ routing_mode: "rule" });
  });
});
