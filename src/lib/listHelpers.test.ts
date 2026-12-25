import { describe, it, expect } from "vitest";
import zhCn from "../i18n/locales/zh-CN.json";
import enUs from "../i18n/locales/en-US.json";
import type { ProxyNode } from "../types/bindings";
import {
  computeVirtualGridWindow,
  formatConnectionChains,
  formatUptime,
  getNodeCapabilityHints,
  pickFastestNode,
  reorderItemsById,
  reorderItemsByIndex,
  resolveActiveNode,
  resolveDashboardConnectionPhase,
} from "./listHelpers";

function makeBaseNode(overrides: Partial<ProxyNode>): ProxyNode {
  return {
    id: "n-1",
    name: "Test Node",
    server: "example.com",
    port: 443,
    protocol: "vless",
    tls: null,
    transport: null,
    settings: {
      kind: "vless",
      uuid: "00000000-0000-0000-0000-000000000001",
      flow: null,
      encryption: "none",
      packet_encoding: null,
    },
    subscription_id: null,
    group_id: null,
    latency: null,
    dialer_proxy: null,
    preferred_core: null,
    multiplex: null,
    sort_order: 0,
    ipv4_only_egress: null,
    ...overrides,
  };
}

function collectKeyPaths(obj: Record<string, unknown>, prefix = ""): string[] {
  const paths: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const nextPath = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      paths.push(...collectKeyPaths(v as Record<string, unknown>, nextPath));
    } else {
      paths.push(nextPath);
    }
  }
  return paths.sort();
}

describe("Virtual Grid Window & Rule Reorder Helpers", () => {
  it("handles empty and large 2000-node virtual scroll windows", () => {
    const empty = computeVirtualGridWindow({
      totalItems: 0,
      columns: 2,
      rowHeight: 108,
      scrollTop: 0,
      viewportHeight: 540,
    });
    expect(empty.startIndex).toBe(0);
    expect(empty.endIndex).toBe(0);
    expect(empty.paddingTop).toBe(0);
    expect(empty.paddingBottom).toBe(0);

    const mid = computeVirtualGridWindow({
      totalItems: 2001,
      columns: 2,
      rowHeight: 108,
      scrollTop: 108 * 50,
      viewportHeight: 540,
      overscanRows: 3,
    });
    expect(mid.totalRows).toBe(1001);
    expect(mid.startIndex).toBe((50 - 3) * 2);
    expect(mid.endIndex).toBe((50 + 5 + 3) * 2);
    expect(mid.endIndex - mid.startIndex).toBeLessThan(30);
    expect(mid.paddingTop).toBe((50 - 3) * 108);
    expect(mid.paddingBottom).toBe((1001 - (50 + 5 + 3)) * 108);

    const end = computeVirtualGridWindow({
      totalItems: 2001,
      columns: 2,
      rowHeight: 108,
      scrollTop: 108 * 2000,
      viewportHeight: 540,
      overscanRows: 2,
    });
    expect(end.endIndex).toBe(2001);
    expect(end.startIndex).toBeLessThan(end.endIndex);
    expect(end.paddingBottom).toBe(0);
  });

  it("reorders custom rules cleanly by index and drag id", () => {
    const rules = [
      { id: "r1", pattern: "a.com" },
      { id: "r2", pattern: "b.com" },
      { id: "r3", pattern: "c.com" },
    ];

    const movedForward = reorderItemsById(rules, "r1", "r3");
    expect(movedForward.map((r) => r.id)).toEqual(["r2", "r3", "r1"]);
    // Must not mutate original array
    expect(rules.map((r) => r.id)).toEqual(["r1", "r2", "r3"]);

    const movedBack = reorderItemsByIndex(movedForward, 2, 0);
    expect(movedBack.map((r) => r.id)).toEqual(["r1", "r2", "r3"]);

    const noopMissing = reorderItemsById(rules, "r1", "missing");
    expect(noopMissing.map((r) => r.id)).toEqual(["r1", "r2", "r3"]);
  });

  it("extracts Hysteria2 hopping ports and specialized/relay engine badges", () => {
    const hy2Node = makeBaseNode({
      protocol: "hysteria2",
      settings: {
        kind: "hysteria2",
        password: "secret",
        up_mbps: 50,
        down_mbps: 200,
        obfs_type: null,
        obfs_password: null,
        ports: "20000-30000",
        hop_interval: 30,
        disable_mtu_discovery: true,
      },
    });
    expect(getNodeCapabilityHints(hy2Node)).toEqual({
      hoppingPorts: "20000-30000",
      engineLabel: null,
      isRelayRequired: false,
    });

    const xhttpNode = makeBaseNode({
      protocol: "vless",
      transport: {
        type: "xhttp",
        host: "cdn.example.com",
        path: "/xh",
        mode: "auto",
        extra: null,
      },
    });
    expect(getNodeCapabilityHints(xhttpNode)).toEqual({
      hoppingPorts: null,
      engineLabel: "Xray",
      isRelayRequired: true,
    });

    const snellNode = makeBaseNode({
      protocol: "snell",
      settings: {
        kind: "snell",
        psk: "secret",
        version: 4,
        obfs_mode: null,
        obfs_host: null,
      },
    });
    expect(getNodeCapabilityHints(snellNode)).toEqual({
      hoppingPorts: null,
      engineLabel: "Mihomo",
      isRelayRequired: false,
    });
  });

  it("resolves unset or stale active node ids to the first listed node", () => {
    const first = makeBaseNode({ id: "n-1", name: "First" });
    const second = makeBaseNode({ id: "n-2", name: "Second" });
    expect(resolveActiveNode([first, second], null)?.id).toBe("n-1");
    expect(resolveActiveNode([first, second], "missing")?.id).toBe("n-1");
    expect(resolveActiveNode([first, second], "n-2")?.id).toBe("n-2");
    expect(resolveActiveNode([first, second], "Second")?.id).toBe("n-2");
    expect(resolveActiveNode([], "n-1")).toBeNull();
  });

  it("maintains 100% key parity between zh-CN and en-US locales", () => {
    const zhKeys = collectKeyPaths(zhCn as Record<string, unknown>);
    const enKeys = collectKeyPaths(enUs as Record<string, unknown>);
    expect(zhKeys).toEqual(enKeys);
  });

  it("picks the fastest valid measured node and breaks ties by sort_order then name", () => {
    expect(pickFastestNode([])).toBeNull();
    expect(
      pickFastestNode([
        makeBaseNode({ id: "u", latency: null }),
        makeBaseNode({ id: "f", latency: -1 }),
        makeBaseNode({ id: "z", latency: 0 }),
        makeBaseNode({ id: "nan", latency: Number.NaN }),
        makeBaseNode({ id: "inf", latency: Number.POSITIVE_INFINITY }),
      ])
    ).toBeNull();

    const nodes = [
      makeBaseNode({ id: "slow", name: "Slow", latency: 320, sort_order: 0 }),
      makeBaseNode({ id: "tie-b", name: "Beta", latency: 85, sort_order: 2 }),
      makeBaseNode({ id: "tie-a", name: "Alpha", latency: 85, sort_order: 2 }),
      makeBaseNode({ id: "tie-order", name: "Zeta", latency: 85, sort_order: 1 }),
      makeBaseNode({ id: "failed", name: "Failed", latency: -1, sort_order: 0 }),
    ];
    expect(pickFastestNode(nodes)?.id).toBe("tie-order");

    const nameTie = [
      makeBaseNode({ id: "b", name: "Beta", latency: 90, sort_order: 1 }),
      makeBaseNode({ id: "a", name: "Alpha", latency: 90, sort_order: 1 }),
    ];
    expect(pickFastestNode(nameTie)?.id).toBe("a");
  });

  it("formats connection uptime in MM:SS and H:MM:SS for seconds or milliseconds", () => {
    expect(formatUptime(null, 10_000)).toBeNull();
    expect(formatUptime(undefined, 10_000)).toBeNull();
    expect(formatUptime(0, 10_000)).toBeNull();
    expect(formatUptime(-5, 10_000)).toBeNull();
    expect(formatUptime(Number.NaN, 10_000)).toBeNull();

    // Unix seconds input
    expect(formatUptime(1_700_000_000, 1_700_000_000 * 1000)).toBe("00:00");
    expect(formatUptime(1_700_000_000, (1_700_000_000 + 84) * 1000)).toBe("01:24");
    expect(formatUptime(1_700_000_000, (1_700_000_000 + 3725) * 1000)).toBe("1:02:05");

    // Unix milliseconds input
    expect(formatUptime(1_700_000_000_000, 1_700_000_065_000)).toBe("01:05");
    // Clock skew clamps to 00:00
    expect(formatUptime(1_700_000_100, 1_700_000_000 * 1000)).toBe("00:00");
  });

  it("maps connection chain UUIDs to readable node names and normalizes built-ins", () => {
    const map = new Map<string, string>([
      ["a1356559-142f-4500-a73a-994acaf1ab4d", "🇺🇸 洛杉矶136-极速-admin"],
    ]);
    expect(formatConnectionChains(undefined, map)).toBe("DIRECT");
    expect(formatConnectionChains([], map)).toBe("DIRECT");
    expect(formatConnectionChains(["direct"], map)).toBe("DIRECT");
    expect(formatConnectionChains(["block"], map)).toBe("REJECT");
    expect(
      formatConnectionChains(["a1356559-142f-4500-a73a-994acaf1ab4d", "proxy"], map)
    ).toBe("🇺🇸 洛杉矶136-极速-admin → proxy");
    expect(formatConnectionChains(["  ", "auto", "direct"], map)).toBe("auto → DIRECT");
  });
});

describe("resolveDashboardConnectionPhase", () => {
  it("tracks startup without flashing stopping once running arrives", () => {
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "stopped",
        isConnected: false,
        pendingOp: "starting",
      })
    ).toBe("connecting");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "starting",
        isConnected: false,
        pendingOp: "starting",
      })
    ).toBe("connecting");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "running",
        isConnected: true,
        pendingOp: "starting",
      })
    ).toBe("connected");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "running",
        isConnected: true,
        pendingOp: null,
      })
    ).toBe("connected");
  });

  it("tracks shutdown without flashing connecting once stopped arrives", () => {
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "running",
        isConnected: true,
        pendingOp: "stopping",
      })
    ).toBe("stopping");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "stopping",
        isConnected: false,
        pendingOp: "stopping",
      })
    ).toBe("stopping");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "stopped",
        isConnected: false,
        pendingOp: "stopping",
      })
    ).toBe("disconnected");
  });

  it("keeps steady state during settings-only updates and reflects background events", () => {
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "stopped",
        isConnected: false,
        pendingOp: "updating",
      })
    ).toBe("disconnected");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "running",
        isConnected: true,
        pendingOp: "updating",
      })
    ).toBe("connected");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "starting",
        isConnected: false,
        pendingOp: null,
      })
    ).toBe("connecting");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "stopping",
        isConnected: true,
        pendingOp: null,
      })
    ).toBe("stopping");
    expect(
      resolveDashboardConnectionPhase({
        lifecycleState: "crashed",
        isConnected: false,
        pendingOp: null,
      })
    ).toBe("disconnected");
  });
});
