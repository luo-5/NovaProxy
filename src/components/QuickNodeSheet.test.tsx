import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import type { ProxyNode } from "../lib/ipc";
import { QuickNodeSheet } from "./QuickNodeSheet";

const callbacks = {
  onClose: vi.fn(), onSelectNode: vi.fn(), onTestLatency: vi.fn(),
  onTestAllLatencies: vi.fn(), onOpenAllProxies: vi.fn(),
};

describe("dashboard quick node switcher", () => {
  it("skips node reads when closed and renders the current list when opened", () => {
    const read = vi.fn();
    const nodes: ProxyNode[] = Array.from({ length: 5000 }, (_, index): ProxyNode => ({
      get id() { read(); return String(index); },
      get latency() { read(); return null; },
      name: `Node ${index}`, server: "example.test", port: 443, protocol: "trojan",
      settings: { kind: "trojan", password: "fixture" }, transport: null, tls: null,
      multiplex: null, preferred_core: null, ipv4_only_egress: null, subscription_id: null,
      group_id: null, dialer_proxy: null, sort_order: index,
    }));
    const props = {
      ...callbacks, activeNodeId: "4999", switchingId: null,
      testingIds: new Set<string>(), testingAll: false,
    };
    const closed = renderToStaticMarkup(<QuickNodeSheet {...props} nodes={nodes} isOpen={false} />);
    expect(closed).toBe("");
    expect(read).not.toHaveBeenCalled();

    const open = renderToStaticMarkup(<QuickNodeSheet {...props} nodes={nodes.slice(-2)} isOpen />);
    expect(open).toContain("Node 4998");
    expect(open).toContain("Node 4999");
    expect(read).toHaveBeenCalled();
  });
});
