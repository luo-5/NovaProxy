import { describe, expect, it, vi } from "vitest";

const invokeMock = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
  addPluginListener: vi.fn(),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(),
}));

import { closeCoreConnection, getSubscriptionQuota, getCoreConnections, patchAppSettings, sanitizeFrontendDiagnosticText } from "./ipc";

describe("ipc patchAppSettings serialization (F-02)", () => {
  it("serializes concurrent partial settings patches strictly in call order", async () => {
    const order: string[] = [];
    let releaseFirst!: () => void;

    invokeMock.mockImplementation((cmd: string, payload: { patch: Record<string, unknown> }) => {
      expect(cmd).toBe("patch_app_settings");
      const key = Object.keys(payload.patch)[0];
      order.push(`start:${key}`);
      if (key === "theme") {
        return new Promise((resolve) => {
          releaseFirst = () => {
            order.push("end:theme");
            resolve({ theme: "light", active_node_id: "node-2" });
          };
        });
      }
      order.push(`end:${key}`);
      return Promise.resolve({ theme: "light", language: "en-US", active_node_id: "node-2" });
    });

    const p1 = patchAppSettings({ theme: "light" });
    const p2 = patchAppSettings({ language: "en-US" });

    // Second patch must wait until first patch finishes
    await Promise.resolve();
    expect(order).toEqual(["start:theme"]);

    releaseFirst();
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(order).toEqual(["start:theme", "end:theme", "start:language", "end:language"]);
    expect(r1.active_node_id).toBe("node-2");
    expect(r2.language).toBe("en-US");
  });
});

describe("sanitizeFrontendDiagnosticText", () => {
  it("redacts JSON-quoted secrets, opaque proxy URIs including masque://, PEM blocks, and auth tokens", () => {
    const raw = [
      '{"password": "pw_json_secret", "clash_api_secret": "api_sec_42", "id": "abcd1234efgh", "token":"tok_99"}',
      "masque://privkey_material@edge.example.invalid:443",
      "Authorization: Bearer bearer_secret_123",
      "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEISECRET\n-----END EC PRIVATE KEY-----",
    ].join(" ");
    const clean = sanitizeFrontendDiagnosticText(raw);
    expect(clean).not.toContain("pw_json_secret");
    expect(clean).not.toContain("api_sec_42");
    expect(clean).not.toContain("abcd1234efgh");
    expect(clean).not.toContain("tok_99");
    expect(clean).not.toContain("privkey_material");
    expect(clean).not.toContain("bearer_secret_123");
    expect(clean).not.toContain("MHcCAQEEISECRET");
    expect(clean).toContain("masque://***REDACTED***");
    expect(clean).toContain("Bearer ***REDACTED***");
  });
});

describe("getCoreConnections", () => {
  it("keeps usable rows when the core sends partial metadata or null chains", async () => {
    invokeMock.mockResolvedValueOnce({
      uploadTotal: 12,
      connections: [
        null, {}, { id: "" },
        { id: "one", chains: null, metadata: null, upload: -1 },
        { id: "two", chains: ["Proxy", null], metadata: { host: [], destinationPort: 443 } },
      ],
    });
    const report = await getCoreConnections();
    expect(report.uploadTotal).toBe(12);
    expect(report.downloadTotal).toBe(0);
    expect(report.connections).toHaveLength(2);
    expect(report.connections[0]).toMatchObject({ id: "one", metadata: {}, chains: [], upload: 0 });
    expect(report.connections[1].metadata).toEqual({ destinationPort: "443" });
    expect(report.connections[1].chains).toEqual(["Proxy"]);
  });

  it("propagates a failed live read and binds all snapshot and close calls to the sampled instance", async () => {
    invokeMock.mockRejectedValueOnce("HTTP 503");
    await expect(getCoreConnections(91)).rejects.toBe("HTTP 503");
    expect(invokeMock).toHaveBeenLastCalledWith("get_core_connections", { expectedInstanceId: 91 });
    for (const payload of [null, {}, { connections: false }, { connections: [{}] }]) {
      invokeMock.mockResolvedValueOnce(payload);
      await expect(getCoreConnections(91)).rejects.toThrow("连接列表格式异常");
    }
    invokeMock.mockResolvedValueOnce(undefined);
    await closeCoreConnection("one", 91);
    expect(invokeMock).toHaveBeenLastCalledWith("close_core_connection", { id: "one", expectedInstanceId: 91 });
  });

  it("accepts a null connections list from an idle core", async () => {
    invokeMock.mockResolvedValueOnce({ connections: null });
    expect((await getCoreConnections()).connections).toEqual([]);
  });
});

describe("getSubscriptionQuota", () => {
  it("fetches just the selected quota and handles a deleted subscription", async () => {
    const quota = { name: "home", upload: 20, download: 10, total: 106 };
    invokeMock.mockResolvedValueOnce(quota).mockResolvedValueOnce(null);
    expect(await getSubscriptionQuota("sub-2")).toEqual(quota);
    expect(invokeMock).toHaveBeenLastCalledWith("get_subscription_quota", { id: "sub-2" });
    expect(await getSubscriptionQuota("sub-3")).toBeNull();
  });
});
