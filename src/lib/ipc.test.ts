import { describe, expect, it, vi } from "vitest";

const invokeMock = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
  addPluginListener: vi.fn(),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(),
}));

import { patchAppSettings, sanitizeFrontendDiagnosticText } from "./ipc";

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
