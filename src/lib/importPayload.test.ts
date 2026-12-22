import { beforeEach, describe, expect, it, vi } from "vitest";
import { importSmartPayload } from "./importPayload";
import * as ipc from "./ipc";

vi.mock("./ipc", () => ({
  handleDeepLinkUrl: vi.fn(),
  importClipboardNodes: vi.fn(),
  listSubscriptions: vi.fn(),
  refreshSubscription: vi.fn(),
  upsertSubscription: vi.fn(),
}));

describe("importSmartPayload", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("rejects empty or whitespace-only input", async () => {
    await expect(importSmartPayload("   \n\t ")).rejects.toThrow("empty");
  });

  it("imports novaproxy:// or clash:// deep links via handleDeepLinkUrl + refreshSubscription", async () => {
    vi.mocked(ipc.handleDeepLinkUrl).mockResolvedValue({
      id: "sub-dl-1",
      name: "Deep Sub",
      url: "https://example.com/sub",
      enabled: true,
      user_agent: null,
      update_interval_mins: 720,
      use_proxy: false,
      updated_at: null,
      upload: null,
      download: null,
      total: null,
      expire: null,
      home_url: null,
      sort_order: 0,
    });
    vi.mocked(ipc.refreshSubscription).mockResolvedValue({
      format: "clash_yaml",
      nodes: [{ id: "n1" } as never, { id: "n2" } as never],
      groups: [],
      warnings: [],
    });

    const res = await importSmartPayload("clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub");
    expect(ipc.handleDeepLinkUrl).toHaveBeenCalledWith(
      "clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub"
    );
    expect(ipc.refreshSubscription).toHaveBeenCalledWith("sub-dl-1");
    expect(res).toEqual({ kind: "subscription", count: 2, subscriptionName: "Deep Sub" });
  });

  it("creates and refreshes a subscription when given a single-line https:// URL", async () => {
    vi.mocked(ipc.listSubscriptions).mockResolvedValue([]);
    vi.mocked(ipc.upsertSubscription).mockImplementation(async (sub) => sub);
    vi.mocked(ipc.refreshSubscription).mockResolvedValue({
      format: "base64_links",
      nodes: [{ id: "n1" } as never],
      groups: [],
      warnings: [],
    });

    const res = await importSmartPayload("https://sub.example.org/api/v1/client/subscribe?token=abc");
    expect(ipc.upsertSubscription).toHaveBeenCalledTimes(1);
    expect(ipc.upsertSubscription).toHaveBeenCalledWith(
      expect.objectContaining({
        name: "sub.example.org",
        url: "https://sub.example.org/api/v1/client/subscribe?token=abc",
        update_interval_mins: 0,
      })
    );
    expect(res).toEqual({
      kind: "subscription",
      count: 1,
      subscriptionName: "sub.example.org",
    });
  });

  it("imports node share links via importClipboardNodes and rejects 0-node garbage", async () => {
    vi.mocked(ipc.importClipboardNodes).mockResolvedValueOnce({
      format: "plain_links",
      nodes: [{ id: "n1" } as never],
      groups: [],
      warnings: [],
    });

    const okRes = await importSmartPayload("vless://uuid@1.2.3.4:443#US");
    expect(okRes).toEqual({ kind: "nodes", count: 1 });

    vi.mocked(ipc.importClipboardNodes).mockResolvedValueOnce({
      format: "plain_links",
      nodes: [],
      groups: [],
      warnings: ["No supported proxy URI found"],
    });
    await expect(importSmartPayload("not-a-valid-node")).rejects.toThrow(
      "No supported proxy URI found"
    );
  });
});
