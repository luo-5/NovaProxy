import { beforeEach, describe, expect, it, vi } from "vitest";
import { importSmartPayload as importWithRefresh } from "./importPayload";
import * as ipc from "./ipc";

vi.mock("./ipc", () => ({
  handleDeepLinkUrl: vi.fn(),
  importClipboardNodes: vi.fn(),
  listSubscriptions: vi.fn(),
  refreshSubscription: vi.fn(),
  upsertSubscription: vi.fn(),
}));

const importSmartPayload = (text: string) => importWithRefresh(text, ipc.refreshSubscription);

describe("importSmartPayload", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("rejects empty or whitespace-only input", async () => {
    await expect(importSmartPayload("   \n\t ")).rejects.toThrow("剪贴板为空");
  });

  it("queues novaproxy:// or clash:// deep links for confirmation without refreshing", async () => {
    const pending = {
      ticket_id: "dlt-deep-1",
      url: "https://example.com/sub?token=secret",
      display_url: "https://example.com/sub?token=***",
      name: "Deep Sub",
      is_http: false,
      existing_subscription_name: null,
    };
    vi.mocked(ipc.handleDeepLinkUrl).mockResolvedValue(pending);

    const res = await importSmartPayload("clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dsecret");
    expect(ipc.handleDeepLinkUrl).toHaveBeenCalledWith(
      "clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dsecret"
    );
    expect(ipc.refreshSubscription).not.toHaveBeenCalled();
    expect(ipc.upsertSubscription).not.toHaveBeenCalled();
    expect(res).toEqual({
      kind: "pending_deep_link",
      count: 0,
      subscriptionName: "Deep Sub",
      pending,
    });
  });

  it("queues new plaintext http:// subscription URLs via server preview ticket without persisting", async () => {
    const pending = {
      ticket_id: "dlt-http-1",
      url: "http://sub.example.org/api?token=secret123&flag=clash",
      display_url: "http://sub.example.org/api?token=***&flag=clash",
      name: "sub.example.org",
      is_http: true,
      existing_subscription_name: null,
    };
    vi.mocked(ipc.listSubscriptions).mockResolvedValue([]);
    vi.mocked(ipc.handleDeepLinkUrl).mockResolvedValue(pending);

    const res = await importSmartPayload("http://sub.example.org/api?token=secret123&flag=clash");
    expect(ipc.handleDeepLinkUrl).toHaveBeenCalledWith(
      "novaproxy://install-config?url=http%3A%2F%2Fsub.example.org%2Fapi%3Ftoken%3Dsecret123%26flag%3Dclash&name=sub.example.org"
    );
    expect(ipc.upsertSubscription).not.toHaveBeenCalled();
    expect(ipc.refreshSubscription).not.toHaveBeenCalled();
    expect(res).toEqual({
      kind: "pending_deep_link",
      count: 0,
      subscriptionName: "sub.example.org",
      pending,
    });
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
        allow_insecure_http: false,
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
      warnings: ["No supported proxy URI found: private"],
    });
    await expect(importSmartPayload("not-a-valid-node")).rejects.toThrow(
      "未找到有效的节点或订阅地址"
    );
  });
});

describe("proxy QR and subscription disambiguation", () => {
  beforeEach(() => vi.clearAllMocks());

  it.each(["http://[2001:db8::7]:80?type=tcp#edge","https://user:fixture@edge.test:443?type=tcp&sni=example.test#edge"])(
    "imports the canonical proxy share as a node", async (value) => {
      vi.mocked(ipc.listSubscriptions).mockResolvedValue([]);
      vi.mocked(ipc.importClipboardNodes).mockResolvedValue({format:"plain_links", nodes:[{id:"example"} as never],groups:[],warnings:[]});
      await expect(importSmartPayload(value)).resolves.toEqual({kind:"nodes",count:1});
      expect(ipc.importClipboardNodes).toHaveBeenCalledWith(value);
      expect(ipc.upsertSubscription).not.toHaveBeenCalled();
      expect(ipc.handleDeepLinkUrl).not.toHaveBeenCalled();
    });

  it("keeps normal, tokenized, and known subscription URLs on their original path", async () => {
    const known = "https://edge.test:443?type=tcp#edge";
    vi.mocked(ipc.listSubscriptions).mockResolvedValue([{ id: "known", name: "known", url: known } as never]);
    vi.mocked(ipc.refreshSubscription).mockResolvedValue({format:"plain_links", nodes:[{id:"example"} as never],groups:[],warnings:[]});
    vi.mocked(ipc.upsertSubscription).mockImplementation(async sub => sub);
    for (const url of [known, "https://user:fixture@edge.test:443", "https://edge.test:8443?token=test&type=tcp#sub", "https://edge.test:443/sub?type=tcp#sub"]) {
      expect((await importSmartPayload(url)).kind).toBe("subscription");
    }
    expect(ipc.refreshSubscription).toHaveBeenCalledWith("known", "known");
    expect(ipc.upsertSubscription).toHaveBeenCalledTimes(3);
    expect(ipc.importClipboardNodes).not.toHaveBeenCalled();
  });

  it("respects a cancelled preview when re-importing an existing subscription URL", async () => {
    const known = "https://example.test/feed";
    vi.mocked(ipc.listSubscriptions).mockResolvedValue([{ id: "existing", name: "feed", url: known } as never]);
    const review = vi.fn().mockResolvedValue(null);
    expect(await importWithRefresh(known, review)).toEqual({ kind: "cancelled", count: 0 });
    expect(review).toHaveBeenCalledWith("existing", "feed");
    expect(ipc.upsertSubscription).not.toHaveBeenCalled();
    expect(ipc.refreshSubscription).not.toHaveBeenCalled();
  });

  it("never creates a duplicate when reading existing subscriptions failed", async () => {
    vi.mocked(ipc.listSubscriptions).mockRejectedValueOnce(new Error("private diagnostic"));
    await expect(importSmartPayload("https://sub.test/list")).rejects.toThrow("读取订阅");
    expect(ipc.upsertSubscription).not.toHaveBeenCalled();
    expect(ipc.refreshSubscription).not.toHaveBeenCalled();
  });
});
