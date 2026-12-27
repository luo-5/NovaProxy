import { describe, expect, it, vi } from "vitest";
import type { PendingDeepLink } from "../types/bindings";
import {
  canConfirmDeepLink,
  confirmPendingDeepLink,
  enqueueDeepLink,
  createDeepLinkConfirmController,
  dropPendingDeepLink,
} from "./deepLinkConfirm";

const httpsLink: PendingDeepLink = {
  ticket_id: "dlt-https-1",
  url: "https://example.com/sub?token=secret",
  display_url: "https://example.com/sub?token=***",
  name: "HTTPS Sub",
  is_http: false,
  existing_subscription_name: null,
};

const httpLink: PendingDeepLink = {
  ticket_id: "dlt-http-1",
  url: "http://example.com/sub?token=secret",
  display_url: "http://example.com/sub?token=***",
  name: "HTTP Sub",
  is_http: true,
  existing_subscription_name: null,
};

describe("deepLinkConfirm (WP-02 / WP-05)", () => {
  it("blocks empty, null, or ticketless pending links", () => {
    expect(canConfirmDeepLink(null, false)).toBe(false);
    expect(canConfirmDeepLink(undefined, true)).toBe(false);
    expect(canConfirmDeepLink({ ...httpsLink, url: "   " }, true)).toBe(false);
    expect(canConfirmDeepLink({ ...httpsLink, ticket_id: "   " }, true)).toBe(false);
  });

  it("allows HTTPS confirm without HTTP checkbox and blocks HTTP until acknowledged", () => {
    expect(canConfirmDeepLink(httpsLink, false)).toBe(true);
    expect(canConfirmDeepLink(httpLink, false)).toBe(false);
    expect(canConfirmDeepLink(httpLink, true)).toBe(true);
  });

  it("cancel discards the head ticket, drops only the head item, and never persists or refreshes", () => {
    const confirmSubscription = vi.fn();
    const cancelSubscription = vi.fn();
    const refresh = vi.fn();
    const controller = createDeepLinkConfirmController({
      confirmSubscription,
      cancelSubscription,
      refresh,
    });

    const remaining = controller.cancel([httpsLink, httpLink]);
    expect(remaining).toEqual([httpLink]);
    expect(dropPendingDeepLink([httpsLink])).toEqual([]);
    expect(cancelSubscription).toHaveBeenCalledWith("dlt-https-1");
    expect(confirmSubscription).not.toHaveBeenCalled();
    expect(refresh).not.toHaveBeenCalled();
  });

  it("blocks unacknowledged HTTP confirm before calling IPC or refresh", async () => {
    const confirmSubscription = vi.fn();
    const refresh = vi.fn();

    const result = await confirmPendingDeepLink(
      { confirmSubscription, refresh },
      httpLink,
      false
    );

    expect(result).toEqual({ status: "blocked" });
    expect(confirmSubscription).not.toHaveBeenCalled();
    expect(refresh).not.toHaveBeenCalled();
  });

  it("confirms by ticketId only and refreshes only after persistence succeeds", async () => {
    const calls: string[] = [];
    const confirmSubscription = vi.fn(
      async (ticketId: string, allowInsecureHttp: boolean) => {
        calls.push(`confirm:${ticketId}:${allowInsecureHttp}`);
        return { id: `id-${ticketId}`, name: `name-${ticketId}` };
      }
    );
    const refresh = vi.fn((id: string) => {
      calls.push(`refresh:${id}`);
    });
    const controller = createDeepLinkConfirmController({
      confirmSubscription,
      refresh,
    });

    const httpsResult = await controller.confirm(httpsLink, false);
    const httpResult = await controller.confirm(httpLink, true);

    expect(httpsResult).toEqual({
      status: "confirmed",
      subscription: { id: "id-dlt-https-1", name: "name-dlt-https-1" },
    });
    expect(httpResult).toEqual({
      status: "confirmed",
      subscription: { id: "id-dlt-http-1", name: "name-dlt-http-1" },
    });
    expect(calls).toEqual([
      "confirm:dlt-https-1:false",
      "refresh:id-dlt-https-1",
      "confirm:dlt-http-1:true",
      "refresh:id-dlt-http-1",
    ]);
  });

  it("does not refresh when confirm IPC rejects", async () => {
    const confirmSubscription = vi.fn(async () => {
      throw new Error("expired ticket");
    });
    const refresh = vi.fn();
    const controller = createDeepLinkConfirmController({
      confirmSubscription,
      refresh,
    });

    await expect(controller.confirm(httpsLink, false)).rejects.toThrow("expired ticket");
    expect(refresh).not.toHaveBeenCalled();
  });
});

it("deduplicates delivery by ticket, never by masked address", () => {
  const queue = [httpsLink];
  expect(enqueueDeepLink(queue, { ...httpsLink })).toBe(queue);
  expect(enqueueDeepLink(queue, { ...httpsLink, ticket_id: "next" })).toHaveLength(2);
});

it("does not cancel or submit the same confirmation twice while the write is pending", async () => {
  const deps = {
    confirmSubscription: vi.fn(async () => ({ id: "one", name: "已导入" })),
    cancelSubscription: vi.fn(), refresh: vi.fn(),
  };
  const controller = createDeepLinkConfirmController(deps);
  const first = controller.confirm(httpsLink, false);
  const again = controller.confirm(httpsLink, false);
  expect(controller.cancel([httpsLink])).toEqual([httpsLink]);
  expect((await first).status).toBe("confirmed");
  expect((await again).status).toBe("blocked");
  expect(deps.confirmSubscription).toHaveBeenCalledOnce();
  expect(deps.refresh).toHaveBeenCalledOnce();
  expect(deps.cancelSubscription).not.toHaveBeenCalled();
});
