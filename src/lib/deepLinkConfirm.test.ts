import { describe, expect, it, vi } from "vitest";
import type { PendingDeepLink } from "../types/bindings";
import {
  canConfirmDeepLink,
  confirmPendingDeepLink,
  createDeepLinkConfirmController,
  dropPendingDeepLink,
} from "./deepLinkConfirm";

const httpsLink: PendingDeepLink = {
  url: "https://example.com/sub?token=secret",
  display_url: "https://example.com/sub?token=***",
  name: "HTTPS Sub",
  is_http: false,
  existing_subscription_name: null,
};

const httpLink: PendingDeepLink = {
  url: "http://example.com/sub?token=secret",
  display_url: "http://example.com/sub?token=***",
  name: "HTTP Sub",
  is_http: true,
  existing_subscription_name: null,
};

describe("deepLinkConfirm (WP-02)", () => {
  it("blocks empty or null pending links", () => {
    expect(canConfirmDeepLink(null, false)).toBe(false);
    expect(canConfirmDeepLink(undefined, true)).toBe(false);
    expect(canConfirmDeepLink({ ...httpsLink, url: "   " }, true)).toBe(false);
  });

  it("allows HTTPS confirm without HTTP checkbox and blocks HTTP until acknowledged", () => {
    expect(canConfirmDeepLink(httpsLink, false)).toBe(true);
    expect(canConfirmDeepLink(httpLink, false)).toBe(false);
    expect(canConfirmDeepLink(httpLink, true)).toBe(true);
  });

  it("cancel drops only the head item and never persists or refreshes", () => {
    const confirmSubscription = vi.fn();
    const refresh = vi.fn();
    const controller = createDeepLinkConfirmController({
      confirmSubscription,
      refresh,
    });

    const remaining = controller.cancel([httpsLink, httpLink]);
    expect(remaining).toEqual([httpLink]);
    expect(dropPendingDeepLink([httpsLink])).toEqual([]);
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

  it("confirms HTTPS and acknowledged HTTP links and refreshes only after persistence", async () => {
    const calls: string[] = [];
    const confirmSubscription = vi.fn(async (pending: PendingDeepLink, allowHttp: boolean) => {
      const label = pending.name ?? "unnamed";
      calls.push(`confirm:${label}:${String(allowHttp)}`);
      return { id: `id-${label}`, name: label };
    });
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
      subscription: { id: "id-HTTPS Sub", name: "HTTPS Sub" },
    });
    expect(httpResult).toEqual({
      status: "confirmed",
      subscription: { id: "id-HTTP Sub", name: "HTTP Sub" },
    });
    expect(calls).toEqual([
      "confirm:HTTPS Sub:false",
      "refresh:id-HTTPS Sub",
      "confirm:HTTP Sub:true",
      "refresh:id-HTTP Sub",
    ]);
  });
});
