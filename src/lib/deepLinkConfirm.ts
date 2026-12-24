import type { PendingDeepLink } from "../types/bindings";

export interface DeepLinkConfirmDeps {
  /** Persists the pending link as a subscription (IPC). Called only after an explicit confirm. */
  confirmSubscription: (
    pending: PendingDeepLink,
    allowInsecureHttp: boolean
  ) => Promise<{ id: string; name: string }>;
  /** Fire-and-forget refresh so nodes of the freshly imported subscription show up. */
  refresh: (subscriptionId: string) => void;
}

export type DeepLinkConfirmResult =
  | { status: "confirmed"; subscription: { id: string; name: string } }
  | { status: "blocked" };

/**
 * WP-02: whether the "Confirm import" button may proceed. A plain-HTTP link additionally
 * requires the insecure-HTTP acknowledgement checkbox; nothing is imported until then.
 */
export function canConfirmDeepLink(
  pending: PendingDeepLink | null | undefined,
  insecureHttpAcknowledged: boolean
): pending is PendingDeepLink {
  if (!pending?.url?.trim()) return false;
  return !pending.is_http || insecureHttpAcknowledged;
}

/**
 * WP-02: the single path that persists a deep link. It is blocked for unacknowledged HTTP
 * links before any IPC happens, and refreshes only after the subscription was confirmed.
 */
export async function confirmPendingDeepLink(
  deps: DeepLinkConfirmDeps,
  pending: PendingDeepLink | null | undefined,
  insecureHttpAcknowledged: boolean
): Promise<DeepLinkConfirmResult> {
  if (!canConfirmDeepLink(pending, insecureHttpAcknowledged)) {
    return { status: "blocked" };
  }
  const allowInsecureHttp = Boolean(pending.is_http && insecureHttpAcknowledged);
  const subscription = await deps.confirmSubscription(pending, allowInsecureHttp);
  deps.refresh(subscription.id);
  return { status: "confirmed", subscription };
}

/** WP-02: cancelling only drops the head of the confirmation queue. */
export function dropPendingDeepLink(
  queue: readonly PendingDeepLink[]
): PendingDeepLink[] {
  return queue.slice(1);
}

/** Pairs the confirm and cancel paths so callers (and tests) share one guarded implementation. */
export function createDeepLinkConfirmController(deps: DeepLinkConfirmDeps) {
  return {
    /** "Confirm import": persists the link, then refreshes. */
    confirm: (
      pending: PendingDeepLink | null | undefined,
      insecureHttpAcknowledged: boolean
    ) => confirmPendingDeepLink(deps, pending, insecureHttpAcknowledged),
    /** Cancel / backdrop / close: drops the pending link. Never imports or refreshes. */
    cancel: dropPendingDeepLink,
  };
}
