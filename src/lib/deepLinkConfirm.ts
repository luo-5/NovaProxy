import type { PendingDeepLink } from "../types/bindings";

export interface DeepLinkConfirmDeps {
  /** Persists the pending link by consuming its one-time server ticket (IPC). */
  confirmSubscription: (
    ticketId: string,
    allowInsecureHttp: boolean
  ) => Promise<{ id: string; name: string }>;
  /** Drops the one-time server ticket when the user cancels confirmation. */
  cancelSubscription?: (ticketId: string) => Promise<boolean> | void;
  /** Fire-and-forget refresh so nodes of the freshly imported subscription show up. */
  refresh: (subscriptionId: string) => void;
}

export type DeepLinkConfirmResult =
  | { status: "confirmed"; subscription: { id: string; name: string } }
  | { status: "blocked" };

/**
 * WP-02 / WP-05: whether the "Confirm import" button may proceed. Requires a server-issued
 * ticket, and plain-HTTP links additionally require the insecure-HTTP acknowledgement checkbox.
 */
export function canConfirmDeepLink(
  pending: PendingDeepLink | null | undefined,
  insecureHttpAcknowledged: boolean
): pending is PendingDeepLink {
  if (!pending?.ticket_id?.trim() || !pending?.url?.trim()) return false;
  return !pending.is_http || insecureHttpAcknowledged;
}

/**
 * WP-02 / WP-05: the single path that persists a deep link via its one-time ticket. Blocked
 * for missing tickets or unacknowledged HTTP links before any IPC happens, and refreshes only
 * after confirmation succeeds.
 */
export async function confirmPendingDeepLink(
  deps: DeepLinkConfirmDeps,
  pending: PendingDeepLink | null | undefined,
  insecureHttpAcknowledged: boolean
): Promise<DeepLinkConfirmResult> {
  if (!canConfirmDeepLink(pending, insecureHttpAcknowledged)) {
    return { status: "blocked" };
  }
  const subscription = await deps.confirmSubscription(
    pending.ticket_id,
    pending.is_http && insecureHttpAcknowledged
  );
  deps.refresh(subscription.id);
  return { status: "confirmed", subscription };
}

/** WP-02: cancelling drops the head of the confirmation queue. */
export function dropPendingDeepLink(
  queue: readonly PendingDeepLink[]
): PendingDeepLink[] {
  return queue.slice(1);
}

/** Pairs the confirm and cancel paths so callers (and tests) share one guarded implementation. */
export function createDeepLinkConfirmController(deps: DeepLinkConfirmDeps) {
  const active = new Set<string>();
  return {
    /** "Confirm import": consumes the one-time ticket, then refreshes. */
    confirm: async (
      pending: PendingDeepLink | null | undefined,
      insecureHttpAcknowledged: boolean
    ): Promise<DeepLinkConfirmResult> => {
      if (!pending || active.has(pending.ticket_id)) return { status: "blocked" };
      active.add(pending.ticket_id);
      try {
        return await confirmPendingDeepLink(deps, pending, insecureHttpAcknowledged);
      } finally {
        active.delete(pending.ticket_id);
      }
    },
    /** Cancel / backdrop / close: discards the ticket and drops the head item. */
    cancel: (queue: readonly PendingDeepLink[]) => {
      const [head, ...rest] = queue;
      if (head && active.has(head.ticket_id)) return [...queue];
      if (head?.ticket_id?.trim()) {
        void Promise.resolve(deps.cancelSubscription?.(head.ticket_id)).catch(
          () => undefined
        );
      }
      return rest;
    },
  };
}

/** Native previews contain masked URLs. Only the backend knows which inputs are identical. */
export function enqueueDeepLink(queue: PendingDeepLink[], item: PendingDeepLink) {
  if (queue.some((other) => other.ticket_id === item.ticket_id)) return queue;
  return [...queue, item];
}
