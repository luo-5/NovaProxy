import {
  handleDeepLinkUrl,
  importClipboardNodes,
  listSubscriptions,
  refreshSubscription,
  upsertSubscription,
  type PendingDeepLink,
  type Subscription,
} from "./ipc";

export interface SmartImportOutcome {
  kind: "nodes" | "subscription" | "pending_deep_link";
  count: number;
  subscriptionName?: string;
  pending?: PendingDeepLink;
}

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "key",
  "secret",
  "auth",
  "password",
  "passwd",
  "pwd",
  "sig",
  "signature",
  "code",
  "access_token",
  "refresh_token",
  "api_key",
  "apikey",
]);

function maskSensitiveUrlParams(raw: string): string {
  try {
    const parsed = new URL(raw);
    if (parsed.username) parsed.username = "***";
    if (parsed.password) parsed.password = "***";
    const rawQuery = parsed.search.startsWith("?") ? parsed.search.slice(1) : "";
    const maskedQuery = rawQuery
      ? rawQuery
          .split("&")
          .map((pair) => {
            if (!pair) return "";
            const eqIdx = pair.indexOf("=");
            if (eqIdx === -1) return pair;
            const rawKey = pair.slice(0, eqIdx);
            let decodedKey = rawKey;
            try {
              decodedKey = decodeURIComponent(rawKey);
            } catch {
              // leave raw key as-is
            }
            return SENSITIVE_QUERY_KEYS.has(decodedKey.trim().toLowerCase())
              ? `${rawKey}=***`
              : pair;
          })
          .join("&")
      : "";
    parsed.search = "";
    parsed.hash = "";
    return maskedQuery ? `${parsed.toString()}?${maskedQuery}` : parsed.toString();
  } catch {
    return "<invalid-url>";
  }
}

function dispatchPendingDeepLink(pending: PendingDeepLink): void {
  if (typeof window !== "undefined") {
    window.dispatchEvent(
      new CustomEvent<PendingDeepLink>("novaproxy:pending-deep-link", {
        detail: pending,
      })
    );
  }
}

function isSingleLineHttpUrl(value: string): boolean {
  if (/[\r\n\s]/.test(value)) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function isSingleLineDeepLink(value: string): boolean {
  if (/[\r\n\s]/.test(value)) return false;
  const lower = value.toLowerCase();
  return lower.startsWith("novaproxy://") || lower.startsWith("clash://");
}

function deriveSubscriptionName(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname || "Imported Subscription";
  } catch {
    return "Imported Subscription";
  }
}

function buildNewSubscription(url: string): Subscription {
  const id =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `sub-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  return {
    id,
    name: deriveSubscriptionName(url),
    url,
    enabled: true,
    user_agent: null,
    update_interval_mins: 0,
    use_proxy: false,
    updated_at: null,
    upload: null,
    download: null,
    total: null,
    expire: null,
    home_url: null,
    sort_order: 0,
    allow_insecure_http: false,
  };
}

export async function importSmartPayload(rawText: string): Promise<SmartImportOutcome> {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error("Clipboard or QR content is empty");
  }

  if (isSingleLineDeepLink(trimmed)) {
    const pending = await handleDeepLinkUrl(trimmed);
    if (!pending) {
      throw new Error("Deep link did not produce a valid subscription");
    }
    dispatchPendingDeepLink(pending);
    return {
      kind: "pending_deep_link",
      count: 0,
      subscriptionName: pending.name ?? undefined,
      pending,
    };
  }

  if (isSingleLineHttpUrl(trimmed)) {
    const existingList = await listSubscriptions().catch(() => []);
    const existing = existingList.find((item) => item.url.trim() === trimmed);
    if (!existing && /^http:\/\//i.test(trimmed)) {
      const pending: PendingDeepLink = {
        url: trimmed,
        display_url: maskSensitiveUrlParams(trimmed),
        name: deriveSubscriptionName(trimmed),
        is_http: true,
        existing_subscription_name: null,
      };
      dispatchPendingDeepLink(pending);
      return {
        kind: "pending_deep_link",
        count: 0,
        subscriptionName: pending.name ?? undefined,
        pending,
      };
    }
    const targetSub = existing ?? (await upsertSubscription(buildNewSubscription(trimmed)));
    const report = await refreshSubscription(targetSub.id);
    return {
      kind: "subscription",
      count: report.nodes.length,
      subscriptionName: targetSub.name,
    };
  }

  const report = await importClipboardNodes(trimmed);
  if (report.nodes.length === 0) {
    const firstWarning = report.warnings[0]?.trim();
    throw new Error(firstWarning || "No valid proxy nodes or subscription URL found");
  }

  return {
    kind: "nodes",
    count: report.nodes.length,
  };
}
