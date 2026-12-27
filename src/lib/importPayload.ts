import i18n from "../i18n";
import {
  handleDeepLinkUrl,
  importClipboardNodes,
  listSubscriptions,
  type SubscriptionParseReport,
  upsertSubscription,
  type PendingDeepLink,
  type Subscription,
} from "./ipc";

export interface SmartImportOutcome {
  kind: "nodes" | "subscription" | "pending_deep_link" | "cancelled";
  count: number;
  subscriptionName?: string;
  pending?: PendingDeepLink;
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

// Our HTTP proxy exporter includes an explicit port, type=tcp and a
// fragment. Credentials or a port alone are also common on subscriptions.
function isHttpProxyShare(value: string): boolean {
  const url = new URL(value);
  if (url.pathname !== "/" || !value.includes("#") || !/^https?:[/][/][^/?#]+:[0-9]+[?]/i.test(value)) return false;
  const nodeKeys = new Set(["type", "security", "sni", "fp", "alpn", "allowinsecure", "ech", "fragment", "pbk", "sid", "spx"]);
  return url.searchParams.get("type") === "tcp" &&
    Array.from(url.searchParams.keys()).every((key) => nodeKeys.has(key.toLowerCase()));
}

function isSingleLineDeepLink(value: string): boolean {
  if (/[\r\n\s]/.test(value)) return false;
  const lower = value.toLowerCase();
  return lower.startsWith("novaproxy://") || lower.startsWith("clash://");
}

function deriveSubscriptionName(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname || i18n.t("proxies.importedSubscription");
  } catch {
    return i18n.t("proxies.importedSubscription");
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

export async function importSmartPayload(
  rawText: string,
  refresh: (id: string, name: string) => Promise<SubscriptionParseReport | null>
): Promise<SmartImportOutcome> {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error(i18n.t("common.clipboardEmpty"));
  }

  if (isSingleLineDeepLink(trimmed)) {
    const pending = await handleDeepLinkUrl(trimmed);
    if (!pending) {
      throw new Error(i18n.t("proxies.invalidPayload"));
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
    const existingList = await listSubscriptions().catch(() => {
      throw new Error(i18n.t("proxies.readSubscriptionsFailed"));
    });
    const existing = existingList.find((item) => item.url.trim() === trimmed);
    if (!existing && isHttpProxyShare(trimmed)) return importNodes(trimmed);
    if (!existing && /^http:\/\//i.test(trimmed)) {
      const name = deriveSubscriptionName(trimmed);
      const syntheticUri = `novaproxy://install-config?url=${encodeURIComponent(trimmed)}&name=${encodeURIComponent(name)}`;
      const pending = await handleDeepLinkUrl(syntheticUri);
      if (!pending) {
        throw new Error(i18n.t("proxies.invalidPayload"));
      }
      dispatchPendingDeepLink(pending);
      return {
        kind: "pending_deep_link",
        count: 0,
        subscriptionName: pending.name ?? undefined,
        pending,
      };
    }
    const targetSub = existing ?? (await upsertSubscription(buildNewSubscription(trimmed)));
    const report = await refresh(targetSub.id, targetSub.name);
    if (!report) return { kind: "cancelled", count: 0 };
    return {
      kind: "subscription",
      count: report.nodes.length,
      subscriptionName: targetSub.name,
    };
  }

  return importNodes(trimmed);
}

async function importNodes(trimmed: string): Promise<SmartImportOutcome> {
  const report = await importClipboardNodes(trimmed);
  if (report.nodes.length === 0) {
    throw new Error(i18n.t("proxies.invalidPayload"));
  }

  return {
    kind: "nodes",
    count: report.nodes.length,
  };
}
