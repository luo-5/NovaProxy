import {
  handleDeepLinkUrl,
  importClipboardNodes,
  listSubscriptions,
  refreshSubscription,
  upsertSubscription,
  type Subscription,
} from "./ipc";

export interface SmartImportOutcome {
  kind: "nodes" | "subscription";
  count: number;
  subscriptionName?: string;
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
    update_interval_mins: 720,
    use_proxy: false,
    updated_at: null,
    upload: null,
    download: null,
    total: null,
    expire: null,
    home_url: null,
    sort_order: 0,
  };
}

export async function importSmartPayload(rawText: string): Promise<SmartImportOutcome> {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error("Clipboard or QR content is empty");
  }

  if (isSingleLineDeepLink(trimmed)) {
    const sub = await handleDeepLinkUrl(trimmed);
    if (!sub) {
      throw new Error("Deep link did not produce a valid subscription");
    }
    const report = await refreshSubscription(sub.id);
    return {
      kind: "subscription",
      count: report.nodes.length,
      subscriptionName: sub.name,
    };
  }

  if (isSingleLineHttpUrl(trimmed)) {
    const existingList = await listSubscriptions().catch(() => []);
    const existing = existingList.find((item) => item.url.trim() === trimmed);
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
