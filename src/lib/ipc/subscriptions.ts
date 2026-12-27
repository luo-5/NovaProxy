import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  LocalConfigImportResult, PendingDeepLink, Subscription, SubscriptionParseReport, SubscriptionRefreshTicket,
} from "../../types/bindings";
import { trackedInvoke } from "./transport";

export async function parseSubscriptionText(
  content: string
): Promise<SubscriptionParseReport> {
  return await trackedInvoke<SubscriptionParseReport>("parse_subscription_text", {
    content,
  });
}

export async function listSubscriptions(): Promise<Subscription[]> {
  return await trackedInvoke<Subscription[]>("list_subscriptions");
}

export type SubscriptionQuota = Pick<Subscription, "name" | "upload" | "download" | "total">;

export async function getSubscriptionQuota(id: string): Promise<SubscriptionQuota | null> {
  return await trackedInvoke<SubscriptionQuota | null>("get_subscription_quota", { id });
}

export async function upsertSubscription(
  subscription: Subscription
): Promise<Subscription> {
  return await trackedInvoke<Subscription>("upsert_subscription", { subscription });
}

export async function deleteSubscription(id: string): Promise<boolean> {
  return await trackedInvoke<boolean>("delete_subscription", { id });
}

export async function refreshSubscription(
  id: string
): Promise<SubscriptionParseReport> {
  return await trackedInvoke<SubscriptionParseReport>("refresh_subscription", { id });
}

export function previewSubscriptionRefresh(id: string) {
  return trackedInvoke<SubscriptionRefreshTicket>(
    "preview_subscription_refresh", { id }
  );
}

export function applySubscriptionRefresh(ticket: string, sourceRevision: string) {
  return trackedInvoke<SubscriptionParseReport>("apply_subscription_refresh", { ticket, sourceRevision });
}

export function discardSubscriptionRefresh(ticket: string) {
  return trackedInvoke<boolean>("discard_subscription_refresh", { ticket });
}

export async function handleDeepLinkUrl(
  uri: string
): Promise<PendingDeepLink | null> {
  return await trackedInvoke<PendingDeepLink | null>("handle_deep_link_url", { uri });
}

export async function takePendingDeepLinks(): Promise<PendingDeepLink[]> {
  return await trackedInvoke<PendingDeepLink[]>("take_pending_deep_links");
}

export async function confirmDeepLinkSubscription(
  ticketId: string,
  allowInsecureHttp = false
): Promise<Subscription> {
  return await trackedInvoke<Subscription>("confirm_deep_link_subscription", {
    ticketId,
    allowInsecureHttp,
  });
}

export async function cancelDeepLinkSubscription(
  ticketId: string
): Promise<boolean> {
  return await trackedInvoke<boolean>("cancel_deep_link_subscription", {
    ticketId,
  });
}

export async function importConfigFile(
  path: string
): Promise<LocalConfigImportResult> {
  return await trackedInvoke<LocalConfigImportResult>("import_config_file", { path });
}

export async function importConfigContent(
  fileName: string,
  content: string
): Promise<LocalConfigImportResult> {
  return await trackedInvoke<LocalConfigImportResult>("import_config_content", {
    fileName,
    content,
  });
}

export function onDeepLinkImport(
  handler: (pending: PendingDeepLink | null) => void
): Promise<UnlistenFn> {
  return listen<PendingDeepLink | null>("app://deep-link", (event) => {
    handler(event.payload);
  });
}
