import type {
  LatencyTestMode, NodeExitCheckReport, NodeGroup, ProxyNode, SubscriptionParseReport,
} from "../../types/bindings";
import { dedupeInflight, trackedInvoke } from "./transport";

export async function parseLink(uri: string): Promise<ProxyNode> {
  return await trackedInvoke<ProxyNode>("parse_link", { uri });
}

export async function exportNodeLink(node: ProxyNode): Promise<string> {
  return await trackedInvoke<string>("export_node_link", { node });
}

export async function importClipboardNodes(
  content: string
): Promise<SubscriptionParseReport> {
  return await trackedInvoke<SubscriptionParseReport>("import_clipboard_nodes", {
    content,
  });
}

export async function listNodes(subscriptionId?: string): Promise<ProxyNode[]> {
  if (subscriptionId === undefined) {
    return await dedupeInflight("list_nodes", () =>
      trackedInvoke<ProxyNode[]>("list_nodes", { subscriptionId })
    );
  }
  return await trackedInvoke<ProxyNode[]>("list_nodes", { subscriptionId });
}

export async function upsertNode(node: ProxyNode): Promise<ProxyNode> {
  return await trackedInvoke<ProxyNode>("upsert_node", { node });
}

export async function deleteNode(id: string): Promise<boolean> {
  return await trackedInvoke<boolean>("delete_node", { id });
}

export async function encodeNodeQr(node: ProxyNode): Promise<string> {
  return await trackedInvoke<string>("encode_node_qr", { node });
}

export async function decodeQrImageBase64(
  imageBase64: string
): Promise<string[]> {
  return await trackedInvoke<string[]>("decode_qr_image_base64", { imageBase64 });
}

export async function scanScreenQr(): Promise<string[]> {
  return await trackedInvoke<string[]>("scan_screen_qr");
}

export interface AndroidQrScanResult {
  content: string;
  cancelled: boolean;
}

export async function readNativeClipboardText(): Promise<string> {
  return await trackedInvoke<string>("read_clipboard_text");
}

export async function writeNativeClipboardText(text: string): Promise<void> {
  return await trackedInvoke<void>("write_clipboard_text", { text });
}

export async function scanMobileQr(): Promise<AndroidQrScanResult> {
  return await trackedInvoke<AndroidQrScanResult>("scan_mobile_qr");
}

export async function pickMobileQrImage(): Promise<AndroidQrScanResult> {
  return await trackedInvoke<AndroidQrScanResult>("pick_mobile_qr_image");
}

export async function testNodeLatency(
  id: string,
  mode?: LatencyTestMode,
  testUrl?: string
): Promise<number | null> {
  return await trackedInvoke<number | null>("test_node_latency", {
    id,
    mode,
    testUrl,
  });
}

export async function testAllNodesLatency(
  mode?: LatencyTestMode,
  testUrl?: string
): Promise<[string, number | null][]> {
  return await trackedInvoke<[string, number | null][]>("test_all_nodes_latency", {
    mode,
    testUrl,
  });
}

export async function listGroups(resolveMembers = false): Promise<NodeGroup[]> {
  return trackedInvoke<NodeGroup[]>("list_groups", { resolveMembers });
}

export function savePolicyGroup(group: NodeGroup) {
  return trackedInvoke<NodeGroup>("upsert_node_group", { group });
}

export function removePolicyGroup(id: string) {
  return trackedInvoke<void>("delete_node_group", { id });
}

export function previewPolicyMembers(group: NodeGroup) {
  return trackedInvoke<string[]>("preview_node_group_members", { group });
}

export type PolicySelections = Record<string, { now: string; delay: number | null }>;

export function getPolicySelections() {
  return trackedInvoke<PolicySelections>("get_group_runtime_selection");
}

export async function selectActiveNode(id: string): Promise<void> {
  return await trackedInvoke<void>("select_active_node", { id });
}

export async function checkNodeExitHealth(
  nodeId: string,
  includeSpeedTest?: boolean
): Promise<NodeExitCheckReport> {
  return await trackedInvoke<NodeExitCheckReport>("check_node_exit_health", {
    nodeId,
    includeSpeedTest: includeSpeedTest ?? false,
  });
}

export async function cancelNodeExitCheck(): Promise<void> {
  return await trackedInvoke<void>("cancel_node_exit_check");
}
