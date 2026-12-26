import type {
  CoreType, DnsSettings, RoutingSettings, RuleItem, RuleSimulationInput,
  RuleSimulationResult, SceneGroup, SceneSwitchResult, SceneTargetMode,
} from "../../types/bindings";
import { trackedInvoke } from "./transport";

export async function getRoutingSettings(): Promise<RoutingSettings> {
  return await trackedInvoke<RoutingSettings>("get_routing_settings");
}

export async function saveRoutingSettings(
  settings: RoutingSettings
): Promise<RoutingSettings> {
  return await trackedInvoke<RoutingSettings>("save_routing_settings", { settings });
}

export async function getDefaultSceneGroups(): Promise<SceneGroup[]> {
  return await trackedInvoke<SceneGroup[]>("get_default_scene_groups");
}

export async function switchSceneGroupTarget(
  sceneId: string,
  targetMode: SceneTargetMode,
  targetNodeId?: string | null,
  targetGroupId?: string | null
): Promise<SceneSwitchResult> {
  return await trackedInvoke<SceneSwitchResult>("switch_scene_group_target", {
    sceneId,
    targetMode,
    targetNodeId: targetNodeId ?? null,
    targetGroupId: targetGroupId ?? null,
  });
}

export async function listRoutingRules(): Promise<RuleItem[]> {
  return await trackedInvoke<RuleItem[]>("list_routing_rules");
}

export async function upsertRoutingRule(rule: RuleItem): Promise<RuleItem> {
  return await trackedInvoke<RuleItem>("upsert_routing_rule", { rule });
}

export async function deleteRoutingRule(id: string): Promise<boolean> {
  return await trackedInvoke<boolean>("delete_routing_rule", { id });
}

export async function reorderRoutingRules(ids: string[]): Promise<void> {
  return await trackedInvoke<void>("reorder_routing_rules", { ids });
}

export async function getDnsSettings(): Promise<DnsSettings> {
  return await trackedInvoke<DnsSettings>("get_dns_settings");
}

export async function saveDnsSettings(
  settings: DnsSettings
): Promise<DnsSettings> {
  return await trackedInvoke<DnsSettings>("save_dns_settings", { settings });
}

export async function generateConfig(
  coreType?: CoreType,
  activeNodeId?: string
): Promise<string> {
  return await trackedInvoke<string>("generate_config", { coreType, activeNodeId });
}

export async function simulateRoutingRule(
  input: RuleSimulationInput
): Promise<RuleSimulationResult> {
  return await trackedInvoke<RuleSimulationResult>("simulate_routing_rule", { input });
}
