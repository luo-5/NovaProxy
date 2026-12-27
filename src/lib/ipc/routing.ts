import type {
  CoreType, DnsSettings, RoutingExpectation, RoutingExpectationResult,
  RoutingSettings, RuleItem, RuleSimulationInput,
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

export function listRoutingExpectations() {
  return trackedInvoke<RoutingExpectation[]>("list_routing_expectations");
}

export function addRoutingExpectation(input: RoutingExpectation) {
  return trackedInvoke<RoutingExpectation[]>("add_routing_expectation", { input });
}

export function removeRoutingExpectation(id: string) {
  return trackedInvoke<RoutingExpectation[]>("remove_routing_expectation", { id });
}

export function checkRoutingExpectations() {
  return trackedInvoke<RoutingExpectationResult[]>("check_routing_expectations");
}

export type DiagnosticProtocol = "tcp" | "udp";

export interface TargetDiagnosis {
  target: string;
  kind: string;
  non_public: boolean | null;
  cn_ip: boolean | null;
  port: number;
  proto: DiagnosticProtocol;
  dns: {
    enabled: boolean;
    fake_ip: boolean;
    adapted: boolean;
    remote_source?: "runtime" | "prediction";
    domestic: string[];
    remote: string[];
    aaaa_suppressed: boolean;
    reason: "ipv6_disabled" | "dns_ipv4_only" | "node_ipv4_only" | null;
  };
  route: {
    source: string;
    action: string;
    rule_index: number | null;
    rule_type: string | null;
    scene_index: number | null;
    scene_mode: SceneTargetMode | null;
    group_index: number | null;
    group_members: number | null;
    reason?: "empty_policy" | "empty_import" | "empty_scene_group" | "missing_scene_group"
      | "scene_node_auto" | "inactive_target" | "xray_uses_active" | null;
    requires_runtime_ruleset: boolean;
    trace: Array<{ stage: string; matched: boolean }>;
  };
  engines: {
    running: boolean;
    plan_available?: boolean;
    primary: CoreType | null;
    upstream: CoreType | null;
    protocol: string | null;
    dialers: string[];
    chain_state: "cycle" | "unresolved" | "depth_limit" | "ok";
    dirty: boolean;
  };
  online: {
    resolved: boolean;
    consistent: boolean | null;
    tcp_connected: boolean | null;
    status: "blocked" | "dns_failed" | "dns_inconsistent" | "udp_unverified" | "tcp_connected" | "tcp_failed";
  } | null;
}

export function diagnoseTarget(
  input: RuleSimulationInput,
  proto: DiagnosticProtocol = "tcp",
  online = false
): Promise<TargetDiagnosis> {
  return trackedInvoke<TargetDiagnosis>("diagnose_target", { input, proto, online });
}
