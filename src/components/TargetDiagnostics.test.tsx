import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import { diagnoseTarget, type TargetDiagnosis } from "../lib/ipc";
import { DiagnosticReport, TargetDiagnostics } from "./TargetDiagnostics";
import { RuleSimulatorPanel } from "./RuleSimulatorPanel";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke, addPluginListener: vi.fn() }));

const input = { query: "example.test", port: null, process_name: null };
const sample: TargetDiagnosis = {
  target: input.query,
  kind: "domain",
  port: 443,
  proto: "tcp",
  cn_ip: null,
  non_public: null,
  dns: {
    enabled: true, fake_ip: false, adapted: false, domestic: ["DoH"], remote: ["DoT"],
    aaaa_suppressed: true, reason: "node_ipv4_only",
  },
  route: {
    source: "custom_rule", action: "scene", group_members: 0, group_index: 2,
    rule_index: 1, rule_type: "domain", scene_index: 3, scene_mode: "auto",
    trace: [], requires_runtime_ruleset: false,
  },
  engines: {
    running: true, primary: "mihomo", upstream: "xray", dialers: ["vmess", "vless"],
    protocol: "trojan", dirty: false, chain_state: "ok",
  },
  online: null,
};

describe("optional target diagnosis", () => {
  it("keeps diagnostics hidden before simulation and does no IPC on render", () => {
    invoke.mockClear();
    const simulator = renderToStaticMarkup(<RuleSimulatorPanel />);
    expect(simulator).not.toContain("联网检查");
    const mobile = renderToStaticMarkup(<TargetDiagnostics input={input} />);
    expect(mobile).toContain("诊断将使用 443");
    expect(mobile).toContain("直连目标端口");
    expect(mobile).not.toContain("<details open");
    expect(invoke).not.toHaveBeenCalled();
  });

  it("defaults to offline TCP and forwards explicit online selection", async () => {
    invoke.mockResolvedValue(sample);
    expect(await diagnoseTarget(input)).toEqual(sample);
    expect(invoke).toHaveBeenLastCalledWith("diagnose_target", { input, online: false, proto: "tcp" });
    await diagnoseTarget(input, "udp", true);
    expect(invoke).toHaveBeenLastCalledWith("diagnose_target", { input, online: true, proto: "udp" });
  });

  it("shows an empty policy group, dialer chain and reason without an online verdict", () => {
    const html = renderToStaticMarkup(<DiagnosticReport report={sample} />);
    expect(html).toContain("节点仅使用 IPv4");
    expect(html).toContain("vmess → vless");
    expect(html).toContain("策略组成员数");
    expect(html).toContain(">0</dd>");
    expect(html).not.toContain("联网检查结果");
    expect(html).not.toContain("非公网地址");
  });

  it("translates the actual route and explains why a scene cannot start", () => {
    const report: TargetDiagnosis = {
      ...sample,
      route: { ...sample.route, reason: "empty_scene_group" },
      engines: { ...sample.engines, running: false, plan_available: false },
    };
    const html = renderToStaticMarkup(<DiagnosticReport report={report} />);
    expect(html).toContain("自定义规则 → 使用场景");
    expect(html).toContain("场景策略组没有可用节点");
    expect(html).toContain("无法生成启动方案");
    expect(html).not.toMatch(/custom_rule|empty_scene_group|diagnosis\.| · auto| · domain/);
  });

  it("does not claim TCP connectivity when DNS answers disagree", () => {
    const online = {
      status: "dns_inconsistent", resolved: true, consistent: false, tcp_connected: null,
    } as const;
    const html = renderToStaticMarkup(<DiagnosticReport report={{ ...sample, online }} />);
    expect(html).toContain("两次解析结果无交集");
    expect(html).not.toContain(">TCP</dt>");
  });
});
