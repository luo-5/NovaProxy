import i18n from "../i18n";
import type { RuleSimulationResult } from "../lib/ipc";
import { presentSimulation, ruleTypeLabel } from "../lib/rulePresentation";
import { describe, expect, it } from "vitest";
import { parseStrictPortInput } from "./RuleSimulatorPanel";

describe("parseStrictPortInput", () => {
  it("accepts empty input as null and valid integer ports in 1..65535", () => {
    expect(parseStrictPortInput("")).toBeNull();
    expect(parseStrictPortInput("   ")).toBeNull();
    expect(parseStrictPortInput("1")).toBe(1);
    expect(parseStrictPortInput(" 443 ")).toBe(443);
    expect(parseStrictPortInput("65535")).toBe(65535);
  });

  it("rejects trailing characters, decimals, scientific notation, and out-of-range numbers", () => {
    expect(parseStrictPortInput("443abc")).toBe("invalid");
    expect(parseStrictPortInput("80.5")).toBe("invalid");
    expect(parseStrictPortInput("1e2")).toBe("invalid");
    expect(parseStrictPortInput("0")).toBe("invalid");
    expect(parseStrictPortInput("-443")).toBe("invalid");
    expect(parseStrictPortInput("+443")).toBe("invalid");
    expect(parseStrictPortInput("65536")).toBe("invalid");
    expect(parseStrictPortInput("abc")).toBe("invalid");
  });
});

describe("rule simulator presentation", () => {
  const t = i18n.getFixedT("zh-CN");
  const sample: RuleSimulationResult = {
    normalized_host: "example.test", detected_kind: "domain", resolved_port: null,
    final_action: "direct", resolved_target_label: "DIRECT", matched_rule_source: "default_outbound",
    matched_rule_summary: "Default outbound (direct)", matched_rule_id: null, ruleset_caveats: [],
    trace: [
      { stage: "geoip_cn", matched: false, detail: "outside offline China Mainland GeoIP" },
      { stage: "default_outbound", matched: true, detail: "Fell through to default outbound -> DIRECT" },
    ],
  };
  it("translates the source, trace and built-in target without altering node names", () => {
    expect(presentSimulation(sample, t)).toMatchObject({
      badge: "直连", summary: "默认出口 → 直连", trace: ["中国大陆 IP · 未命中", "默认出口 → 直连"],
    });
    expect(presentSimulation({ ...sample, final_action: "proxy", resolved_target_label: "DIRECT" }, t).badge)
      .toBe("DIRECT");
    expect(ruleTypeLabel("geo_ip", t)).toBe("IP 规则集");
  });

  it("retains rule patterns but never prints the private fallback note", () => {
    const summary = "domain_suffix example.test -> proxy";
    const display = presentSimulation({
      ...sample, final_action: "proxy", resolved_target_label: "PROXY",
      matched_rule_source: "custom_rule", matched_rule_summary: summary,
      trace: [{ stage: "custom_rule", matched: true, detail: `${summary} (Policy group 'private' has no matching nodes)` }],
    }, t);
    expect(display.summary).toBe("域名后缀 example.test → 代理");
    expect(display.trace[0]).toContain("策略组没有可用节点");
    expect(display.trace[0]).not.toContain("private");
  });

  it("keeps an undecidable binary ruleset distinct from a miss", () => {
    const detail = "Rule geosite:cn requires compiled binary ruleset evaluation in core";
    const display = presentSimulation({
      ...sample, final_action: "unknown", resolved_target_label: "RULESET",
      matched_rule_source: "custom_rule_ruleset", matched_rule_summary: detail,
      ruleset_caveats: [detail], trace: [{ stage: "custom_rule_ruleset", matched: false, detail }],
    }, t);
    expect(display.badge).toBe("规则集待定");
    expect(display.trace[0]).toContain("域名规则集 cn");
    expect(display.trace[0]).not.toContain("未命中");
    expect(display.caveats).toEqual([]);
  });
});
