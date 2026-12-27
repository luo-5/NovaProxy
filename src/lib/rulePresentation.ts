import type { TFunction } from "i18next";
import type { RuleSimulationResult } from "./ipc";
import { redactSensitiveText } from "./diagnosticText";

export function ruleTypeLabel(code: string, t: TFunction) {
  // Serde and the simulator use different spellings for the two geo types.
  const key = code === "geo_site" ? "geosite" : code === "geo_ip" ? "geoip" : code;
  return t(`diagnosis.labels.${key}`, { defaultValue: t("diagnosis.unavailable") });
}

/** Translate the simulator's structured outcome. Keep names and patterns as user data. */
export function presentSimulation(result: RuleSimulationResult, t: TFunction) {
  const { final_action: action, matched_rule_source: source, matched_rule_summary: raw } = result;
  const label = (key: string) => t(`diagnosis.labels.${key}`, { defaultValue: t("diagnosis.unavailable") });
  const target = result.resolved_target_label;
  const separator = target.lastIndexOf(" -> ");
  const destination = separator < 0 ? target : target.slice(separator + 4);
  const translated = action === "direct" || action === "block" ? label(action)
    : destination === "AUTO" ? label("auto")
    : destination === "PROXY" ? label("proxy") : destination;
  const badge = action === "unknown" ? t("ruleSimulator.unknownAction")
    : separator < 0 ? translated : `${target.slice(0, separator)} → ${translated}`;

  const caveat = (text: string) => {
    const rule = text.match(/^Rule (geosite|geoip):(.+) requires compiled binary ruleset evaluation in core$/s);
    if (rule) return t("ruleSimulator.caveatRuleset", {
      rule: `${ruleTypeLabel(rule[1], t)} ${redactSensitiveText(rule[2])}`,
    });
    if (text.startsWith("geosite-ads ")) return t("ruleSimulator.caveatAds");
    if (text.startsWith("geosite-cn ")) return t("ruleSimulator.caveatCn");
    return label("unknown");
  };

  let summary = `${label(source)} → ${label(action)}`;
  if (source === "custom_rule") {
    const match = raw.match(/^([a-z_]+) (.*) -> [a-z]+$/s);
    if (match) summary = `${ruleTypeLabel(match[1], t)} ${match[2]} → ${label(action)}`;
  } else if (source === "custom_rule_ruleset") {
    summary = caveat(raw);
  } else if (source === "scene_group") {
    summary = `${label(source)} · ${raw.replace(/^scene /, "")}`;
  }
  return {
    badge: redactSensitiveText(badge),
    summary: redactSensitiveText(summary),
    caveats: result.ruleset_caveats.filter((c) => c !== raw).map(caveat),
    trace: result.trace.map((step) => {
      if (step.stage !== source) return `${label(step.stage)} · ${t("ruleSimulator.traceMiss")}`;
      // Extra text following the summary can contain private group and node names.
      const suffix = step.detail.startsWith(raw) ? step.detail.slice(raw.length) : "";
      const reason = suffix.startsWith(" (Policy group '") ? t("diagnosis.reasons.empty_policy")
        : suffix.startsWith(" (Scene group '") ? t("diagnosis.reasons.inactive_target") : "";
      return redactSensitiveText(reason ? `${summary} · ${reason}` : summary);
    }),
  };
}

/** Strictly parses an optional TCP/UDP port input (`1..=65535`), rejecting trailing junk like `"443abc"`. */
export function parseStrictPortInput(raw: string): number | null | "invalid" {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!/^\d+$/.test(trimmed)) return "invalid";
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 65535) {
    return "invalid";
  }
  return parsed;
}
