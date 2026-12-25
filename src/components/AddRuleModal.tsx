import React, { useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Network, AlertCircle } from "./icons/SketchIcons";
import { upsertRoutingRule, type RuleItem, type RuleType, type RuleAction } from "../lib/ipc";
import { MobileSheet } from "./MobileSheet";

interface AddRuleModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (rule: RuleItem, isEdit: boolean) => void;
  nextSortOrder?: number;
  initialRule?: RuleItem | null;
}

export const AddRuleModal: React.FC<AddRuleModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  nextSortOrder = 0,
  initialRule = null,
}) => {
  const { t } = useTranslation();
  const formId = useId();
  const isEditing = Boolean(initialRule);
  const [ruleType, setRuleType] = useState<RuleType>("domain_suffix");
  const [rulePattern, setRulePattern] = useState<string>("");
  const [action, setAction] = useState<"Proxy" | "Direct" | "Block">("Proxy");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    if (initialRule) {
      setRuleType(initialRule.rule_type);
      setRulePattern(initialRule.pattern);
      setAction(
        initialRule.action.type === "direct"
          ? "Direct"
          : initialRule.action.type === "block"
          ? "Block"
          : "Proxy"
      );
    } else {
      setRuleType("domain_suffix");
      setRulePattern("");
      setAction("Proxy");
    }
    setErrorMsg(null);
  }, [isOpen, initialRule]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rulePattern.trim()) {
      setErrorMsg(t("rules.patternRequired"));
      return;
    }

    setLoading(true);
    setErrorMsg(null);
    try {
      const ruleAction: RuleAction =
        action === "Proxy"
          ? { type: "proxy" }
          : action === "Direct"
          ? { type: "direct" }
          : { type: "block" };

      const item: RuleItem = initialRule
        ? {
            ...initialRule,
            rule_type: ruleType,
            pattern: rulePattern.trim(),
            action: ruleAction,
          }
        : {
            id: `rule-${Date.now()}`,
            rule_type: ruleType,
            pattern: rulePattern.trim(),
            action: ruleAction,
            enabled: true,
            description: null,
            sort_order: nextSortOrder,
          };

      const saved = await upsertRoutingRule(item);
      onSuccess(saved, isEditing);
      onClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <MobileSheet
      isOpen={isOpen}
      onClose={onClose}
      title={isEditing ? t("rules.editRule") : t("rules.addRule")}
      icon={<Network className="w-4 h-4 text-primary" />}
      size="md"
      footer={
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs text-muted-foreground"
          >
            {t("common.cancel")}
          </button>
          <button
            type="submit"
            form={formId}
            disabled={loading}
            className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs"
          >
            {loading
              ? t("common.loading")
              : isEditing
              ? t("common.save")
              : t("common.add")}
          </button>
        </div>
      }
    >
      <form id={formId} onSubmit={handleSubmit} className="space-y-4">
        {errorMsg && (
          <div className="sketch-banner-danger p-3 text-xs">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}

        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {t("rules.ruleType")}
          </label>
          <select
            value={ruleType}
            onChange={(e) => setRuleType(e.target.value as RuleType)}
            className="sketch-input w-full min-h-[44px] md:min-h-[38px] text-xs"
          >
            <option value="domain_suffix">{t("rules.typeDomainSuffix")}</option>
            <option value="domain_keyword">{t("rules.typeDomainKeyword")}</option>
            <option value="domain">{t("rules.typeDomain")}</option>
            <option value="domain_regex">{t("rules.typeDomainRegex")}</option>
            <option value="ip_cidr">{t("rules.typeIpCidr")}</option>
            <option value="geo_site">{t("rules.typeGeoSite")}</option>
            <option value="geo_ip">{t("rules.typeGeoIp")}</option>
            <option value="port">{t("rules.typePort")}</option>
            <option value="process_name">{t("rules.typeProcessName")}</option>
          </select>
        </div>

        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {t("rules.ruleValue")} *
          </label>
          <input
            type="text"
            required
            value={rulePattern}
            onChange={(e) => setRulePattern(e.target.value)}
            placeholder="e.g. openai.com or 8.8.8.8/32"
            className="sketch-input w-full min-h-[44px] md:min-h-[38px] text-xs font-mono"
          />
        </div>

        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {t("rules.ruleAction")}
          </label>
          <div className="sketch-segment w-full grid grid-cols-3">
            <button
              type="button"
              onClick={() => setAction("Proxy")}
              className={`sketch-segment-item w-full min-w-0 justify-center px-1.5 sm:px-3 min-h-[44px] md:min-h-[38px] text-xs ${
                action === "Proxy" ? "sketch-segment-active" : ""
              }`}
            >
              <span className="truncate">{t("rules.actionProxy")}</span>
            </button>
            <button
              type="button"
              onClick={() => setAction("Direct")}
              className={`sketch-segment-item w-full min-w-0 justify-center px-1.5 sm:px-3 min-h-[44px] md:min-h-[38px] text-xs ${
                action === "Direct" ? "sketch-segment-active" : ""
              }`}
            >
              <span className="truncate">{t("rules.actionDirect")}</span>
            </button>
            <button
              type="button"
              onClick={() => setAction("Block")}
              className={`sketch-segment-item w-full min-w-0 justify-center px-1.5 sm:px-3 min-h-[44px] md:min-h-[38px] text-xs ${
                action === "Block" ? "sketch-segment-active" : ""
              }`}
            >
              <span className="truncate">{t("rules.actionBlock")}</span>
            </button>
          </div>
        </div>
      </form>
    </MobileSheet>
  );
};
