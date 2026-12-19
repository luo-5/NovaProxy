import React, { useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Network, AlertCircle } from "lucide-react";
import { upsertRoutingRule, type RuleItem, type RuleType, type RuleAction } from "../lib/ipc";
import { MobileSheet } from "./MobileSheet";

interface AddRuleModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (rule: RuleItem) => void;
  nextSortOrder?: number;
}

export const AddRuleModal: React.FC<AddRuleModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  nextSortOrder = 0,
}) => {
  const { t } = useTranslation();
  const formId = useId();
  const [ruleType, setRuleType] = useState<RuleType>("domain_suffix");
  const [rulePattern, setRulePattern] = useState<string>("");
  const [action, setAction] = useState<"Proxy" | "Direct" | "Block">("Proxy");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setRuleType("domain_suffix");
    setRulePattern("");
    setAction("Proxy");
    setErrorMsg(null);
  }, [isOpen]);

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

      const item: RuleItem = {
        id: `rule-${Date.now()}`,
        rule_type: ruleType,
        pattern: rulePattern.trim(),
        action: ruleAction,
        enabled: true,
        description: null,
        sort_order: nextSortOrder,
      };

      const saved = await upsertRoutingRule(item);
      onSuccess(saved);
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
      title={t("rules.addRule")}
      icon={<Network className="w-4 h-4 text-primary" />}
      size="md"
      footer={
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors"
          >
            {t("common.cancel")}
          </button>
          <button
            type="submit"
            form={formId}
            disabled={loading}
            className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50 transition-colors"
          >
            {loading ? t("common.loading") : t("common.add")}
          </button>
        </div>
      }
    >
      <form id={formId} onSubmit={handleSubmit} className="space-y-4">
        {errorMsg && (
          <div className="p-3 rounded-xl bg-destructive/10 border border-destructive/20 text-destructive text-xs flex items-start gap-2">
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
            className="w-full min-h-[44px] md:min-h-[38px] rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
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
            className="w-full min-h-[44px] md:min-h-[38px] rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-primary"
          />
        </div>

        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {t("rules.ruleAction")}
          </label>
          <div className="grid grid-cols-3 gap-2">
            <button
              type="button"
              onClick={() => setAction("Proxy")}
              className={`min-h-[44px] md:min-h-[38px] py-2 text-xs font-medium rounded-xl border transition-all ${
                action === "Proxy"
                  ? "bg-primary text-primary-foreground border-primary"
                  : "bg-secondary/50 text-muted-foreground border-border hover:text-foreground"
              }`}
            >
              {t("rules.actionProxy")}
            </button>
            <button
              type="button"
              onClick={() => setAction("Direct")}
              className={`min-h-[44px] md:min-h-[38px] py-2 text-xs font-medium rounded-xl border transition-all ${
                action === "Direct"
                  ? "bg-emerald-500 text-white border-emerald-500"
                  : "bg-secondary/50 text-muted-foreground border-border hover:text-foreground"
              }`}
            >
              {t("rules.actionDirect")}
            </button>
            <button
              type="button"
              onClick={() => setAction("Block")}
              className={`min-h-[44px] md:min-h-[38px] py-2 text-xs font-medium rounded-xl border transition-all ${
                action === "Block"
                  ? "bg-destructive text-destructive-foreground border-destructive"
                  : "bg-secondary/50 text-muted-foreground border-border hover:text-foreground"
              }`}
            >
              {t("rules.actionBlock")}
            </button>
          </div>
        </div>
      </form>
    </MobileSheet>
  );
};
