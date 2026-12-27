import { useTranslation } from "react-i18next";
import type { SubscriptionReview } from "../hooks/useSubscriptionRefresh";
import { redactSensitiveText } from "../lib/diagnosticText";
import { MobileSheet } from "./MobileSheet";
import { AlertTriangle } from "./icons/SketchIcons";

export function SubscriptionRefreshSheet({ review }: { review: SubscriptionReview }) {
  const { t } = useTranslation();
  const { name, preview, decide } = review;
  const groups = preview.affected_policy_groups;
  const cancel = () => decide(false);

  return (
    <MobileSheet
      isOpen
      title={t("subscriptions.review.title")}
      onClose={cancel}
      icon={<AlertTriangle className="h-4 w-4 text-foreground" aria-hidden="true" />}
      footer={
        <div className="flex flex-wrap justify-end gap-2">
          <button type="button" autoFocus onClick={cancel} className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs">
            {t("common.cancel")}
          </button>
          <button type="button" onClick={() => decide(true)} className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs">
            {t("subscriptions.review.confirm")}
          </button>
        </div>
      }
    >
      <div className="space-y-3.5 text-xs leading-relaxed text-foreground [overflow-wrap:anywhere]">
        {name && <p className="text-sm font-medium">{redactSensitiveText(name)}</p>}
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 rounded-sketch-control border border-border bg-card p-3">
          {(["added", "removed", "updated", "unchanged"] as const).map((key) => (
            <div key={key} className="flex flex-wrap items-baseline justify-between gap-x-1">
              <dt>{t(`subscriptions.review.${key}`)}</dt>
              <dd className="font-semibold tabular-nums">{preview[`${key}_count`]}</dd>
            </div>
          ))}
        </dl>
        <ul className="list-disc space-y-2 pl-4">
          {preview.active_node_removed && (
            <li>
              {preview.active_node_name
                ? t("subscriptions.review.activeNamed", { name: redactSensitiveText(preview.active_node_name) })
                : t("subscriptions.review.active")}
              {" "}
              {preview.replacement_node_name
                ? t("subscriptions.review.replacement", { name: redactSensitiveText(preview.replacement_node_name) })
                : t("subscriptions.review.selectNode")}
            </li>
          )}
          {groups.length > 0 && (
            <li>
              {t("subscriptions.review.groups", { count: groups.length })}
              <p className="mt-0.5 text-muted-foreground">{groups.map(redactSensitiveText).join(" · ")}</p>
            </li>
          )}
          {preview.affected_relay_chains > 0 && (
            <li>{t("subscriptions.review.relays", { count: preview.affected_relay_chains })}</li>
          )}
        </ul>
      </div>
    </MobileSheet>
  );
}
