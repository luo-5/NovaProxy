import { useTranslation } from "react-i18next";
import { coreNames } from "../../lib/coreSelection";
import type { CoreStatusInfo } from "../../types/bindings";

type SelectionStatus = Pick<CoreStatusInfo, "lifecycle" | "active_core" | "upstream_core" | "selection_reason">;

export function CoreSelectionHint({ status }: { status: SelectionStatus }) {
  const { t } = useTranslation();
  const { active_core, upstream_core, selection_reason: reason } = status;
  if (status.lifecycle.state !== "running" || !active_core) return null;

  const chosen = coreNames[upstream_core ?? active_core];
  const fallback = reason?.type === "fallback_from_unsupported_preferred"
    ? t("coreSelection.incompatible", { core: coreNames[reason.requested] })
    : reason?.type === "fallback_to_available_core"
      ? t("coreSelection.unavailable", { core: coreNames[reason.primary_unavailable] })
      : null;
  if (!upstream_core && !fallback) return null;

  return (
    <span className="min-w-0 break-words font-sans text-xs leading-relaxed text-foreground">
      {fallback}
      {upstream_core ? t("coreSelection.relay", { core: chosen }) : t("coreSelection.switched", { core: chosen })}
    </span>
  );
}
