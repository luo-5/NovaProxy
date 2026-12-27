import type { TFunction } from "i18next";
import type { CoreType } from "../types/bindings";

export const coreNames: Record<CoreType, string> = {
  "sing-box": "sing-box",
  mihomo: "Mihomo",
  xray: "Xray",
};

function isCore(name: string): name is CoreType {
  return Object.prototype.hasOwnProperty.call(coreNames, name);
}

// The runtime returns compact engine IDs for selection failures. A failed
// restart after an update can wrap the same code inside a longer report.
export function localizeSelectionError(message: string, t: TFunction): string {
  return message.replace(/core-selection:([a-z]+)(?::([a-zA-Z,-]+))?/g, (_, reason, ids?: string) => {
    const engines = ids?.split(",") ?? [];
    if (reason === "tun") return t("coreSelection.tun");
    if (engines.length && engines.every(isCore)) {
      if (reason === "download" && engines.length === 1)
        return t("coreSelection.download", { core: coreNames[engines[0]] });
      if (reason === "missing")
        return t("coreSelection.missing", {
          cores: engines.map((name) => coreNames[name]).join(t("coreSelection.or")),
        });
    }
    return t("coreSelection.unsupported");
  });
}

// Only these bounded outcomes have user-facing detail. Never echo a child
// process's configuration error or a download URL in a toast.
export function coreUpgradeMessage(error: unknown, t: TFunction): string {
  switch (error) {
    case "core-upgrade:plan": return t("coreUpgrade.plan");
    case "core-upgrade:rejected": return t("coreUpgrade.rejected");
    case "core-upgrade:changed": return t("coreUpgrade.changed");
    case "core-upgrade:recovered": return t("coreUpgrade.recovered");
    case "core-upgrade:restore-failed": return t("coreUpgrade.restoreFailed");
    case "core-upgrade:restart-failed": return t("coreUpgrade.restartFailed");
    default: return t("dashboard.updateRetryHint");
  }
}
