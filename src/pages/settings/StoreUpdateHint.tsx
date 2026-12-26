import type { SettingsState } from "./useSettings";

export function StoreUpdateHint({ state }: { state: SettingsState }) {
  const { t, platformInfo, canUpdate } = state;
  return platformInfo && !canUpdate && (
    <p className="text-xs text-muted-foreground">{t("settings.storeManagedUpdates")}</p>
  );
}
