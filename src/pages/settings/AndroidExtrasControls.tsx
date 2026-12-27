import type { SettingsState } from "./useSettings";

export function AndroidExtrasControls({ state, compact = false }: { state: SettingsState; compact?: boolean }) {
  const {
    t, appSettings, isConnected, restartingCore, isAndroid, setPerAppModalOpen,
    perAppRestartNeeded, handleRestartCoreForVerbose,
  } = state;
    if (!isAndroid) return null;
    const mode = appSettings?.android_per_app_mode ?? "all";
    const count = appSettings?.android_per_app_packages?.length ?? 0;
    const modeBadge =
      mode === "bypass"
        ? t("settings.perAppBadgeBypass", { count })
        : mode === "only"
        ? t("settings.perAppBadgeOnly", { count })
        : t("settings.perAppModeAll");
    const badgeClass =
      mode === "only" && count === 0
        ? "sketch-badge-amber"
        : mode === "all"
        ? "text-muted-foreground"
        : "sketch-badge-blue";

    return (
      <div className={`space-y-2.5 ${compact ? "mt-2.5" : "mt-3"}`}>
        <div className="sketch-card-flat p-3 md:p-4 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs font-semibold text-foreground">
                  {t("settings.perAppTitle")}
                </span>
                <span className={`sketch-badge text-[10px] ${badgeClass}`}>{modeBadge}</span>
              </div>
              <p className="text-[11px] text-muted-foreground leading-relaxed">
                {t("settings.perAppDesc")}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setPerAppModalOpen(true)}
              className="sketch-btn gap-1.5 px-3 py-1.5 text-xs shrink-0"
            >
              <span>{t("settings.perAppConfigureBtn")}</span>
            </button>
          </div>
          {perAppRestartNeeded && isConnected && (
            <div className="sketch-banner-warn p-2.5 text-xs flex-wrap items-center justify-between gap-2">
              <span>{t("settings.perAppRestartPrompt")}</span>
              <button
                type="button"
                disabled={restartingCore}
                onClick={() => void handleRestartCoreForVerbose()}
                className="sketch-btn sketch-btn-primary text-[11px] px-2.5 py-1 disabled:opacity-50"
              >
                {restartingCore
                  ? t("settings.restartingCore")
                  : t("settings.restartCoreNow")}
              </button>
            </div>
          )}
        </div>

        <div className="sketch-card-flat p-3 md:p-4 space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-semibold text-foreground">
              {t("settings.qsTileTitle")}
            </span>
            <span className="sketch-badge sketch-badge-green text-[10px]">
              {t("settings.qsBadge")}
            </span>
          </div>
          <p className="text-[11px] text-muted-foreground leading-relaxed">
            {t("settings.qsTileDesc")}
          </p>
        </div>

        <div className="sketch-card-flat p-3 md:p-4 space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-semibold text-foreground">
              {t("settings.widgetAndNotifTitle")}
            </span>
            <span className="sketch-badge sketch-badge-blue text-[10px]">
              {t("settings.widgetBadge")}
            </span>
          </div>
          <p className="text-[11px] text-muted-foreground leading-relaxed">
            {t("settings.widgetAndNotifDesc")}
          </p>
        </div>
      </div>
    );
}
