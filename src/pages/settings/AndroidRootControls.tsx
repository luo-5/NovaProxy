import { ShieldAlert, RefreshCw } from "../../components/icons/SketchIcons";
import type { SettingsState } from "./useSettings";

export function AndroidRootControls({ state, compact = false }: { state: SettingsState; compact?: boolean }) {
  const {
    t, isConnected, restartingCore, isAndroid, androidRootMode, rootAvailable,
    checkingRoot, cleaningRoot, rootRestartNeeded, handleRestartCoreForVerbose,
    handleCheckAndroidRoot, handleToggleAndroidRootMode, handleCleanupAndroidRootRules,
  } = state;
    if (!isAndroid) return null;
    const statusLabel =
      checkingRoot || rootAvailable === null
        ? t("settings.androidRootStatusChecking")
        : rootAvailable
        ? t("settings.androidRootStatusAvailable")
        : t("settings.androidRootStatusUnavailable");
    const statusClass =
      checkingRoot || rootAvailable === null
        ? "bg-secondary text-muted-foreground border-transparent"
        : rootAvailable
        ? "sketch-badge-green"
        : "sketch-badge-amber";

    return (
      <div className={compact ? "px-3.5 py-3 space-y-2.5" : "sketch-card-flat p-4 space-y-3"}>
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs font-semibold text-foreground">
                {t("settings.androidRootModeTitle")}
              </span>
              <span className={`sketch-badge text-[10px] ${statusClass}`}>
                {statusLabel}
              </span>
            </div>
            <p className="text-[11px] text-muted-foreground leading-relaxed">
              {t("settings.androidRootModeDesc")}
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={androidRootMode}
            aria-label={t("settings.androidRootModeTitle")}
            onClick={() => void handleToggleAndroidRootMode()}
            className="sketch-toggle shrink-0"
          />
        </div>

        <p className="text-[11px] text-[color:var(--sketch-amber-ink)] bg-[color:var(--sketch-amber-soft)] border border-[color:var(--sketch-amber)] rounded-[2px] px-2.5 py-1.5 leading-relaxed">
          {t("settings.androidRootWarning")}
        </p>

        {rootRestartNeeded && isConnected && (
          <div className="sketch-banner-warn p-2.5 text-xs flex-wrap items-center justify-between gap-2">
            <span>{t("settings.androidRootRestartPrompt")}</span>
            <button
              type="button"
              disabled={restartingCore}
              onClick={() => void handleRestartCoreForVerbose()}
              className="sketch-btn px-2.5 py-1 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)] font-semibold text-[11px] shrink-0 disabled:opacity-50"
            >
              {restartingCore ? t("settings.restartingCore") : t("settings.restartCoreNow")}
            </button>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={checkingRoot}
            onClick={() => void handleCheckAndroidRoot(true)}
            className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${checkingRoot ? "animate-spin" : ""}`} />
            <span>{t("settings.androidRootRecheck")}</span>
          </button>
          <button
            type="button"
            disabled={cleaningRoot}
            onClick={() => void handleCleanupAndroidRootRules()}
            className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
          >
            <ShieldAlert className={`w-3.5 h-3.5 ${cleaningRoot ? "animate-pulse" : ""}`} />
            <span>
              {cleaningRoot
                ? t("settings.androidRootCleaningBtn")
                : t("settings.androidRootCleanupBtn")}
            </span>
          </button>
        </div>
      </div>
    );
}
