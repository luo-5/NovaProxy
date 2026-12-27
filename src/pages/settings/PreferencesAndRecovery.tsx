import {
  ShieldAlert, ExternalLink, Globe, Info, Check, Copy, RefreshCw, Download, CheckCircle2,
  Database, RotateCcw,
} from "../../components/icons/SketchIcons";
import { BackupTransfer } from "../../components/BackupTransfer";
import { AppUpdatePanel } from "../../components/AppUpdatePanel";
import { normalizeVersionDisplay } from "../../lib/appUpdater";
import {
  SkinCornerOrnaments, SkinDivider, SkinIcon, SkinOrnament,
} from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import { StoreUpdateHint } from "./StoreUpdateHint";
import { OptInToolsCard } from "./OptInToolsCard";
import type { SettingsState } from "./useSettings";

export function PreferencesAndRecovery({ state }: { state: SettingsState }) {
  const {
    t, i18n, platformInfo, isConnected, appUpdateInfo, isMoonlit, version,
    verboseDiagnostics, verboseRestartNeeded, restartingCore, checkingAppUpdate,
    backingUpDb, canUpdate, updateViaProxy, showToast, handleToggleVerboseDiagnostics,
    handleRestartCoreForVerbose, handleCheckAppUpdate, handleOpenCoreSourceOffer,
    verboseSummary, handleLanguageChange, handleVerifyDb, handleBackupDb,
    handleCopyDiagnostics, handleExportBundle,
  } = state;
  return (
    <>
      {/* 3. Language */}
      <div data-settings-section="language" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="dotted" positions="diagonal" />
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.language}
            fallback={<Globe className="w-4 h-4 text-primary" />}
            className="h-4 w-4"
          />
          <span>{t("settings.appearance")}</span>
        </h3>

        <div className="sketch-card-flat p-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.language}
              fallback={<Globe className="w-5 h-5 text-primary" />}
              className="h-5 w-5"
            />
            <div>
              <span className="text-xs font-semibold block">{t("settings.language")}</span>
              <span className="text-[11px] text-muted-foreground">
                {i18n.language === "zh-CN" ? "简体中文" : "English"}
              </span>
            </div>
          </div>
          <div className="sketch-segment">
            <button
              type="button"
              onClick={() => handleLanguageChange("zh-CN")}
              className={`sketch-segment-item px-2.5 py-1 text-xs ${
                i18n.language === "zh-CN" ? "sketch-segment-active" : ""
              }`}
            >
              中文
            </button>
            <button
              type="button"
              onClick={() => handleLanguageChange("en-US")}
              className={`sketch-segment-item px-2.5 py-1 text-xs ${
                i18n.language === "en-US" ? "sketch-segment-active" : ""
              }`}
            >
              EN
            </button>
          </div>
        </div>
      </div>

      <SkinDivider variant="bow" className="h-5 md:-my-1" />

      {/* 4. Diagnostics & Disaster Recovery */}
      <div data-settings-section="diagnostics" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="lace" positions="diagonal" />
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.diagnostics}
            fallback={<ShieldAlert className="w-4 h-4 text-primary" />}
            className="h-4 w-4"
          />
          <span>{t("settings.diagnosticsTitle", "Diagnostics & Disaster Recovery")}</span>
        </h3>

        <div className="sketch-card-flat p-4 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs font-semibold text-foreground">
                  {t("settings.verboseLoggingTitle")}
                </span>
                <span
                  className={`text-[10px] px-2 py-0.5 rounded-[1px] font-mono font-semibold border ${
                    verboseDiagnostics
                      ? "bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)]"
                      : "bg-secondary text-muted-foreground border-transparent"
                  }`}
                >
                  {t(`logLevel.${verboseSummary.effectiveLevel}`)} · {verboseSummary.rotationLabel}
                </span>
              </div>
              <p className="text-[11px] text-muted-foreground leading-relaxed">
                {t("settings.verboseLoggingDesc")}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={verboseDiagnostics}
              aria-label={t("settings.verboseLoggingTitle")}
              onClick={() => void handleToggleVerboseDiagnostics()}
              className="sketch-toggle"
            />
          </div>

          {verboseRestartNeeded && isConnected && (
            <div className="sketch-banner-warn p-3 text-xs flex-wrap items-center justify-between gap-3">
              <span>{t("settings.verboseLoggingRestartPrompt")}</span>
              <button
                type="button"
                disabled={restartingCore}
                onClick={() => void handleRestartCoreForVerbose()}
                className="sketch-btn gap-1.5 px-3 py-1.5 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)] font-semibold text-xs disabled:opacity-50 shrink-0"
              >
                <RotateCcw className={`w-3.5 h-3.5 ${restartingCore ? "animate-spin" : ""}`} />
                <span>
                  {restartingCore ? t("settings.restartingCore") : t("settings.restartCoreNow")}
                </span>
              </button>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          <button
            type="button"
            onClick={handleVerifyDb}
            className="sketch-btn justify-center gap-2 px-4 py-2.5 text-xs"
          >
            <Check className="w-4 h-4 text-sketch-green shrink-0" />
            <span>{t("settings.verifyDbIntegrity", "Verify SQLite Integrity")}</span>
          </button>

          <BackupTransfer />
          <button
            type="button"
            disabled={backingUpDb}
            onClick={() => void handleBackupDb()}
            className="sketch-btn justify-center gap-2 px-4 py-2.5 text-xs disabled:opacity-50"
          >
            <Database className="w-4 h-4 text-primary shrink-0" />
            <span>
              {backingUpDb ? t("settings.backingUpDb") : t("settings.backupDb")}
            </span>
          </button>

          <button
            type="button"
            onClick={handleCopyDiagnostics}
            className="sketch-btn justify-center gap-2 px-4 py-2.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.diagnostics}
              fallback={<Copy className="w-4 h-4 text-primary" />}
              className="h-4 w-4"
            />
            <span>{t("settings.exportDiagnostics", "Copy Diagnostics Report")}</span>
          </button>

          <button
            type="button"
            onClick={handleExportBundle}
            className="sketch-btn justify-center gap-2 px-4 py-2.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.backup}
              fallback={<Download className="w-4 h-4 text-primary" />}
              className="h-4 w-4"
            />
            <span>{t("logs.exportBundle", "Export Diagnostic .zip")}</span>
          </button>
        </div>
      </div>

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />

      {/* Opt-in Advanced Diagnostic Tools (disabled by default) */}
      <OptInToolsCard state={state} />

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />

      {/* 5. About & App Updates */}
      <div data-settings-section="about" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="ribbon" positions="diagonal" />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
            <Info className="w-4 h-4 text-primary" />
            <span>{t("settings.aboutAndUpdates")}</span>
          </h3>
          <StoreUpdateHint state={state} />
          {canUpdate && (
            <div className="flex items-center gap-2">
              {appUpdateInfo && !appUpdateInfo.has_update && (
                <span className="sketch-badge sketch-badge-green text-[11px]">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>
                    {t("settings.appUpToDate", {
                      version: normalizeVersionDisplay(appUpdateInfo.latest_version),
                    })}
                  </span>
                </span>
              )}
              <button
                type="button"
                disabled={checkingAppUpdate}
                onClick={() => void handleCheckAppUpdate()}
                className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.cloudUpdate}
                  fallback={<RefreshCw className={`w-3.5 h-3.5 ${checkingAppUpdate ? "animate-spin" : ""}`} />}
                  className="h-3.5 w-3.5"
                  imgClassName={checkingAppUpdate ? "moonlit-spin-slow" : ""}
                />
                <span>
                  {checkingAppUpdate
                    ? t("settings.checkingAppUpdate")
                    : t("settings.checkAppUpdate")}
                </span>
              </button>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex min-w-0 items-center gap-3.5">
            {isMoonlit && (
              <div
                aria-hidden="true"
                className="flex h-12 w-12 shrink-0 items-center justify-center rounded-[10px] border border-border/50 bg-secondary/30 shadow-sm"
              >
                <SkinOrnament
                  src={MOONLIT_ASSETS.misc.updateGift}
                  className="h-10 w-10 opacity-[0.35]"
                />
              </div>
            )}
            <div className="min-w-0">
              <p className="font-semibold text-foreground">
                {t("settings.platformSummary", {
                  os: platformInfo?.os ?? "desktop",
                  arch: platformInfo?.arch ?? "x86_64",
                })}
              </p>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                {t("settings.poweredByCores")}
              </p>
            </div>
          </div>
          <span className="sketch-badge font-mono text-xs">
            v{version}
          </span>
        </div>

        <div className="sketch-card-flat p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
          <span className="text-[11px] text-muted-foreground leading-relaxed min-w-0">
            {t("settings.coreSourceOfferDesc")}
          </span>
          <button
            type="button"
            onClick={() => void handleOpenCoreSourceOffer()}
            className="sketch-btn gap-1.5 px-3 py-1.5 text-xs shrink-0"
          >
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("settings.coreSourceOfferLink")}</span>
          </button>
        </div>

        {canUpdate && appUpdateInfo?.has_update && (
          <AppUpdatePanel
            release={appUpdateInfo}
            useProxy={updateViaProxy}
            onMessage={showToast}
          />
        )}
      </div>
    </>
  );
}
