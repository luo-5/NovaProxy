import {
  Shield, ExternalLink, Check, Copy, RefreshCw, Download, Database,
} from "../../components/icons/SketchIcons";
import { isImeComposing } from "../../lib/shortcuts";
import { BackupTransfer } from "../../components/BackupTransfer";
import { AppUpdatePanel } from "../../components/AppUpdatePanel";
import { normalizeVersionDisplay } from "../../lib/appUpdater";
import {
  SkinCornerOrnaments, SkinDivider, SkinIcon, SkinOrnament,
} from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import { type CoreType } from "../../lib/ipc";
import { StoreUpdateHint } from "./StoreUpdateHint";
import { AndroidRootControls } from "./AndroidRootControls";
import { OptInToolsCard } from "./OptInToolsCard";
import { AndroidExtrasControls } from "./AndroidExtrasControls";
import { LanAuthFields } from "./LanAuthFields";
import type { SettingsState } from "./useSettings";

export function MobileSettings({ state }: { state: SettingsState }) {
  const {
    t, i18n, platformInfo, isConnected, appUpdateInfo, isMoonlit, version, autostart,
    preferredCore, setPreferredCore, mixedPortText, setMixedPortText, allowLan, lanSaving,
    autoPortFallback, setAutoPortFallback, clashApiPortText, setClashApiPortText,
    verboseDiagnostics, autoFailoverEnabled, setAutoFailoverEnabled, failoverThreshold,
    setFailoverThreshold, ipv6Enabled, setIpv6Enabled, verboseRestartNeeded,
    restartingCore, checkingAppUpdate, backingUpDb, canUpdate, updateViaProxy,
    wintunStatus, showToast, isMixedPortDirty, isClashApiPortDirty,
    handleToggleVerboseDiagnostics, handleRestartCoreForVerbose, handleCheckAppUpdate,
    handleOpenCoreSourceOffer, verboseSummary, handleSaveSettings, handleToggleAllowLan,
    commitPortField, handleToggleAutostart, handleLanguageChange, handleVerifyDb,
    handleBackupDb, handleCopyDiagnostics, handleExportBundle, getCoreOptionLabel,
  } = state;
  const isIos = platformInfo?.os === "ios";
  return (
    <>
      {/* Mobile Native Grouped List Layout */}
      <div className="md:hidden space-y-4">
        {/* 1. Core & Network */}
        <div data-settings-section="core">
          <h3 className="sketch-section-kicker px-1 mb-1.5">
            {t("settings.coreSettings")}
          </h3>
          <div className="sketch-card relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="lace" positions="diagonal" />
            <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
              <label className="text-xs font-medium text-foreground shrink-0">
                {t("settings.preferredCore")}
              </label>
              {isIos ? (
                <span className="sketch-badge sketch-badge-green text-[11px] font-mono">
                  {t("settings.iosSingleCoreBadge")}
                </span>
              ) : (
                <select
                  aria-label={t("settings.preferredCore")}
                  value={preferredCore}
                  onChange={(e) => {
                    const raw = e.target.value;
                    const core = raw === "" ? null : (raw as CoreType);
                    setPreferredCore(raw === "" ? "" : (raw as CoreType));
                    handleSaveSettings(
                      { preferred_core: core },
                      isConnected ? t("settings.restartNeededHint") : undefined
                    );
                  }}
                  className="sketch-input min-h-[40px] min-w-0 max-w-[180px] px-2.5 pr-7 py-1.5 text-xs whitespace-nowrap"
                >
                  <option value="">{t("settings.preferredCoreAuto")}</option>
                  <option value="sing-box">{getCoreOptionLabel("sing-box", "sing-box")}</option>
                  <option value="mihomo">{getCoreOptionLabel("mihomo", "Mihomo (Clash.Meta)")}</option>
                  <option value="xray">{getCoreOptionLabel("xray", "Xray-core")}</option>
                </select>
              )}
            </div>

            <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
              <label className="text-xs font-medium text-foreground">
                {t("settings.mixedPort")}
              </label>
              <div className="flex items-center gap-1.5 shrink-0">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  aria-label={t("settings.mixedPort")}
                  value={mixedPortText}
                  onChange={(e) => setMixedPortText(e.target.value)}
                  onBlur={() => commitPortField("mixed_port")}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !isImeComposing(e)) {
                      e.currentTarget.blur();
                    }
                  }}
                  className="sketch-input w-24 min-h-[40px] px-2.5 py-1.5 text-xs font-mono text-right"
                />
                {isMixedPortDirty && (
                  <button
                    type="button"
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => commitPortField("mixed_port")}
                    className="sketch-btn sketch-btn-primary min-h-[36px] px-2.5 py-1 text-[11px]"
                  >
                    {t("settings.applyPort")}
                  </button>
                )}
              </div>
            </div>

            <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
              <label className="text-xs font-medium text-foreground">
                {t("settings.clashApiPort")}
              </label>
              <div className="flex items-center gap-1.5 shrink-0">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  aria-label={t("settings.clashApiPort")}
                  value={clashApiPortText}
                  onChange={(e) => setClashApiPortText(e.target.value)}
                  onBlur={() => commitPortField("clash_api_port")}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !isImeComposing(e)) {
                      e.currentTarget.blur();
                    }
                  }}
                  className="sketch-input w-24 min-h-[40px] px-2.5 py-1.5 text-xs font-mono text-right"
                />
                {isClashApiPortDirty && (
                  <button
                    type="button"
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => commitPortField("clash_api_port")}
                    className="sketch-btn sketch-btn-primary min-h-[36px] px-2.5 py-1 text-[11px]"
                  >
                    {t("settings.applyPort")}
                  </button>
                )}
              </div>
            </div>

            {!isIos && (
              <div className="px-3.5 py-2.5 min-h-[48px] space-y-2">
                <div className="flex items-center justify-between gap-3">
                  <label
                    htmlFor="allow-lan-mobile"
                    className="text-xs font-medium text-foreground cursor-pointer select-none"
                  >
                    {t("settings.allowLan")}
                  </label>
                  <input
                    id="allow-lan-mobile"
                    type="checkbox"
                    checked={allowLan}
                    disabled={lanSaving}
                    onChange={(e) => handleToggleAllowLan(e.target.checked)}
                    className="w-4 h-4 rounded-[1px] border-border text-primary focus:ring-0"
                  />
                </div>
                {/* WP-03: credentials stay editable while LAN sharing is on */}
                {allowLan && <LanAuthFields state={state} />}
              </div>
            )}

            <label className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 cursor-pointer select-none">
              <span className="text-xs font-medium text-foreground">{t("settings.autoPortFallback")}</span>
              <input
                type="checkbox"
                checked={autoPortFallback}
                onChange={(e) => {
                  setAutoPortFallback(e.target.checked);
                  handleSaveSettings(
                    { auto_port_fallback: e.target.checked },
                    isConnected ? t("settings.restartNeededHint") : undefined
                  );
                }}
                className="w-4 h-4 rounded-[1px] border-border text-primary focus:ring-0"
              />
            </label>

            <label className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 cursor-pointer select-none">
              <div className="min-w-0 pr-2">
                <span className="text-xs font-medium text-foreground block">
                  {t("settings.ipv4OnlyEgress")}
                </span>
                <span className="text-[11px] text-muted-foreground block">
                  {t("settings.ipv4OnlyEgressDesc")}
                </span>
              </div>
              <input
                type="checkbox"
                checked={!ipv6Enabled}
                onChange={(e) => {
                  const nextIpv6 = !e.target.checked;
                  setIpv6Enabled(nextIpv6);
                  void handleSaveSettings({ ipv6: nextIpv6 }, t("settings.restartNeededHint"));
                }}
                className="w-4 h-4 rounded-[1px] border-border text-primary accent-primary focus:ring-0 shrink-0"
              />
            </label>

            <div className="px-3.5 py-2.5 min-h-[48px] space-y-2">
              <label className="flex items-center justify-between gap-3 cursor-pointer select-none">
                <div className="min-w-0 pr-2">
                  <span className="text-xs font-medium text-foreground block">
                    {t("settings.autoFailoverTitle")}
                  </span>
                  <span className="text-[11px] text-muted-foreground block">
                    {t("settings.autoFailoverDesc")}
                  </span>
                </div>
                <input
                  type="checkbox"
                  checked={autoFailoverEnabled}
                  onChange={(e) => {
                    const next = e.target.checked;
                    setAutoFailoverEnabled(next);
                    void handleSaveSettings({ auto_failover_enabled: next });
                  }}
                  className="w-4 h-4 rounded-[1px] border-border text-primary accent-primary focus:ring-0 shrink-0"
                />
              </label>
              {autoFailoverEnabled && (
                <div className="flex items-center justify-between gap-2 pt-1">
                  <span className="text-[11px] text-muted-foreground">
                    {t("settings.failoverThresholdLabel")}
                  </span>
                  <select
                    value={failoverThreshold}
                    onChange={(e) => {
                      const val = Number(e.target.value);
                      setFailoverThreshold(val);
                      void handleSaveSettings({ failover_failure_threshold: val });
                    }}
                    className="sketch-input w-auto px-2.5 pr-7 py-1 text-xs font-mono whitespace-nowrap min-w-[64px]"
                  >
                    <option value={4}>4</option>
                    <option value={6}>6</option>
                    <option value={8}>8</option>
                  </select>
                </div>
              )}
            </div>
          </div>
        </div>

        <SkinDivider variant="diamond" className="h-5 -my-1" />

        {/* 2. Platform Status (Android / iOS merged card vs narrow desktop) */}
        {platformInfo?.is_mobile ? (
          <div data-settings-section="system">
            <h3 className="sketch-section-kicker px-1 mb-1.5">
              {isIos ? t("settings.iosPlatformCardTitle") : t("settings.mobilePlatformCardTitle")}
            </h3>
            <div className="sketch-card relative isolate divide-y divide-border/60">
              <SkinCornerOrnaments variant="ribbon" positions="diagonal" />
              <div className="px-3.5 py-3 min-h-[48px] flex items-start gap-2.5">
                <Shield className="w-4 h-4 text-primary shrink-0 mt-0.5" />
                <div className="space-y-1 min-w-0">
                  <p className="text-xs font-medium text-foreground">
                    {isIos ? t("settings.iosVpnEngineSummary") : t("settings.mobileVpnEngineSummary")}
                  </p>
                  <p className="text-[11px] text-muted-foreground">
                    {isIos ? t("settings.iosSystemManagedHint") : t("settings.mobileSystemManagedHint")}
                  </p>
                </div>
              </div>
              <AndroidRootControls state={state} compact />
              <AndroidExtrasControls state={state} compact />
            </div>
          </div>
        ) : (
          <div data-settings-section="system">
            <h3 className="sketch-section-kicker px-1 mb-1.5">
              {t("settings.systemSettings")}
            </h3>
            <div className="sketch-card relative isolate divide-y divide-border/60">
              <SkinCornerOrnaments variant="ribbon" positions="diagonal" />
              {(platformInfo?.supports_autostart ?? true) && (
                <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
                  <span className="text-xs font-medium text-foreground">{t("settings.autostart")}</span>
                  <button
                    type="button"
                    onClick={handleToggleAutostart}
                    role="switch"
                    aria-checked={autostart}
                    aria-label={t("settings.autostart")}
                    className="sketch-toggle"
                  />
                </div>
              )}
              <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
                <span className="text-xs font-medium text-foreground">{t("settings.tunReadinessTitle")}</span>
                <span
                  className={`sketch-badge text-[10px] ${
                    wintunStatus?.ready
                      ? "sketch-badge-green"
                      : "sketch-badge-amber"
                  }`}
                >
                  {wintunStatus?.ready ? t("settings.tunReady") : t("settings.tunNeedsElevation")}
                </span>
              </div>
            </div>
          </div>
        )}

        <SkinDivider variant="bow" className="h-5 -my-1" />

        {/* 3. Language */}
        <div data-settings-section="language">
          <h3 className="sketch-section-kicker px-1 mb-1.5">
            {t("settings.appearance")}
          </h3>
          <div className="sketch-card relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="leaf" positions="diagonal" />
            <div className="px-3.5 py-2 min-h-[48px] flex flex-wrap items-center justify-between gap-2.5">
              <span className="text-xs font-medium text-foreground shrink-0">{t("settings.language")}</span>
              <div className="sketch-segment">
                <button
                  type="button"
                  onClick={() => handleLanguageChange("zh-CN")}
                  className={`sketch-segment-item min-h-[36px] px-2.5 py-1 text-xs ${
                    i18n.language === "zh-CN" ? "sketch-segment-active" : ""
                  }`}
                >
                  中文
                </button>
                <button
                  type="button"
                  onClick={() => handleLanguageChange("en-US")}
                  className={`sketch-segment-item min-h-[36px] px-2.5 py-1 text-xs ${
                    i18n.language === "en-US" ? "sketch-segment-active" : ""
                  }`}
                >
                  EN
                </button>
              </div>
            </div>
          </div>
        </div>

        <SkinDivider variant="diamond" className="h-5 -my-1" />

        {/* 4. Diagnostics */}
        <div data-settings-section="diagnostics">
          <h3 className="sketch-section-kicker px-1 mb-1.5">
            {t("settings.diagnosticsTitle", "Diagnostics & Disaster Recovery")}
          </h3>
          <div className="sketch-card relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="dotted" positions="diagonal" />
            <div className="px-3.5 py-3 space-y-2">
              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-xs font-semibold text-foreground">
                      {t("settings.verboseLoggingTitle")}
                    </span>
                    <span
                      className={`text-[10px] px-1.5 py-0.5 rounded-[1px] font-mono font-semibold border ${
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
                <div className="sketch-banner-warn p-2.5 text-xs flex-wrap items-center justify-between gap-2">
                  <span>{t("settings.verboseLoggingRestartPrompt")}</span>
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
            </div>
            <OptInToolsCard state={state} compact />
            <BackupTransfer mobile />
            <button
              type="button"
              onClick={handleVerifyDb}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <Check className="w-4 h-4 text-sketch-green shrink-0" />
                <span>{t("settings.verifyDbIntegrity", "Verify SQLite Integrity")}</span>
              </span>
            </button>
            <button
              type="button"
              disabled={backingUpDb}
              onClick={() => void handleBackupDb()}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left disabled:opacity-50"
            >
              <span className="flex items-center gap-2.5">
                <Database className="w-4 h-4 text-primary shrink-0" />
                <span>
                  {backingUpDb ? t("settings.backingUpDb") : t("settings.backupDb")}
                </span>
              </span>
            </button>
            <button
              type="button"
              onClick={handleCopyDiagnostics}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.diagnostics}
                  fallback={<Copy className="w-4 h-4 text-primary shrink-0" />}
                  className="h-4 w-4"
                />
                <span>{t("settings.exportDiagnostics", "Copy Diagnostics Report")}</span>
              </span>
            </button>
            <button
              type="button"
              onClick={handleExportBundle}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.backup}
                  fallback={<Download className="w-4 h-4 text-primary shrink-0" />}
                  className="h-4 w-4"
                />
                <span>{t("logs.exportBundle", "Export Diagnostic .zip")}</span>
              </span>
            </button>
          </div>
        </div>

        <SkinDivider variant="bow" className="h-5 -my-1" />

        {/* 5. About & App Updates */}
        <div data-settings-section="about">
          <h3 className="sketch-section-kicker px-1 mb-1.5">
            {t("settings.aboutAndUpdates")}
          </h3>
          <div className="sketch-card relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="lace" positions="diagonal" />
            <div className="px-3.5 py-3 min-h-[48px] flex items-center justify-between gap-3 text-xs">
              <div className="flex min-w-0 flex-1 items-center gap-3">
                {isMoonlit && (
                  <div
                    aria-hidden="true"
                    className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[10px] border border-border/50 bg-secondary/30 shadow-sm"
                  >
                    <SkinOrnament
                      src={MOONLIT_ASSETS.misc.updateGift}
                      className="h-9 w-9 opacity-[0.34]"
                    />
                  </div>
                )}
                <div className="min-w-0">
                  <p className="font-semibold text-foreground truncate">
                    {t("settings.platformSummary", {
                      os: platformInfo?.os ?? "desktop",
                      arch: platformInfo?.arch ?? "x86_64",
                    })}
                  </p>
                  <p className="text-[11px] text-muted-foreground mt-0.5 truncate">
                    {t("settings.poweredByCores")}
                  </p>
                </div>
              </div>
              <span className="sketch-badge font-mono text-xs shrink-0">
                v{version}
              </span>
            </div>
            <div className="px-3.5 py-2.5 space-y-2.5">
              <StoreUpdateHint state={state} />
              {canUpdate && (
                <>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">
                      {appUpdateInfo && !appUpdateInfo.has_update
                        ? t("settings.appUpToDate", {
                            version: normalizeVersionDisplay(appUpdateInfo.latest_version),
                          })
                        : t("settings.version")}
                    </span>
                    <button
                      type="button"
                      disabled={checkingAppUpdate}
                      onClick={() => void handleCheckAppUpdate()}
                      className="sketch-btn gap-1.5 px-3 py-1.5 min-h-[36px] text-xs disabled:opacity-50"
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
                  {appUpdateInfo?.has_update && (
                    <AppUpdatePanel
                      compact
                      release={appUpdateInfo}
                      useProxy={updateViaProxy}
                      onMessage={showToast}
                    />
                  )}
                </>
              )}
            </div>
            <div className="px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
              <span className="text-[11px] text-muted-foreground leading-relaxed min-w-0">
                {t("settings.coreSourceOfferDesc")}
              </span>
              <button
                type="button"
                onClick={() => void handleOpenCoreSourceOffer()}
                className="sketch-btn gap-1.5 px-2.5 py-1.5 min-h-[36px] text-xs shrink-0"
              >
                <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t("settings.coreSourceOfferLink")}</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
