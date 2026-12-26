import { redactSensitiveText } from "../../lib/diagnosticText";
import { Shield, ExternalLink, RefreshCw, Download, Link2 } from "../../components/icons/SketchIcons";
import { SkinCornerOrnaments, SkinDivider } from "../../components/SkinDecor";
import { requestAdminRelaunch } from "../../lib/ipc";
import { AndroidRootControls } from "./AndroidRootControls";
import { AndroidExtrasControls } from "./AndroidExtrasControls";
import type { SettingsState } from "./useSettings";

export function SystemSettings({ state }: { state: SettingsState }) {
  const {
    t, platformInfo, autostart, isElevated, wintunStatus, installingWintun, grantingSetcap,
    helperBusy, helperInfo, serviceState, urlSchemeStatus, readinessPartialError,
    refreshSystemReadiness, showToast, handleToggleAutostart, handleInstallWintun,
    handleToggleClashScheme, handleGrantLinuxSetcap, handleInstallTunService,
    handleUninstallTunService, serviceStateLabel,
  } = state;
  return (
    <>
      {/* 2. System & Autostart */}
      <div data-settings-section="system" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="ribbon" positions="diagonal" />
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <Shield className="w-4 h-4 text-primary" />
          <span>{t("settings.systemSettings")}</span>
        </h3>

        {platformInfo?.is_mobile ? (
          <div className="space-y-3">
            <div className="sketch-card-flat p-4 text-xs text-muted-foreground space-y-1.5">
              <p className="font-semibold text-foreground">{t("settings.mobilePlatformCardTitle")}</p>
              <p className="text-foreground/85">{t("settings.mobileVpnEngineSummary")}</p>
              <p className="text-[11px] text-muted-foreground">{t("settings.mobileSystemManagedHint")}</p>
            </div>
            <AndroidRootControls state={state} />
            <AndroidExtrasControls state={state} />
          </div>
        ) : (
          <div className="space-y-3">
            {(platformInfo?.supports_autostart ?? true) && (
              <div className="sketch-card-flat p-4 flex items-center justify-between">
                <div>
                  <span className="text-xs font-semibold block">{t("settings.autostart")}</span>
                  <span className="text-[11px] text-muted-foreground">
                    {platformInfo?.os === "macos"
                      ? "LaunchAgents (com.novaproxy.client)"
                      : platformInfo?.os === "linux"
                      ? "XDG Autostart (~/.config/autostart/novaproxy.desktop)"
                      : "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}
                  </span>
                </div>
                <button
                  onClick={handleToggleAutostart}
                  role="switch"
                  aria-checked={autostart}
                  aria-label={t("settings.autostart")}
                  className="sketch-toggle"
                />
              </div>
            )}

            <div className="sketch-card-flat p-4 flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold block">
                    {platformInfo?.os === "windows" || !platformInfo
                      ? t("settings.uacElevationTitle")
                      : t("settings.tunElevationTitle")}
                  </span>
                  <span
                    className={`sketch-badge text-[10px] ${
                      isElevated
                        ? "sketch-badge-green"
                        : "sketch-badge-amber"
                    }`}
                  >
                    {isElevated ? t("settings.isElevated") : t("settings.standardUser")}
                  </span>
                </div>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  {isElevated ? t("settings.fullPrivilegesGranted") : t("settings.notElevated")}
                </p>
                {platformInfo?.os !== "linux" && (
                  <p className="text-[11px] text-muted-foreground/90 mt-1 max-w-2xl leading-relaxed">
                    {!platformInfo || platformInfo.os === "windows"
                      ? t("settings.tunWindowsServiceHint")
                      : t("settings.tunFullAppElevationHint")}
                  </p>
                )}
              </div>

              {!isElevated && (
                <button
                  onClick={() =>
                    requestAdminRelaunch().catch((err) => showToast(String(err)))
                  }
                  className="sketch-btn gap-1.5 px-3 py-1.5 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)] text-xs font-medium"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>{t("settings.runAsAdmin")}</span>
                </button>
              )}
            </div>

            {/* TUN & Helper Service Readiness */}
            <div className="sketch-card-flat p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold">{t("settings.tunReadinessTitle")}</span>
                  <span
                    className={`sketch-badge text-[10px] ${
                      wintunStatus?.ready
                        ? "sketch-badge-green"
                        : "sketch-badge-amber"
                    }`}
                  >
                    {wintunStatus?.ready ? t("settings.tunReady") : t("settings.tunNeedsElevation")}
                  </span>
                  {(!platformInfo || platformInfo.os === "windows") && (
                    <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                      wintun.dll: {wintunStatus?.wintun_present ? t("settings.wintunPresent") : t("settings.wintunMissing")}
                    </span>
                  )}
                  {platformInfo?.os === "linux" && platformInfo?.distro && (
                    <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                      {platformInfo.distro}
                    </span>
                  )}
                  <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                    {t("settings.serviceLabel")}: {serviceStateLabel(serviceState)}
                  </span>
                  {helperInfo?.supported && helperInfo.helper_version && (
                    <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                      v{helperInfo.helper_version}
                    </span>
                  )}
                  {helperInfo?.supported && helperInfo.needs_sync && (
                    <span className="sketch-badge sketch-badge-amber text-[10px]">
                      {t("settings.tunServiceNeedsSync")}
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-muted-foreground">
                  {helperInfo?.supported && helperInfo.needs_sync
                    ? redactSensitiveText(helperInfo.detail)
                    : redactSensitiveText(wintunStatus?.message ?? t("common.loading"))}
                </p>
                {readinessPartialError && (
                  <p className="text-[11px] text-[color:var(--sketch-amber-ink)]">
                    {t("settings.readinessPartialError")}
                  </p>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {helperInfo?.supported &&
                  helperInfo.bundled_helper_present &&
                  (serviceState !== "running" || helperInfo.needs_sync) && (
                    <button
                      type="button"
                      disabled={helperBusy}
                      onClick={handleInstallTunService}
                      className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <Shield className="w-3.5 h-3.5" />
                      <span>
                        {helperBusy
                          ? t("dashboard.tunServiceInstalling")
                          : serviceState === "running" && helperInfo.needs_sync
                          ? t("settings.tunServiceSync")
                          : t("settings.tunServiceInstall")}
                      </span>
                    </button>
                  )}
                {helperInfo?.supported &&
                  serviceState !== "not_installed" && (
                    <button
                      type="button"
                      disabled={helperBusy}
                      onClick={handleUninstallTunService}
                      className="sketch-btn gap-1.5 px-3 py-1.5 text-xs text-muted-foreground disabled:opacity-50"
                    >
                      <span>{t("settings.tunServiceUninstall")}</span>
                    </button>
                  )}
                {(!platformInfo || platformInfo.os === "windows") &&
                  wintunStatus &&
                  !wintunStatus.wintun_present && (
                    <button
                      type="button"
                      disabled={installingWintun}
                      onClick={handleInstallWintun}
                      className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <Download className={`w-3.5 h-3.5 ${installingWintun ? "animate-bounce" : ""}`} />
                      <span>
                        {installingWintun
                          ? t("settings.downloadingWintun")
                          : t("settings.downloadWintun")}
                      </span>
                    </button>
                  )}
                {(platformInfo?.supports_linux_setcap || platformInfo?.os === "linux") &&
                  !wintunStatus?.ready && (
                    <button
                      type="button"
                      disabled={grantingSetcap}
                      onClick={handleGrantLinuxSetcap}
                      className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <Shield className="w-3.5 h-3.5" />
                      <span>
                        {grantingSetcap
                          ? t("settings.grantingLinuxSetcap")
                          : t("settings.grantLinuxSetcap")}
                      </span>
                    </button>
                  )}
                <button
                  type="button"
                  onClick={() => refreshSystemReadiness(true).catch(() => {})}
                  className="sketch-btn gap-1.5 px-3 py-1.5 text-xs"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>{t("common.refresh")}</span>
                </button>
              </div>
            </div>

            {/* URL Scheme Registration */}
            <div className="sketch-card-flat p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Link2 className="w-3.5 h-3.5 text-primary" />
                  <span className="text-xs font-semibold">{t("settings.urlSchemeTitle")}</span>
                  <span className="sketch-badge sketch-badge-green text-[10px] font-mono">
                    novaproxy://
                  </span>
                  {urlSchemeStatus?.clash_registered_to_us && (
                    <span className="sketch-badge sketch-badge-blue text-[10px] font-mono">
                      clash://
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-muted-foreground">
                  {t("settings.urlSchemeHint")}
                </p>
              </div>
              {platformInfo?.os === "macos" ? (
                <span className="sketch-badge px-3 py-1.5 text-xs font-medium text-muted-foreground">
                  {t("settings.clashSchemeMacosManaged", "Managed by macOS Info.plist")}
                </span>
              ) : (
                <button
                  type="button"
                  onClick={handleToggleClashScheme}
                  className={`sketch-btn px-3 py-1.5 text-xs ${
                    urlSchemeStatus?.clash_registered_to_us
                      ? "bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]"
                      : ""
                  }`}
                >
                  {urlSchemeStatus?.clash_registered_to_us
                    ? t("settings.unregisterClashScheme")
                    : t("settings.registerClashScheme")}
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      <SkinDivider variant="bow" className="h-5 md:-my-1" />
    </>
  );
}
