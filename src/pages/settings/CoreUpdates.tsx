import { RefreshCw, Download, CheckCircle2, HardDrive } from "../../components/icons/SketchIcons";
import { SkinCornerOrnaments, SkinDivider, SkinIcon } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { SettingsState } from "./useSettings";

export function CoreUpdates({ state }: { state: SettingsState }) {
  const {
    t, platformInfo, coreStatuses, updateChecks, checkingCore, installingCore,
    updateViaProxy, setUpdateViaProxy, checkingAllCores, handleCheckCoreUpdate,
    handleInstallCoreUpdate, handleCheckAllCores,
  } = state;
  return (
    <>
      {/* 2B. Core Binaries & Online Updater */}
      <div data-settings-section="cores" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="leaf" positions="diagonal" />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.cloudUpdate}
              fallback={<HardDrive className="w-4 h-4 text-primary" />}
              className="h-4 w-4"
            />
            <span>{t("settings.coreUpdaterTitle")}</span>
          </h3>

          {(platformInfo?.supports_core_update ?? true) && (
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={updateViaProxy}
                  onChange={(e) => setUpdateViaProxy(e.target.checked)}
                  className="rounded-[1px] border-border text-primary focus:ring-0"
                />
                <span>{t("settings.updateViaProxy")}</span>
              </label>
              <button
                type="button"
                disabled={Boolean(checkingAllCores || checkingCore || installingCore || coreStatuses.length === 0)}
                onClick={handleCheckAllCores}
                className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.cloudUpdate}
                  fallback={<RefreshCw className={`w-3.5 h-3.5 ${checkingAllCores ? "animate-spin" : ""}`} />}
                  className="h-3.5 w-3.5"
                  imgClassName={checkingAllCores ? "moonlit-spin-slow" : ""}
                />
                <span>{t("settings.checkAllUpdates")}</span>
              </button>
            </div>
          )}
        </div>

        {platformInfo && !platformInfo.supports_core_update ? (
          <p className="text-xs text-muted-foreground sketch-card-flat p-3.5">
            {t("settings.mobileCoreBundledHint")}
          </p>
        ) : (

        <div className="space-y-2.5">
          {coreStatuses.map((cs) => {
            const checkRes = updateChecks[cs.core];
            const isChecking = checkingCore === cs.core;
            const isInstalling = installingCore === cs.core;

            return (
              <div
                key={cs.core}
                className="sketch-card-flat p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold capitalize text-foreground">{cs.core}</span>
                    <span
                      className={`sketch-badge text-[10px] ${
                        cs.installed
                          ? "sketch-badge-green"
                          : "sketch-badge-red"
                      }`}
                    >
                      {cs.installed ? t("settings.installed") : t("settings.missing")}
                    </span>
                    {cs.installed && cs.source && (
                      <span className="sketch-badge text-[10px] text-muted-foreground">
                        {cs.source === "bundled"
                          ? t("settings.coreSourceBundled")
                          : cs.source === "user"
                          ? t("settings.coreSourceUser")
                          : cs.source}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-foreground">
                      {cs.installed_version ?? cs.lock_version ?? t("settings.versionUnknown")}
                    </span>
                    {cs.lock_version && (
                      <span className="text-[10px] font-mono text-muted-foreground">
                        ({t("settings.lockVersionLabel", { version: cs.lock_version })})
                      </span>
                    )}
                  </div>
                  <p className="text-[10px] font-mono text-muted-foreground truncate">
                    SHA-256: {cs.sha256 ? `${cs.sha256.slice(0, 16)}…` : "-"}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {checkRes && (
                    <span
                      className={`sketch-badge text-[11px] font-mono ${
                        checkRes.has_update
                          ? "sketch-badge-amber"
                          : "sketch-badge-green"
                      }`}
                    >
                      <CheckCircle2 className="w-3 h-3" />
                      {checkRes.has_update ? `-> ${checkRes.latest_version}` : checkRes.latest_version}
                    </span>
                  )}

                  <button
                    type="button"
                    disabled={Boolean(checkingAllCores || checkingCore || installingCore)}
                    onClick={() => handleCheckCoreUpdate(cs.core)}
                    className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${isChecking ? "animate-spin" : ""}`} />
                    <span>{t("settings.checkUpdate")}</span>
                  </button>

                  {!cs.installed ? (
                    <button
                      type="button"
                      disabled={Boolean(checkingAllCores || checkingCore || installingCore)}
                      onClick={() => handleInstallCoreUpdate(cs.core)}
                      className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <Download className={`w-3.5 h-3.5 ${isInstalling ? "animate-bounce" : ""}`} />
                      <span>{t("settings.downloadNow")}</span>
                    </button>
                  ) : (
                    checkRes?.has_update && (
                      <button
                        type="button"
                        disabled={Boolean(checkingAllCores || checkingCore || installingCore)}
                        onClick={() => handleInstallCoreUpdate(cs.core)}
                        className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                      >
                        <Download className={`w-3.5 h-3.5 ${isInstalling ? "animate-bounce" : ""}`} />
                        <span>{t("settings.installUpdate")}</span>
                      </button>
                    )
                  )}
                </div>
              </div>
            );
          })}
        </div>
        )}
      </div>

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />
    </>
  );
}
