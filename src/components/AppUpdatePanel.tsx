import React from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import { open as openExternalUrl } from "@tauri-apps/plugin-shell";
import {
  AlertCircle,
  CheckCircle2,
  Download,
  ExternalLink,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  X,
} from "./icons/SketchIcons";
import { useAppStore } from "../stores/appStore";
import {
  formatBytesMB,
  normalizeVersionDisplay,
  type AppUpdateStage,
} from "../lib/appUpdater";
import type { AppReleaseCheckResult } from "../lib/ipc";
import { SkinIcon } from "./SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";

interface AppUpdatePanelProps {
  release: AppReleaseCheckResult;
  useProxy?: boolean;
  compact?: boolean;
  onMessage?: (msg: string) => void;
}

export const AppUpdatePanel: React.FC<AppUpdatePanelProps> = ({
  release,
  useProxy,
  compact = false,
  onMessage,
}) => {
  const { t } = useTranslation();
  const { appUpdateUi, startAppUpdate, cancelAppUpdate } = useAppStore(
    useShallow((s) => ({
      appUpdateUi: s.appUpdateUi,
      startAppUpdate: s.startAppUpdate,
      cancelAppUpdate: s.cancelAppUpdate,
    }))
  );

  const latestLabel = normalizeVersionDisplay(release.latest_version);
  const currentLabel = normalizeVersionDisplay(release.current_version);
  const isRunning = appUpdateUi.running;
  const stage: AppUpdateStage = appUpdateUi.stage;

  const handleOpenReleaseUrl = async () => {
    try {
      await openExternalUrl(release.release_url);
    } catch {
      window.open(release.release_url, "_blank", "noreferrer");
    }
  };

  const handleDownloadAndInstall = async () => {
    try {
      const res = await startAppUpdate(useProxy);
      if (res && onMessage) {
        onMessage(res.status === "permission_required"
          ? t("dashboard.updateStagePermissionRequired")
          : t("dashboard.updateStageLaunching"));
      }
    } catch {
      onMessage?.(useAppStore.getState().appUpdateUi.stage === "cancelled"
        ? t("dashboard.updateStageCancelled")
        : t("dashboard.updateRetryHint"));
    }
  };

  const stageLabel = (() => {
    switch (stage) {
      case "checking":
        return t("dashboard.updateStageChecking");
      case "downloading":
        return t("dashboard.updateStageDownloading");
      case "verifying":
        return t("dashboard.updateStageVerifying");
      case "launching":
        return t("dashboard.updateStageLaunching");
      case "permission_required":
        return t("dashboard.updateStagePermissionRequired");
      case "cancelled":
        return t("dashboard.updateStageCancelled");
      case "failed":
        return t("dashboard.updateStageFailed");
      default:
        return null;
    }
  })();

  const totalBytes = appUpdateUi.totalBytes ?? release.asset_size ?? null;
  const percent = appUpdateUi.percent;
  const showProgressBar =
    isRunning || stage === "verifying" || stage === "launching";

  const primaryButtonLabel = (() => {
    if (stage === "permission_required") {
      return t("dashboard.continueInstallUpdate");
    }
    if (stage === "failed" || stage === "cancelled") {
      return t("dashboard.retryUpdate");
    }
    return t("dashboard.downloadAndUpdate");
  })();

  return (
    <div
      className={`sketch-banner-info text-xs space-y-2.5 ${
        compact ? "p-3" : "p-3.5 md:p-4"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          {/* Moonlit Sketch only: the ribboned gift parcel sketch stands in the banner's leading slot. */}
          <SkinIcon
            asset={MOONLIT_ASSETS.misc.updateGift}
            fallback={<Sparkles className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />}
            className="-ml-1 h-16 w-16 shrink-0 sm:h-20 sm:w-20 md:-my-4"
          />
          <div className="min-w-0">
            <span className="font-semibold block">
              {t("dashboard.appUpdateTitle", { version: latestLabel })}
            </span>
            <span className="text-[11px] text-muted-foreground block">
              {t("dashboard.appUpdateSubtitle", {
                current: currentLabel,
                latest: latestLabel,
              })}
              {release.asset_name ? ` · ${release.asset_name}` : ""}
              {release.asset_size ? ` (${formatBytesMB(release.asset_size)})` : ""}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {release.can_auto_install ? (
            isRunning ? (
              <button
                type="button"
                onClick={() => void cancelAppUpdate()}
                className="sketch-btn text-xs"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t("dashboard.cancelUpdate")}</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => void handleDownloadAndInstall()}
                className="sketch-btn sketch-btn-primary text-xs"
              >
                {stage === "failed" || stage === "cancelled" ? (
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{primaryButtonLabel}</span>
              </button>
            )
          ) : (
            <span className="text-[11px] text-muted-foreground">
              {t("settings.appUpdateManualOnly")}
            </span>
          )}

          <a
            href={release.release_url}
            target="_blank"
            rel="noreferrer"
            onClick={(e) => {
              e.preventDefault();
              void handleOpenReleaseUrl();
            }}
            className="sketch-btn text-xs"
          >
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("dashboard.viewRelease")}</span>
          </a>
        </div>
      </div>

      {/* Live Progress / Verification Bar */}
      {showProgressBar && (
        <div className="space-y-1.5 pt-0.5">
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="flex items-center gap-1.5 text-foreground/90 font-medium">
              {stage === "verifying" ? (
                <ShieldCheck className="w-3.5 h-3.5 text-sketch-green animate-pulse" aria-hidden="true" />
              ) : stage === "launching" ? (
                <CheckCircle2 className="w-3.5 h-3.5 text-sketch-green" aria-hidden="true" />
              ) : (
                <Loader2 className="w-3.5 h-3.5 text-primary animate-spin" aria-hidden="true" />
              )}
              <span>{stageLabel}</span>
            </span>
            <span className="font-mono text-muted-foreground shrink-0">
              {totalBytes
                ? `${formatBytesMB(appUpdateUi.downloadedBytes)} / ${formatBytesMB(totalBytes)}${
                    percent != null ? ` (${percent}%)` : ""
                  }`
                : appUpdateUi.downloadedBytes > 0
                ? formatBytesMB(appUpdateUi.downloadedBytes)
                : ""}
            </span>
          </div>
          <div className="w-full h-2 border border-ink/35 bg-secondary/70 overflow-hidden">
            <div
              className={`h-full border transition-all duration-150 ${
                stage === "verifying" || stage === "launching"
                  ? "border-[color:var(--sketch-green)]"
                  : "border-[color:var(--sketch-blue)]"
              } ${percent == null ? "animate-pulse w-2/5" : ""}`}
              style={{
                ...(stage === "verifying" || stage === "launching"
                  ? {
                      backgroundColor: "var(--sketch-green-soft)",
                      backgroundImage:
                        "repeating-linear-gradient(-45deg, var(--sketch-green) 0 3px, transparent 3px 6px)",
                    }
                  : {
                      backgroundColor: "var(--sketch-blue-soft)",
                      backgroundImage:
                        "repeating-linear-gradient(-45deg, var(--sketch-blue) 0 3px, transparent 3px 6px)",
                    }),
                ...(percent != null
                  ? { width: `${Math.min(100, Math.max(2, percent))}%` }
                  : {}),
              }}
            />
          </div>
        </div>
      )}

      {/* Permission Required Notice (Android Unknown Sources) */}
      {stage === "permission_required" && (
        <div className="sketch-banner-warn p-2.5 text-[11px] flex items-start gap-2">
          <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
          <span className="break-words">{t("dashboard.updateStagePermissionRequired")}</span>
        </div>
      )}

      {/* Cancelled Notice */}
      {stage === "cancelled" && (
        <p className="text-[11px] text-muted-foreground">{t("dashboard.updateStageCancelled")}</p>
      )}

      {/* Error Detail with Retry Guidance */}
      {stage === "failed" && appUpdateUi.error && (
        <div className="sketch-banner-danger p-2.5 text-[11px] flex items-start gap-2">
          <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
          <span className="break-words">
            {t("dashboard.updateRetryHint")}
          </span>
        </div>
      )}
    </div>
  );
};
