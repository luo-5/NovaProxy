import React from "react";
import { useTranslation } from "react-i18next";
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
} from "lucide-react";
import { useAppStore } from "../stores/appStore";
import {
  formatBytesMB,
  normalizeVersionDisplay,
  type AppUpdateStage,
} from "../lib/appUpdater";
import type { AppReleaseCheckResult } from "../lib/ipc";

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
  const { appUpdateUi, startAppUpdate, cancelAppUpdate } = useAppStore();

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
        onMessage(res.message);
      }
    } catch (err) {
      if (onMessage) {
        onMessage(String(err));
      }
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
      className={`rounded-2xl bg-primary/10 border border-primary/25 text-foreground text-xs space-y-2.5 ${
        compact ? "p-3" : "p-3.5 md:p-4"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <Sparkles className="w-4 h-4 text-primary shrink-0 mt-0.5" />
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
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-secondary hover:bg-secondary/80 text-foreground text-xs font-medium transition-colors"
              >
                <X className="w-3.5 h-3.5" />
                <span>{t("dashboard.cancelUpdate")}</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => void handleDownloadAndInstall()}
                className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-semibold transition-colors shadow-sm"
              >
                {stage === "failed" || stage === "cancelled" ? (
                  <RotateCcw className="w-3.5 h-3.5" />
                ) : (
                  <Download className="w-3.5 h-3.5" />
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
            className="flex items-center gap-1 px-3 py-1.5 rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium transition-colors"
          >
            <ExternalLink className="w-3.5 h-3.5" />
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
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
              ) : stage === "launching" ? (
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Loader2 className="w-3.5 h-3.5 text-primary animate-spin" />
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
          <div className="w-full h-1.5 rounded-full bg-secondary overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-150 ${
                stage === "verifying" || stage === "launching"
                  ? "bg-emerald-500"
                  : "bg-primary"
              } ${percent == null ? "animate-pulse w-2/5" : ""}`}
              style={percent != null ? { width: `${Math.min(100, Math.max(2, percent))}%` } : undefined}
            />
          </div>
        </div>
      )}

      {/* Permission Required Notice (Android Unknown Sources) */}
      {stage === "permission_required" && (
        <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-start gap-2">
          <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
          <span className="break-words">{t("dashboard.updateStagePermissionRequired")}</span>
        </div>
      )}

      {/* Cancelled Notice */}
      {stage === "cancelled" && (
        <p className="text-[11px] text-muted-foreground">{t("dashboard.updateStageCancelled")}</p>
      )}

      {/* Error Detail with Retry Guidance */}
      {stage === "failed" && appUpdateUi.error && (
        <div className="p-2.5 rounded-xl bg-destructive/10 border border-destructive/25 text-destructive text-[11px] flex items-start gap-2">
          <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
          <span className="break-words">
            {t("dashboard.updateStageFailed")}: {appUpdateUi.error}
          </span>
        </div>
      )}
    </div>
  );
};
