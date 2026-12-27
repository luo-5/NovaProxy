import React from "react";
import { Trash2, Download, AlertTriangle, FolderOpen } from "../components/icons/SketchIcons";
import { writeClipboardText } from "../lib/clipboard";
import { deriveVerboseDiagnosticsUiSummary } from "../lib/appUpdater";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { MobileSheet } from "../components/MobileSheet";
import { SkinIcon, SkinOrnament } from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { DiagnosticPanels } from "./logs/DiagnosticPanels";
import { LogFilters } from "./logs/LogFilters";
import { LogConsole } from "./logs/LogConsole";
import { useLogs } from "./logs/useLogs";

export const Logs: React.FC = () => {
  const state = useLogs();
  const {
    t, platformInfo, status, verboseDiagnostics, showEffectiveConfig,
    setShowEffectiveConfig, effectiveConfigText, effectiveConfigError, loadingEffectiveConfig, configText,
    setConfigText, setConfigEdited, showConfigEditor, exportingBundle, showToast,
    handleClearLogs, handleExportBundle, handleOpenLogDirectory, lifecycleState,
    lifecycleLabel, isRunning, isMoonlit, pageKicker,
  } = state;

  return (
    <div className="p-3 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-5">
      <MobileHeaderActions>
        <button
          type="button"
          disabled={exportingBundle}
          onClick={handleExportBundle}
          aria-label={t("logs.exportBundle")}
          title={t("logs.exportBundle")}
          className="icon-hit-expand sketch-btn sketch-btn-primary h-8 min-h-0 px-2.5 text-xs disabled:opacity-50"
        >
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.backup}
            fallback={<Download className={`w-3.5 h-3.5 shrink-0 ${exportingBundle ? "animate-bounce" : ""}`} />}
            className={`h-3.5 w-3.5 shrink-0 ${exportingBundle ? "animate-bounce" : ""}`}
            imgClassName="moonlit-ink-on-accent"
          />
          <span>.zip</span>
        </button>
        <button
          type="button"
          onClick={handleClearLogs}
          aria-label={t("logs.clear")}
          title={t("logs.clear")}
          className="icon-hit-expand sketch-btn w-8 h-8 min-h-0 p-0 text-muted-foreground hover:text-foreground"
        >
          <Trash2 className="w-4 h-4" />
        </button>
      </MobileHeaderActions>

      {/* Header (Desktop) */}
      <div className={`hidden md:flex flex-wrap items-end justify-between gap-4 ${isMoonlit ? "relative isolate overflow-x-clip" : ""}`}>
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.featherRight}
          className="absolute -right-1 -top-2 h-20 w-16 opacity-[0.22]"
        />
        <div className="min-w-0 relative z-10">
          <p className="sketch-section-kicker mb-1.5">{pageKicker}</p>
          <div className="flex items-center gap-2">
            <h2 className="text-2xl">{t("logs.title")}</h2>
            {platformInfo?.is_debug_build && (
              <span className="sketch-badge sketch-badge-amber text-[10px] font-bold uppercase tracking-wider">
                {t("common.debugBuild")}
              </span>
            )}
          </div>
          <p className="text-xs text-muted-foreground font-mono mt-1">{t("logs.subtitle")}</p>
        </div>

        <div className="relative z-10 flex flex-wrap items-center gap-2">
          <span
            className={`sketch-badge text-xs font-semibold uppercase tracking-wide ${
              isRunning
                ? "sketch-badge-green"
                : lifecycleState === "crashed"
                ? "sketch-badge-red"
                : ""
            }`}
          >
            {lifecycleLabel}
          </span>
          {status?.pid && (
            <span className="sketch-badge text-xs font-mono">
              PID: {status.pid}
            </span>
          )}
          {status?.actual_mixed_port && (
            <span className="sketch-badge sketch-badge-blue text-xs font-mono">
              {t("logs.portLabel")}: {status.actual_mixed_port}
              {status.port_reassigned ? ` (${t("logs.portAutoSwitched")})` : ""}
            </span>
          )}
          {!platformInfo?.is_mobile && (
            <button
              type="button"
              onClick={handleOpenLogDirectory}
              className="sketch-btn text-xs"
            >
              <FolderOpen className="w-3.5 h-3.5" />
              <span>{t("logs.openLogFolder")}</span>
            </button>
          )}
          <button
            type="button"
            disabled={exportingBundle}
            onClick={handleExportBundle}
            className="sketch-btn sketch-btn-primary text-xs disabled:opacity-50"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.backup}
              fallback={<Download className={`w-3.5 h-3.5 ${exportingBundle ? "animate-bounce" : ""}`} />}
              className={`h-3.5 w-3.5 ${exportingBundle ? "animate-bounce" : ""}`}
              imgClassName="moonlit-ink-on-accent"
            />
            <span>{t("logs.exportBundle")}</span>
          </button>
        </div>
      </div>

      {platformInfo?.is_debug_build && (
        <div className="sketch-banner-warn px-4 py-2.5 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{t("logs.debugBuildBanner")}</span>
        </div>
      )}

      {verboseDiagnostics && (
        <div
          role="status"
          className="rounded-sketch border border-[color:var(--sketch-blue)] bg-[color:var(--sketch-blue-soft)] px-4 py-2.5 text-xs text-[color:var(--sketch-blue-ink)] flex flex-wrap items-center gap-2"
        >
          <span className="inline-flex h-2 w-2 rounded-full bg-[color:var(--sketch-blue)] animate-pulse shrink-0" />
          <span className="font-semibold">{t("logs.verboseRecordingTitle")}</span>
          <span className="sketch-badge sketch-badge-blue text-[10px] font-mono">
            {t("logLevel.debug")} · {deriveVerboseDiagnosticsUiSummary(true).rotationLabel}
          </span>
          <span className="text-[11px] opacity-90">
            {t("logs.verboseRecordingDesc")}
          </span>
        </div>
      )}

      <DiagnosticPanels state={state} />
      {/* Effective Runtime Config (Redacted) Sheet */}
      <MobileSheet
        isOpen={showEffectiveConfig}
        onClose={() => setShowEffectiveConfig(false)}
        title={t("logs.effectiveConfigTitle")}
        size="lg"
        fullHeightOnMobile
        headerActions={
          <button
            type="button"
            disabled={loadingEffectiveConfig || !effectiveConfigText}
            onClick={() => {
              void writeClipboardText(effectiveConfigText)
                .then(() => showToast(t("common.copied")))
                .catch((err) => showToast(String(err)));
            }}
            className="sketch-btn min-h-[36px] px-2.5 py-1 text-xs text-primary"
          >
            {t("common.copy")}
          </button>
        }
      >
        <pre className="w-full overflow-x-auto sketch-card-flat p-3 font-mono text-xs text-foreground/90 whitespace-pre-wrap break-all select-text">
          {loadingEffectiveConfig
            ? t("common.loading")
            : effectiveConfigError || effectiveConfigText || t("logs.emptyFile")}
        </pre>
      </MobileSheet>

      {/* Minimal Config Editor */}
      {showConfigEditor && (
        <div className="sketch-card p-4 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-muted-foreground">
              {t("logs.configEditorTitle")}
            </span>
            <button
              onClick={() => {
                setConfigText(null);
                setConfigEdited(false);
              }}
              className="text-[11px] text-primary hover:underline"
            >
              {t("logs.resetMinimalConfig")}
            </button>
          </div>
          <textarea
            aria-label={t("logs.configEditorTitle")}
            value={configText}
            onChange={(e) => {
              setConfigText(e.target.value);
              setConfigEdited(true);
            }}
            rows={8}
            spellCheck={false}
            className="sketch-input w-full p-3 font-mono text-xs"
          />
        </div>
      )}

      <LogFilters state={state} />
      <LogConsole state={state} />
    </div>
  );
};
