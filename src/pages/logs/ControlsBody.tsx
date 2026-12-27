import {
  Play, Square, RotateCcw, Trash2, Code2, Eye, ChevronDown, ChevronUp,
} from "../../components/icons/SketchIcons";
import { type CoreType, type LogLevel } from "../../lib/ipc";
import type { LogsState } from "./useLogs";

export function ControlsBody({ state }: { state: LogsState }) {
  const {
    t, selectedCore, setSelectedCore, setCoreManuallySelected, mixedPort, setMixedPort,
    mixedPortInput, setMixedPortInput, logLevel, setLogLevel, verboseDiagnostics,
    setVerboseDiagnostics, showEffectiveConfig, setConfigEdited, showConfigEditor,
    setShowConfigEditor, busy, handleStart, handleStop, handleRestart, handleClearLogs,
    handlePersistLogSettings, handleToggleEffectiveConfig, isRunning,
  } = state;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex flex-wrap items-center gap-2.5 md:gap-3">
        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <span>{t("logs.coreLabel")}:</span>
          <select
            value={selectedCore}
            onChange={(e) => {
              setSelectedCore(e.target.value as CoreType);
              setCoreManuallySelected(true);
              setConfigEdited(false);
            }}
            className="sketch-input !w-auto text-xs px-2.5 pr-7 py-1.5 min-h-[38px] md:min-h-0 whitespace-nowrap shrink-0 min-w-[110px]"
          >
            <option value="sing-box">sing-box</option>
            <option value="mihomo">mihomo</option>
            <option value="xray">xray</option>
          </select>
        </label>

        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <span>{t("logs.portLabel")}:</span>
          <input
            type="text"
            inputMode="numeric"
            value={mixedPortInput}
            onChange={(e) => {
              const raw = e.target.value.replace(/[^\d]/g, "").slice(0, 5);
              setMixedPortInput(raw);
              const v = Number(raw);
              if (Number.isInteger(v) && v >= 1 && v <= 65535) {
                setMixedPort(v);
              }
            }}
            onBlur={() => {
              const v = Number(mixedPortInput);
              if (Number.isInteger(v) && v >= 1 && v <= 65535) {
                setMixedPort(v);
                setMixedPortInput(String(v));
              } else {
                setMixedPortInput(String(mixedPort));
              }
            }}
            className="sketch-input w-20 text-xs font-mono px-2 py-1.5 min-h-[38px] md:min-h-0"
          />
        </label>

        <button
          type="button"
          onClick={() => setShowConfigEditor(!showConfigEditor)}
          className="sketch-btn text-xs min-h-[38px] md:min-h-0"
        >
          <Code2 className="w-3.5 h-3.5" />
          <span>{showConfigEditor ? t("logs.hideConfig") : t("logs.editConfig")}</span>
        </button>

        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <span>{t("logs.level")}:</span>
          <select
            value={logLevel}
            onChange={(e) => {
              const nextLevel = e.target.value as LogLevel;
              setLogLevel(nextLevel);
              void handlePersistLogSettings({ log_level: nextLevel });
            }}
            className="sketch-input w-auto text-xs px-2.5 pr-7 py-1.5 min-h-[38px] md:min-h-0 whitespace-nowrap min-w-[84px]"
          >
            <option value="trace">{t("logLevel.trace")}</option>
            <option value="debug">{t("logLevel.debug")}</option>
            <option value="info">{t("logLevel.info")}</option>
            <option value="warn">{t("logLevel.warn")}</option>
            <option value="error">{t("logLevel.error")}</option>
          </select>
        </label>

        <label className="flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none px-2.5 py-1.5 min-h-[38px] md:min-h-0 md:py-1 rounded-sketch-control bg-secondary/40 border border-border/50">
          <input
            type="checkbox"
            checked={verboseDiagnostics}
            onChange={(e) => {
              const checked = e.target.checked;
              setVerboseDiagnostics(checked);
              void handlePersistLogSettings({ verbose_diagnostics: checked });
            }}
            className="rounded-[1px] border-border text-primary accent-primary focus:ring-0"
          />
          <span>{t("logs.verboseDiagnostics")}</span>
        </label>

        <button
          type="button"
          onClick={handleToggleEffectiveConfig}
          className="sketch-btn text-xs min-h-[38px] md:min-h-0"
        >
          <Eye className="w-3.5 h-3.5" />
          <span>{t("logs.effectiveConfigBtn")}</span>
          {showEffectiveConfig ? (
            <ChevronUp className="w-3.5 h-3.5" />
          ) : (
            <ChevronDown className="w-3.5 h-3.5" />
          )}
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy || isRunning}
          onClick={handleStart}
          className="sketch-btn sketch-btn-success text-xs min-h-[40px] md:min-h-0 disabled:opacity-40"
        >
          <Play className="w-3.5 h-3.5" />
          <span>{t("logs.startCore")}</span>
        </button>

        <button
          type="button"
          disabled={busy || !isRunning}
          onClick={handleStop}
          className="sketch-btn sketch-btn-danger text-xs min-h-[40px] md:min-h-0 disabled:opacity-40"
        >
          <Square className="w-3.5 h-3.5" />
          <span>{t("logs.stopCore")}</span>
        </button>

        <button
          type="button"
          disabled={busy}
          onClick={handleRestart}
          className="sketch-btn sketch-btn-primary text-xs min-h-[40px] md:min-h-0 disabled:opacity-40"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>{t("logs.restartCore")}</span>
        </button>

        <button
          type="button"
          onClick={handleClearLogs}
          className="sketch-btn text-xs min-h-[40px] md:min-h-0 text-muted-foreground hover:text-foreground"
        >
          <Trash2 className="w-3.5 h-3.5" />
          <span>{t("logs.clear")}</span>
        </button>
      </div>
    </div>
  );
}
