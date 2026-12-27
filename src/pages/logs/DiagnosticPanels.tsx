import { Code2, Activity, ChevronDown } from "../../components/icons/SketchIcons";
import { SkinCornerOrnaments, SkinIcon, SkinOrnament } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import { TelemetryBody } from "./TelemetryBody";
import { ControlsBody } from "./ControlsBody";
import type { LogsState } from "./useLogs";

export function DiagnosticPanels({ state }: { state: LogsState }) {
  const { t, selectedCore, errorMsg, telemetry, lifecycleLabel, isRunning } = state;
  return (
    <>
      {/* Telemetry & Optimization Insights Panel (Desktop expanded, Mobile collapsible) */}
      <div className="hidden md:block sketch-card relative isolate p-5">
        <SkinCornerOrnaments variant="leaf" positions="diagonal" />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.sparkleSingle}
          className="absolute -top-2 right-6 h-4 w-4 opacity-[0.3]"
        />
        <TelemetryBody state={state} />
      </div>

      <div className="md:hidden sketch-card relative isolate">
        <SkinCornerOrnaments variant="leaf" positions="diagonal" />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.sparkleSingle}
          className="absolute -top-2 right-6 h-4 w-4 opacity-[0.24]"
        />
        <details className="group">
          <summary className="list-none cursor-pointer min-h-[44px] px-3.5 py-2.5 flex items-center justify-between gap-2 select-none">
            <div className="flex items-center gap-2 min-w-0">
              <SkinIcon
                asset={MOONLIT_ASSETS.utils.diagnostics}
                fallback={<Activity className="w-4 h-4 text-primary shrink-0" />}
                className="h-4 w-4"
              />
              <span className="text-xs font-semibold text-foreground truncate">
                {t("logs.telemetryCollapseTitle")}
              </span>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {telemetry && (
                <>
                  <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                    {telemetry.avg_core_start_ms}ms
                  </span>
                  <span
                    className={`sketch-badge text-[10px] font-mono ${
                      telemetry.crash_count > 0 ? "sketch-badge-red" : "text-muted-foreground"
                    }`}
                  >
                    {t("logs.crashes", { count: telemetry.crash_count })}
                  </span>
                </>
              )}
              <ChevronDown className="w-4 h-4 text-muted-foreground transition-transform group-open:rotate-180" />
            </div>
          </summary>
          <div className="px-3.5 pb-3.5 pt-2 border-t border-border/60">
            <TelemetryBody state={state} />
          </div>
        </details>
      </div>

      {/* Control Bar (Desktop expanded, Mobile collapsible) */}
      <div className="hidden md:block sketch-card p-4">
        <ControlsBody state={state} />
      </div>

      <details className="md:hidden group sketch-card">
        <summary className="list-none cursor-pointer min-h-[44px] px-3.5 py-2.5 flex items-center justify-between gap-2 select-none">
          <div className="flex items-center gap-2 min-w-0">
            <Code2 className="w-4 h-4 text-primary shrink-0" />
            <span className="text-xs font-semibold text-foreground truncate">
              {t("logs.controlsCollapseTitle")}
            </span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <span className="sketch-badge text-[10px] font-mono">
              {selectedCore}
            </span>
            <span
              className={`sketch-badge text-[10px] font-semibold uppercase ${
                isRunning ? "sketch-badge-green" : "text-muted-foreground"
              }`}
            >
              {lifecycleLabel}
            </span>
            <ChevronDown className="w-4 h-4 text-muted-foreground transition-transform group-open:rotate-180" />
          </div>
        </summary>
        <div className="px-3.5 pb-3.5 pt-2.5 border-t border-border/60">
          <ControlsBody state={state} />
        </div>
      </details>

      {errorMsg && (
        <div className="sketch-banner-danger p-3 text-xs font-mono whitespace-pre-wrap [overflow-wrap:anywhere] overflow-x-auto">
          {errorMsg}
        </div>
      )}
    </>
  );
}
