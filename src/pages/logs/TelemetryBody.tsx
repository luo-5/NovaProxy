import {
  Activity, RefreshCw, AlertTriangle, Sparkles, CheckCircle2,
} from "../../components/icons/SketchIcons";
import { formatBytes } from "../../lib/utils";
import { SkinIcon } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { LogsState } from "./useLogs";

export function TelemetryBody({ state }: { state: LogsState }) {
  const {
    t, telemetry, loadingDiagnostics, refreshDiagnostics, isZh, insightSeverityClass,
  } = state;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.diagnostics}
            fallback={<Activity className="w-4 h-4 text-primary" />}
            className="h-4 w-4"
          />
          <h3 className="text-xs font-semibold uppercase tracking-wider text-foreground">
            {t("logs.telemetryTitle")}
          </h3>
          {telemetry && (
            <span className="text-[11px] font-mono text-muted-foreground">
              ({telemetry.os}/{telemetry.arch})
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={() => void refreshDiagnostics()}
          className="sketch-btn px-2.5 min-h-[36px] md:min-h-0 py-1 text-xs text-muted-foreground hover:text-foreground"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingDiagnostics ? "animate-spin" : ""}`} />
          <span>{t("common.refresh")}</span>
        </button>
      </div>

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-2.5 text-xs">
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.avgStartMs")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {telemetry?.avg_core_start_ms ?? 0} ms
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.crashCount")}</span>
          <span
            className={`text-sm font-bold font-mono tabular-nums ${
              (telemetry?.crash_count ?? 0) > 0 ? "text-destructive" : "text-foreground"
            }`}
          >
            {telemetry?.crash_count ?? 0}
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.failoverCount")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {telemetry?.failover_count ?? 0}
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.netChanges")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {telemetry?.network_change_count ?? 0}
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.subRefreshStats")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {telemetry?.subscription_refresh_count ?? 0} /{" "}
            <span className={(telemetry?.subscription_fail_count ?? 0) > 0 ? "text-[color:var(--sketch-amber-ink)]" : ""}>
              {t("logs.failures", { count: telemetry?.subscription_fail_count ?? 0 })}
            </span>
          </span>
        </div>
        <div className="p-3 sketch-card-flat">
          <span className="text-[11px] text-muted-foreground block">{t("logs.logStorage")}</span>
          <span className="text-sm font-bold font-mono tabular-nums text-foreground">
            {formatBytes(telemetry?.total_log_bytes ?? 0)}
          </span>
        </div>
      </div>

      {/* Optimization Insights */}
      {telemetry && telemetry.insights.length > 0 ? (
        <div className="space-y-2">
          {telemetry.insights.map((ins) => (
            <div
              key={ins.code}
              className={`p-3 rounded-sketch border text-xs flex flex-col gap-1 ${insightSeverityClass(ins.severity)}`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold">
                  {ins.severity === "info" ? (
                    <Sparkles className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  )}
                  <span>{isZh ? ins.title_zh : ins.title_en}</span>
                </div>
                <span className="font-mono text-[11px] opacity-80">{ins.metric}</span>
              </div>
              <p className="text-[11px] opacity-90 leading-relaxed">
                {isZh ? ins.suggestion_zh : ins.suggestion_en}
              </p>
            </div>
          ))}
        </div>
      ) : (
        <div className="flex items-center gap-2 px-3 py-2 rounded-sketch-control border bg-[color:var(--sketch-green-soft)] border-[color:var(--sketch-green)] text-xs text-[color:var(--sketch-green-ink)]">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{t("logs.noInsights")}</span>
        </div>
      )}

      {/* Protocol Latency Breakdown */}
      {telemetry && telemetry.latency_by_protocol.length > 0 && (
        <div className="space-y-1.5 pt-1">
          <span className="text-[11px] font-medium text-muted-foreground">
            {t("logs.protocolStatsTitle")}
          </span>
          <div className="flex flex-wrap gap-2">
            {telemetry.latency_by_protocol.map((p) => (
              <div
                key={p.protocol}
                className="sketch-pill px-2.5 py-1.5 text-[11px] font-mono flex items-center gap-2"
              >
                <span className="font-semibold uppercase text-foreground">{p.protocol}</span>
                <span className="text-[color:var(--sketch-green-ink)]">
                  {p.successes} {t("logs.protoSuccess")}
                </span>
                {p.timeouts > 0 && (
                  <span className="text-[color:var(--sketch-amber-ink)]">
                    {p.timeouts} {t("logs.protoTimeouts")}
                  </span>
                )}
                <span className="text-muted-foreground">{t("logs.avgLatency", { ms: p.avg_ms })}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
