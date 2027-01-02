import { useEffect, useState } from "react";
import { AlertTriangle, Cpu, Sparkles, CheckCircle2, Copy, Check } from "../../components/icons/SketchIcons";
import { SkinDivider } from "../../components/SkinDecor";
import { supportsInAppUpdate } from "../../lib/appUpdater";
import { formatUptime } from "../../lib/listHelpers";
import { usePageVisibility, visibleInterval } from "../../hooks/usePageVisibility";
import { CoreSelectionHint } from "./CoreSelectionHint";
import type { DashboardState } from "./useDashboard";

function UptimeBadge({
  isConnected,
  startedAt,
  label,
}: {
  isConnected: boolean;
  startedAt: number | null | undefined;
  label: string;
}) {
  const isPageVisible = usePageVisibility();
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  useEffect(() => {
    if (!isConnected || !isPageVisible || !startedAt) return;
    setNowMs(Date.now());
    return visibleInterval(() => setNowMs(Date.now()), 1000);
  }, [isConnected, isPageVisible, startedAt]);

  const uptimeText = isConnected ? formatUptime(startedAt ?? null, nowMs) : null;
  if (!uptimeText) return null;
  return (
    <span
      title={label}
      aria-label={`${label} ${uptimeText}`}
      className="sketch-badge font-mono text-[10px] tabular-nums whitespace-nowrap md:text-[11px]"
    >
      {uptimeText}
    </span>
  );
}

export function RuntimeHealth({ state }: { state: DashboardState }) {
  const {
    t, isMoonlit, isConnected, appSettings, setCurrentTab, platformInfo, appUpdateInfo, status, health,
    portCopied, copyProxyPort, proxyUrl, handleCopyProxyUrl, busy, applyRulesets,
  } = state;
  const phase = status?.lifecycle.state === "running" ? status.ruleset_phase : null;
  return (
    <>
      {/* Core runtime + component health */}
      {(status || health) && (
        <div>
          {isMoonlit && <SkinDivider variant="diamond" className="mb-1" />}
          <div className="sketch-card-flat dashboard-fg-card flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 font-mono text-xs tabular-nums text-muted-foreground md:gap-3 md:px-5">
            {status ? (
              <div className="flex min-w-0 flex-wrap items-center gap-1.5 md:gap-2">
                <Cpu className="h-3.5 w-3.5 shrink-0 text-primary md:h-4 md:w-4" aria-hidden="true" />
                <span className="whitespace-nowrap">
                  {t("dashboard.activeCore")}:{" "}
                  <strong className="font-semibold capitalize text-foreground">
                    {status.active_core ?? appSettings?.preferred_core ?? "sing-box"}
                  </strong>
                </span>
                {status.pid && (
                  <span className="hidden font-mono text-[11px] text-muted-foreground sm:inline">
                    (PID: {status.pid})
                  </span>
                )}
                <CoreSelectionHint status={status} />
              </div>
            ) : (
              <div />
            )}
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] md:gap-3">
              {status && (
                <>
                  <UptimeBadge
                    isConnected={isConnected}
                    startedAt={status.started_at}
                    label={t("dashboard.uptime")}
                  />
                  <button
                    type="button"
                    onClick={handleCopyProxyUrl}
                    title={
                      portCopied
                        ? t("dashboard.proxyUrlCopied", { url: proxyUrl })
                        : t("dashboard.copyProxyUrl", { url: proxyUrl })
                    }
                    aria-label={
                      portCopied
                        ? t("dashboard.proxyUrlCopied", { url: proxyUrl })
                        : t("dashboard.copyProxyUrl", { url: proxyUrl })
                    }
                    className="inline-flex items-center gap-1 rounded-[1px] px-1.5 py-0.5 whitespace-nowrap hover:bg-secondary/70 hover:text-foreground transition-colors cursor-pointer"
                  >
                    <span>:{copyProxyPort}</span>
                    {portCopied ? (
                      <Check className="h-3 w-3 text-[color:var(--sketch-green-ink)]" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3 w-3 opacity-60" aria-hidden="true" />
                    )}
                  </button>
                  {status.actual_clash_api_port && (
                    <span className="hidden whitespace-nowrap sm:inline">
                      API: {status.actual_clash_api_port}
                    </span>
                  )}
                  {status.port_reassigned && (
                    <span className="font-sans font-medium text-[color:var(--sketch-amber-ink)]">
                      {t("dashboard.portReassigned")}
                    </span>
                  )}
                </>
              )}
              {health && (
                <button
                  type="button"
                  onClick={() => setCurrentTab("settings")}
                  className={`sketch-badge font-sans text-[10px] transition-shadow md:text-[11px] hover:ring-1 hover:ring-current/35 ${
                    health.missing_components.length > 0
                      ? "sketch-badge-amber"
                      : supportsInAppUpdate(platformInfo) && appUpdateInfo?.has_update
                      ? "sketch-badge-blue"
                      : "sketch-badge-green"
                  }`}
                >
                  {health.missing_components.length > 0 ? (
                    <>
                      <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                      <span>
                        {t("dashboard.healthMissingPill", {
                          count: health.missing_components.length,
                        })}
                      </span>
                    </>
                  ) : supportsInAppUpdate(platformInfo) && appUpdateInfo?.has_update ? (
                    <>
                      <Sparkles className="h-3 w-3" aria-hidden="true" />
                      <span>{t("dashboard.checkUpdatesPill")}</span>
                    </>
                  ) : (
                    <>
                      <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                      <span>{t("dashboard.healthReadyPill")}</span>
                    </>
                  )}
                </button>
              )}
            </div>
          </div>
          {phase && phase !== "complete" && (
            <div
              role="status"
              data-ruleset-phase={phase}
              className="sketch-card-flat dashboard-fg-card mt-2 flex flex-wrap items-center gap-2 px-4 py-2.5 text-xs leading-relaxed text-foreground md:px-5"
            >
              <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-[1_1_12rem]">{t(`dashboard.ruleset.${phase}`)}</span>
              {phase === "refilled_pending_restart" && status?.ruleset_requires_restart && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={applyRulesets}
                  className="ml-auto rounded-sm border border-border bg-card px-3 py-2 font-medium text-foreground hover:bg-secondary focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-wait"
                >
                  {t("dashboard.ruleset.apply")}
                </button>
              )}
            </div>
          )}
        </div>
      )}
    </>
  );
}
