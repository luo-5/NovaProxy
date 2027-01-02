import {
  ArrowUp, ArrowDown, ArrowLeftRight, Globe, Shield, Zap, AlertTriangle, Network,
} from "../../components/icons/SketchIcons";
import { SpeedChart } from "../../components/SpeedChart";
import { SkinIcon, useIsTranslucentMist } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import { useTrafficStore } from "../../stores/trafficStore";
import { formatBytes } from "../../lib/utils";
import type { DashboardState } from "./useDashboard";

function LiveSpeedTelemetry({
  isMist,
  isNoClashApi,
  t,
}: {
  isMist: boolean;
  isNoClashApi: boolean;
  t: DashboardState["t"];
}) {
  const currentSpeed = useTrafficStore((s) => s.currentSpeed);
  const trafficHistory = useTrafficStore((s) => s.trafficHistory);
  const downSpeedParts = formatBytes(currentSpeed.down, 1).split(" ");
  const upSpeedParts = formatBytes(currentSpeed.up, 1).split(" ");
  const downSpeedValue = downSpeedParts[0] ?? "0";
  const downSpeedUnit = `${downSpeedParts[1] ?? "B"}/s`;
  const upSpeedValue = upSpeedParts[0] ?? "0";
  const upSpeedUnit = `${upSpeedParts[1] ?? "B"}/s`;

  if (isMist) {
    return (
      <section className="draft-card dashboard-fg-card min-w-0 px-3 py-2.5" aria-label={t("dashboard.coreInfo")}>
        {isNoClashApi ? (
          <div className="sketch-banner-warn p-2.5 text-xs flex items-start gap-2" role="status">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="min-w-0 space-y-0.5">
              <span className="font-semibold block">{t("dashboard.xrayTrafficUnsupportedTitle")}</span>
              <span className="text-[11px] block">{t("dashboard.xrayTrafficUnsupportedDesc")}</span>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-2 divide-x divide-[color:var(--line-soft)]">
            <article className="flex items-baseline justify-between gap-2 pr-3" aria-label={t("dashboard.downloadSpeed")}>
              <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[color:var(--down)]">
                <ArrowDown className="h-3 w-3 shrink-0" aria-hidden="true" />
              </span>
              <span className="inline-flex items-baseline gap-1 font-mono tabular-nums">
                <strong className="text-[17px] font-semibold leading-none text-foreground">{downSpeedValue}</strong>
                <span className="text-[10px] text-muted-foreground">{downSpeedUnit}</span>
              </span>
            </article>
            <article className="flex items-baseline justify-between gap-2 pl-3" aria-label={t("dashboard.uploadSpeed")}>
              <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[color:var(--up)]">
                <ArrowUp className="h-3 w-3 shrink-0" aria-hidden="true" />
              </span>
              <span className="inline-flex items-baseline gap-1 font-mono tabular-nums">
                <strong className="text-[17px] font-semibold leading-none text-foreground">{upSpeedValue}</strong>
                <span className="text-[10px] text-muted-foreground">{upSpeedUnit}</span>
              </span>
            </article>
          </div>
        )}
      </section>
    );
  }

  return (
    <section className="draft-card dashboard-fg-card min-w-0 p-3.5 md:p-4" aria-label={t("dashboard.coreInfo")}>
      {isNoClashApi ? (
        <div className="sketch-banner-warn p-3 text-xs flex items-start gap-2.5" role="status">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0 space-y-0.5">
            <span className="font-semibold block">
              {t("dashboard.xrayTrafficUnsupportedTitle")}
            </span>
            <span className="text-[11px] block">
              {t("dashboard.xrayTrafficUnsupportedDesc")}
            </span>
          </div>
        </div>
      ) : (
        <>
          <div className="mb-3 grid grid-cols-2 gap-3">
            <article className="sketch-metric-cell" aria-label={t("dashboard.downloadSpeed")}>
              <div className="sketch-metric-head">
                <span className="truncate">{t("dashboard.downloadSpeed")}</span>
                <ArrowDown className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              </div>
              <div className="sketch-metric-reading">
                <strong className="sketch-metric-value">{downSpeedValue}</strong>
                <span className="sketch-metric-unit">{downSpeedUnit}</span>
              </div>
            </article>
            <article
              className="sketch-metric-cell"
              data-direction="up"
              data-metric="up"
              aria-label={t("dashboard.uploadSpeed")}
            >
              <div className="sketch-metric-head">
                <span className="truncate">{t("dashboard.uploadSpeed")}</span>
                <ArrowUp className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              </div>
              <div className="sketch-metric-reading">
                <strong className="sketch-metric-value">{upSpeedValue}</strong>
                <span className="sketch-metric-unit">{upSpeedUnit}</span>
              </div>
            </article>
          </div>
          <figure className="m-0 min-w-0">
            <figcaption className="mb-1.5 flex min-h-[16px] items-center justify-end gap-3">
              <span className="flex min-w-0 items-center gap-3 font-mono text-[9px] text-muted-foreground">
                <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                  <i className="inline-block w-[14px] border-t-[1.5px] border-[color:var(--down)] sm:w-[18px]" aria-hidden="true" />
                  {t("dashboard.downloadSpeed")}
                </span>
                <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                  <i className="inline-block w-[14px] border-t-[1.5px] border-[color:var(--up)] sm:w-[18px]" aria-hidden="true" />
                  {t("dashboard.uploadSpeed")}
                </span>
              </span>
            </figcaption>
            <SpeedChart data={trafficHistory} heightClassName="h-28 md:h-44 lg:h-48" />
          </figure>
        </>
      )}
    </section>
  );
}

export function TrafficControls({ state }: { state: DashboardState }) {
  const isMist = useIsTranslucentMist();
  const {
    t, isMoonlit, routingMode, tunReady, helperInfo, isNoClashApi, isAndroid,
    isLinux, activateTunMode, currentTrafficMode, handleTrafficModeChange,
    handleRoutingModeChange,
  } = state;
  const tunNeedsSetup = !tunReady || Boolean(helperInfo?.needs_sync);
  if (isMist) {
    return (
      <>
        <LiveSpeedTelemetry isMist isNoClashApi={isNoClashApi} t={t} />

        {/* Minimalist routing mode strip (no redundant section title) */}
        <div
          className="sketch-mode-switch mist-minimal-switch dashboard-fg-card w-full"
          role="group"
          aria-label={t("dashboard.routingMode")}
        >
          <button
            type="button"
            onClick={() => handleRoutingModeChange("global")}
            aria-pressed={routingMode === "global"}
            className={`sketch-mode-btn ${routingMode === "global" ? "sketch-mode-btn-active" : ""}`}
          >
            <span>{t("dashboard.modeGlobal")}</span>
          </button>
          <button
            type="button"
            onClick={() => handleRoutingModeChange("rule")}
            aria-pressed={routingMode === "rule"}
            className={`sketch-mode-btn ${routingMode === "rule" ? "sketch-mode-btn-active" : ""}`}
          >
            <span>{t("dashboard.modeRule")}</span>
          </button>
          <button
            type="button"
            onClick={() => handleRoutingModeChange("direct")}
            aria-pressed={routingMode === "direct"}
            className={`sketch-mode-btn ${routingMode === "direct" ? "sketch-mode-btn-active" : ""}`}
          >
            <span>{t("dashboard.modeDirect")}</span>
          </button>
        </div>
      </>
    );
  }
  return (
    <>
      <LiveSpeedTelemetry isMist={false} isNoClashApi={isNoClashApi} t={t} />

      {/* Routing mode */}
      <section className="sketch-card dashboard-fg-card min-w-0 p-3.5 lg:px-4">
        <div className="mb-3 flex items-center justify-between gap-2 whitespace-nowrap">
          <div className="flex min-w-0 items-center gap-2">
            <Globe className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <h3 className="truncate text-[13px] font-semibold text-foreground">
              {t("dashboard.routingMode")}
            </h3>
          </div>
        </div>
        <div
          className="sketch-mode-switch w-full"
          role="group"
          aria-label={t("dashboard.routingMode")}
        >
          <button
            type="button"
            onClick={() => handleRoutingModeChange("global")}
            aria-pressed={routingMode === "global"}
            className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
              routingMode === "global" ? "sketch-mode-btn-active" : ""
            }`}
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.buttons.modeGlobal}
              fallback={<Globe className="hidden h-4 w-4 sm:block" aria-hidden="true" />}
              className="h-5 w-5"
            />
            <span>{t("dashboard.modeGlobal")}</span>
          </button>
          <button
            type="button"
            onClick={() => handleRoutingModeChange("rule")}
            aria-pressed={routingMode === "rule"}
            className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
              routingMode === "rule" ? "sketch-mode-btn-active" : ""
            }`}
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.buttons.modeRule}
              fallback={
                <ArrowLeftRight className="hidden h-4 w-4 sm:block" aria-hidden="true" />
              }
              className="h-5 w-5"
            />
            <span>{t("dashboard.modeRule")}</span>
          </button>
          <button
            type="button"
            onClick={() => handleRoutingModeChange("direct")}
            aria-pressed={routingMode === "direct"}
            className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
              routingMode === "direct" ? "sketch-mode-btn-active" : ""
            }`}
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.buttons.modeDirect}
              fallback={<Zap className="hidden h-4 w-4 sm:block" aria-hidden="true" />}
              className="h-5 w-5"
            />
            <span>{t("dashboard.modeDirect")}</span>
          </button>
        </div>
      </section>

      {/* Desktop OS traffic interception (Android keeps its VPN flow above). */}
      {!isAndroid && (
        <section className="sketch-card dashboard-fg-card min-w-0 p-3.5 lg:px-4">
          <div className="mb-3 flex items-center justify-between gap-2 whitespace-nowrap">
            <div className="flex min-w-0 items-center gap-2">
              <Network className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
              <h3 className="truncate text-[13px] font-semibold text-foreground">
                {t("dashboard.trafficModeTitle")}
              </h3>
            </div>
            {tunNeedsSetup && (
              <button
                type="button"
                onClick={() => void activateTunMode(false)}
                title={t("dashboard.relaunchAdminHint")}
                className="sketch-badge sketch-badge-amber shrink-0 text-[10px] transition-shadow hover:ring-1 hover:ring-current/35"
              >
                {isLinux ? "setcap" : helperInfo?.needs_sync ? "Sync" : "UAC"}
              </button>
            )}
          </div>
          <div
            className="sketch-mode-switch w-full"
            role="group"
            aria-label={t("dashboard.trafficModeTitle")}
          >
            <button
              type="button"
              onClick={() => void handleTrafficModeChange("direct")}
              aria-pressed={currentTrafficMode === "direct"}
              className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                currentTrafficMode === "direct" ? "sketch-mode-btn-active" : ""
              }`}
            >
              <span>{t("dashboard.trafficDirectOnly")}</span>
            </button>
            <button
              type="button"
              onClick={() => void handleTrafficModeChange("sysproxy")}
              aria-pressed={currentTrafficMode === "sysproxy"}
              className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                currentTrafficMode === "sysproxy" ? "sketch-mode-btn-active" : ""
              }`}
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.buttons.takeoverSysproxy}
                fallback={<Zap className="hidden h-3 w-3 xl:block" aria-hidden="true" />}
                className="h-5 w-5"
              />
              <span>{t("dashboard.systemProxy")}</span>
            </button>
            <button
              type="button"
              onClick={() => void handleTrafficModeChange("tun")}
              aria-pressed={currentTrafficMode === "tun"}
              data-capsule={isMoonlit && tunNeedsSetup ? "warning" : undefined}
              className={`sketch-mode-btn ${isMoonlit ? "moonlit-capsule-btn" : ""} ${
                currentTrafficMode === "tun" ? "sketch-mode-btn-active" : ""
              }`}
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.buttons.takeoverTun}
                fallback={<Shield className="hidden h-3 w-3 xl:block" aria-hidden="true" />}
                className="h-5 w-5"
              />
              <span>{t("dashboard.tunVirtualNic")}</span>
            </button>
          </div>
        </section>
      )}
    </>
  );
}
