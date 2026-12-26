import { AlertCircle, AlertTriangle, Download } from "../../components/icons/SketchIcons";
import { toast } from "../../lib/toastStore";
import { AppUpdatePanel } from "../../components/AppUpdatePanel";
import { supportsInAppUpdate } from "../../lib/appUpdater";
import type { DashboardState } from "./useDashboard";

export function DashboardAlerts({ state }: { state: DashboardState }) {
  const {
    t, isConnected, tunMode, patchSettings, platformInfo, appUpdateInfo, status, busy,
    errorMsg, setErrorMsg, health, downloadingComponents, allNodes, switchingNodeId,
    isAndroid, isWindows, runSingleFlightOp, startCoreInner, switchToSysproxyAndStart,
    handleDownloadMissingComponents, handleQuickSelectNode,
  } = state;
  return (
    <>
      {/* Top Alert if error exists */}
      {errorMsg && (
        <div
          role="alert"
          className="sketch-banner-danger relative z-20 first:mt-3.5 md:first:mt-0 p-3 md:p-4 text-xs items-center justify-between gap-2"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span className="break-words">{errorMsg}</span>
          </div>
          <button
            onClick={() => setErrorMsg(null)}
            className="text-xs font-semibold hover:underline shrink-0"
          >
            {t("common.close")}
          </button>
        </div>
      )}

      {/* Windows IPv4 Forwarding / Hotspot TUN Conflict Banner (runtime + pre-flight B-06) */}
      {(status?.tun_routing_warning ||
        (isWindows && tunMode && (health?.wintun.forwarding_interfaces?.length ?? 0) > 0)) &&
        !isAndroid && (
        <div className="sketch-banner-warn relative z-20 first:mt-3.5 md:first:mt-0 p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="font-semibold block">
                {t("dashboard.tunLoopWarningTitle")}
              </span>
              <span className="text-[11px] block">
                {t("dashboard.tunLoopWarningDesc")}
                {!status?.tun_routing_warning &&
                health?.wintun.forwarding_interfaces?.length
                  ? ` (${health.wintun.forwarding_interfaces.join(", ")})`
                  : ""}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void switchToSysproxyAndStart()}
            className="sketch-btn sketch-btn-primary shrink-0"
          >
            {t("dashboard.tunLoopSwitchSysproxy")}
          </button>
        </div>
      )}

      {/* Temporary Auto-Failover Active Banner */}
      {isConnected && status?.is_failover_active && (() => {
        const runtimeNode = allNodes.find((n) => n.id === status.runtime_active_node_id);
        const preferredNode = allNodes.find((n) => n.id === status.preferred_node_id);
        return (
          <div className="sketch-banner-warn relative z-20 first:mt-3.5 md:first:mt-0 p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <div className="min-w-0">
                <span className="font-semibold block">
                  {t("dashboard.failoverBannerTitle", {
                    current: runtimeNode?.name ?? status.runtime_active_node_id ?? "-",
                  })}
                </span>
                <span className="text-[11px] block">
                  {t("dashboard.failoverBannerDesc", {
                    preferred: preferredNode?.name ?? status.preferred_node_id ?? "-",
                  })}
                </span>
              </div>
            </div>
            {preferredNode && (
              <button
                type="button"
                disabled={busy || Boolean(switchingNodeId)}
                onClick={() => void handleQuickSelectNode(preferredNode)}
                className="sketch-btn sketch-btn-primary shrink-0"
              >
                {t("dashboard.failoverSwitchBack")}
              </button>
            )}
          </div>
        );
      })()}

      {/* Single-Stack IPv4-Only Egress Warning Banner */}
      {isConnected && status?.ipv6_egress_warning && (
        <div className="sketch-banner-warn relative z-20 first:mt-3.5 md:first:mt-0 p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="font-semibold block">
                {t("dashboard.ipv6EgressWarningTitle")}
              </span>
              <span className="text-[11px] block">
                {status.ipv6_egress_warning}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              void runSingleFlightOp("starting", async () => {
                await patchSettings({ ipv6: false });
                await startCoreInner();
              })
            }
            className="sketch-btn sketch-btn-primary shrink-0"
          >
            {t("dashboard.ipv6EgressSwitchIpv4Only")}
          </button>
        </div>
      )}

      {/* Missing Components Banner or App Update Banner */}
      {health && health.missing_components.length > 0 ? (
        <div className="sketch-banner-warn relative z-20 first:mt-3.5 md:first:mt-0 p-3.5 md:p-4 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <div>
              <span className="font-semibold block">
                {t("dashboard.missingComponentsTitle")}
              </span>
              <span className="text-[11px] font-mono">
                {health.missing_components.join(", ")}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={downloadingComponents}
            onClick={handleDownloadMissingComponents}
            className="sketch-btn sketch-btn-primary shrink-0"
          >
            <Download
              className={`w-3.5 h-3.5 ${downloadingComponents ? "animate-bounce" : ""}`}
              aria-hidden="true"
            />
            <span>
              {downloadingComponents
                ? t("dashboard.downloadingComponents")
                : t("dashboard.downloadMissingComponents")}
            </span>
          </button>
        </div>
      ) : supportsInAppUpdate(platformInfo) && appUpdateInfo?.has_update ? (
        <AppUpdatePanel
          release={appUpdateInfo}
          useProxy={isConnected}
          onMessage={(msg) => {
            setErrorMsg(null);
            if (msg) {
              toast.show({ message: msg });
            }
          }}
        />
      ) : null}
    </>
  );
}
