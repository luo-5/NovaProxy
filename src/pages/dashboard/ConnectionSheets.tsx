import { redactSensitiveText } from "../../lib/diagnosticText";
import { Shield, AlertTriangle } from "../../components/icons/SketchIcons";
import {
  setSysproxy, getHelperServiceInfo, installTunService, requestAdminRelaunch,
  logFrontendEvent,
} from "../../lib/ipc";
import { toast } from "../../lib/toastStore";
import { QuickNodeSheet } from "../../components/QuickNodeSheet";
import { MobileSheet } from "../../components/MobileSheet";
import type { DashboardState } from "./useDashboard";

export function ConnectionSheets({ state }: { state: DashboardState }) {
  const {
    t, setSystemProxy, setTunMode, activeNode, appSettings, patchSettings, setCurrentTab, setTunReady,
    setErrorMsg, startWarningOpen, setStartWarningOpen, elevationPrompt,
    setElevationPrompt, setHelperInfo, installingHelper, setInstallingHelper, allNodes,
    nodeSheetOpen, setNodeSheetOpen, switchingNodeId, testingNodeIds, testingAllNodes,
    isAndroid, canInstallTunHelper, runSingleFlightOp, startCoreInner, startCoreNow,
    switchToSysproxyAndStart, activateTunMode, handleQuickSelectNode,
    handleQuickTestLatency, handleQuickTestAllLatencies, activePort,
  } = state;
  return (
    <>
      {/* Quick Node Switcher Sheet */}
      <QuickNodeSheet
        isOpen={nodeSheetOpen}
        nodes={allNodes}
        activeNodeId={activeNode?.id ?? null}
        switchingId={switchingNodeId}
        testingIds={testingNodeIds}
        testingAll={testingAllNodes}
        onClose={() => setNodeSheetOpen(false)}
        onSelectNode={(node) => {
          void handleQuickSelectNode(node);
        }}
        onTestLatency={(nodeId) => {
          void handleQuickTestLatency(nodeId);
        }}
        onTestAllLatencies={() => {
          void handleQuickTestAllLatencies();
        }}
        onOpenAllProxies={() => {
          setNodeSheetOpen(false);
          setCurrentTab("proxies");
        }}
      />

      {/* Start Service Warning Sheet */}
      <MobileSheet
        isOpen={startWarningOpen}
        onClose={() => setStartWarningOpen(false)}
        title={t("dashboard.startWarningTitle")}
        icon={
          <span className="w-7 h-7 rounded-sketch-control border border-[color:var(--sketch-amber)] bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] flex items-center justify-center">
            <AlertTriangle className="w-4 h-4" aria-hidden="true" />
          </span>
        }
        size="md"
      >
        <div className="space-y-4">
          <p className="text-xs text-muted-foreground leading-relaxed">
            {t("dashboard.startWarningDesc", { port: activePort })}
          </p>

          <div className="flex flex-col gap-2">
            <button
              type="button"
              onClick={async () => {
                setStartWarningOpen(false);
                if (isAndroid) {
                  await activateTunMode(true);
                } else {
                  await switchToSysproxyAndStart();
                }
              }}
              className="sketch-btn sketch-btn-primary w-full min-h-[44px] text-xs"
            >
              {isAndroid
                ? appSettings?.android_root_mode
                  ? t("dashboard.startWithTun")
                  : t("dashboard.startWithAndroidVpn")
                : t("dashboard.startWithSysproxy")}
            </button>

            {!isAndroid && (
              <button
                type="button"
                onClick={() => {
                  setStartWarningOpen(false);
                  void activateTunMode(true);
                }}
                className="sketch-btn w-full min-h-[44px] text-xs"
              >
                {t("dashboard.startWithTun")}
              </button>
            )}

            <div className="flex items-center justify-between pt-1">
              <button
                type="button"
                onClick={() => {
                  setStartWarningOpen(false);
                  void startCoreNow();
                }}
                className="min-h-[36px] text-xs text-muted-foreground hover:text-foreground underline underline-offset-4"
              >
                {t("dashboard.startDirectPortsOnly")}
              </button>
              <button
                type="button"
                onClick={() => setStartWarningOpen(false)}
                className="min-h-[36px] text-xs text-muted-foreground hover:text-foreground px-2 py-1"
              >
                {t("common.cancel")}
              </button>
            </div>
          </div>
        </div>
      </MobileSheet>

      {/* Elevation Prompt Confirmation Sheet (Windows/macOS) */}
      <MobileSheet
        isOpen={elevationPrompt.open}
        dismissDisabled={installingHelper}
        onClose={() => setElevationPrompt({ open: false, autoConnect: false })}
        title={
          canInstallTunHelper
            ? t("dashboard.tunServiceModalTitle")
            : t("dashboard.elevationModalTitle")
        }
        icon={
          <span className="w-7 h-7 rounded-sketch-control border border-[color:var(--sketch-amber)] bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] flex items-center justify-center">
            <Shield className="w-4 h-4" aria-hidden="true" />
          </span>
        }
        size="md"
        footer={
          <div className="flex flex-wrap items-center justify-between gap-2">
            {!isAndroid ? (
              <button
                type="button"
                disabled={installingHelper}
                onClick={() => {
                  setElevationPrompt({ open: false, autoConnect: false });
                  void switchToSysproxyAndStart();
                }}
                className="sketch-btn sketch-btn-ghost min-h-[36px] text-xs text-muted-foreground hover:text-foreground underline underline-offset-4 disabled:opacity-50"
              >
                {t("dashboard.elevationModalUseSysproxy")}
              </button>
            ) : (
              <span />
            )}
            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                disabled={installingHelper}
                onClick={() => setElevationPrompt({ open: false, autoConnect: false })}
                className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs disabled:opacity-50"
              >
                {t("common.cancel")}
              </button>
              {canInstallTunHelper && (
                <button
                  type="button"
                  disabled={installingHelper}
                  onClick={() => {
                    const autoConnect = elevationPrompt.autoConnect;
                    setElevationPrompt({ open: false, autoConnect: false });
                    requestAdminRelaunch(true, autoConnect).catch((err) => {
                      setErrorMsg(String(err));
                    });
                  }}
                  className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs disabled:opacity-50"
                >
                  {t("dashboard.tunServiceRelaunchFallback")}
                </button>
              )}
              {canInstallTunHelper ? (
                <button
                  type="button"
                  disabled={installingHelper}
                  onClick={async () => {
                    const autoConnect = elevationPrompt.autoConnect;
                    setInstallingHelper(true);
                    setErrorMsg(null);
                    try {
                      const nextStatus = await installTunService();
                      setTunReady(nextStatus.ready);
                      const refreshed = await getHelperServiceInfo().catch(() => null);
                      if (refreshed) setHelperInfo(refreshed);
                      if (!nextStatus.ready) {
                        setErrorMsg(redactSensitiveText(nextStatus.message));
                        return;
                      }
                      setElevationPrompt({ open: false, autoConnect: false });
                      toast.success(t("dashboard.tunServiceInstalledToast"));
                      await runSingleFlightOp(
                        autoConnect ? "starting" : "updating",
                        async () => {
                          await setSysproxy(false).catch(() => {});
                          await patchSettings({ tun_mode: true, system_proxy: false });
                          setTunMode(true);
                          setSystemProxy(false);
                          if (autoConnect) {
                            await startCoreInner();
                          }
                        }
                      );
                    } catch (err) {
                      setErrorMsg(String(err));
                      void logFrontendEvent("error", "Dashboard.installTunService", String(err));
                    } finally {
                      setInstallingHelper(false);
                    }
                  }}
                  className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs disabled:opacity-50"
                >
                  {installingHelper
                    ? t("dashboard.tunServiceInstalling")
                    : t("dashboard.tunServiceInstallConfirm")}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    const autoConnect = elevationPrompt.autoConnect;
                    setElevationPrompt({ open: false, autoConnect: false });
                    requestAdminRelaunch(true, autoConnect).catch((err) => {
                      setErrorMsg(String(err));
                    });
                  }}
                  className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs"
                >
                  {t("dashboard.elevationModalConfirm")}
                </button>
              )}
            </div>
          </div>
        }
      >
        <p className="text-xs text-muted-foreground leading-relaxed">
          {canInstallTunHelper
            ? t("dashboard.tunServiceModalDesc")
            : t("dashboard.elevationModalDesc")}
        </p>
      </MobileSheet>
    </>
  );
}
