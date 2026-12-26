import React, { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { open as openExternalUrl } from "@tauri-apps/plugin-shell";
import {
  Cpu,
  Shield,
  ShieldAlert,
  ExternalLink,
  Globe,
  Info,
  Check,
  Copy,
  RefreshCw,
  Download,
  Link2,
  CheckCircle2,
  HardDrive,
  Database,
  RotateCcw,
} from "../components/icons/SketchIcons";
import { useAppStore } from "../stores/appStore";
import { writeClipboardText } from "../lib/clipboard";
import { toast } from "../lib/toastStore";
import { isImeComposing } from "../lib/shortcuts";
import { BackupTransfer } from "../components/BackupTransfer";
import { AppUpdatePanel } from "../components/AppUpdatePanel";
import { LanAuthConfirmModal, LanAuthCredentialFields } from "../components/LanAuthConfirmModal";
import {
  buildLanSharingPatch,
  lanAuthErrorKey,
  lanSharingNeedsAttention,
  validateLanAuthCredentials,
} from "../lib/lanAuth";
import {
  supportsInAppUpdate,
  deriveVerboseDiagnosticsUiSummary,
  normalizeVersionDisplay,
} from "../lib/appUpdater";
import {
  SkinCornerOrnaments,
  SkinDivider,
  SkinIcon,
  SkinOrnament,
  useDraftingKicker,
  useIsMoonlitSketch,
} from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { AndroidPerAppModal } from "../components/AndroidPerAppModal";
import {
  getAppVersion,
  getAppSettings,
  getAutostartStatus,
  setAutostartStatus,
  isProcessElevated,
  requestAdminRelaunch,
  checkDatabaseIntegrity,
  backupDatabase,
  exportDiagnosticBundle,
  exportDiagnosticsReport,
  getCoreVersions,
  checkCoreUpdate,
  installCoreUpdate,
  checkAppUpdate,
  coreRestart,
  checkWintunStatus,
  installWintunDriver,
  grantTunCapabilities,
  getHelperServiceInfo,
  getServiceStatus,
  installTunService,
  uninstallTunService,
  getUrlSchemeStatus,
  setClashUrlScheme,
  checkAndroidRootAvailable,
  cleanupAndroidRootRules,
  type AndroidProxyAppMode,
  type AppSettings,
  type CoreBinaryStatus,
  type CoreType,
  type CoreUpdateCheckResult,
  type HelperServiceInfo,
  type ServiceState,
  type UrlSchemeStatus,
  type WintunStatus,
} from "../lib/ipc";

export const Settings: React.FC = () => {
  const { t, i18n } = useTranslation();
  const {
    appSettings,
    setAppSettings,
    patchSettings: patchSettingsRaw,
    platformInfo,
    isConnected,
    coreStatus,
    setCoreStatus,
    appUpdateInfo,
    setAppUpdateInfo,
  } = useAppStore();
  const mountedRef = useRef<boolean>(true);
  const readinessSeqRef = useRef<number>(0);
  const settingsMutationSeqRef = useRef<number>(0);
  const lastCoreStartedAtRef = useRef<number | null>(coreStatus?.started_at ?? null);
  const patchSettings = (partial: Partial<AppSettings>) => {
    settingsMutationSeqRef.current += 1;
    return patchSettingsRaw(partial);
  };
  const isMoonlit = useIsMoonlitSketch();
  const pageKicker = useDraftingKicker("FIG. 07 / TITLE BLOCK", "PLATE — 07 · SYSTEM SETTINGS");

  const [version, setVersion] = useState<string>("0.1.31");
  const [autostart, setAutostart] = useState<boolean>(false);
  const [isElevated, setIsElevated] = useState<boolean>(false);

  // Form fields
  const [preferredCore, setPreferredCore] = useState<CoreType | "">("");
  const [mixedPortText, setMixedPortText] = useState<string>("7890");
  const [allowLan, setAllowLan] = useState<boolean>(false);
  // WP-03: LAN inbound authentication — username + password are mandatory while sharing is ON.
  const [lanUsername, setLanUsername] = useState<string>("");
  const [lanPassword, setLanPassword] = useState<string>("");
  const [lanPasswordVisible, setLanPasswordVisible] = useState<boolean>(false);
  const [lanConfirmOpen, setLanConfirmOpen] = useState<boolean>(false);
  const [lanSaving, setLanSaving] = useState<boolean>(false);
  const [autoPortFallback, setAutoPortFallback] = useState<boolean>(true);
  const [clashApiPortText, setClashApiPortText] = useState<string>("9090");
  const [verboseDiagnostics, setVerboseDiagnostics] = useState<boolean>(
    appSettings?.verbose_diagnostics ?? false
  );
  const [autoFailoverEnabled, setAutoFailoverEnabled] = useState<boolean>(
    appSettings?.auto_failover_enabled ?? false
  );
  const [failoverThreshold, setFailoverThreshold] = useState<number>(
    appSettings?.failover_failure_threshold ?? 4
  );
  const [ipv6Enabled, setIpv6Enabled] = useState<boolean>(
    appSettings?.ipv6 ?? false
  );
  const [verboseRestartNeeded, setVerboseRestartNeeded] = useState<boolean>(false);
  const [restartingCore, setRestartingCore] = useState<boolean>(false);
  const [checkingAppUpdate, setCheckingAppUpdate] = useState<boolean>(false);
  const [backingUpDb, setBackingUpDb] = useState<boolean>(false);

  // Android Root Mode state
  const isAndroid = platformInfo?.os === "android";
  const canUpdate = supportsInAppUpdate(platformInfo);
  const storeUpdateHint = platformInfo && !canUpdate && (
    <p className="text-xs text-muted-foreground">{t("settings.storeManagedUpdates")}</p>
  );
  const [androidRootMode, setAndroidRootMode] = useState<boolean>(
    appSettings?.android_root_mode ?? false
  );
  const [rootAvailable, setRootAvailable] = useState<boolean | null>(null);
  const [checkingRoot, setCheckingRoot] = useState<boolean>(false);
  const [cleaningRoot, setCleaningRoot] = useState<boolean>(false);
  const [rootRestartNeeded, setRootRestartNeeded] = useState<boolean>(false);
  const [perAppModalOpen, setPerAppModalOpen] = useState<boolean>(false);
  const [perAppRestartNeeded, setPerAppRestartNeeded] = useState<boolean>(false);

  // Core Updater & System Readiness state
  const [coreStatuses, setCoreStatuses] = useState<CoreBinaryStatus[]>([]);
  const [updateChecks, setUpdateChecks] = useState<Record<string, CoreUpdateCheckResult>>({});
  const [checkingCore, setCheckingCore] = useState<CoreType | null>(null);
  const [installingCore, setInstallingCore] = useState<CoreType | null>(null);
  const [updateViaProxy, setUpdateViaProxy] = useState<boolean>(true);
  const [wintunStatus, setWintunStatus] = useState<WintunStatus | null>(null);
  const [installingWintun, setInstallingWintun] = useState<boolean>(false);
  const [checkingAllCores, setCheckingAllCores] = useState<boolean>(false);
  const [grantingSetcap, setGrantingSetcap] = useState<boolean>(false);
  const [helperBusy, setHelperBusy] = useState<boolean>(false);
  const [helperInfo, setHelperInfo] = useState<HelperServiceInfo | null>(null);
  const [serviceState, setServiceState] = useState<ServiceState>("not_installed");
  const [urlSchemeStatus, setUrlSchemeStatus] = useState<UrlSchemeStatus | null>(null);
  const [readinessPartialError, setReadinessPartialError] = useState<boolean>(false);

  const refreshSystemReadiness = async (notifyOnPartialFailure = false) => {
    const seq = ++readinessSeqRef.current;
    const mobile = Boolean(useAppStore.getState().platformInfo?.is_mobile);
    if (mobile) {
      try {
        const cores = await getCoreVersions();
        if (!mountedRef.current || readinessSeqRef.current !== seq) return;
        setCoreStatuses(cores);
        setReadinessPartialError(false);
      } catch {
        if (!mountedRef.current || readinessSeqRef.current !== seq) return;
        setReadinessPartialError(true);
        if (notifyOnPartialFailure) {
          toast.warn(t("settings.readinessPartialError"));
        }
      }
      return;
    }
    const [coresRes, wintunRes, svcRes, schemeRes, helperRes] = await Promise.allSettled([
      getCoreVersions(),
      checkWintunStatus(),
      getServiceStatus(),
      getUrlSchemeStatus(),
      getHelperServiceInfo(),
    ]);
    if (!mountedRef.current || readinessSeqRef.current !== seq) return;
    if (coresRes.status === "fulfilled" && Array.isArray(coresRes.value)) {
      setCoreStatuses(coresRes.value);
    }
    if (wintunRes.status === "fulfilled") setWintunStatus(wintunRes.value);
    if (svcRes.status === "fulfilled") setServiceState(svcRes.value);
    if (schemeRes.status === "fulfilled") setUrlSchemeStatus(schemeRes.value);
    if (helperRes.status === "fulfilled") setHelperInfo(helperRes.value);
    const hasRejected = [coresRes, wintunRes, svcRes, schemeRes, helperRes].some(
      (r) => r.status === "rejected"
    );
    setReadinessPartialError(hasRejected);
    if (hasRejected && notifyOnPartialFailure) {
      toast.warn(t("settings.readinessPartialError"));
    }
  };

  useEffect(() => {
    mountedRef.current = true;
    const mountMutationSeq = settingsMutationSeqRef.current;
    const mobile = Boolean(useAppStore.getState().platformInfo?.is_mobile);
    getAppVersion()
      .then((ver) => {
        if (mountedRef.current) setVersion(ver);
      })
      .catch(() => {
        if (mountedRef.current) setVersion("0.1.31");
      });

    if (!mobile) {
      getAutostartStatus()
        .then((val) => {
          if (mountedRef.current) setAutostart(val);
        })
        .catch(() => {});

      isProcessElevated()
        .then((val) => {
          if (mountedRef.current) setIsElevated(val);
        })
        .catch(() => {});
    }

    getAppSettings()
      .then((s) => {
        if (!mountedRef.current || settingsMutationSeqRef.current !== mountMutationSeq) {
          return;
        }
        setAppSettings(s);
        syncFormFromSettings(s);
      })
      .catch(() => {});

    refreshSystemReadiness().catch(() => {});

    return () => {
      mountedRef.current = false;
      readinessSeqRef.current += 1;
    };
  }, [setAppSettings]);

  // Clear stale "restart needed" banners once the core stops or starts a fresh session elsewhere.
  useEffect(() => {
    const startedAt = coreStatus?.started_at ?? null;
    if (!isConnected || (startedAt !== null && startedAt !== lastCoreStartedAtRef.current)) {
      setVerboseRestartNeeded(false);
      setRootRestartNeeded(false);
      setPerAppRestartNeeded(false);
    }
    lastCoreStartedAtRef.current = startedAt;
  }, [isConnected, coreStatus?.started_at]);

  useEffect(() => {
    if (!isAndroid) return;
    let active = true;
    setCheckingRoot(true);
    checkAndroidRootAvailable(false)
      .then((available) => {
        if (active) setRootAvailable(available);
      })
      .catch(() => {
        if (active) setRootAvailable(false);
      })
      .finally(() => {
        if (active) setCheckingRoot(false);
      });
    return () => {
      active = false;
    };
  }, [isAndroid]);

  const showToast = (msg: string, tone: "info" | "success" | "warn" | "error" = "info") => {
    toast.show({ message: msg, tone });
  };

  const scrollToSection = (key: string) => {
    const matches = Array.from(
      document.querySelectorAll<HTMLElement>(`[data-settings-section="${key}"]`)
    );
    const visible = matches.find((el) => el.getClientRects().length > 0);
    if (visible) {
      visible.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  };

  const isMixedPortDirty = Boolean(
    appSettings && mixedPortText.trim() !== String(appSettings.mixed_port)
  );
  const isClashApiPortDirty = Boolean(
    appSettings && clashApiPortText.trim() !== String(appSettings.clash_api_port)
  );

  const syncFormFromSettings = (s: AppSettings) => {
    setPreferredCore(s.preferred_core ?? "");
    setMixedPortText(String(s.mixed_port));
    setAllowLan(s.allow_lan);
    setLanUsername(s.allow_lan_username);
    setLanPassword(s.allow_lan_password);
    setAutoPortFallback(s.auto_port_fallback);
    setClashApiPortText(String(s.clash_api_port));
    setVerboseDiagnostics(Boolean(s.verbose_diagnostics));
    setAutoFailoverEnabled(Boolean(s.auto_failover_enabled));
    setFailoverThreshold(s.failover_failure_threshold || 4);
    setIpv6Enabled(Boolean(s.ipv6));
    setAndroidRootMode(Boolean(s.android_root_mode));
  };

  useEffect(() => {
    if (appSettings) {
      setVerboseDiagnostics(Boolean(appSettings.verbose_diagnostics));
      setAutoFailoverEnabled(Boolean(appSettings.auto_failover_enabled));
      setFailoverThreshold(appSettings.failover_failure_threshold || 4);
      setIpv6Enabled(Boolean(appSettings.ipv6));
      setAndroidRootMode(Boolean(appSettings.android_root_mode));
    }
  }, [appSettings]);

  const handleToggleVerboseDiagnostics = async () => {
    const next = !verboseDiagnostics;
    setVerboseDiagnostics(next);
    try {
      const saved = await patchSettings({ verbose_diagnostics: next });
      syncFormFromSettings(saved);
      if (isConnected) {
        setVerboseRestartNeeded(true);
        showToast(t("settings.verboseLoggingRestartPrompt"));
      } else {
        setVerboseRestartNeeded(false);
        showToast(
          next
            ? t("settings.verboseLoggingEnabledToast")
            : t("settings.verboseLoggingDisabledToast")
        );
      }
    } catch (err) {
      setVerboseDiagnostics(!next);
      showToast(String(err));
    }
  };

  const handleRestartCoreForVerbose = async () => {
    if (restartingCore) return;
    setRestartingCore(true);
    try {
      const nextStatus = await coreRestart();
      setCoreStatus(nextStatus);
      setVerboseRestartNeeded(false);
      setRootRestartNeeded(false);
      setPerAppRestartNeeded(false);
      showToast(t("settings.coreRestarted"));
    } catch (err) {
      showToast(String(err));
    } finally {
      setRestartingCore(false);
    }
  };

  const handleCheckAndroidRoot = async (forceRefresh = true) => {
    if (checkingRoot) return;
    setCheckingRoot(true);
    try {
      const available = await checkAndroidRootAvailable(forceRefresh);
      setRootAvailable(available);
      showToast(
        available
          ? t("settings.androidRootStatusAvailable")
          : t("settings.androidRootUnavailableToast")
      );
    } catch (err) {
      setRootAvailable(false);
      showToast(String(err));
    } finally {
      setCheckingRoot(false);
    }
  };

  const handleToggleAndroidRootMode = async () => {
    const next = !androidRootMode;
    setAndroidRootMode(next);
    try {
      const saved = await patchSettings({ android_root_mode: next });
      syncFormFromSettings(saved);
      if (isConnected) {
        setRootRestartNeeded(true);
        showToast(t("settings.androidRootRestartPrompt"));
      } else {
        setRootRestartNeeded(false);
        showToast(
          next
            ? t("settings.androidRootEnabledToast")
            : t("settings.androidRootDisabledToast")
        );
      }
    } catch (err) {
      setAndroidRootMode(!next);
      showToast(String(err));
    }
  };

  const handleCleanupAndroidRootRules = async () => {
    if (cleaningRoot) return;
    setCleaningRoot(true);
    try {
      const cleaned = await cleanupAndroidRootRules();
      showToast(
        cleaned
          ? t("settings.androidRootCleanupSuccess")
          : t("settings.androidRootCleanupFailed")
      );
    } catch (err) {
      showToast(String(err));
    } finally {
      setCleaningRoot(false);
    }
  };

  const renderAndroidRootControls = (compact = false) => {
    if (!isAndroid) return null;
    const statusLabel =
      checkingRoot || rootAvailable === null
        ? t("settings.androidRootStatusChecking")
        : rootAvailable
        ? t("settings.androidRootStatusAvailable")
        : t("settings.androidRootStatusUnavailable");
    const statusClass =
      checkingRoot || rootAvailable === null
        ? "bg-secondary text-muted-foreground border-transparent"
        : rootAvailable
        ? "sketch-badge-green"
        : "sketch-badge-amber";

    return (
      <div className={compact ? "px-3.5 py-3 space-y-2.5" : "sketch-card-flat p-4 space-y-3"}>
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs font-semibold text-foreground">
                {t("settings.androidRootModeTitle")}
              </span>
              <span className={`sketch-badge text-[10px] ${statusClass}`}>
                {statusLabel}
              </span>
            </div>
            <p className="text-[11px] text-muted-foreground leading-relaxed">
              {t("settings.androidRootModeDesc")}
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={androidRootMode}
            aria-label={t("settings.androidRootModeTitle")}
            onClick={() => void handleToggleAndroidRootMode()}
            className="sketch-toggle shrink-0"
          />
        </div>

        <p className="text-[11px] text-[color:var(--sketch-amber-ink)] bg-[color:var(--sketch-amber-soft)] border border-[color:var(--sketch-amber)] rounded-[2px] px-2.5 py-1.5 leading-relaxed">
          {t("settings.androidRootWarning")}
        </p>

        {rootRestartNeeded && isConnected && (
          <div className="sketch-banner-warn p-2.5 text-xs flex-wrap items-center justify-between gap-2">
            <span>{t("settings.androidRootRestartPrompt")}</span>
            <button
              type="button"
              disabled={restartingCore}
              onClick={() => void handleRestartCoreForVerbose()}
              className="sketch-btn px-2.5 py-1 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)] font-semibold text-[11px] shrink-0 disabled:opacity-50"
            >
              {restartingCore ? t("settings.restartingCore") : t("settings.restartCoreNow")}
            </button>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={checkingRoot}
            onClick={() => void handleCheckAndroidRoot(true)}
            className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${checkingRoot ? "animate-spin" : ""}`} />
            <span>{t("settings.androidRootRecheck")}</span>
          </button>
          <button
            type="button"
            disabled={cleaningRoot}
            onClick={() => void handleCleanupAndroidRootRules()}
            className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
          >
            <ShieldAlert className={`w-3.5 h-3.5 ${cleaningRoot ? "animate-pulse" : ""}`} />
            <span>
              {cleaningRoot
                ? t("settings.androidRootCleaningBtn")
                : t("settings.androidRootCleanupBtn")}
            </span>
          </button>
        </div>
      </div>
    );
  };

  const handleSavePerApp = async (
    nextMode: AndroidProxyAppMode,
    nextPackages: string[]
  ) => {
    try {
      const saved = await patchSettings({
        android_per_app_mode: nextMode,
        android_per_app_packages: nextPackages,
      });
      syncFormFromSettings(saved);
      if (isConnected) {
        setPerAppRestartNeeded(true);
        showToast(t("settings.perAppRestartPrompt"));
      } else {
        setPerAppRestartNeeded(false);
        showToast(t("settings.perAppSavedToast"));
      }
    } catch (err) {
      showToast(String(err));
      throw err;
    }
  };

  const exitCheckEnabled = Boolean(appSettings?.exit_check_enabled);
  const ruleSimulatorEnabled = Boolean(appSettings?.rule_simulator_enabled);

  const handleToggleOptInTool = async (key: "exit_check_enabled" | "rule_simulator_enabled") => {
    const next = key === "exit_check_enabled" ? !exitCheckEnabled : !ruleSimulatorEnabled;
    try {
      await patchSettings({ [key]: next });
      showToast(t("settings.optInToolSaved"));
    } catch (err) {
      showToast(String(err));
    }
  };

  const renderOptInToolsCard = (compact = false) => (
    <div
      data-settings-section={compact ? undefined : "opt-in-tools"}
      className={compact ? "space-y-2.5 px-3.5 py-3" : "sketch-card relative isolate p-6 space-y-4"}
    >
      {!compact && <SkinCornerOrnaments variant="ribbon" positions="diagonal" />}
      <div>
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider">
          {t("settings.optInToolsTitle")}
        </h3>
        <p className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
          {t("settings.optInToolsDesc")}
        </p>
      </div>
      <div className={compact ? "space-y-2" : "space-y-2.5"}>
        <div className={compact ? "flex items-center justify-between gap-3 py-1" : "sketch-card-flat p-4 flex items-center justify-between gap-3"}>
          <div className="min-w-0">
            <span className="text-xs font-semibold block text-foreground">
              {t("settings.exitCheckSwitchTitle")}
            </span>
            <span className="text-[11px] text-muted-foreground block">
              {t("settings.exitCheckSwitchDesc")}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={exitCheckEnabled}
            aria-label={t("settings.exitCheckSwitchTitle")}
            onClick={() => void handleToggleOptInTool("exit_check_enabled")}
            className="sketch-toggle shrink-0"
          />
        </div>
        <div className={compact ? "flex items-center justify-between gap-3 py-1" : "sketch-card-flat p-4 flex items-center justify-between gap-3"}>
          <div className="min-w-0">
            <span className="text-xs font-semibold block text-foreground">
              {t("settings.ruleSimulatorSwitchTitle")}
            </span>
            <span className="text-[11px] text-muted-foreground block">
              {t("settings.ruleSimulatorSwitchDesc")}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={ruleSimulatorEnabled}
            aria-label={t("settings.ruleSimulatorSwitchTitle")}
            onClick={() => void handleToggleOptInTool("rule_simulator_enabled")}
            className="sketch-toggle shrink-0"
          />
        </div>
      </div>
    </div>
  );

  const renderAndroidExtrasControls = (compact = false) => {
    if (!isAndroid) return null;
    const mode = appSettings?.android_per_app_mode ?? "all";
    const count = appSettings?.android_per_app_packages?.length ?? 0;
    const modeBadge =
      mode === "bypass"
        ? t("settings.perAppBadgeBypass", { count })
        : mode === "only"
        ? t("settings.perAppBadgeOnly", { count })
        : t("settings.perAppModeAll");
    const badgeClass =
      mode === "only" && count === 0
        ? "sketch-badge-amber"
        : mode === "all"
        ? "text-muted-foreground"
        : "sketch-badge-blue";

    return (
      <div className={`space-y-2.5 ${compact ? "mt-2.5" : "mt-3"}`}>
        <div className="sketch-card-flat p-3 md:p-4 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs font-semibold text-foreground">
                  {t("settings.perAppTitle")}
                </span>
                <span className={`sketch-badge text-[10px] ${badgeClass}`}>{modeBadge}</span>
              </div>
              <p className="text-[11px] text-muted-foreground leading-relaxed">
                {t("settings.perAppDesc")}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setPerAppModalOpen(true)}
              className="sketch-btn gap-1.5 px-3 py-1.5 text-xs shrink-0"
            >
              <span>{t("settings.perAppConfigureBtn")}</span>
            </button>
          </div>
          {perAppRestartNeeded && isConnected && (
            <div className="sketch-banner-warn p-2.5 text-xs flex-wrap items-center justify-between gap-2">
              <span>{t("settings.perAppRestartPrompt")}</span>
              <button
                type="button"
                disabled={restartingCore}
                onClick={() => void handleRestartCoreForVerbose()}
                className="sketch-btn sketch-btn-primary text-[11px] px-2.5 py-1 disabled:opacity-50"
              >
                {restartingCore
                  ? t("settings.restartingCore")
                  : t("settings.restartCoreNow")}
              </button>
            </div>
          )}
        </div>

        <div className="sketch-card-flat p-3 md:p-4 space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-semibold text-foreground">
              {t("settings.qsTileTitle")}
            </span>
            <span className="sketch-badge sketch-badge-green text-[10px]">
              Android QS
            </span>
          </div>
          <p className="text-[11px] text-muted-foreground leading-relaxed">
            {t("settings.qsTileDesc")}
          </p>
        </div>

        <div className="sketch-card-flat p-3 md:p-4 space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-semibold text-foreground">
              {t("settings.widgetAndNotifTitle")}
            </span>
            <span className="sketch-badge sketch-badge-blue text-[10px]">
              AppWidget
            </span>
          </div>
          <p className="text-[11px] text-muted-foreground leading-relaxed">
            {t("settings.widgetAndNotifDesc")}
          </p>
        </div>
      </div>
    );
  };

  const handleCheckAppUpdate = async () => {
    if (!canUpdate || checkingAppUpdate) return;
    setCheckingAppUpdate(true);
    try {
      const res = await checkAppUpdate(updateViaProxy);
      setAppUpdateInfo(res);
      const latestLabel = normalizeVersionDisplay(res.latest_version);
      showToast(
        res.has_update
          ? t("settings.appUpdateFound", { version: latestLabel })
          : t("settings.appUpToDate", { version: latestLabel })
      );
    } catch (err) {
      showToast(String(err));
    } finally {
      setCheckingAppUpdate(false);
    }
  };

  const handleOpenCoreSourceOffer = async () => {
    const url = "https://github.com/luo-5/NovaProxy/blob/master/docs/CORE_SOURCE_OFFER.md";
    try {
      await openExternalUrl(url);
    } catch {
      window.open(url, "_blank", "noreferrer");
    }
  };

  const verboseSummary = deriveVerboseDiagnosticsUiSummary(verboseDiagnostics);

  const handleSaveSettings = async (partial: Partial<AppSettings>, toastOverride?: string) => {
    const prevSettings = useAppStore.getState().appSettings;
    try {
      const saved = await patchSettings(partial);
      syncFormFromSettings(saved);
      showToast(toastOverride ?? t("common.success"));
    } catch (err) {
      if (prevSettings) {
        syncFormFromSettings(prevSettings);
      }
      showToast(String(err));
    }
  };

  // WP-03: every LAN sharing change is saved through here, one atomic patch at a time.
  const saveLanSharing = async (
    patch: Partial<AppSettings>,
    successMessage: string
  ): Promise<boolean> => {
    if (lanSaving) return false;
    setLanSaving(true);
    try {
      const saved = await patchSettings(patch);
      syncFormFromSettings(saved);
      showToast(successMessage);
      return true;
    } catch (err) {
      // Keep typed credentials so the user can correct them; only the switch reverts.
      setAllowLan(Boolean(useAppStore.getState().appSettings?.allow_lan));
      showToast(String(err));
      return false;
    } finally {
      setLanSaving(false);
    }
  };

  const handleToggleAllowLan = (next: boolean) => {
    if (next) {
      // Enabling always passes through the risk confirmation, which also collects credentials.
      setLanPasswordVisible(false);
      setLanConfirmOpen(true);
      return;
    }
    // Turning sharing off needs no credentials; they are kept for re-enabling later.
    void saveLanSharing({ allow_lan: false }, t("settings.allowLanDisabled"));
  };

  const handleConfirmEnableLan = async (): Promise<boolean> => {
    // `buildLanSharingPatch` refuses to enable without a valid username + password.
    const patch = buildLanSharingPatch(true, lanUsername, lanPassword);
    if (!patch) return false;
    const saved = await saveLanSharing(
      patch,
      isConnected ? t("settings.lanAuthRestartHint") : t("settings.allowLanEnabled")
    );
    if (saved) setLanConfirmOpen(false);
    return saved;
  };

  const handleSaveLanCredentials = async () => {
    const patch = buildLanSharingPatch(true, lanUsername, lanPassword);
    if (!patch) return;
    await saveLanSharing(patch, t("settings.lanAuthSaved"));
  };

  const lanAuthNeedsAttention = lanSharingNeedsAttention(appSettings);
  const lanCredentialValidation = validateLanAuthCredentials(lanUsername, lanPassword);
  const lanCredentialsDirty = Boolean(
    appSettings &&
      (lanUsername !== appSettings.allow_lan_username ||
        lanPassword !== appSettings.allow_lan_password)
  );

  const toggleLanPasswordVisible = () => setLanPasswordVisible((visible) => !visible);

  const renderLanAuthFields = () => (
    <div className="space-y-2.5">
      <p className="text-[11px] text-muted-foreground leading-relaxed">
        {t("settings.lanAuthActiveHint")}
      </p>
      <LanAuthCredentialFields
        idPrefix="lan-auth-inline"
        username={lanUsername}
        password={lanPassword}
        passwordVisible={lanPasswordVisible}
        validationErrorKey={lanAuthErrorKey(lanCredentialValidation)}
        onUsernameChange={setLanUsername}
        onPasswordChange={setLanPassword}
        onTogglePasswordVisible={toggleLanPasswordVisible}
      />
      <button
        type="button"
        disabled={lanSaving || lanCredentialValidation !== "ok" || !lanCredentialsDirty}
        onClick={() => void handleSaveLanCredentials()}
        className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 min-h-[36px] text-xs disabled:opacity-50"
      >
        {lanSaving && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
        <span>{t("settings.lanAuthSave")}</span>
      </button>
    </div>
  );

  const commitPortField = (field: "mixed_port" | "clash_api_port") => {
    if (!appSettings) return;
    const raw = field === "mixed_port" ? mixedPortText.trim() : clashApiPortText.trim();
    const parsed = Number(raw);
    const otherPort =
      field === "mixed_port" ? appSettings.clash_api_port : appSettings.mixed_port;

    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535 || parsed === otherPort) {
      showToast(t("settings.invalidPortError"), "error");
      if (field === "mixed_port") {
        setMixedPortText(String(appSettings.mixed_port));
      } else {
        setClashApiPortText(String(appSettings.clash_api_port));
      }
      return;
    }

    if (appSettings[field] === parsed) return;
    void handleSaveSettings(
      { [field]: parsed } as Partial<AppSettings>,
      t("settings.restartNeededHint")
    );
  };

  const handleToggleAutostart = async () => {
    try {
      const target = !autostart;
      const res = await setAutostartStatus(target);
      setAutostart(res);
      showToast(res ? t("settings.autostartEnabled") : t("settings.autostartDisabled"));
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleLanguageChange = async (lang: string) => {
    const prevLang = i18n.language;
    await i18n.changeLanguage(lang);
    try {
      await patchSettings({ language: lang });
      showToast(
        t("settings.languageSwitched", { lang: lang === "zh-CN" ? "中文" : "English" })
      );
    } catch (err) {
      await i18n.changeLanguage(prevLang);
      showToast(String(err));
    }
  };

  const handleVerifyDb = async () => {
    try {
      const ok = await checkDatabaseIntegrity();
      if (ok) {
        showToast(t("settings.dbIntegrityOk", "Database integrity check: PASSED. All tables and indices are healthy."));
      } else {
        showToast(t("settings.dbIntegrityFail", "Database integrity check returned errors."));
      }
    } catch (e) {
      showToast(String(e), "error");
    }
  };

  const handleBackupDb = async () => {
    if (backingUpDb) return;
    setBackingUpDb(true);
    try {
      const now = new Date();
      const pad = (n: number) => String(n).padStart(2, "0");
      const fileName = `novaproxy-backup-${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}.db`;
      await backupDatabase(fileName);
      showToast(t("settings.dbBackupSuccess", { file: fileName }));
    } catch (e) {
      showToast(String(e), "error");
    } finally {
      setBackingUpDb(false);
    }
  };

  const handleCopyDiagnostics = async () => {
    try {
      const report = await exportDiagnosticsReport();
      const jsonStr = JSON.stringify(report, null, 2);
      await writeClipboardText(jsonStr);
      showToast(t("settings.diagnosticsCopied", "Sanitized diagnostics report copied to clipboard."));
    } catch (e) {
      showToast(String(e), "error");
    }
  };

  const handleExportBundle = async () => {
    try {
      const res = await exportDiagnosticBundle();
      showToast(
        t("logs.bundleExported", {
          path: res.path,
          defaultValue: `Diagnostic bundle saved to ${res.path}`,
        })
      );
    } catch (e) {
      showToast(String(e), "error");
    }
  };

  const handleCheckCoreUpdate = async (core: CoreType) => {
    if (checkingCore || installingCore) return;
    setCheckingCore(core);
    try {
      const res = await checkCoreUpdate(core, updateViaProxy);
      setUpdateChecks((prev) => ({ ...prev, [core]: res }));
      showToast(
        res.has_update
          ? t("settings.updateAvailable", {
              core,
              version: res.latest_version,
              defaultValue: `${core} 发现新版本: ${res.latest_version}`,
            })
          : t("settings.coreUpToDate", {
              core,
              version: res.latest_version,
              defaultValue: `${core} 已是最新版本 (${res.latest_version})`,
            })
      );
    } catch (err) {
      showToast(String(err));
    } finally {
      setCheckingCore(null);
    }
  };

  const handleInstallCoreUpdate = async (core: CoreType) => {
    if (installingCore || checkingCore) return;
    setInstallingCore(core);
    try {
      const res = await installCoreUpdate(core, updateViaProxy);
      showToast(
        t("settings.updateInstalled", {
          core,
          version: res.new_version,
          defaultValue: `${core} 已安全更新至 ${res.new_version}`,
        })
      );
      await refreshSystemReadiness();
      setUpdateChecks((prev) => {
        const copy = { ...prev };
        delete copy[core];
        return copy;
      });
    } catch (err) {
      showToast(String(err));
    } finally {
      setInstallingCore(null);
    }
  };

  const handleCheckAllCores = async () => {
    if (checkingAllCores || checkingCore || installingCore || coreStatuses.length === 0) return;
    setCheckingAllCores(true);
    let updatesFound = 0;
    let failedCount = 0;
    try {
      for (const cs of coreStatuses) {
        try {
          const res = await checkCoreUpdate(cs.core, updateViaProxy);
          setUpdateChecks((prev) => ({ ...prev, [cs.core]: res }));
          if (res.has_update) updatesFound += 1;
        } catch {
          failedCount += 1;
        }
      }
      showToast(
        t("settings.checkAllComplete", {
          updates: updatesFound,
          failed: failedCount,
        })
      );
    } finally {
      setCheckingAllCores(false);
    }
  };

  const handleInstallWintun = async () => {
    if (installingWintun) return;
    setInstallingWintun(true);
    try {
      const status = await installWintunDriver(updateViaProxy);
      setWintunStatus(status);
      showToast(status.message || t("common.success"));
      await refreshSystemReadiness();
    } catch (err) {
      showToast(String(err));
    } finally {
      setInstallingWintun(false);
    }
  };

  const handleToggleClashScheme = async () => {
    if (platformInfo?.os === "macos") {
      showToast(
        t(
          "settings.clashSchemeMacosManaged",
          "On macOS, clash:// is declared in Info.plist and managed by LaunchServices."
        )
      );
      return;
    }
    const next = !(urlSchemeStatus?.clash_registered_to_us ?? false);
    try {
      const updated = await setClashUrlScheme(next);
      setUrlSchemeStatus(updated);
      await patchSettings({
        register_clash_scheme: updated.clash_registered_to_us,
      });
      if (updated.clash_registered_to_us !== next) {
        showToast(t("settings.clashSchemeToggleFailed"), "warn");
      } else {
        showToast(
          updated.clash_registered_to_us
            ? t("settings.clashSchemeEnabled")
            : t("settings.clashSchemeDisabled")
        );
      }
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleGrantLinuxSetcap = async () => {
    if (grantingSetcap) return;
    setGrantingSetcap(true);
    try {
      const status = await grantTunCapabilities();
      setWintunStatus(status);
      showToast(status.message || t("common.success"));
      await refreshSystemReadiness();
    } catch (err) {
      showToast(String(err));
    } finally {
      setGrantingSetcap(false);
    }
  };

  const handleInstallTunService = async () => {
    if (helperBusy) return;
    setHelperBusy(true);
    try {
      const status = await installTunService();
      setWintunStatus(status);
      showToast(status.message || t("dashboard.tunServiceInstalledToast"));
      await refreshSystemReadiness();
    } catch (err) {
      showToast(String(err));
    } finally {
      setHelperBusy(false);
    }
  };

  const handleUninstallTunService = async () => {
    if (helperBusy) return;
    setHelperBusy(true);
    try {
      const status = await uninstallTunService();
      setWintunStatus(status);
      showToast(t("settings.tunServiceUninstalledToast"));
      await refreshSystemReadiness();
    } catch (err) {
      showToast(String(err));
    } finally {
      setHelperBusy(false);
    }
  };

  const getCoreOptionLabel = (core: CoreType, fallbackLabel: string): string => {
    const entry = coreStatuses.find((c) => c.core === core);
    const ver = entry?.installed_version ?? entry?.lock_version;
    return ver ? `${fallbackLabel} ${ver}` : fallbackLabel;
  };

  const serviceStateLabel = (state: ServiceState): string => {
    switch (state) {
      case "running":
        return t("settings.serviceStateRunning");
      case "stopped":
        return t("settings.serviceStateStopped");
      case "paused":
        return t("settings.serviceStatePaused");
      default:
        return t("settings.serviceStateNotInstalled");
    }
  };

  return (
    <div className="p-3.5 md:p-8 max-w-5xl mx-auto space-y-4 md:space-y-6 overflow-x-clip">
      <div className="hidden md:flex flex-col">
        <p className="sketch-section-kicker mb-1.5">{pageKicker}</p>
        <h2 className="text-2xl">{t("settings.title")}</h2>
        <p className="text-xs text-muted-foreground font-mono mt-1">{t("settings.subtitle")}</p>
      </div>

      {/* Quick Section Jump Pills (kept OUTSIDE .settings-page-grid so v10-clean 2-col layout stays aligned) */}
      <nav
        aria-label={t("settings.jumpNavLabel")}
        className="flex items-center gap-1.5 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden pb-0.5"
      >
        {[
          { key: "core", label: t("settings.sectionCore") },
          { key: "system", label: t("settings.sectionSystem") },
          { key: "cores", label: t("settings.sectionCores"), desktopOnly: true },
          { key: "language", label: t("settings.sectionLanguage") },
          { key: "diagnostics", label: t("settings.sectionDiagnostics") },
          { key: "about", label: t("settings.sectionAbout") },
        ].map((item) => (
          <button
            key={item.key}
            type="button"
            onClick={() => scrollToSection(item.key)}
            className={`sketch-pill min-h-[30px] px-2.5 py-1 text-[11px] shrink-0 text-muted-foreground hover:text-foreground hover:border-[color:var(--accent-blue)] transition-colors ${
              item.desktopOnly ? "hidden md:inline-flex" : ""
            }`}
          >
            {item.label}
          </button>
        ))}
      </nav>

      {/* WP-03: LAN sharing is ON but the stored credentials are missing or invalid */}
      {lanAuthNeedsAttention && (
        <div
          role="alert"
          className="sketch-banner-danger relative z-20 p-3.5 md:p-4 text-xs flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="font-semibold block">
                {t("settings.lanAuthMissingBannerTitle")}
              </span>
              <span className="text-[11px] block">
                {t("settings.lanAuthMissingBannerDesc")}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={lanSaving}
            onClick={() => handleToggleAllowLan(false)}
            className="sketch-btn sketch-btn-danger px-3 py-1.5 text-xs shrink-0 disabled:opacity-50"
          >
            {t("settings.lanAuthTurnOff")}
          </button>
        </div>
      )}

      {/* Mobile Native Grouped List Layout */}
      <div className="md:hidden space-y-4">
        {/* 1. Core & Network */}
        <div data-settings-section="core">
          <h3 className="sketch-section-kicker px-1 mb-1.5">
            {t("settings.coreSettings")}
          </h3>
          <div className="sketch-card relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="lace" positions="diagonal" />
            <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
              <label className="text-xs font-medium text-foreground shrink-0">
                {t("settings.preferredCore")}
              </label>
              <select
                value={preferredCore}
                onChange={(e) => {
                  const raw = e.target.value;
                  const core = raw === "" ? null : (raw as CoreType);
                  setPreferredCore(raw === "" ? "" : (raw as CoreType));
                  handleSaveSettings(
                    { preferred_core: core },
                    isConnected ? t("settings.restartNeededHint") : undefined
                  );
                }}
                className="sketch-input min-h-[40px] min-w-0 max-w-[180px] px-2.5 pr-7 py-1.5 text-xs whitespace-nowrap"
              >
                <option value="">{t("settings.preferredCoreAuto")}</option>
                <option value="sing-box">{getCoreOptionLabel("sing-box", "sing-box")}</option>
                <option value="mihomo">{getCoreOptionLabel("mihomo", "Mihomo (Clash.Meta)")}</option>
                <option value="xray">{getCoreOptionLabel("xray", "Xray-core")}</option>
              </select>
            </div>

            <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
              <label className="text-xs font-medium text-foreground">
                {t("settings.mixedPort")}
              </label>
              <div className="flex items-center gap-1.5 shrink-0">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={mixedPortText}
                  onChange={(e) => setMixedPortText(e.target.value)}
                  onBlur={() => commitPortField("mixed_port")}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !isImeComposing(e)) {
                      e.currentTarget.blur();
                    }
                  }}
                  className="sketch-input w-24 min-h-[40px] px-2.5 py-1.5 text-xs font-mono text-right"
                />
                {isMixedPortDirty && (
                  <button
                    type="button"
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => commitPortField("mixed_port")}
                    className="sketch-btn sketch-btn-primary min-h-[36px] px-2.5 py-1 text-[11px]"
                  >
                    {t("settings.applyPort")}
                  </button>
                )}
              </div>
            </div>

            <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
              <label className="text-xs font-medium text-foreground">
                {t("settings.clashApiPort")}
              </label>
              <div className="flex items-center gap-1.5 shrink-0">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={clashApiPortText}
                  onChange={(e) => setClashApiPortText(e.target.value)}
                  onBlur={() => commitPortField("clash_api_port")}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !isImeComposing(e)) {
                      e.currentTarget.blur();
                    }
                  }}
                  className="sketch-input w-24 min-h-[40px] px-2.5 py-1.5 text-xs font-mono text-right"
                />
                {isClashApiPortDirty && (
                  <button
                    type="button"
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => commitPortField("clash_api_port")}
                    className="sketch-btn sketch-btn-primary min-h-[36px] px-2.5 py-1 text-[11px]"
                  >
                    {t("settings.applyPort")}
                  </button>
                )}
              </div>
            </div>

            <div className="px-3.5 py-2.5 min-h-[48px] space-y-2">
              <div className="flex items-center justify-between gap-3">
                <label
                  htmlFor="allow-lan-mobile"
                  className="text-xs font-medium text-foreground cursor-pointer select-none"
                >
                  {t("settings.allowLan")}
                </label>
                <input
                  id="allow-lan-mobile"
                  type="checkbox"
                  checked={allowLan}
                  disabled={lanSaving}
                  onChange={(e) => handleToggleAllowLan(e.target.checked)}
                  className="w-4 h-4 rounded-[1px] border-border text-primary focus:ring-0"
                />
              </div>
              {/* WP-03: credentials stay editable while LAN sharing is on */}
              {allowLan && renderLanAuthFields()}
            </div>

            <label className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 cursor-pointer select-none">
              <span className="text-xs font-medium text-foreground">{t("settings.autoPortFallback")}</span>
              <input
                type="checkbox"
                checked={autoPortFallback}
                onChange={(e) => {
                  setAutoPortFallback(e.target.checked);
                  handleSaveSettings(
                    { auto_port_fallback: e.target.checked },
                    isConnected ? t("settings.restartNeededHint") : undefined
                  );
                }}
                className="w-4 h-4 rounded-[1px] border-border text-primary focus:ring-0"
              />
            </label>

            <label className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 cursor-pointer select-none">
              <div className="min-w-0 pr-2">
                <span className="text-xs font-medium text-foreground block">
                  {t("settings.ipv4OnlyEgress")}
                </span>
                <span className="text-[11px] text-muted-foreground block">
                  {t("settings.ipv4OnlyEgressDesc")}
                </span>
              </div>
              <input
                type="checkbox"
                checked={!ipv6Enabled}
                onChange={(e) => {
                  const nextIpv6 = !e.target.checked;
                  setIpv6Enabled(nextIpv6);
                  void handleSaveSettings({ ipv6: nextIpv6 }, t("settings.restartNeededHint"));
                }}
                className="w-4 h-4 rounded-[1px] border-border text-primary accent-primary focus:ring-0 shrink-0"
              />
            </label>

            <div className="px-3.5 py-2.5 min-h-[48px] space-y-2">
              <label className="flex items-center justify-between gap-3 cursor-pointer select-none">
                <div className="min-w-0 pr-2">
                  <span className="text-xs font-medium text-foreground block">
                    {t("settings.autoFailoverTitle")}
                  </span>
                  <span className="text-[11px] text-muted-foreground block">
                    {t("settings.autoFailoverDesc")}
                  </span>
                </div>
                <input
                  type="checkbox"
                  checked={autoFailoverEnabled}
                  onChange={(e) => {
                    const next = e.target.checked;
                    setAutoFailoverEnabled(next);
                    void handleSaveSettings({ auto_failover_enabled: next });
                  }}
                  className="w-4 h-4 rounded-[1px] border-border text-primary accent-primary focus:ring-0 shrink-0"
                />
              </label>
              {autoFailoverEnabled && (
                <div className="flex items-center justify-between gap-2 pt-1">
                  <span className="text-[11px] text-muted-foreground">
                    {t("settings.failoverThresholdLabel")}
                  </span>
                  <select
                    value={failoverThreshold}
                    onChange={(e) => {
                      const val = Number(e.target.value);
                      setFailoverThreshold(val);
                      void handleSaveSettings({ failover_failure_threshold: val });
                    }}
                    className="sketch-input w-auto px-2.5 pr-7 py-1 text-xs font-mono whitespace-nowrap min-w-[64px]"
                  >
                    <option value={4}>4</option>
                    <option value={6}>6</option>
                    <option value={8}>8</option>
                  </select>
                </div>
              )}
            </div>
          </div>
        </div>

        <SkinDivider variant="diamond" className="h-5 -my-1" />

        {/* 2. Platform Status (Android merged card vs narrow desktop) */}
        {platformInfo?.is_mobile ? (
          <div data-settings-section="system">
            <h3 className="sketch-section-kicker px-1 mb-1.5">
              {t("settings.mobilePlatformCardTitle")}
            </h3>
            <div className="sketch-card relative isolate divide-y divide-border/60">
              <SkinCornerOrnaments variant="ribbon" positions="diagonal" />
              <div className="px-3.5 py-3 min-h-[48px] flex items-start gap-2.5">
                <Shield className="w-4 h-4 text-primary shrink-0 mt-0.5" />
                <div className="space-y-1 min-w-0">
                  <p className="text-xs font-medium text-foreground">
                    {t("settings.mobileVpnEngineSummary")}
                  </p>
                  <p className="text-[11px] text-muted-foreground">
                    {t("settings.mobileSystemManagedHint")}
                  </p>
                </div>
              </div>
              {renderAndroidRootControls(true)}
              {renderAndroidExtrasControls(true)}
            </div>
          </div>
        ) : (
          <div data-settings-section="system">
            <h3 className="sketch-section-kicker px-1 mb-1.5">
              {t("settings.systemSettings")}
            </h3>
            <div className="sketch-card relative isolate divide-y divide-border/60">
              <SkinCornerOrnaments variant="ribbon" positions="diagonal" />
              {(platformInfo?.supports_autostart ?? true) && (
                <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
                  <span className="text-xs font-medium text-foreground">{t("settings.autostart")}</span>
                  <button
                    type="button"
                    onClick={handleToggleAutostart}
                    role="switch"
                    aria-checked={autostart}
                    aria-label={t("settings.autostart")}
                    className="sketch-toggle"
                  />
                </div>
              )}
              <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
                <span className="text-xs font-medium text-foreground">{t("settings.tunReadinessTitle")}</span>
                <span
                  className={`sketch-badge text-[10px] ${
                    wintunStatus?.ready
                      ? "sketch-badge-green"
                      : "sketch-badge-amber"
                  }`}
                >
                  {wintunStatus?.ready ? t("settings.tunReady") : t("settings.tunNeedsElevation")}
                </span>
              </div>
            </div>
          </div>
        )}

        <SkinDivider variant="bow" className="h-5 -my-1" />

        {/* 3. Language */}
        <div data-settings-section="language">
          <h3 className="sketch-section-kicker px-1 mb-1.5">
            {t("settings.appearance")}
          </h3>
          <div className="sketch-card relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="leaf" positions="diagonal" />
            <div className="px-3.5 py-2 min-h-[48px] flex flex-wrap items-center justify-between gap-2.5">
              <span className="text-xs font-medium text-foreground shrink-0">{t("settings.language")}</span>
              <div className="sketch-segment">
                <button
                  type="button"
                  onClick={() => handleLanguageChange("zh-CN")}
                  className={`sketch-segment-item min-h-[36px] px-2.5 py-1 text-xs ${
                    i18n.language === "zh-CN" ? "sketch-segment-active" : ""
                  }`}
                >
                  中文
                </button>
                <button
                  type="button"
                  onClick={() => handleLanguageChange("en-US")}
                  className={`sketch-segment-item min-h-[36px] px-2.5 py-1 text-xs ${
                    i18n.language === "en-US" ? "sketch-segment-active" : ""
                  }`}
                >
                  EN
                </button>
              </div>
            </div>
          </div>
        </div>

        <SkinDivider variant="diamond" className="h-5 -my-1" />

        {/* 4. Diagnostics */}
        <div data-settings-section="diagnostics">
          <h3 className="sketch-section-kicker px-1 mb-1.5">
            {t("settings.diagnosticsTitle", "Diagnostics & Disaster Recovery")}
          </h3>
          <div className="sketch-card relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="dotted" positions="diagonal" />
            <div className="px-3.5 py-3 space-y-2">
              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-xs font-semibold text-foreground">
                      {t("settings.verboseLoggingTitle")}
                    </span>
                    <span
                      className={`text-[10px] px-1.5 py-0.5 rounded-[1px] font-mono font-semibold border ${
                        verboseDiagnostics
                          ? "bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)]"
                          : "bg-secondary text-muted-foreground border-transparent"
                      }`}
                    >
                      {verboseSummary.badge}
                    </span>
                  </div>
                  <p className="text-[11px] text-muted-foreground leading-relaxed">
                    {t("settings.verboseLoggingDesc")}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={verboseDiagnostics}
                  aria-label={t("settings.verboseLoggingTitle")}
                  onClick={() => void handleToggleVerboseDiagnostics()}
                  className="sketch-toggle"
                />
              </div>
              {verboseRestartNeeded && isConnected && (
                <div className="sketch-banner-warn p-2.5 text-xs flex-wrap items-center justify-between gap-2">
                  <span>{t("settings.verboseLoggingRestartPrompt")}</span>
                  <button
                    type="button"
                    disabled={restartingCore}
                    onClick={() => void handleRestartCoreForVerbose()}
                    className="sketch-btn px-2.5 py-1 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)] font-semibold text-[11px] shrink-0 disabled:opacity-50"
                  >
                    {restartingCore ? t("settings.restartingCore") : t("settings.restartCoreNow")}
                  </button>
                </div>
              )}
            </div>
            {renderOptInToolsCard(true)}
            <BackupTransfer mobile />
            <button
              type="button"
              onClick={handleVerifyDb}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <Check className="w-4 h-4 text-sketch-green shrink-0" />
                <span>{t("settings.verifyDbIntegrity", "Verify SQLite Integrity")}</span>
              </span>
            </button>
            <button
              type="button"
              disabled={backingUpDb}
              onClick={() => void handleBackupDb()}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left disabled:opacity-50"
            >
              <span className="flex items-center gap-2.5">
                <Database className="w-4 h-4 text-primary shrink-0" />
                <span>
                  {backingUpDb ? t("settings.backingUpDb") : t("settings.backupDb")}
                </span>
              </span>
            </button>
            <button
              type="button"
              onClick={handleCopyDiagnostics}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.diagnostics}
                  fallback={<Copy className="w-4 h-4 text-primary shrink-0" />}
                  className="h-4 w-4"
                />
                <span>{t("settings.exportDiagnostics", "Copy Diagnostics Report")}</span>
              </span>
            </button>
            <button
              type="button"
              onClick={handleExportBundle}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.backup}
                  fallback={<Download className="w-4 h-4 text-primary shrink-0" />}
                  className="h-4 w-4"
                />
                <span>{t("logs.exportBundle", "Export Diagnostic .zip")}</span>
              </span>
            </button>
          </div>
        </div>

        <SkinDivider variant="bow" className="h-5 -my-1" />

        {/* 5. About & App Updates */}
        <div data-settings-section="about">
          <h3 className="sketch-section-kicker px-1 mb-1.5">
            {t("settings.aboutAndUpdates")}
          </h3>
          <div className="sketch-card relative isolate divide-y divide-border/60">
            <SkinCornerOrnaments variant="lace" positions="diagonal" />
            <div className="px-3.5 py-3 min-h-[48px] flex items-center justify-between gap-3 text-xs">
              <div className="flex min-w-0 flex-1 items-center gap-3">
                {isMoonlit && (
                  <div
                    aria-hidden="true"
                    className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[10px] border border-border/50 bg-secondary/30 shadow-sm"
                  >
                    <SkinOrnament
                      src={MOONLIT_ASSETS.misc.updateGift}
                      className="h-9 w-9 opacity-[0.34]"
                    />
                  </div>
                )}
                <div className="min-w-0">
                  <p className="font-semibold text-foreground truncate">
                    {t("settings.platformSummary", {
                      os: platformInfo?.os ?? "desktop",
                      arch: platformInfo?.arch ?? "x86_64",
                    })}
                  </p>
                  <p className="text-[11px] text-muted-foreground mt-0.5 truncate">
                    {t("settings.poweredByCores")}
                  </p>
                </div>
              </div>
              <span className="sketch-badge font-mono text-xs shrink-0">
                v{version}
              </span>
            </div>
            <div className="px-3.5 py-2.5 space-y-2.5">
              {storeUpdateHint}
              {canUpdate && (
                <>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">
                      {appUpdateInfo && !appUpdateInfo.has_update
                        ? t("settings.appUpToDate", {
                            version: normalizeVersionDisplay(appUpdateInfo.latest_version),
                          })
                        : t("settings.version")}
                    </span>
                    <button
                      type="button"
                      disabled={checkingAppUpdate}
                      onClick={() => void handleCheckAppUpdate()}
                      className="sketch-btn gap-1.5 px-3 py-1.5 min-h-[36px] text-xs disabled:opacity-50"
                    >
                      <SkinIcon
                        asset={MOONLIT_ASSETS.utils.cloudUpdate}
                        fallback={<RefreshCw className={`w-3.5 h-3.5 ${checkingAppUpdate ? "animate-spin" : ""}`} />}
                        className="h-3.5 w-3.5"
                        imgClassName={checkingAppUpdate ? "moonlit-spin-slow" : ""}
                      />
                      <span>
                        {checkingAppUpdate
                          ? t("settings.checkingAppUpdate")
                          : t("settings.checkAppUpdate")}
                      </span>
                    </button>
                  </div>
                  {appUpdateInfo?.has_update && (
                    <AppUpdatePanel
                      compact
                      release={appUpdateInfo}
                      useProxy={updateViaProxy}
                      onMessage={showToast}
                    />
                  )}
                </>
              )}
            </div>
            <div className="px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
              <span className="text-[11px] text-muted-foreground leading-relaxed min-w-0">
                {t("settings.coreSourceOfferDesc")}
              </span>
              <button
                type="button"
                onClick={() => void handleOpenCoreSourceOffer()}
                className="sketch-btn gap-1.5 px-2.5 py-1.5 min-h-[36px] text-xs shrink-0"
              >
                <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t("settings.coreSourceOfferLink")}</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Desktop Layout (100% intact) */}
      <div className="settings-page-grid hidden md:block space-y-6">

      {/* 1. Core & Network Configuration */}
      <div data-settings-section="core" className="sketch-card relative isolate p-6 space-y-5">
        <SkinCornerOrnaments variant="lace" positions="diagonal" />
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <Cpu className="w-4 h-4 text-primary" />
          <span>{t("settings.coreSettings")}</span>
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("settings.preferredCore")}
            </label>
            <select
              value={preferredCore}
              onChange={(e) => {
                const raw = e.target.value;
                const core = raw === "" ? null : (raw as CoreType);
                setPreferredCore(raw === "" ? "" : (raw as CoreType));
                handleSaveSettings(
                  { preferred_core: core },
                  isConnected ? t("settings.restartNeededHint") : undefined
                );
              }}
              className="sketch-input w-full px-3 pr-7 py-2 text-xs whitespace-nowrap"
            >
              <option value="">{t("settings.preferredCoreAuto")}</option>
              <option value="sing-box">{getCoreOptionLabel("sing-box", "sing-box")}</option>
              <option value="mihomo">{getCoreOptionLabel("mihomo", "Mihomo (Clash.Meta)")}</option>
              <option value="xray">{getCoreOptionLabel("xray", "Xray-core")}</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("settings.mixedPort")}
            </label>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={1}
                max={65535}
                value={mixedPortText}
                onChange={(e) => setMixedPortText(e.target.value)}
                onBlur={() => commitPortField("mixed_port")}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  }
                }}
                className="sketch-input flex-1 min-w-0 px-3 py-2 text-xs font-mono"
              />
              {isMixedPortDirty && (
                <button
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => commitPortField("mixed_port")}
                  className="sketch-btn sketch-btn-primary px-3 py-2 text-xs shrink-0"
                >
                  {t("settings.applyPort")}
                </button>
              )}
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("settings.clashApiPort")}
            </label>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={1}
                max={65535}
                value={clashApiPortText}
                onChange={(e) => setClashApiPortText(e.target.value)}
                onBlur={() => commitPortField("clash_api_port")}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  }
                }}
                className="sketch-input flex-1 min-w-0 px-3 py-2 text-xs font-mono"
              />
              {isClashApiPortDirty && (
                <button
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => commitPortField("clash_api_port")}
                  className="sketch-btn sketch-btn-primary px-3 py-2 text-xs shrink-0"
                >
                  {t("settings.applyPort")}
                </button>
              )}
            </div>
          </div>

          <div className="flex flex-col justify-end space-y-2">
            <div className="space-y-2">
              <label
                htmlFor="allow-lan-desktop"
                className="flex items-center gap-2.5 text-xs cursor-pointer select-none"
              >
                <input
                  id="allow-lan-desktop"
                  type="checkbox"
                  checked={allowLan}
                  disabled={lanSaving}
                  onChange={(e) => handleToggleAllowLan(e.target.checked)}
                  className="rounded-[1px] border-border text-primary focus:ring-0"
                />
                <span>{t("settings.allowLan")}</span>
              </label>
              {/* WP-03: keep LAN auth credentials editable inline while LAN sharing is ON */}
              {allowLan && (
                <div className="pl-6 pt-1">{renderLanAuthFields()}</div>
              )}
            </div>

            <label className="flex items-center gap-2.5 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                checked={autoPortFallback}
                onChange={(e) => {
                  setAutoPortFallback(e.target.checked);
                  handleSaveSettings(
                    { auto_port_fallback: e.target.checked },
                    isConnected ? t("settings.restartNeededHint") : undefined
                  );
                }}
                className="rounded-[1px] border-border text-primary focus:ring-0"
              />
              <span>{t("settings.autoPortFallback")}</span>
            </label>

            <label className="flex items-start gap-2.5 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                checked={!ipv6Enabled}
                onChange={(e) => {
                  const nextIpv6 = !e.target.checked;
                  setIpv6Enabled(nextIpv6);
                  void handleSaveSettings({ ipv6: nextIpv6 }, t("settings.restartNeededHint"));
                }}
                className="mt-0.5 rounded-[1px] border-border text-primary focus:ring-0"
              />
              <div>
                <span className="block">{t("settings.ipv4OnlyEgress")}</span>
                <span className="text-[11px] text-muted-foreground block">
                  {t("settings.ipv4OnlyEgressDesc")}
                </span>
              </div>
            </label>

            <div className="space-y-2 pt-1">
              <label className="flex items-start gap-2.5 text-xs cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={autoFailoverEnabled}
                  onChange={(e) => {
                    const next = e.target.checked;
                    setAutoFailoverEnabled(next);
                    void handleSaveSettings({ auto_failover_enabled: next });
                  }}
                  className="mt-0.5 rounded-[1px] border-border text-primary focus:ring-0"
                />
                <div>
                  <span className="block">{t("settings.autoFailoverTitle")}</span>
                  <span className="text-[11px] text-muted-foreground block">
                    {t("settings.autoFailoverDesc")}
                  </span>
                </div>
              </label>
              {autoFailoverEnabled && (
                <div className="flex items-center gap-2 pl-6 text-xs">
                  <span className="text-[11px] text-muted-foreground">
                    {t("settings.failoverThresholdLabel")}
                  </span>
                  <select
                    value={failoverThreshold}
                    onChange={(e) => {
                      const val = Number(e.target.value);
                      setFailoverThreshold(val);
                      void handleSaveSettings({ failover_failure_threshold: val });
                    }}
                    className="sketch-input w-auto px-2.5 pr-7 py-1 text-xs font-mono whitespace-nowrap min-w-[64px]"
                  >
                    <option value={4}>4</option>
                    <option value={6}>6</option>
                    <option value={8}>8</option>
                  </select>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />

      {/* 2. System & Autostart */}
      <div data-settings-section="system" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="ribbon" positions="diagonal" />
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <Shield className="w-4 h-4 text-primary" />
          <span>{t("settings.systemSettings")}</span>
        </h3>

        {platformInfo?.is_mobile ? (
          <div className="space-y-3">
            <div className="sketch-card-flat p-4 text-xs text-muted-foreground space-y-1.5">
              <p className="font-semibold text-foreground">{t("settings.mobilePlatformCardTitle")}</p>
              <p className="text-foreground/85">{t("settings.mobileVpnEngineSummary")}</p>
              <p className="text-[11px] text-muted-foreground">{t("settings.mobileSystemManagedHint")}</p>
            </div>
            {renderAndroidRootControls(false)}
            {renderAndroidExtrasControls(false)}
          </div>
        ) : (
          <div className="space-y-3">
            {(platformInfo?.supports_autostart ?? true) && (
              <div className="sketch-card-flat p-4 flex items-center justify-between">
                <div>
                  <span className="text-xs font-semibold block">{t("settings.autostart")}</span>
                  <span className="text-[11px] text-muted-foreground">
                    {platformInfo?.os === "macos"
                      ? "LaunchAgents (com.novaproxy.client)"
                      : platformInfo?.os === "linux"
                      ? "XDG Autostart (~/.config/autostart/novaproxy.desktop)"
                      : "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}
                  </span>
                </div>
                <button
                  onClick={handleToggleAutostart}
                  role="switch"
                  aria-checked={autostart}
                  aria-label={t("settings.autostart")}
                  className="sketch-toggle"
                />
              </div>
            )}

            <div className="sketch-card-flat p-4 flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold block">
                    {platformInfo?.os === "windows" || !platformInfo
                      ? t("settings.uacElevationTitle")
                      : t("settings.tunElevationTitle")}
                  </span>
                  <span
                    className={`sketch-badge text-[10px] ${
                      isElevated
                        ? "sketch-badge-green"
                        : "sketch-badge-amber"
                    }`}
                  >
                    {isElevated ? t("settings.isElevated") : t("settings.standardUser")}
                  </span>
                </div>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  {isElevated ? t("settings.fullPrivilegesGranted") : t("settings.notElevated")}
                </p>
                {platformInfo?.os !== "linux" && (
                  <p className="text-[11px] text-muted-foreground/90 mt-1 max-w-2xl leading-relaxed">
                    {!platformInfo || platformInfo.os === "windows"
                      ? t("settings.tunWindowsServiceHint")
                      : t("settings.tunFullAppElevationHint")}
                  </p>
                )}
              </div>

              {!isElevated && (
                <button
                  onClick={() =>
                    requestAdminRelaunch().catch((err) => showToast(String(err)))
                  }
                  className="sketch-btn gap-1.5 px-3 py-1.5 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)] text-xs font-medium"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>{t("settings.runAsAdmin")}</span>
                </button>
              )}
            </div>

            {/* TUN & Helper Service Readiness */}
            <div className="sketch-card-flat p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold">{t("settings.tunReadinessTitle")}</span>
                  <span
                    className={`sketch-badge text-[10px] ${
                      wintunStatus?.ready
                        ? "sketch-badge-green"
                        : "sketch-badge-amber"
                    }`}
                  >
                    {wintunStatus?.ready ? t("settings.tunReady") : t("settings.tunNeedsElevation")}
                  </span>
                  {(!platformInfo || platformInfo.os === "windows") && (
                    <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                      wintun.dll: {wintunStatus?.wintun_present ? t("settings.wintunPresent") : t("settings.wintunMissing")}
                    </span>
                  )}
                  {platformInfo?.os === "linux" && platformInfo?.distro && (
                    <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                      {platformInfo.distro}
                    </span>
                  )}
                  <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                    {t("settings.serviceLabel")}: {serviceStateLabel(serviceState)}
                  </span>
                  {helperInfo?.supported && helperInfo.helper_version && (
                    <span className="sketch-badge text-[10px] font-mono text-muted-foreground">
                      v{helperInfo.helper_version}
                    </span>
                  )}
                  {helperInfo?.supported && helperInfo.needs_sync && (
                    <span className="sketch-badge sketch-badge-amber text-[10px]">
                      {t("settings.tunServiceNeedsSync")}
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-muted-foreground">
                  {helperInfo?.supported && helperInfo.needs_sync
                    ? helperInfo.detail
                    : wintunStatus?.message ?? t("common.loading")}
                </p>
                {readinessPartialError && (
                  <p className="text-[11px] text-[color:var(--sketch-amber-ink)]">
                    {t("settings.readinessPartialError")}
                  </p>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {helperInfo?.supported &&
                  helperInfo.bundled_helper_present &&
                  (serviceState !== "running" || helperInfo.needs_sync) && (
                    <button
                      type="button"
                      disabled={helperBusy}
                      onClick={handleInstallTunService}
                      className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <Shield className="w-3.5 h-3.5" />
                      <span>
                        {helperBusy
                          ? t("dashboard.tunServiceInstalling")
                          : serviceState === "running" && helperInfo.needs_sync
                          ? t("settings.tunServiceSync")
                          : t("settings.tunServiceInstall")}
                      </span>
                    </button>
                  )}
                {helperInfo?.supported &&
                  serviceState !== "not_installed" && (
                    <button
                      type="button"
                      disabled={helperBusy}
                      onClick={handleUninstallTunService}
                      className="sketch-btn gap-1.5 px-3 py-1.5 text-xs text-muted-foreground disabled:opacity-50"
                    >
                      <span>{t("settings.tunServiceUninstall")}</span>
                    </button>
                  )}
                {(!platformInfo || platformInfo.os === "windows") &&
                  wintunStatus &&
                  !wintunStatus.wintun_present && (
                    <button
                      type="button"
                      disabled={installingWintun}
                      onClick={handleInstallWintun}
                      className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <Download className={`w-3.5 h-3.5 ${installingWintun ? "animate-bounce" : ""}`} />
                      <span>
                        {installingWintun
                          ? t("settings.downloadingWintun")
                          : t("settings.downloadWintun")}
                      </span>
                    </button>
                  )}
                {(platformInfo?.supports_linux_setcap || platformInfo?.os === "linux") &&
                  !wintunStatus?.ready && (
                    <button
                      type="button"
                      disabled={grantingSetcap}
                      onClick={handleGrantLinuxSetcap}
                      className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <Shield className="w-3.5 h-3.5" />
                      <span>
                        {grantingSetcap
                          ? t("settings.grantingLinuxSetcap")
                          : t("settings.grantLinuxSetcap")}
                      </span>
                    </button>
                  )}
                <button
                  type="button"
                  onClick={() => refreshSystemReadiness(true).catch(() => {})}
                  className="sketch-btn gap-1.5 px-3 py-1.5 text-xs"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>{t("common.refresh")}</span>
                </button>
              </div>
            </div>

            {/* URL Scheme Registration */}
            <div className="sketch-card-flat p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Link2 className="w-3.5 h-3.5 text-primary" />
                  <span className="text-xs font-semibold">{t("settings.urlSchemeTitle")}</span>
                  <span className="sketch-badge sketch-badge-green text-[10px] font-mono">
                    novaproxy://
                  </span>
                  {urlSchemeStatus?.clash_registered_to_us && (
                    <span className="sketch-badge sketch-badge-blue text-[10px] font-mono">
                      clash://
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-muted-foreground">
                  {t("settings.urlSchemeHint")}
                </p>
              </div>
              {platformInfo?.os === "macos" ? (
                <span className="sketch-badge px-3 py-1.5 text-xs font-medium text-muted-foreground">
                  {t("settings.clashSchemeMacosManaged", "Managed by macOS Info.plist")}
                </span>
              ) : (
                <button
                  type="button"
                  onClick={handleToggleClashScheme}
                  className={`sketch-btn px-3 py-1.5 text-xs ${
                    urlSchemeStatus?.clash_registered_to_us
                      ? "bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]"
                      : ""
                  }`}
                >
                  {urlSchemeStatus?.clash_registered_to_us
                    ? t("settings.unregisterClashScheme")
                    : t("settings.registerClashScheme")}
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      <SkinDivider variant="bow" className="h-5 md:-my-1" />

      {/* 2B. Core Binaries & Online Updater */}
      <div data-settings-section="cores" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="leaf" positions="diagonal" />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.cloudUpdate}
              fallback={<HardDrive className="w-4 h-4 text-primary" />}
              className="h-4 w-4"
            />
            <span>{t("settings.coreUpdaterTitle")}</span>
          </h3>

          {(platformInfo?.supports_core_update ?? true) && (
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={updateViaProxy}
                  onChange={(e) => setUpdateViaProxy(e.target.checked)}
                  className="rounded-[1px] border-border text-primary focus:ring-0"
                />
                <span>{t("settings.updateViaProxy")}</span>
              </label>
              <button
                type="button"
                disabled={Boolean(checkingAllCores || checkingCore || installingCore || coreStatuses.length === 0)}
                onClick={handleCheckAllCores}
                className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.cloudUpdate}
                  fallback={<RefreshCw className={`w-3.5 h-3.5 ${checkingAllCores ? "animate-spin" : ""}`} />}
                  className="h-3.5 w-3.5"
                  imgClassName={checkingAllCores ? "moonlit-spin-slow" : ""}
                />
                <span>{t("settings.checkAllUpdates")}</span>
              </button>
            </div>
          )}
        </div>

        {platformInfo && !platformInfo.supports_core_update ? (
          <p className="text-xs text-muted-foreground sketch-card-flat p-3.5">
            {t("settings.mobileCoreBundledHint")}
          </p>
        ) : (

        <div className="space-y-2.5">
          {coreStatuses.map((cs) => {
            const checkRes = updateChecks[cs.core];
            const isChecking = checkingCore === cs.core;
            const isInstalling = installingCore === cs.core;

            return (
              <div
                key={cs.core}
                className="sketch-card-flat p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold capitalize text-foreground">{cs.core}</span>
                    <span
                      className={`sketch-badge text-[10px] ${
                        cs.installed
                          ? "sketch-badge-green"
                          : "sketch-badge-red"
                      }`}
                    >
                      {cs.installed ? t("settings.installed") : t("settings.missing")}
                    </span>
                    {cs.installed && cs.source && (
                      <span className="sketch-badge text-[10px] text-muted-foreground">
                        {cs.source === "bundled"
                          ? t("settings.coreSourceBundled")
                          : cs.source === "user"
                          ? t("settings.coreSourceUser")
                          : cs.source}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-foreground">
                      {cs.installed_version ?? cs.lock_version ?? t("settings.versionUnknown")}
                    </span>
                    {cs.lock_version && (
                      <span className="text-[10px] font-mono text-muted-foreground">
                        ({t("settings.lockVersionLabel", { version: cs.lock_version })})
                      </span>
                    )}
                  </div>
                  <p className="text-[10px] font-mono text-muted-foreground truncate">
                    SHA-256: {cs.sha256 ? `${cs.sha256.slice(0, 16)}…` : "-"}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {checkRes && (
                    <span
                      className={`sketch-badge text-[11px] font-mono ${
                        checkRes.has_update
                          ? "sketch-badge-amber"
                          : "sketch-badge-green"
                      }`}
                    >
                      <CheckCircle2 className="w-3 h-3" />
                      {checkRes.has_update ? `-> ${checkRes.latest_version}` : checkRes.latest_version}
                    </span>
                  )}

                  <button
                    type="button"
                    disabled={Boolean(checkingAllCores || checkingCore || installingCore)}
                    onClick={() => handleCheckCoreUpdate(cs.core)}
                    className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${isChecking ? "animate-spin" : ""}`} />
                    <span>{t("settings.checkUpdate")}</span>
                  </button>

                  {!cs.installed ? (
                    <button
                      type="button"
                      disabled={Boolean(checkingAllCores || checkingCore || installingCore)}
                      onClick={() => handleInstallCoreUpdate(cs.core)}
                      className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <Download className={`w-3.5 h-3.5 ${isInstalling ? "animate-bounce" : ""}`} />
                      <span>{t("settings.downloadNow")}</span>
                    </button>
                  ) : (
                    checkRes?.has_update && (
                      <button
                        type="button"
                        disabled={Boolean(checkingAllCores || checkingCore || installingCore)}
                        onClick={() => handleInstallCoreUpdate(cs.core)}
                        className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
                      >
                        <Download className={`w-3.5 h-3.5 ${isInstalling ? "animate-bounce" : ""}`} />
                        <span>{t("settings.installUpdate")}</span>
                      </button>
                    )
                  )}
                </div>
              </div>
            );
          })}
        </div>
        )}
      </div>

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />

      {/* 3. Language */}
      <div data-settings-section="language" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="dotted" positions="diagonal" />
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.language}
            fallback={<Globe className="w-4 h-4 text-primary" />}
            className="h-4 w-4"
          />
          <span>{t("settings.appearance")}</span>
        </h3>

        <div className="sketch-card-flat p-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.language}
              fallback={<Globe className="w-5 h-5 text-primary" />}
              className="h-5 w-5"
            />
            <div>
              <span className="text-xs font-semibold block">{t("settings.language")}</span>
              <span className="text-[11px] text-muted-foreground">
                {i18n.language === "zh-CN" ? "简体中文" : "English"}
              </span>
            </div>
          </div>
          <div className="sketch-segment">
            <button
              type="button"
              onClick={() => handleLanguageChange("zh-CN")}
              className={`sketch-segment-item px-2.5 py-1 text-xs ${
                i18n.language === "zh-CN" ? "sketch-segment-active" : ""
              }`}
            >
              中文
            </button>
            <button
              type="button"
              onClick={() => handleLanguageChange("en-US")}
              className={`sketch-segment-item px-2.5 py-1 text-xs ${
                i18n.language === "en-US" ? "sketch-segment-active" : ""
              }`}
            >
              EN
            </button>
          </div>
        </div>
      </div>

      <SkinDivider variant="bow" className="h-5 md:-my-1" />

      {/* 4. Diagnostics & Disaster Recovery */}
      <div data-settings-section="diagnostics" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="lace" positions="diagonal" />
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.diagnostics}
            fallback={<ShieldAlert className="w-4 h-4 text-primary" />}
            className="h-4 w-4"
          />
          <span>{t("settings.diagnosticsTitle", "Diagnostics & Disaster Recovery")}</span>
        </h3>

        <div className="sketch-card-flat p-4 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs font-semibold text-foreground">
                  {t("settings.verboseLoggingTitle")}
                </span>
                <span
                  className={`text-[10px] px-2 py-0.5 rounded-[1px] font-mono font-semibold border ${
                    verboseDiagnostics
                      ? "bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)]"
                      : "bg-secondary text-muted-foreground border-transparent"
                  }`}
                >
                  {verboseSummary.badge}
                </span>
              </div>
              <p className="text-[11px] text-muted-foreground leading-relaxed">
                {t("settings.verboseLoggingDesc")}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={verboseDiagnostics}
              aria-label={t("settings.verboseLoggingTitle")}
              onClick={() => void handleToggleVerboseDiagnostics()}
              className="sketch-toggle"
            />
          </div>

          {verboseRestartNeeded && isConnected && (
            <div className="sketch-banner-warn p-3 text-xs flex-wrap items-center justify-between gap-3">
              <span>{t("settings.verboseLoggingRestartPrompt")}</span>
              <button
                type="button"
                disabled={restartingCore}
                onClick={() => void handleRestartCoreForVerbose()}
                className="sketch-btn gap-1.5 px-3 py-1.5 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)] font-semibold text-xs disabled:opacity-50 shrink-0"
              >
                <RotateCcw className={`w-3.5 h-3.5 ${restartingCore ? "animate-spin" : ""}`} />
                <span>
                  {restartingCore ? t("settings.restartingCore") : t("settings.restartCoreNow")}
                </span>
              </button>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          <button
            type="button"
            onClick={handleVerifyDb}
            className="sketch-btn justify-center gap-2 px-4 py-2.5 text-xs"
          >
            <Check className="w-4 h-4 text-sketch-green shrink-0" />
            <span>{t("settings.verifyDbIntegrity", "Verify SQLite Integrity")}</span>
          </button>

          <BackupTransfer />
          <button
            type="button"
            disabled={backingUpDb}
            onClick={() => void handleBackupDb()}
            className="sketch-btn justify-center gap-2 px-4 py-2.5 text-xs disabled:opacity-50"
          >
            <Database className="w-4 h-4 text-primary shrink-0" />
            <span>
              {backingUpDb ? t("settings.backingUpDb") : t("settings.backupDb")}
            </span>
          </button>

          <button
            type="button"
            onClick={handleCopyDiagnostics}
            className="sketch-btn justify-center gap-2 px-4 py-2.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.diagnostics}
              fallback={<Copy className="w-4 h-4 text-primary" />}
              className="h-4 w-4"
            />
            <span>{t("settings.exportDiagnostics", "Copy Diagnostics Report")}</span>
          </button>

          <button
            type="button"
            onClick={handleExportBundle}
            className="sketch-btn justify-center gap-2 px-4 py-2.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.backup}
              fallback={<Download className="w-4 h-4 text-primary" />}
              className="h-4 w-4"
            />
            <span>{t("logs.exportBundle", "Export Diagnostic .zip")}</span>
          </button>
        </div>
      </div>

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />

      {/* Opt-in Advanced Diagnostic Tools (disabled by default) */}
      {renderOptInToolsCard(false)}

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />

      {/* 5. About & App Updates */}
      <div data-settings-section="about" className="sketch-card relative isolate p-6 space-y-4">
        <SkinCornerOrnaments variant="ribbon" positions="diagonal" />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
            <Info className="w-4 h-4 text-primary" />
            <span>{t("settings.aboutAndUpdates")}</span>
          </h3>
          {storeUpdateHint}
          {canUpdate && (
            <div className="flex items-center gap-2">
              {appUpdateInfo && !appUpdateInfo.has_update && (
                <span className="sketch-badge sketch-badge-green text-[11px]">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>
                    {t("settings.appUpToDate", {
                      version: normalizeVersionDisplay(appUpdateInfo.latest_version),
                    })}
                  </span>
                </span>
              )}
              <button
                type="button"
                disabled={checkingAppUpdate}
                onClick={() => void handleCheckAppUpdate()}
                className="sketch-btn gap-1.5 px-3 py-1.5 text-xs disabled:opacity-50"
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.cloudUpdate}
                  fallback={<RefreshCw className={`w-3.5 h-3.5 ${checkingAppUpdate ? "animate-spin" : ""}`} />}
                  className="h-3.5 w-3.5"
                  imgClassName={checkingAppUpdate ? "moonlit-spin-slow" : ""}
                />
                <span>
                  {checkingAppUpdate
                    ? t("settings.checkingAppUpdate")
                    : t("settings.checkAppUpdate")}
                </span>
              </button>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex min-w-0 items-center gap-3.5">
            {isMoonlit && (
              <div
                aria-hidden="true"
                className="flex h-12 w-12 shrink-0 items-center justify-center rounded-[10px] border border-border/50 bg-secondary/30 shadow-sm"
              >
                <SkinOrnament
                  src={MOONLIT_ASSETS.misc.updateGift}
                  className="h-10 w-10 opacity-[0.35]"
                />
              </div>
            )}
            <div className="min-w-0">
              <p className="font-semibold text-foreground">
                {t("settings.platformSummary", {
                  os: platformInfo?.os ?? "desktop",
                  arch: platformInfo?.arch ?? "x86_64",
                })}
              </p>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                {t("settings.poweredByCores")}
              </p>
            </div>
          </div>
          <span className="sketch-badge font-mono text-xs">
            v{version}
          </span>
        </div>

        <div className="sketch-card-flat p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
          <span className="text-[11px] text-muted-foreground leading-relaxed min-w-0">
            {t("settings.coreSourceOfferDesc")}
          </span>
          <button
            type="button"
            onClick={() => void handleOpenCoreSourceOffer()}
            className="sketch-btn gap-1.5 px-3 py-1.5 text-xs shrink-0"
          >
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("settings.coreSourceOfferLink")}</span>
          </button>
        </div>

        {canUpdate && appUpdateInfo?.has_update && (
          <AppUpdatePanel
            release={appUpdateInfo}
            useProxy={updateViaProxy}
            onMessage={showToast}
          />
        )}
      </div>
      </div>

      {/* WP-03: risk confirmation with mandatory credentials before enabling LAN sharing */}
      <LanAuthConfirmModal
        isOpen={lanConfirmOpen}
        saving={lanSaving}
        username={lanUsername}
        password={lanPassword}
        passwordVisible={lanPasswordVisible}
        onUsernameChange={setLanUsername}
        onPasswordChange={setLanPassword}
        onTogglePasswordVisible={toggleLanPasswordVisible}
        onConfirm={handleConfirmEnableLan}
        onCancel={() => setLanConfirmOpen(false)}
      />
      <AndroidPerAppModal
        isOpen={perAppModalOpen}
        onClose={() => setPerAppModalOpen(false)}
        initialMode={appSettings?.android_per_app_mode ?? "all"}
        initialPackages={appSettings?.android_per_app_packages ?? []}
        onSave={handleSavePerApp}
      />
    </div>
  );
};
