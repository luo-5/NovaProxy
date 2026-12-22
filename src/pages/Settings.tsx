import React, { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Cpu,
  Shield,
  ShieldAlert,
  ExternalLink,
  Globe,
  Sun,
  Moon,
  Info,
  Check,
  Copy,
  RefreshCw,
  Download,
  Link2,
  CheckCircle2,
  HardDrive,
  RotateCcw,
} from "lucide-react";
import { useAppStore } from "../stores/appStore";
import { writeClipboardText } from "../lib/clipboard";
import { AppUpdatePanel } from "../components/AppUpdatePanel";
import {
  deriveVerboseDiagnosticsUiSummary,
  normalizeVersionDisplay,
} from "../lib/appUpdater";
import {
  getAppVersion,
  getAppSettings,
  getAutostartStatus,
  setAutostartStatus,
  isProcessElevated,
  requestAdminRelaunch,
  checkDatabaseIntegrity,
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
  getServiceStatus,
  getUrlSchemeStatus,
  setClashUrlScheme,
  type AppSettings,
  type CoreBinaryStatus,
  type CoreType,
  type CoreUpdateCheckResult,
  type ServiceState,
  type UrlSchemeStatus,
  type WintunStatus,
} from "../lib/ipc";

export const Settings: React.FC = () => {
  const { t, i18n } = useTranslation();
  const {
    theme,
    setTheme,
    appSettings,
    setAppSettings,
    patchSettings,
    platformInfo,
    isConnected,
    setCoreStatus,
    appUpdateInfo,
    setAppUpdateInfo,
  } = useAppStore();

  const [version, setVersion] = useState<string>("0.0.18");
  const [autostart, setAutostart] = useState<boolean>(false);
  const [isElevated, setIsElevated] = useState<boolean>(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  // Form fields
  const [preferredCore, setPreferredCore] = useState<CoreType | "">("");
  const [mixedPortText, setMixedPortText] = useState<string>("7890");
  const [allowLan, setAllowLan] = useState<boolean>(false);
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
  const toastTimerRef = useRef<number | null>(null);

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
  const [serviceState, setServiceState] = useState<ServiceState>("not_installed");
  const [urlSchemeStatus, setUrlSchemeStatus] = useState<UrlSchemeStatus | null>(null);

  const refreshSystemReadiness = async () => {
    const mobile = Boolean(useAppStore.getState().platformInfo?.is_mobile);
    if (mobile) {
      const cores = await getCoreVersions().catch(() => null);
      if (cores) setCoreStatuses(cores);
      return;
    }
    const [coresRes, wintunRes, svcRes, schemeRes] = await Promise.allSettled([
      getCoreVersions(),
      checkWintunStatus(),
      getServiceStatus(),
      getUrlSchemeStatus(),
    ]);
    if (coresRes.status === "fulfilled") setCoreStatuses(coresRes.value);
    if (wintunRes.status === "fulfilled") setWintunStatus(wintunRes.value);
    if (svcRes.status === "fulfilled") setServiceState(svcRes.value);
    if (schemeRes.status === "fulfilled") setUrlSchemeStatus(schemeRes.value);
  };

  useEffect(() => {
    const mobile = Boolean(useAppStore.getState().platformInfo?.is_mobile);
    getAppVersion()
      .then((ver) => setVersion(ver))
      .catch(() => setVersion("0.0.18"));

    if (!mobile) {
      getAutostartStatus()
        .then(setAutostart)
        .catch(() => {});

      isProcessElevated()
        .then(setIsElevated)
        .catch(() => {});
    }

    getAppSettings()
      .then((s) => {
        setAppSettings(s);
        setPreferredCore(s.preferred_core ?? "");
        setMixedPortText(String(s.mixed_port));
        setAllowLan(s.allow_lan);
        setAutoPortFallback(s.auto_port_fallback);
        setClashApiPortText(String(s.clash_api_port));
        setVerboseDiagnostics(Boolean(s.verbose_diagnostics));
        setAutoFailoverEnabled(Boolean(s.auto_failover_enabled));
        setFailoverThreshold(s.failover_failure_threshold || 4);
        setIpv6Enabled(Boolean(s.ipv6));
      })
      .catch(() => {});

    refreshSystemReadiness().catch(() => {});

    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, [setAppSettings]);

  const showToast = (msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg(null);
      toastTimerRef.current = null;
    }, 2500);
  };

  const syncFormFromSettings = (s: AppSettings) => {
    setPreferredCore(s.preferred_core ?? "");
    setMixedPortText(String(s.mixed_port));
    setAllowLan(s.allow_lan);
    setAutoPortFallback(s.auto_port_fallback);
    setClashApiPortText(String(s.clash_api_port));
    setVerboseDiagnostics(Boolean(s.verbose_diagnostics));
    setAutoFailoverEnabled(Boolean(s.auto_failover_enabled));
    setFailoverThreshold(s.failover_failure_threshold || 4);
    setIpv6Enabled(Boolean(s.ipv6));
  };

  useEffect(() => {
    if (appSettings) {
      setVerboseDiagnostics(Boolean(appSettings.verbose_diagnostics));
      setAutoFailoverEnabled(Boolean(appSettings.auto_failover_enabled));
      setFailoverThreshold(appSettings.failover_failure_threshold || 4);
      setIpv6Enabled(Boolean(appSettings.ipv6));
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
      showToast(t("settings.coreRestarted"));
    } catch (err) {
      showToast(String(err));
    } finally {
      setRestartingCore(false);
    }
  };

  const handleCheckAppUpdate = async () => {
    if (checkingAppUpdate) return;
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

  const commitPortField = (field: "mixed_port" | "clash_api_port") => {
    if (!appSettings) return;
    const raw = field === "mixed_port" ? mixedPortText.trim() : clashApiPortText.trim();
    const parsed = Number(raw);
    const otherPort =
      field === "mixed_port" ? appSettings.clash_api_port : appSettings.mixed_port;

    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535 || parsed === otherPort) {
      showToast(t("settings.invalidPortError"));
      setMixedPortText(String(appSettings.mixed_port));
      setClashApiPortText(String(appSettings.clash_api_port));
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

  const handleThemeChange = async (nextTheme: "dark" | "light") => {
    if (theme === nextTheme) return;
    const prevTheme = theme;
    setTheme(nextTheme);
    try {
      await patchSettings({ theme: nextTheme });
    } catch (err) {
      setTheme(prevTheme);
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
      showToast(`Error: ${String(e)}`);
    }
  };

  const handleCopyDiagnostics = async () => {
    try {
      const report = await exportDiagnosticsReport();
      const jsonStr = JSON.stringify(report, null, 2);
      await writeClipboardText(jsonStr);
      showToast(t("settings.diagnosticsCopied", "Sanitized diagnostics report copied to clipboard."));
    } catch (e) {
      showToast(`Error: ${String(e)}`);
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
      showToast(`Error: ${String(e)}`);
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
        showToast(
          t(
            "settings.clashSchemeMacosManaged",
            "System URL scheme association is managed by the OS and could not be toggled dynamically."
          )
        );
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

  return (
    <div className="p-3.5 md:p-8 max-w-5xl mx-auto space-y-4 md:space-y-6">
      {/* Toast Notification */}
      {toastMsg && (
        <div className="fixed bottom-16 md:bottom-6 right-4 md:right-6 z-50 px-4 py-2.5 rounded-xl bg-card border border-border text-foreground shadow-2xl text-xs font-medium animate-in fade-in slide-in-from-bottom-2">
          {toastMsg}
        </div>
      )}

      <div className="hidden md:flex flex-col">
        <h2 className="text-xl font-bold">{t("settings.title")}</h2>
        <p className="text-xs text-muted-foreground">{t("settings.subtitle")}</p>
      </div>

      {/* Mobile Native Grouped List Layout */}
      <div className="md:hidden space-y-4">
        {/* 1. Core & Network */}
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground px-1 mb-1.5">
            {t("settings.coreSettings")}
          </h3>
          <div className="bg-card border border-border rounded-2xl divide-y divide-border/60 overflow-hidden">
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
                  handleSaveSettings({ preferred_core: core });
                }}
                className="min-h-[40px] max-w-[180px] px-2.5 py-1.5 rounded-xl bg-secondary/50 border border-border text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
              >
                <option value="">{t("settings.preferredCoreAuto")}</option>
                <option value="sing-box">sing-box 1.14</option>
                <option value="mihomo">Mihomo 1.19 (Clash.Meta)</option>
                <option value="xray">Xray-core 26.10</option>
              </select>
            </div>

            <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
              <label className="text-xs font-medium text-foreground">
                {t("settings.mixedPort")}
              </label>
              <input
                type="number"
                min={1}
                max={65535}
                value={mixedPortText}
                onChange={(e) => setMixedPortText(e.target.value)}
                onBlur={() => commitPortField("mixed_port")}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.currentTarget.blur();
                  }
                }}
                className="w-24 min-h-[40px] px-2.5 py-1.5 rounded-xl bg-secondary/50 border border-border text-xs font-mono text-right focus:outline-none focus:ring-1 focus:ring-primary"
              />
            </div>

            <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
              <label className="text-xs font-medium text-foreground">
                {t("settings.clashApiPort")}
              </label>
              <input
                type="number"
                min={1}
                max={65535}
                value={clashApiPortText}
                onChange={(e) => setClashApiPortText(e.target.value)}
                onBlur={() => commitPortField("clash_api_port")}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.currentTarget.blur();
                  }
                }}
                className="w-24 min-h-[40px] px-2.5 py-1.5 rounded-xl bg-secondary/50 border border-border text-xs font-mono text-right focus:outline-none focus:ring-1 focus:ring-primary"
              />
            </div>

            <label className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 cursor-pointer select-none">
              <span className="text-xs font-medium text-foreground">{t("settings.allowLan")}</span>
              <input
                type="checkbox"
                checked={allowLan}
                onChange={(e) => {
                  setAllowLan(e.target.checked);
                  handleSaveSettings({ allow_lan: e.target.checked });
                }}
                className="w-4 h-4 rounded border-border text-primary focus:ring-0"
              />
            </label>

            <label className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 cursor-pointer select-none">
              <span className="text-xs font-medium text-foreground">{t("settings.autoPortFallback")}</span>
              <input
                type="checkbox"
                checked={autoPortFallback}
                onChange={(e) => {
                  setAutoPortFallback(e.target.checked);
                  handleSaveSettings({ auto_port_fallback: e.target.checked });
                }}
                className="w-4 h-4 rounded border-border text-primary focus:ring-0"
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
                className="w-4 h-4 rounded border-border text-primary focus:ring-0 shrink-0"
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
                  className="w-4 h-4 rounded border-border text-primary focus:ring-0 shrink-0"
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
                    className="px-2.5 py-1 rounded-lg bg-secondary/50 border border-border text-xs font-mono"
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

        {/* 2. Platform Status (Android merged card vs narrow desktop) */}
        {platformInfo?.is_mobile ? (
          <div>
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground px-1 mb-1.5">
              {t("settings.mobilePlatformCardTitle")}
            </h3>
            <div className="bg-card border border-border rounded-2xl divide-y divide-border/60 overflow-hidden">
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
            </div>
          </div>
        ) : (
          <div>
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground px-1 mb-1.5">
              {t("settings.systemSettings")}
            </h3>
            <div className="bg-card border border-border rounded-2xl divide-y divide-border/60 overflow-hidden">
              {(platformInfo?.supports_autostart ?? true) && (
                <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
                  <span className="text-xs font-medium text-foreground">{t("settings.autostart")}</span>
                  <button
                    type="button"
                    onClick={handleToggleAutostart}
                    className={`w-11 h-6 rounded-full transition-colors relative flex items-center p-0.5 ${
                      autostart ? "bg-primary" : "bg-secondary"
                    }`}
                  >
                    <span
                      className={`w-5 h-5 rounded-full bg-white transition-transform ${
                        autostart ? "translate-x-5" : "translate-x-0"
                      }`}
                    />
                  </button>
                </div>
              )}
              <div className="px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3">
                <span className="text-xs font-medium text-foreground">{t("settings.tunReadinessTitle")}</span>
                <span
                  className={`text-[10px] px-2 py-0.5 rounded-full font-semibold ${
                    wintunStatus?.ready
                      ? "bg-emerald-500/10 text-emerald-400"
                      : "bg-amber-500/10 text-amber-500"
                  }`}
                >
                  {wintunStatus?.ready ? t("settings.tunReady") : t("settings.tunNeedsElevation")}
                </span>
              </div>
            </div>
          </div>
        )}

        {/* 3. Appearance & Language */}
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground px-1 mb-1.5">
            {t("settings.appearance")}
          </h3>
          <div className="bg-card border border-border rounded-2xl divide-y divide-border/60 overflow-hidden">
            <div className="px-3.5 py-2 min-h-[48px] flex items-center justify-between gap-3">
              <span className="text-xs font-medium text-foreground">{t("settings.theme")}</span>
              <div className="flex items-center gap-1 p-1 bg-secondary rounded-xl">
                <button
                  type="button"
                  onClick={() => void handleThemeChange("dark")}
                  className={`min-h-[36px] flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-lg transition-all ${
                    theme === "dark"
                      ? "bg-primary text-primary-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  <Moon className="w-3.5 h-3.5" />
                  <span>{t("settings.darkTheme")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleThemeChange("light")}
                  className={`min-h-[36px] flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-lg transition-all ${
                    theme === "light"
                      ? "bg-primary text-primary-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  <Sun className="w-3.5 h-3.5" />
                  <span>{t("settings.lightTheme")}</span>
                </button>
              </div>
            </div>

            <div className="px-3.5 py-2 min-h-[48px] flex items-center justify-between gap-3">
              <span className="text-xs font-medium text-foreground">{t("settings.language")}</span>
              <div className="flex items-center gap-1 p-1 bg-secondary rounded-xl">
                <button
                  type="button"
                  onClick={() => handleLanguageChange("zh-CN")}
                  className={`min-h-[36px] px-2.5 py-1 text-xs rounded-lg transition-all ${
                    i18n.language === "zh-CN"
                      ? "bg-primary text-primary-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  中文
                </button>
                <button
                  type="button"
                  onClick={() => handleLanguageChange("en-US")}
                  className={`min-h-[36px] px-2.5 py-1 text-xs rounded-lg transition-all ${
                    i18n.language === "en-US"
                      ? "bg-primary text-primary-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  EN
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* 4. Diagnostics */}
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground px-1 mb-1.5">
            {t("settings.diagnosticsTitle", "Diagnostics & Disaster Recovery")}
          </h3>
          <div className="bg-card border border-border rounded-2xl divide-y divide-border/60 overflow-hidden">
            <div className="px-3.5 py-3 space-y-2">
              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-xs font-semibold text-foreground">
                      {t("settings.verboseLoggingTitle")}
                    </span>
                    <span
                      className={`text-[10px] px-1.5 py-0.5 rounded-md font-mono font-semibold ${
                        verboseDiagnostics
                          ? "bg-amber-500/15 text-amber-400"
                          : "bg-secondary text-muted-foreground"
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
                  className={`w-11 h-6 rounded-full transition-colors relative flex items-center p-0.5 shrink-0 ${
                    verboseDiagnostics ? "bg-primary" : "bg-secondary"
                  }`}
                >
                  <span
                    className={`w-5 h-5 rounded-full bg-white transition-transform ${
                      verboseDiagnostics ? "translate-x-5" : "translate-x-0"
                    }`}
                  />
                </button>
              </div>
              {verboseRestartNeeded && isConnected && (
                <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-center justify-between gap-2">
                  <span>{t("settings.verboseLoggingRestartPrompt")}</span>
                  <button
                    type="button"
                    disabled={restartingCore}
                    onClick={() => void handleRestartCoreForVerbose()}
                    className="px-2.5 py-1 rounded-lg bg-amber-500 text-zinc-950 font-semibold text-[11px] shrink-0 disabled:opacity-50"
                  >
                    {restartingCore ? t("settings.restartingCore") : t("settings.restartCoreNow")}
                  </button>
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={handleVerifyDb}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <Check className="w-4 h-4 text-emerald-500 shrink-0" />
                <span>{t("settings.verifyDbIntegrity", "Verify SQLite Integrity")}</span>
              </span>
            </button>
            <button
              type="button"
              onClick={handleCopyDiagnostics}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <Copy className="w-4 h-4 text-primary shrink-0" />
                <span>{t("settings.exportDiagnostics", "Copy Diagnostics Report")}</span>
              </span>
            </button>
            <button
              type="button"
              onClick={handleExportBundle}
              className="w-full px-3.5 py-2.5 min-h-[48px] flex items-center justify-between gap-3 text-xs font-medium text-foreground hover:bg-secondary/50 transition-colors text-left"
            >
              <span className="flex items-center gap-2.5">
                <Download className="w-4 h-4 text-primary shrink-0" />
                <span>{t("logs.exportBundle", "Export Diagnostic .zip")}</span>
              </span>
            </button>
          </div>
        </div>

        {/* 5. About & App Updates */}
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground px-1 mb-1.5">
            {t("settings.aboutAndUpdates")}
          </h3>
          <div className="bg-card border border-border rounded-2xl divide-y divide-border/60 overflow-hidden">
            <div className="px-3.5 py-3 min-h-[48px] flex items-center justify-between gap-3 text-xs">
              <div className="min-w-0">
                <p className="font-semibold text-foreground truncate">
                  {t("settings.platformSummary", {
                    os: platformInfo?.os ?? "desktop",
                    arch: platformInfo?.arch ?? "x86_64",
                  })}
                </p>
                <p className="text-[11px] text-muted-foreground mt-0.5 truncate">
                  sing-box 1.14 · mihomo 1.19 · Xray 26.10
                </p>
              </div>
              <span className="font-mono text-xs px-2.5 py-1 rounded-xl bg-secondary text-foreground shrink-0">
                v{version}
              </span>
            </div>
            <div className="px-3.5 py-2.5 space-y-2.5">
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
                  className="flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium transition-colors disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${checkingAppUpdate ? "animate-spin" : ""}`} />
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
            </div>
          </div>
        </div>
      </div>

      {/* Desktop Layout (100% intact) */}
      <div className="hidden md:block space-y-6">

      {/* 1. Core & Network Configuration */}
      <div className="bg-card border border-border rounded-2xl p-6 shadow-sm space-y-5">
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
                handleSaveSettings({ preferred_core: core });
              }}
              className="w-full px-3 py-2 rounded-xl bg-secondary/50 border border-border text-xs focus:outline-none focus:ring-1 focus:ring-primary"
            >
              <option value="">{t("settings.preferredCoreAuto")}</option>
              <option value="sing-box">sing-box 1.14</option>
              <option value="mihomo">Mihomo 1.19 (Clash.Meta)</option>
              <option value="xray">Xray-core 26.10</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("settings.mixedPort")}
            </label>
            <input
              type="number"
              min={1}
              max={65535}
              value={mixedPortText}
              onChange={(e) => setMixedPortText(e.target.value)}
              onBlur={() => commitPortField("mixed_port")}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.currentTarget.blur();
                }
              }}
              className="w-full px-3 py-2 rounded-xl bg-secondary/50 border border-border text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("settings.clashApiPort")}
            </label>
            <input
              type="number"
              min={1}
              max={65535}
              value={clashApiPortText}
              onChange={(e) => setClashApiPortText(e.target.value)}
              onBlur={() => commitPortField("clash_api_port")}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.currentTarget.blur();
                }
              }}
              className="w-full px-3 py-2 rounded-xl bg-secondary/50 border border-border text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
            />
          </div>

          <div className="flex flex-col justify-end space-y-2">
            <label className="flex items-center gap-2.5 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                checked={allowLan}
                onChange={(e) => {
                  setAllowLan(e.target.checked);
                  handleSaveSettings({ allow_lan: e.target.checked });
                }}
                className="rounded border-border text-primary focus:ring-0"
              />
              <span>{t("settings.allowLan")}</span>
            </label>

            <label className="flex items-center gap-2.5 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                checked={autoPortFallback}
                onChange={(e) => {
                  setAutoPortFallback(e.target.checked);
                  handleSaveSettings({ auto_port_fallback: e.target.checked });
                }}
                className="rounded border-border text-primary focus:ring-0"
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
                className="mt-0.5 rounded border-border text-primary focus:ring-0"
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
                  className="mt-0.5 rounded border-border text-primary focus:ring-0"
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
                    className="px-2.5 py-1 rounded-lg bg-secondary/50 border border-border text-xs font-mono"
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

      {/* 2. System & Autostart */}
      <div className="bg-card border border-border rounded-2xl p-6 shadow-sm space-y-4">
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <Shield className="w-4 h-4 text-primary" />
          <span>{t("settings.systemSettings")}</span>
        </h3>

        {platformInfo?.is_mobile ? (
          <div className="p-4 rounded-xl bg-secondary/30 border border-border text-xs text-muted-foreground space-y-1.5">
            <p className="font-semibold text-foreground">{t("settings.mobilePlatformCardTitle")}</p>
            <p className="text-foreground/85">{t("settings.mobileVpnEngineSummary")}</p>
            <p className="text-[11px] text-muted-foreground">{t("settings.mobileSystemManagedHint")}</p>
          </div>
        ) : (
          <div className="space-y-3">
            {(platformInfo?.supports_autostart ?? true) && (
              <div className="p-4 rounded-xl bg-secondary/30 border border-border flex items-center justify-between">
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
                  className={`w-11 h-6 rounded-full transition-colors relative flex items-center p-0.5 ${
                    autostart ? "bg-primary" : "bg-secondary"
                  }`}
                >
                  <span
                    className={`w-5 h-5 rounded-full bg-white transition-transform ${
                      autostart ? "translate-x-5" : "translate-x-0"
                    }`}
                  />
                </button>
              </div>
            )}

            <div className="p-4 rounded-xl bg-secondary/30 border border-border flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold block">
                    {platformInfo?.os === "windows" || !platformInfo
                      ? "UAC Administrator Elevation"
                      : "TUN Privilege Elevation"}
                  </span>
                  <span
                    className={`text-[10px] px-2 py-0.5 rounded-full font-semibold ${
                      isElevated
                        ? "bg-emerald-500/10 text-emerald-400"
                        : "bg-amber-500/10 text-amber-500"
                    }`}
                  >
                    {isElevated ? t("settings.isElevated") : "Standard User"}
                  </span>
                </div>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  {isElevated ? "Full privileges granted" : t("settings.notElevated")}
                </p>
              </div>

              {!isElevated && (
                <button
                  onClick={() =>
                    requestAdminRelaunch().catch((err) => showToast(String(err)))
                  }
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-amber-500/10 hover:bg-amber-500/20 text-amber-500 text-xs font-medium transition-colors"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>{t("settings.runAsAdmin")}</span>
                </button>
              )}
            </div>

            {/* TUN & Helper Service Readiness */}
            <div className="p-4 rounded-xl bg-secondary/30 border border-border flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold">{t("settings.tunReadinessTitle")}</span>
                  <span
                    className={`text-[10px] px-2 py-0.5 rounded-full font-semibold ${
                      wintunStatus?.ready
                        ? "bg-emerald-500/10 text-emerald-400"
                        : "bg-amber-500/10 text-amber-500"
                    }`}
                  >
                    {wintunStatus?.ready ? t("settings.tunReady") : t("settings.tunNeedsElevation")}
                  </span>
                  {(!platformInfo || platformInfo.os === "windows") && (
                    <span className="text-[10px] px-2 py-0.5 rounded-full bg-secondary font-mono text-muted-foreground">
                      wintun.dll: {wintunStatus?.wintun_present ? "OK" : "Missing"}
                    </span>
                  )}
                  {platformInfo?.os === "linux" && platformInfo?.distro && (
                    <span className="text-[10px] px-2 py-0.5 rounded-full bg-secondary font-mono text-muted-foreground">
                      {platformInfo.distro}
                    </span>
                  )}
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-secondary font-mono text-muted-foreground">
                    Service: {serviceState}
                  </span>
                </div>
                <p className="text-[11px] text-muted-foreground">
                  {wintunStatus?.message ?? t("common.loading")}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {(!platformInfo || platformInfo.os === "windows") &&
                  wintunStatus &&
                  !wintunStatus.wintun_present && (
                    <button
                      type="button"
                      disabled={installingWintun}
                      onClick={handleInstallWintun}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium transition-colors disabled:opacity-50"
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
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium transition-colors disabled:opacity-50"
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
                  onClick={() => refreshSystemReadiness().catch(() => {})}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium transition-colors"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>{t("common.refresh")}</span>
                </button>
              </div>
            </div>

            {/* URL Scheme Registration */}
            <div className="p-4 rounded-xl bg-secondary/30 border border-border flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Link2 className="w-3.5 h-3.5 text-primary" />
                  <span className="text-xs font-semibold">{t("settings.urlSchemeTitle")}</span>
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 font-mono">
                    novaproxy://
                  </span>
                  {urlSchemeStatus?.clash_registered_to_us && (
                    <span className="text-[10px] px-2 py-0.5 rounded-full bg-primary/10 text-primary font-mono">
                      clash://
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-muted-foreground">
                  {t("settings.urlSchemeHint")}
                </p>
              </div>
              {platformInfo?.os === "macos" ? (
                <span className="px-3 py-1.5 rounded-xl text-xs font-medium bg-secondary/60 text-muted-foreground">
                  {t("settings.clashSchemeMacosManaged", "Managed by macOS Info.plist")}
                </span>
              ) : (
                <button
                  type="button"
                  onClick={handleToggleClashScheme}
                  className={`px-3 py-1.5 rounded-xl text-xs font-medium transition-colors ${
                    urlSchemeStatus?.clash_registered_to_us
                      ? "bg-primary/15 text-primary border border-primary/30"
                      : "bg-secondary hover:bg-secondary/80 text-foreground"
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

      {/* 2B. Core Binaries & Online Updater */}
      <div className="bg-card border border-border rounded-2xl p-6 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-primary" />
            <span>{t("settings.coreUpdaterTitle")}</span>
          </h3>

          {(platformInfo?.supports_core_update ?? true) && (
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={updateViaProxy}
                  onChange={(e) => setUpdateViaProxy(e.target.checked)}
                  className="rounded border-border text-primary focus:ring-0"
                />
                <span>{t("settings.updateViaProxy")}</span>
              </label>
              <button
                type="button"
                disabled={Boolean(checkingAllCores || checkingCore || installingCore || coreStatuses.length === 0)}
                onClick={handleCheckAllCores}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium transition-colors disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${checkingAllCores ? "animate-spin" : ""}`} />
                <span>{t("settings.checkAllUpdates")}</span>
              </button>
            </div>
          )}
        </div>

        {platformInfo && !platformInfo.supports_core_update ? (
          <p className="text-xs text-muted-foreground p-3.5 rounded-xl bg-secondary/30 border border-border">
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
                className="p-3.5 rounded-xl bg-secondary/30 border border-border flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold capitalize text-foreground">{cs.core}</span>
                    <span
                      className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${
                        cs.installed
                          ? "bg-emerald-500/10 text-emerald-400"
                          : "bg-rose-500/10 text-rose-400"
                      }`}
                    >
                      {cs.installed ? t("settings.installed") : t("settings.missing")}
                    </span>
                    {cs.installed && cs.source && (
                      <span className="text-[10px] px-2 py-0.5 rounded-full bg-secondary font-medium text-muted-foreground">
                        {cs.source === "bundled"
                          ? t("settings.coreSourceBundled")
                          : cs.source === "user"
                          ? t("settings.coreSourceUser")
                          : cs.source}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-foreground">
                      {cs.installed_version ?? cs.lock_version ?? "unknown"}
                    </span>
                    {cs.lock_version && (
                      <span className="text-[10px] font-mono text-muted-foreground">
                        (lock: {cs.lock_version})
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
                      className={`text-[11px] px-2 py-0.5 rounded-lg font-mono flex items-center gap-1 ${
                        checkRes.has_update
                          ? "bg-amber-500/10 text-amber-500"
                          : "bg-emerald-500/10 text-emerald-400"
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
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium transition-colors disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${isChecking ? "animate-spin" : ""}`} />
                    <span>{t("settings.checkUpdate")}</span>
                  </button>

                  {!cs.installed ? (
                    <button
                      type="button"
                      disabled={Boolean(checkingAllCores || checkingCore || installingCore)}
                      onClick={() => handleInstallCoreUpdate(cs.core)}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium transition-colors disabled:opacity-50"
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
                        className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium transition-colors disabled:opacity-50"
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

      {/* 3. Appearance & Language */}
      <div className="bg-card border border-border rounded-2xl p-6 shadow-sm space-y-4">
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <Globe className="w-4 h-4 text-primary" />
          <span>{t("settings.appearance")}</span>
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="p-4 rounded-xl bg-secondary/30 border border-border flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {theme === "dark" ? (
                <Moon className="w-5 h-5 text-indigo-400" />
              ) : (
                <Sun className="w-5 h-5 text-amber-400" />
              )}
              <div>
                <span className="text-xs font-semibold block">{t("settings.theme")}</span>
                <span className="text-[11px] text-muted-foreground">
                  {theme === "dark" ? t("settings.darkTheme") : t("settings.lightTheme")}
                </span>
              </div>
            </div>
            <div className="flex items-center gap-1 p-1 bg-secondary rounded-xl">
              <button
                type="button"
                onClick={() => void handleThemeChange("dark")}
                className={`flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-lg transition-all ${
                  theme === "dark"
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                <Moon className="w-3.5 h-3.5" />
                <span>{t("settings.darkTheme")}</span>
              </button>
              <button
                type="button"
                onClick={() => void handleThemeChange("light")}
                className={`flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-lg transition-all ${
                  theme === "light"
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                <Sun className="w-3.5 h-3.5" />
                <span>{t("settings.lightTheme")}</span>
              </button>
            </div>
          </div>

          <div className="p-4 rounded-xl bg-secondary/30 border border-border flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Globe className="w-5 h-5 text-primary" />
              <div>
                <span className="text-xs font-semibold block">{t("settings.language")}</span>
                <span className="text-[11px] text-muted-foreground">
                  {i18n.language === "zh-CN" ? "简体中文" : "English"}
                </span>
              </div>
            </div>
            <div className="flex items-center gap-1 p-1 bg-secondary rounded-xl">
              <button
                onClick={() => handleLanguageChange("zh-CN")}
                className={`px-2.5 py-1 text-xs rounded-lg transition-all ${
                  i18n.language === "zh-CN"
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground"
                }`}
              >
                中文
              </button>
              <button
                onClick={() => handleLanguageChange("en-US")}
                className={`px-2.5 py-1 text-xs rounded-lg transition-all ${
                  i18n.language === "en-US"
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground"
                }`}
              >
                EN
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* 4. Diagnostics & Disaster Recovery */}
      <div className="bg-card border border-border rounded-2xl p-6 shadow-sm space-y-4">
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-primary" />
          <span>{t("settings.diagnosticsTitle", "Diagnostics & Disaster Recovery")}</span>
        </h3>

        <div className="p-4 rounded-xl bg-secondary/30 border border-border space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs font-semibold text-foreground">
                  {t("settings.verboseLoggingTitle")}
                </span>
                <span
                  className={`text-[10px] px-2 py-0.5 rounded-full font-mono font-semibold ${
                    verboseDiagnostics
                      ? "bg-amber-500/15 text-amber-400"
                      : "bg-secondary text-muted-foreground"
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
              className={`w-11 h-6 rounded-full transition-colors relative flex items-center p-0.5 shrink-0 ${
                verboseDiagnostics ? "bg-primary" : "bg-secondary"
              }`}
            >
              <span
                className={`w-5 h-5 rounded-full bg-white transition-transform ${
                  verboseDiagnostics ? "translate-x-5" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          {verboseRestartNeeded && isConnected && (
            <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs flex flex-wrap items-center justify-between gap-3">
              <span>{t("settings.verboseLoggingRestartPrompt")}</span>
              <button
                type="button"
                disabled={restartingCore}
                onClick={() => void handleRestartCoreForVerbose()}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-zinc-950 font-semibold text-xs transition-colors disabled:opacity-50 shrink-0"
              >
                <RotateCcw className={`w-3.5 h-3.5 ${restartingCore ? "animate-spin" : ""}`} />
                <span>
                  {restartingCore ? t("settings.restartingCore") : t("settings.restartCoreNow")}
                </span>
              </button>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
          <button
            type="button"
            onClick={handleVerifyDb}
            className="flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl border border-border hover:bg-secondary text-xs font-medium transition-all"
          >
            <Check className="w-4 h-4 text-emerald-500" />
            <span>{t("settings.verifyDbIntegrity", "Verify SQLite Integrity")}</span>
          </button>

          <button
            type="button"
            onClick={handleCopyDiagnostics}
            className="flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl border border-border hover:bg-secondary text-xs font-medium transition-all"
          >
            <Copy className="w-4 h-4 text-primary" />
            <span>{t("settings.exportDiagnostics", "Copy Diagnostics Report")}</span>
          </button>

          <button
            type="button"
            onClick={handleExportBundle}
            className="flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl border border-border hover:bg-secondary text-xs font-medium transition-all"
          >
            <Download className="w-4 h-4 text-primary" />
            <span>{t("logs.exportBundle", "Export Diagnostic .zip")}</span>
          </button>
        </div>
      </div>

      {/* 5. About & App Updates */}
      <div className="bg-card border border-border rounded-2xl p-6 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
            <Info className="w-4 h-4 text-primary" />
            <span>{t("settings.aboutAndUpdates")}</span>
          </h3>
          <div className="flex items-center gap-2">
            {appUpdateInfo && !appUpdateInfo.has_update && (
              <span className="text-[11px] px-2.5 py-1 rounded-xl bg-emerald-500/10 text-emerald-400 font-medium flex items-center gap-1">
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
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-secondary hover:bg-secondary/80 text-xs font-medium transition-colors disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${checkingAppUpdate ? "animate-spin" : ""}`} />
              <span>
                {checkingAppUpdate
                  ? t("settings.checkingAppUpdate")
                  : t("settings.checkAppUpdate")}
              </span>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div>
            <p className="font-semibold text-foreground">
              {t("settings.platformSummary", {
                os: platformInfo?.os ?? "desktop",
                arch: platformInfo?.arch ?? "x86_64",
              })}
            </p>
            <p className="text-[11px] text-muted-foreground mt-0.5">
              Powered by sing-box (v1.14), mihomo (v1.19), and Xray-core (v26.10)
            </p>
          </div>
          <span className="font-mono text-xs px-3 py-1 rounded-xl bg-secondary text-foreground">
            v{version}
          </span>
        </div>

        {appUpdateInfo?.has_update && (
          <AppUpdatePanel
            release={appUpdateInfo}
            useProxy={updateViaProxy}
            onMessage={showToast}
          />
        )}
      </div>
      </div>
    </div>
  );
};
