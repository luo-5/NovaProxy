import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import { open as openExternalUrl } from "@tauri-apps/plugin-shell";
import { useAppStore } from "../../stores/appStore";
import { writeClipboardText } from "../../lib/clipboard";
import { toast } from "../../lib/toastStore";
import {
  buildLanSharingPatch, lanSharingNeedsAttention, validateLanAuthCredentials,
} from "../../lib/lanAuth";
import {
  supportsInAppUpdate, deriveVerboseDiagnosticsUiSummary, normalizeVersionDisplay,
} from "../../lib/appUpdater";
import { useIsMoonlitSketch } from "../../components/SkinDecor";
import {
  getAppVersion, getAppSettings, getAutostartStatus, setAutostartStatus, isProcessElevated,
  checkDatabaseIntegrity, backupDatabase, exportDiagnosticBundle, exportDiagnosticsReport,
  getCoreVersions, checkAppUpdate, coreRestart, checkWintunStatus, getHelperServiceInfo,
  getServiceStatus, getUrlSchemeStatus, checkAndroidRootAvailable, cleanupAndroidRootRules,
  type AndroidProxyAppMode, type AppSettings, type CoreBinaryStatus, type CoreType,
  type CoreUpdateCheckResult, type HelperServiceInfo, type ServiceState,
  type UrlSchemeStatus, type WintunStatus,
} from "../../lib/ipc";

export function useSettingsForm() {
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
  } = useAppStore(
    useShallow((s) => ({
      appSettings: s.appSettings,
      setAppSettings: s.setAppSettings,
      patchSettings: s.patchSettings,
      platformInfo: s.platformInfo,
      isConnected: s.isConnected,
      coreStatus: s.coreStatus,
      setCoreStatus: s.setCoreStatus,
      appUpdateInfo: s.appUpdateInfo,
      setAppUpdateInfo: s.setAppUpdateInfo,
    }))
  );
  const mountedRef = useRef<boolean>(true);
  const readinessSeqRef = useRef<number>(0);
  const settingsMutationSeqRef = useRef<number>(0);
  const pendingFieldsRef = useRef<Map<keyof AppSettings, number>>(new Map());
  const lastCoreStartedAtRef = useRef<number | null>(coreStatus?.started_at ?? null);
  const patchSettings = async (partial: Partial<AppSettings>) => {
    settingsMutationSeqRef.current += 1;
    const keys = Object.keys(partial) as Array<keyof AppSettings>;
    for (const key of keys) {
      pendingFieldsRef.current.set(key, (pendingFieldsRef.current.get(key) ?? 0) + 1);
    }
    try {
      return await patchSettingsRaw(partial);
    } finally {
      for (const key of keys) {
        const nextCount = (pendingFieldsRef.current.get(key) ?? 1) - 1;
        if (nextCount <= 0) pendingFieldsRef.current.delete(key);
        else pendingFieldsRef.current.set(key, nextCount);
      }
    }
  };
  const isMoonlit = useIsMoonlitSketch();

  const [version, setVersion] = useState<string>("0.2.36");
  const [autostart, setAutostart] = useState<boolean>(false);
  const [isElevated, setIsElevated] = useState<boolean>(false);

  // Form fields
  const [preferredCore, setPreferredCore] = useState<CoreType | "">("");
  // A snapshot may arrive while the user is editing a different field.
  const [mixedDraft, setMixedPortText] = useState<string | null>(null);
  const [apiDraft, setClashApiPortText] = useState<string | null>(null);
  const mixedPortText = mixedDraft ?? String(appSettings?.mixed_port ?? 7890);
  const clashApiPortText = apiDraft ?? String(appSettings?.clash_api_port ?? 9090);
  const pendingPorts = useRef(new Map<string, { value: number }>());
  const allowLan = Boolean(appSettings?.allow_lan);
  // WP-03: LAN inbound authentication — username + password are mandatory while sharing is ON.
  const [userDraft, setLanUsername] = useState<string | null>(null);
  const [passwordDraft, setLanPassword] = useState<string | null>(null);
  const lanUsername = userDraft ?? appSettings?.allow_lan_username ?? "";
  const lanPassword = passwordDraft ?? appSettings?.allow_lan_password ?? "";
  const lanSavePending = useRef(false);
  const [lanPasswordVisible, setLanPasswordVisible] = useState<boolean>(false);
  const [lanConfirmOpen, setConfirmOpen] = useState<boolean>(false);
  const [lanSaving, setLanSaving] = useState<boolean>(false);
  const [autoPortFallback, setAutoPortFallback] = useState<boolean>(true);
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
        if (mountedRef.current) setVersion("0.2.36");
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
    const pending = pendingFieldsRef.current;
    if (!pending.has("preferred_core")) setPreferredCore(s.preferred_core ?? "");
    if (!pending.has("auto_port_fallback")) setAutoPortFallback(s.auto_port_fallback);
    if (!pending.has("verbose_diagnostics")) setVerboseDiagnostics(Boolean(s.verbose_diagnostics));
    if (!pending.has("auto_failover_enabled")) setAutoFailoverEnabled(Boolean(s.auto_failover_enabled));
    if (!pending.has("failover_failure_threshold")) setFailoverThreshold(s.failover_failure_threshold || 4);
    if (!pending.has("ipv6")) setIpv6Enabled(Boolean(s.ipv6));
    if (!pending.has("android_root_mode")) setAndroidRootMode(Boolean(s.android_root_mode));
  };

  useEffect(() => {
    if (appSettings) {
      syncFormFromSettings(appSettings);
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
    try {
      const saved = await patchSettings(partial);
      syncFormFromSettings(saved);
      showToast(toastOverride ?? t("common.success"));
    } catch (err) {
      const latest = useAppStore.getState().appSettings;
      if (latest) syncFormFromSettings(latest);
      showToast(String(err));
    }
  };

  const clearLanDraft = () => {
    setLanUsername(null);
    setLanPassword(null);
    setLanPasswordVisible(false);
  };

  const setLanConfirmOpen = (open: boolean) => {
    if (lanSavePending.current) return;
    if (!open) clearLanDraft();
    setConfirmOpen(open);
  };

  // WP-03: every LAN sharing change is saved through here, one atomic patch at a time.
  const saveLanSharing = async (
    patch: Partial<AppSettings>,
    successMessage: string
  ): Promise<boolean> => {
    if (lanSavePending.current) return false;
    lanSavePending.current = true;
    setLanSaving(true);
    try {
      await patchSettings(patch);
      clearLanDraft();
      showToast(successMessage);
      return true;
    } catch (err) {
      // Keep typed credentials so the user can correct them; only the switch reverts.
      showToast(String(err));
      return false;
    } finally {
      lanSavePending.current = false;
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

  const commitPortField = (field: "mixed_port" | "clash_api_port") => {
    if (!appSettings) return;
    const raw = field === "mixed_port" ? mixedPortText.trim() : clashApiPortText.trim();
    const parsed = /^[0-9]+$/.test(raw) ? Number(raw) : NaN;
    const otherPort =
      field === "mixed_port" ? appSettings.clash_api_port : appSettings.mixed_port;

    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535 || parsed === otherPort) {
      showToast(t("settings.invalidPortError"), "error");
      if (field === "mixed_port") setMixedPortText(null);
      else setClashApiPortText(null);
      return;
    }

    const clearDraft = field === "mixed_port" ? setMixedPortText : setClashApiPortText;
    const pending = pendingPorts.current;
    if (pending.get(field)?.value === parsed) return;
    if (!pending.has(field) && appSettings[field] === parsed) {
      clearDraft(null);
      return;
    }
    const request = { value: parsed };
    pending.set(field, request);
    void handleSaveSettings(
      { [field]: parsed } as Partial<AppSettings>,
      t("settings.restartNeededHint")
    ).finally(() => {
      if (pending.get(field) !== request) return;
      pending.delete(field);
      clearDraft((draft) => draft?.trim() === raw ? null : draft);
    });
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

  return {
    t, i18n, appSettings, platformInfo, isConnected, appUpdateInfo, patchSettings,
    isMoonlit, version, autostart, isElevated, preferredCore, setPreferredCore,
    mixedPortText, setMixedPortText, allowLan, lanUsername, setLanUsername, lanPassword,
    setLanPassword, lanPasswordVisible, lanConfirmOpen, setLanConfirmOpen, lanSaving,
    autoPortFallback, setAutoPortFallback, clashApiPortText, setClashApiPortText,
    verboseDiagnostics, autoFailoverEnabled, setAutoFailoverEnabled, failoverThreshold,
    setFailoverThreshold, ipv6Enabled, setIpv6Enabled, verboseRestartNeeded,
    restartingCore, checkingAppUpdate, backingUpDb, isAndroid, canUpdate, androidRootMode,
    rootAvailable, checkingRoot, cleaningRoot, rootRestartNeeded, perAppModalOpen,
    setPerAppModalOpen, perAppRestartNeeded, coreStatuses, updateChecks, setUpdateChecks,
    checkingCore, setCheckingCore, installingCore, setInstallingCore, updateViaProxy,
    setUpdateViaProxy, wintunStatus, setWintunStatus, installingWintun,
    setInstallingWintun, checkingAllCores, setCheckingAllCores, grantingSetcap,
    setGrantingSetcap, helperBusy, setHelperBusy, helperInfo, serviceState,
    urlSchemeStatus, setUrlSchemeStatus, readinessPartialError, refreshSystemReadiness,
    showToast, scrollToSection, isMixedPortDirty, isClashApiPortDirty,
    handleToggleVerboseDiagnostics, handleRestartCoreForVerbose, handleCheckAndroidRoot,
    handleToggleAndroidRootMode, handleCleanupAndroidRootRules, handleSavePerApp,
    exitCheckEnabled, ruleSimulatorEnabled, handleToggleOptInTool, handleCheckAppUpdate,
    handleOpenCoreSourceOffer, verboseSummary, handleSaveSettings, handleToggleAllowLan,
    handleConfirmEnableLan, handleSaveLanCredentials, lanAuthNeedsAttention,
    lanCredentialValidation, lanCredentialsDirty, toggleLanPasswordVisible,
    commitPortField, handleToggleAutostart, handleLanguageChange, handleVerifyDb,
    handleBackupDb, handleCopyDiagnostics, handleExportBundle,
  } as const;
}
