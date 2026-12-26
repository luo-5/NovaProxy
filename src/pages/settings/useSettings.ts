import {
  checkCoreUpdate, installCoreUpdate, installWintunDriver, grantTunCapabilities,
  installTunService, uninstallTunService, setClashUrlScheme, type CoreType,
  type ServiceState,
} from "../../lib/ipc";
import { useSettingsForm } from "./useSettingsForm";

export function useSettings() {
  const base = useSettingsForm();
  const {
    t, platformInfo, patchSettings, coreStatuses, setUpdateChecks, checkingCore,
    setCheckingCore, installingCore, setInstallingCore, updateViaProxy, setWintunStatus,
    installingWintun, setInstallingWintun, checkingAllCores, setCheckingAllCores,
    grantingSetcap, setGrantingSetcap, helperBusy, setHelperBusy, urlSchemeStatus,
    setUrlSchemeStatus, refreshSystemReadiness, showToast,
  } = base;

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

  return {
    ...base,
    handleCheckCoreUpdate, handleInstallCoreUpdate, handleCheckAllCores, handleInstallWintun,
    handleToggleClashScheme, handleGrantLinuxSetcap, handleInstallTunService,
    handleUninstallTunService, getCoreOptionLabel, serviceStateLabel,
  } as const;
}

export type SettingsState = ReturnType<typeof useSettings>;
