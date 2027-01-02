import { addPluginListener } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AndroidInstalledApp, AppReleaseCheckResult, AppUpdateInstallResult, AppUpdateProgress,
  ComponentsHealth, CoreBinaryStatus, CoreType, CoreUpdateCheckResult, CoreUpdateResult,
  HelperServiceInfo, PlatformInfo, ServiceState, SysProxySnapshot, UrlSchemeStatus,
  WintunStatus,
} from "../../types/bindings";
import { dedupeInflight, trackedInvoke } from "./transport";

export interface AndroidVpnStatus {
  running: boolean;
  rootModeActive?: boolean;
  prepared: boolean;
  nativeLibDir: string | null;
  rxBytes: number;
  txBytes: number;
}

/**
 * Type-safe Tauri IPC wrapper
 */
export async function getAppVersion(): Promise<string> {
  return await trackedInvoke<string>("get_app_version");
}

export async function getPlatformInfo(): Promise<PlatformInfo> {
  return await dedupeInflight("get_platform_info", () =>
    trackedInvoke<PlatformInfo>("get_platform_info")
  );
}

export async function onAndroidVpnPluginEvent<T>(
  eventName: string,
  handler: (payload: T) => void
): Promise<UnlistenFn> {
  const listener = await addPluginListener<T>("android-vpn", eventName, handler);
  return () => {
    void listener.unregister();
  };
}

export async function getSysproxyStatus(): Promise<SysProxySnapshot> {
  return await dedupeInflight("get_sysproxy_status", () =>
    trackedInvoke<SysProxySnapshot>("get_sysproxy_status")
  );
}

export async function setSysproxy(
  enabled: boolean
): Promise<SysProxySnapshot> {
  return await trackedInvoke<SysProxySnapshot>("set_sysproxy", { enabled });
}

export async function isProcessElevated(): Promise<boolean> {
  return await dedupeInflight("is_process_elevated", () =>
    trackedInvoke<boolean>("is_process_elevated")
  );
}

export async function requestAdminRelaunch(
  enableTun?: boolean,
  autoConnect?: boolean
): Promise<void> {
  return await trackedInvoke<void>("request_admin_relaunch", {
    enableTun,
    autoConnect,
  });
}

export async function getAutostartStatus(): Promise<boolean> {
  return await trackedInvoke<boolean>("get_autostart_status");
}

export async function setAutostartStatus(enabled: boolean): Promise<boolean> {
  return await trackedInvoke<boolean>("set_autostart_status", { enabled });
}

export async function prepareAndroidVpn(): Promise<boolean> {
  return await trackedInvoke<boolean>("prepare_android_vpn");
}

export async function getAndroidVpnStatus(): Promise<AndroidVpnStatus> {
  return await dedupeInflight("get_android_vpn_status", () =>
    trackedInvoke<AndroidVpnStatus>("get_android_vpn_status")
  );
}

export async function checkAndroidRootAvailable(
  forceRefresh?: boolean
): Promise<boolean> {
  return await trackedInvoke<boolean>("check_android_root_available", {
    forceRefresh,
  });
}

export async function cleanupAndroidRootRules(): Promise<boolean> {
  return await trackedInvoke<boolean>("cleanup_android_root_rules");
}

export async function listAndroidInstalledApps(): Promise<AndroidInstalledApp[]> {
  return await trackedInvoke<AndroidInstalledApp[]>("list_android_installed_apps");
}

export async function takeAndroidPendingTileAction(): Promise<string | null> {
  return await trackedInvoke<string | null>("take_android_pending_tile_action");
}

export async function getServiceStatus(): Promise<ServiceState> {
  return await trackedInvoke<ServiceState>("get_service_status");
}

export async function getHelperServiceInfo(): Promise<HelperServiceInfo> {
  return await dedupeInflight("get_helper_service_info", () =>
    trackedInvoke<HelperServiceInfo>("get_helper_service_info")
  );
}

export async function installTunService(): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("install_tun_service");
}

export async function uninstallTunService(): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("uninstall_tun_service");
}

export async function checkWintunStatus(): Promise<WintunStatus> {
  return await dedupeInflight("check_wintun_status", () =>
    trackedInvoke<WintunStatus>("check_wintun_status")
  );
}

export async function grantTunCapabilities(): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("grant_tun_capabilities");
}

export async function getUrlSchemeStatus(): Promise<UrlSchemeStatus> {
  return await trackedInvoke<UrlSchemeStatus>("get_url_scheme_status");
}

export async function setClashUrlScheme(enabled: boolean): Promise<UrlSchemeStatus> {
  return await trackedInvoke<UrlSchemeStatus>("set_clash_url_scheme", { enabled });
}

export async function getCoreVersions(): Promise<CoreBinaryStatus[]> {
  return await trackedInvoke<CoreBinaryStatus[]>("get_core_versions");
}

export async function checkCoreUpdate(
  core: CoreType,
  useProxy?: boolean
): Promise<CoreUpdateCheckResult> {
  return await trackedInvoke<CoreUpdateCheckResult>("check_core_update", {
    core,
    useProxy,
  });
}

export async function installCoreUpdate(
  core: CoreType,
  useProxy?: boolean
): Promise<CoreUpdateResult> {
  return await trackedInvoke<CoreUpdateResult>("install_core_update", {
    core,
    useProxy,
  });
}

export async function getComponentsHealth(): Promise<ComponentsHealth> {
  return await dedupeInflight("get_components_health", () =>
    trackedInvoke<ComponentsHealth>("get_components_health")
  );
}

export async function installWintunDriver(
  useProxy?: boolean
): Promise<WintunStatus> {
  return await trackedInvoke<WintunStatus>("install_wintun_driver", { useProxy });
}

export async function checkAppUpdate(
  useProxy?: boolean
): Promise<AppReleaseCheckResult> {
  return await trackedInvoke<AppReleaseCheckResult>("check_app_update", { useProxy });
}

export async function downloadAndInstallAppUpdate(
  useProxy?: boolean
): Promise<AppUpdateInstallResult> {
  return await trackedInvoke<AppUpdateInstallResult>("download_and_install_app_update", {
    useProxy,
  });
}

export async function cancelAppUpdateDownload(): Promise<void> {
  return await trackedInvoke<void>("cancel_app_update_download");
}

export function onAppUpdateProgress(
  handler: (progress: AppUpdateProgress) => void
): Promise<UnlistenFn> {
  return listen<AppUpdateProgress>("app://update-progress", (event) => {
    handler(event.payload);
  });
}
