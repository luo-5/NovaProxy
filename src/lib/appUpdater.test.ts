import { describe, expect, it, vi, beforeEach } from "vitest";
import {
  supportsInAppUpdate,
  createDashboardUpdateCheck,
  INITIAL_APP_UPDATE_UI_STATE,
  deriveVerboseDiagnosticsUiSummary,
  formatBytesMB,
  normalizeVersionDisplay,
  reduceAppUpdateError,
  reduceAppUpdateInstallResult,
  reduceAppUpdateProgress,
  shouldCacheAppUpdateCheck,
  shouldRetryAppUpdateOnConnect,
} from "./appUpdater";

vi.mock("./ipc", () => ({
  patchAppSettings: vi.fn(),
  downloadAndInstallAppUpdate: vi.fn(),
  cancelAppUpdateDownload: vi.fn(),
}));

import {
  cancelAppUpdateDownload,
  downloadAndInstallAppUpdate,
  patchAppSettings,
} from "./ipc";
import { useAppStore } from "../stores/appStore";
import type { AppSettings } from "../types/bindings";

describe("distribution policy", () => {
  it("requires a known standard channel before starting update checks", () => {
    expect(supportsInAppUpdate(null)).toBe(false);
    const standard = { distribution_channel: "standard", supports_in_app_update: true };
    expect(supportsInAppUpdate(standard)).toBe(true);
    expect(supportsInAppUpdate({ ...standard, distribution_channel: "fdroid" })).toBe(false);
    expect(supportsInAppUpdate({ ...standard, supports_in_app_update: false })).toBe(false);
  });
});

describe("appUpdater pure state machine & formatters", () => {
  it("normalizes version labels without duplicating v prefix", () => {
    expect(normalizeVersionDisplay("0.0.9")).toBe("v0.0.9");
    expect(normalizeVersionDisplay("v0.0.9")).toBe("v0.0.9");
    expect(normalizeVersionDisplay("V0.1.0")).toBe("v0.1.0");
    expect(normalizeVersionDisplay("  ")).toBe("v0.0.0");
  });

  it("formats bytes into B, KB and MB cleanly", () => {
    expect(formatBytesMB(0)).toBe("0 B");
    expect(formatBytesMB(512)).toBe("512 B");
    expect(formatBytesMB(512 * 1024)).toBe("512 KB");
    expect(formatBytesMB(15.5 * 1024 * 1024)).toBe("15.5 MB");
    expect(formatBytesMB(null)).toBe("0 MB");
  });

  it("transitions cleanly through checking -> downloading -> verifying -> launching", () => {
    let state = reduceAppUpdateProgress(INITIAL_APP_UPDATE_UI_STATE, {
      stage: "checking",
      downloaded_bytes: 0,
      total_bytes: null,
      percent: null,
    });
    expect(state.running).toBe(true);
    expect(state.stage).toBe("checking");

    state = reduceAppUpdateProgress(state, {
      stage: "downloading",
      downloaded_bytes: 5 * 1024 * 1024,
      total_bytes: 20 * 1024 * 1024,
      percent: 25,
    });
    expect(state.running).toBe(true);
    expect(state.stage).toBe("downloading");
    expect(state.percent).toBe(25);
    expect(state.downloadedBytes).toBe(5 * 1024 * 1024);
    expect(state.totalBytes).toBe(20 * 1024 * 1024);

    state = reduceAppUpdateProgress(state, {
      stage: "verifying",
      downloaded_bytes: 20 * 1024 * 1024,
      total_bytes: 20 * 1024 * 1024,
      percent: 100,
    });
    expect(state.running).toBe(true);
    expect(state.stage).toBe("verifying");

    state = reduceAppUpdateInstallResult(state, {
      status: "installer_launched",
      installer_path: "C:\\Users\\test\\AppData\\Local\\NovaProxy\\updates\\NovaProxy_0.0.9_x64-setup.exe",
      sha256: "ABC",
      target_install_dir: "C:\\Users\\test\\AppData\\Local\\NovaProxy",
      will_exit: true,
      message: "Installer launched",
    });
    expect(state.running).toBe(false);
    expect(state.stage).toBe("launching");
    expect(state.error).toBeNull();
  });

  it("handles Android permission_required without marking failure", () => {
    const state = reduceAppUpdateInstallResult(INITIAL_APP_UPDATE_UI_STATE, {
      status: "permission_required",
      installer_path: "/data/user/0/com.novaproxy.app/cache/updates/NovaProxy-0.0.9-android-universal.apk",
      sha256: "DEF",
      will_exit: false,
      message: "Allow unknown sources",
    });
    expect(state.running).toBe(false);
    expect(state.stage).toBe("permission_required");
    expect(state.error).toBeNull();
    expect(state.notice).toContain("unknown");
  });

  it("distinguishes cancellation from verification/network error fallback", () => {
    const failed = reduceAppUpdateError(
      { ...INITIAL_APP_UPDATE_UI_STATE, running: true, stage: "downloading" },
      new Error("SHA-256 checksum mismatch")
    );
    expect(failed.running).toBe(false);
    expect(failed.stage).toBe("failed");
    expect(failed.error).toContain("SHA-256");

    const cancelled = reduceAppUpdateError(
      { ...INITIAL_APP_UPDATE_UI_STATE, running: true, stage: "downloading" },
      "App update download was cancelled"
    );
    expect(cancelled.running).toBe(false);
    expect(cancelled.stage).toBe("cancelled");
    expect(cancelled.error).toBeNull();
  });

  it("derives verbose logging UI summary for default off and enabled states", () => {
    expect(deriveVerboseDiagnosticsUiSummary(false)).toEqual({
      effectiveLevel: "info",
      rotationLabel: "4 MiB × 4",
      badge: "INFO · 4 MiB × 4",
    });
    expect(deriveVerboseDiagnosticsUiSummary(true)).toEqual({
      effectiveLevel: "debug",
      rotationLabel: "10 MiB × 6",
      badge: "DEBUG · 10 MiB × 6",
    });
  });

  it("skips session caching and retries on connect when update lacks verified checksum", () => {
    expect(
      shouldCacheAppUpdateCheck({ has_update: false, can_auto_install: false })
    ).toBe(true);
    expect(
      shouldCacheAppUpdateCheck({ has_update: true, can_auto_install: true })
    ).toBe(true);
    expect(
      shouldCacheAppUpdateCheck({ has_update: true, can_auto_install: false })
    ).toBe(false);

    expect(shouldRetryAppUpdateOnConnect(null)).toBe(true);
    expect(
      shouldRetryAppUpdateOnConnect({ has_update: true, can_auto_install: false })
    ).toBe(true);
    expect(
      shouldRetryAppUpdateOnConnect({ has_update: true, can_auto_install: true })
    ).toBe(false);
    expect(
      shouldRetryAppUpdateOnConnect({ has_update: false, can_auto_install: false })
    ).toBe(false);
  });
});

describe("appStore verbose_diagnostics & appUpdate integration", () => {
  const baseSettings: AppSettings = {
    mixed_port: 7890,
    socks_port: null,
    http_port: null,
    clash_api_port: 9090,
    clash_api_secret: null,
    allow_lan: false,
    allow_lan_username: "",
    allow_lan_password: "",
    ipv6: true,
    log_level: "info",
    routing_mode: "rule",
    preferred_core: null,
    tun_mode: false,
    android_root_mode: false,
    android_per_app_mode: "all",
    android_per_app_packages: [],
    system_proxy: true,
    active_node_id: "node-1",
    auto_port_fallback: true,
    register_clash_scheme: false,
    verbose_diagnostics: false,
    auto_failover_enabled: false,
    failover_failure_threshold: 4,
    language: "zh-CN",
    theme: "dark",
    ui_theme: "architectural-sketch",
    exit_check_enabled: false,
    rule_simulator_enabled: false,
  };

  beforeEach(() => {
    vi.clearAllMocks();
    useAppStore.setState({
      appSettings: baseSettings,
      appUpdateInfo: null,
      appUpdateUi: INITIAL_APP_UPDATE_UI_STATE,
    });
  });

  it("persists verbose_diagnostics toggle via patchSettings without mutating log_level", async () => {
    vi.mocked(patchAppSettings).mockResolvedValueOnce({
      ...baseSettings,
      verbose_diagnostics: true,
    });

    const saved = await useAppStore.getState().patchSettings({
      verbose_diagnostics: true,
    });
    expect(saved.verbose_diagnostics).toBe(true);
    expect(saved.log_level).toBe("info");
    expect(useAppStore.getState().appSettings?.verbose_diagnostics).toBe(true);
  });

  it("ignores late progress and keeps the invocation locked until its final reply", async () => {
    let reject!: (reason: string) => void;
    vi.mocked(downloadAndInstallAppUpdate).mockImplementationOnce(
      () => new Promise((_, fail) => { reject = fail; })
    );
    const { startAppUpdate, applyAppUpdateProgress } = useAppStore.getState();
    const received = startAppUpdate(false);
    const event = { stage: "downloading", downloaded_bytes: 3, total_bytes: 6, percent: 50, message: null };
    applyAppUpdateProgress(event);
    expect(useAppStore.getState().appUpdateUi.percent).toBe(50);
    applyAppUpdateProgress({ ...event, stage: "cancelled" });
    useAppStore.getState().resetAppUpdateUi();
    await startAppUpdate(false);
    reject("更新已取消");
    await expect(received).rejects.toBe("更新已取消");
    expect(downloadAndInstallAppUpdate).toHaveBeenCalledTimes(1);
    applyAppUpdateProgress(event);
    expect(useAppStore.getState().appUpdateUi).toMatchObject({
      stage: "cancelled", running: false, error: null,
    });
  });

  it("runs startAppUpdate and propagates error rollback cleanly", async () => {
    vi.mocked(downloadAndInstallAppUpdate).mockRejectedValueOnce(
      "SHA-256 checksum mismatch"
    );

    await expect(useAppStore.getState().startAppUpdate(true)).rejects.toBe(
      "SHA-256 checksum mismatch"
    );
    const ui = useAppStore.getState().appUpdateUi;
    expect(ui.running).toBe(false);
    expect(ui.stage).toBe("failed");
    expect(ui.error).toContain("SHA-256");

    vi.mocked(cancelAppUpdateDownload).mockResolvedValueOnce();
    await useAppStore.getState().cancelAppUpdate();
    expect(cancelAppUpdateDownload).toHaveBeenCalledTimes(1);
  });

  it("keeps auto_failover_enabled off by default and preserves active_node_id on patchSettings", async () => {
    expect(useAppStore.getState().appSettings?.auto_failover_enabled).toBe(false);
    expect(useAppStore.getState().appSettings?.failover_failure_threshold).toBe(4);

    vi.mocked(patchAppSettings).mockResolvedValueOnce({
      ...baseSettings,
      auto_failover_enabled: true,
      failover_failure_threshold: 6,
      ipv6: false,
    });

    const saved = await useAppStore.getState().patchSettings({
      auto_failover_enabled: true,
      failover_failure_threshold: 6,
      ipv6: false,
    });
    expect(saved.active_node_id).toBe("node-1");
    expect(saved.auto_failover_enabled).toBe(true);
    expect(saved.failover_failure_threshold).toBe(6);
    expect(saved.ipv6).toBe(false);
  });
});

describe("automatic dashboard checks", () => {
  const result = { has_update: true, can_auto_install: true };
  it("shares the pending result with a new mount and does not suppress a missing result", async () => {
    let now = 10;
    const load = vi.fn(async () => result);
    const request = createDashboardUpdateCheck(load, () => now);
    const initial = request(false, false);
    const remount = request(false, false);
    expect(remount).toBe(initial);
    expect(await remount).toEqual(result);
    expect(load).toHaveBeenCalledTimes(1);
    expect(request(false, true)).toBeUndefined();
    await request(false, false);
    now += 1_800_001;
    await request(false, true);
    await request(true, true);
    expect(load).toHaveBeenCalledTimes(4);
  });

  it("does not cache errors or incomplete update checks", async () => {
    const load = vi.fn(async () => result)
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce({ has_update: true, can_auto_install: false });
    const request = createDashboardUpdateCheck(load);
    await expect(request(false, false)).rejects.toThrow("offline");
    await request(false, true);
    expect(await request(false, true)).toEqual(result);
    expect(load).toHaveBeenCalledTimes(3);
  });
});
