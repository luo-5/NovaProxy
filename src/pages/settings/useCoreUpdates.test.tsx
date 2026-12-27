import { act } from "react";
import { describe, expect, it, vi } from "vitest";
import { deferred, mountHook, unmountHook } from "../../test/mountHook";
import * as ipc from "../../lib/ipc";
import { useSettings } from "./useSettings";

const callbacks = vi.hoisted(() => ({
  showToast: vi.fn(), setUpdateChecks: vi.fn(), refreshSystemReadiness: vi.fn(),
}));
vi.mock("../../lib/ipc", () => ({
  checkCoreUpdate: vi.fn(), installCoreUpdate: vi.fn(),
}));
vi.mock("./useSettingsForm", () => ({
  useSettingsForm: () => ({
    ...callbacks, t: (key: string) => key, updateViaProxy: false,
    setCheckingCore: vi.fn(), setCheckingAllCores: vi.fn(), setInstallingCore: vi.fn(),
    coreStatuses: [{ core: "sing-box" }, { core: "mihomo" }],
  }),
}));

describe("core updates", () => {
  it("allows one operation per page and stops queued checks when the page is closed", async () => {
    const check = deferred<Awaited<ReturnType<typeof ipc.checkCoreUpdate>>>();
    vi.mocked(ipc.checkCoreUpdate).mockReturnValue(check.promise);
    const page = await mountHook(useSettings);
    const pending = page().handleCheckAllCores();
    const other = page().handleInstallCoreUpdate("mihomo");
    const repeated = page().handleCheckCoreUpdate("sing-box");
    await unmountHook();
    check.resolve({ has_update: false } as Awaited<ReturnType<typeof ipc.checkCoreUpdate>>);
    await Promise.all([pending, other, repeated]);
    expect(ipc.installCoreUpdate).not.toHaveBeenCalled();
    expect(ipc.checkCoreUpdate).toHaveBeenCalledTimes(1);
    expect(callbacks.setUpdateChecks).not.toHaveBeenCalled();
    expect(callbacks.showToast).not.toHaveBeenCalled();
  });

  it.each([
    ["core-upgrade:rejected", "coreUpgrade.rejected"],
    ["core-upgrade:recovered", "coreUpgrade.recovered"],
    ["core-upgrade:restore-failed", "coreUpgrade.restoreFailed"],
    ["core-upgrade:recovered internal detail", "dashboard.updateRetryHint"],
  ])("describes %s without reporting a successful installation", async (failure, message) => {
    vi.mocked(ipc.installCoreUpdate).mockRejectedValueOnce(failure);
    const page = await mountHook(useSettings);
    await act(() => page().handleInstallCoreUpdate("sing-box"));
    expect(callbacks.showToast).toHaveBeenCalledWith(message, "warn");
    expect(callbacks.setUpdateChecks).not.toHaveBeenCalled();
  });

  it("releases the lock after failure and never shows raw download errors", async () => {
    const page = await mountHook(useSettings);
    vi.mocked(ipc.checkCoreUpdate).mockRejectedValue(new Error("https://example.org/private-source"));
    await act(() => page().handleCheckCoreUpdate("mihomo"));
    await act(() => page().handleCheckCoreUpdate("mihomo"));
    expect(ipc.checkCoreUpdate).toHaveBeenCalledTimes(2);
    expect(callbacks.showToast).toHaveBeenCalledWith("dashboard.updateRetryHint");
  });
});
