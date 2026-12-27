import { act } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "../../i18n";
import { useAppStore } from "../../stores/appStore";
import { deferred, mountHook } from "../../test/mountHook";
import * as ipc from "../../lib/ipc";
import { useSettingsForm } from "./useSettingsForm";

vi.mock("../../lib/ipc", () => ({
  getAppVersion: async () => "",
  getAppSettings: vi.fn(),
  patchAppSettings: vi.fn(),
  getCoreVersions: async () => [],
  getAutostartStatus: async () => false,
  isProcessElevated: async () => false,
  checkWintunStatus: async () => null,
  getServiceStatus: async () => null,
  getUrlSchemeStatus: async () => null,
  getHelperServiceInfo: async () => null,
}));

const defaults = {
  mixed_port: 7890, clash_api_port: 9090, allow_lan: false,
  allow_lan_username: "", allow_lan_password: "", auto_port_fallback: true,
} as ipc.AppSettings;

beforeEach(() => {
  useAppStore.setState({ appSettings: defaults });
  vi.mocked(ipc.getAppSettings).mockResolvedValue(defaults);
  vi.mocked(ipc.patchAppSettings).mockImplementation(async (patch) => ({ ...defaults, ...patch }));
});

describe("settings drafts", () => {
  it("keeps typed credentials and ports through unrelated saves", async () => {
    const page = await mountHook(useSettingsForm);
    await act(() => {
      page().setLanUsername("example");
      page().setLanPassword("draft");
      page().setMixedPortText("8123");
    });
    await act(() => page().handleSaveSettings({ ipv6: true }));
    expect(page().mixedPortText).toBe("8123");
    expect(page().lanUsername).toBe("example");
    expect(page().lanPassword).toBe("draft");
  });

  it("never overwrites a newer port draft with an earlier save and ignores a repeated commit", async () => {
    const response = deferred<ipc.AppSettings>();
    vi.mocked(ipc.patchAppSettings).mockReturnValueOnce(response.promise);
    const page = await mountHook(useSettingsForm);
    await act(() => page().setMixedPortText("8123"));
    await act(() => {
      page().commitPortField("mixed_port");
      page().commitPortField("mixed_port");
    });
    expect(ipc.patchAppSettings).toHaveBeenCalledTimes(1);
    await act(() => page().setMixedPortText("8456"));
    await act(async () => response.resolve({ ...defaults, mixed_port: 8123 }));
    expect(page().mixedPortText).toBe("8456");
  });

  it("does not parse exponent notation as a port and preserves a draft typed before initial load", async () => {
    const initial = deferred<ipc.AppSettings>();
    vi.mocked(ipc.getAppSettings).mockReturnValueOnce(initial.promise);
    const page = await mountHook(useSettingsForm);
    await act(() => page().setMixedPortText("8e3"));
    await act(async () => initial.resolve(defaults));
    expect(page().mixedPortText).toBe("8e3");
    await act(() => page().commitPortField("mixed_port"));
    expect(ipc.patchAppSettings).not.toHaveBeenCalled();
    expect(page().mixedPortText).toBe("7890");
  });

  it("saves a port changed back while its first patch is pending", async () => {
    const first = deferred<ipc.AppSettings>();
    const second = deferred<ipc.AppSettings>();
    vi.mocked(ipc.patchAppSettings)
      .mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    const page = await mountHook(useSettingsForm);
    await act(() => page().setMixedPortText("8123"));
    await act(() => page().commitPortField("mixed_port"));
    await act(() => page().setMixedPortText("7890"));
    await act(() => page().commitPortField("mixed_port"));
    expect(ipc.patchAppSettings).toHaveBeenLastCalledWith({ mixed_port: 7890 });
    await act(async () => first.resolve({ ...defaults, mixed_port: 8123 }));
    expect(page().mixedPortText).toBe("7890");
    await act(async () => second.resolve(defaults));
    expect(page().mixedPortText).toBe("7890");
  });

  it("discarding a LAN confirmation forgets unsaved credentials and never enables sharing", async () => {
    const page = await mountHook(useSettingsForm);
    await act(() => page().handleToggleAllowLan(true));
    await act(() => {
      page().setLanUsername("guest");
      page().setLanPassword("draft");
      page().toggleLanPasswordVisible();
    });
    await act(() => page().setLanConfirmOpen(false));
    await act(() => page().handleToggleAllowLan(true));
    expect(page().lanPassword).toBe("");
    expect(page().lanUsername).toBe("");
    expect(page().lanPasswordVisible).toBe(false);
    expect(page().allowLan).toBe(false);
    expect(ipc.patchAppSettings).not.toHaveBeenCalled();
  });

  it("validates LAN credentials, applies once and re-masks the inline password", async () => {
    const page = await mountHook(useSettingsForm);
    await act(() => page().handleToggleAllowLan(true));
    expect(await page().handleConfirmEnableLan()).toBe(false);
    expect(ipc.patchAppSettings).not.toHaveBeenCalled();
    await act(() => {
      page().setLanUsername("guest");
      page().setLanPassword("draft");
      page().toggleLanPasswordVisible();
    });
    await act(async () => {
      await Promise.all([page().handleConfirmEnableLan(), page().handleConfirmEnableLan()]);
    });
    expect(ipc.patchAppSettings).toHaveBeenCalledTimes(1);
    expect(page().lanPasswordVisible).toBe(false);
    expect(page().allowLan).toBe(true);
    expect(page().lanConfirmOpen).toBe(false);
  });
});
