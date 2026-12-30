import { beforeEach, describe, expect, it, vi } from "vitest";
import { useAppStore } from "../stores/appStore";
import * as ipc from "./ipc";
import { readClipboardText, writeClipboardText } from "./clipboard";

vi.mock("./ipc", () => ({
  readNativeClipboardText: vi.fn(),
  writeNativeClipboardText: vi.fn(),
}));

describe("clipboard mobile bridge", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useAppStore.setState({ platformInfo: null });
  });

  it("uses native clipboard bridge on iOS", async () => {
    useAppStore.setState({
      platformInfo: {
        os: "ios",
        arch: "aarch64",
        is_mobile: true,
        supports_system_proxy: false,
        supports_autostart: false,
        supports_tray: false,
        supports_screen_qr: false,
        supports_core_update: false,
        supports_tun: true,
        distro: null,
        supports_linux_setcap: false,
        is_debug_build: false,
        build_channel: "release",
        distribution_channel: "ios",
        supports_in_app_update: false,
      },
    });
    vi.mocked(ipc.readNativeClipboardText).mockResolvedValueOnce("vless://ios-test");
    vi.mocked(ipc.writeNativeClipboardText).mockResolvedValueOnce(undefined);

    expect(await readClipboardText()).toBe("vless://ios-test");
    await writeClipboardText("copied-on-ios");
    expect(ipc.readNativeClipboardText).toHaveBeenCalledTimes(1);
    expect(ipc.writeNativeClipboardText).toHaveBeenCalledWith("copied-on-ios");
  });

  it("uses native clipboard bridge on Android", async () => {
    useAppStore.setState({
      platformInfo: {
        os: "android",
        arch: "aarch64",
        is_mobile: true,
        supports_system_proxy: false,
        supports_autostart: false,
        supports_tray: false,
        supports_screen_qr: false,
        supports_core_update: false,
        supports_tun: true,
        distro: null,
        supports_linux_setcap: false,
        is_debug_build: false,
        build_channel: "release",
        distribution_channel: "standard",
        supports_in_app_update: true,
      },
    });
    vi.mocked(ipc.readNativeClipboardText).mockResolvedValueOnce("ss://android-test");
    expect(await readClipboardText()).toBe("ss://android-test");
    expect(ipc.readNativeClipboardText).toHaveBeenCalledTimes(1);
  });
});
