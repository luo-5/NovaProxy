import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider } from "react-i18next";
import { describe, expect, it, vi } from "vitest";
import i18n from "../../i18n";
import { localizeSelectionError } from "../../lib/coreSelection";
import { trackedInvoke } from "../../lib/ipc/transport";
import type { CoreType, SelectionReason } from "../../types/bindings";
import { CoreSelectionHint } from "./CoreSelectionHint";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));

describe("runtime core selection", () => {
  function render(reason?: SelectionReason, upstream: CoreType | null = null, stopped = false, lng = "zh-CN") {
    return renderToStaticMarkup(
      <I18nextProvider i18n={i18n.cloneInstance({ lng })}>
        <CoreSelectionHint status={{
          lifecycle: { state: stopped ? "stopped" : "running" },
          active_core: "sing-box", upstream_core: upstream, selection_reason: reason,
        }} />
      </I18nextProvider>
    );
  }

  it("does not add a healthy, legacy or stopped status label", () => {
    expect(render()).toBe("");
    expect(render({ type: "user_preferred" })).toBe("");
    expect(render({ type: "default_for_protocol" })).toBe("");
    expect(render({ type: "fallback_to_available_core", primary_unavailable: "xray" }, "mihomo", true)).toBe("");
  });

  it("distinguishes a missing core, a transport mismatch and a relay", () => {
    const missing = { type: "fallback_to_available_core", primary_unavailable: "xray" } as const;
    expect(render(missing)).toContain("内核 Xray 不可用，已自动切换至 sing-box");
    expect(render(missing, null, false, "en-US")).toContain("Xray is unavailable. Switched to sing-box automatically.");
    expect(render(undefined, "xray")).toContain("已启用 Xray 上游中继");
    const relay = render({ type: "fallback_from_unsupported_preferred", requested: "sing-box" }, "mihomo");
    expect(relay).toContain("首选内核 sing-box 不支持此节点的协议或传输配置，已启用 Mihomo 上游中继");
    expect(relay).not.toContain("自动切换");
  });

  it("translates capability failures on the IPC error path and still redacts other failures", async () => {
    invoke.mockRejectedValueOnce("core-selection:missing:xray");
    await expect(trackedInvoke("core_start")).rejects.toBe("此节点需要 Xray，当前未安装兼容内核");
    invoke.mockRejectedValueOnce("https://example.invalid/test-secret");
    await expect(trackedInvoke("select_active_node")).rejects.toBe("https://***REDACTED***");
  });

  it("localizes the same bounded engine error codes in startup, switch and update failures", () => {
    const zh = i18n.getFixedT("zh-CN");
    const en = i18n.getFixedT("en-US");
    expect(localizeSelectionError("core-selection:missing:xray,mihomo", zh)).toContain("需要 Xray 或 Mihomo");
    expect(localizeSelectionError("core-selection:download:sing-box", en)).toContain("automatic download failed");
    expect(localizeSelectionError("core-selection:tun", zh)).toContain("TUN 分流");
    expect(localizeSelectionError("core-selection:unsupported", zh)).toContain("没有内核支持");
    expect(localizeSelectionError("core-selection:missing:constructor", zh)).not.toContain("constructor");
    expect(localizeSelectionError("unchanged", en)).toEqual("unchanged");
  });
});
