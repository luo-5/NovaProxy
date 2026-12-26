import { afterEach, describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { redactSensitiveText, sanitizeFrontendDiagnosticText } from "./diagnosticText";
import { getAppSettings, logFrontendEvent, setVerboseIpcLoggingEnabled } from "./ipc";
import { toast, useToastStore } from "./toastStore";
import { INITIAL_APP_UPDATE_UI_STATE, reduceAppUpdateProgress } from "./appUpdater";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke, addPluginListener: vi.fn() }));

afterEach(() => {
  toast.clear();
  setVerboseIpcLoggingEnabled(false);
  invoke.mockReset();
});

describe("frontend data minimization", () => {
  it.each([
    "https://user:sample-value@example.test/sub/sample-value?token=sample-value#sample-value",
    "socks5://sample-value@example.test:1080",
    "backup_passphrase='sample-value with spaces'",
    "备份口令：sample-value with spaces",
    "clashApiSecret: sample-value",
    "subscriptionToken=sample-value",
    '{"private_key":"sample-value","password":"sample-value"}',
    "-----BEGIN OPENSSH PRIVATE KEY-----\nsample-value\n-----END OPENSSH PRIVATE KEY-----",
  ])("removes sensitive values from %s", (text) => {
    const clean = redactSensitiveText(text);
    expect(clean).not.toContain("sample-value");
    expect(clean).toContain("***REDACTED***");
    expect(redactSensitiveText(clean)).toBe(clean);
  });

  it("does not serialize structured rejection data", () => {
    expect(redactSensitiveText(["sample-value"])).toBe("***REDACTED***");
  });

  it("redacts UUIDs and preserves the text of ordinary messages", () => {
    expect(redactSensitiveText("节点 01234567-89ab-cdef-0123-456789abcdef")).toBe("节点 ***UUID***");
    const message = "连接已关闭，密码长度不足。";
    expect(redactSensitiveText(message)).toBe(message);
  });

  it("does not split a surrogate pair at the diagnostic length limit", () => {
    const prefix = "字".repeat(399);
    expect(sanitizeFrontendDiagnosticText(prefix + "🌍")).toBe(prefix);
  });

  it("keeps raw exceptions out of the render fallback and copied stack", () => {
    const state = ErrorBoundary.getDerivedStateFromError(new Error("passphrase=sample-value"));
    expect(JSON.stringify(state)).not.toContain("sample-value");
  });

  it("redacts the toast and accessibility announcement before storing either", () => {
    toast.error("备份口令：sample-value");
    const state = useToastStore.getState();
    expect(state.items[0].message).not.toContain("sample-value");
    expect(state.announcement?.text).toEqual(state.items[0].message);
  });

  it("redacts the updater failure state", () => {
    const state = reduceAppUpdateProgress(INITIAL_APP_UPDATE_UI_STATE, {
      stage: "failed", downloaded_bytes: 0, total_bytes: null, percent: null,
      message: "Failed https://example.test/sub/sample-value",
    });
    expect(state.error).not.toContain("sample-value");
  });

  it("redacts frontend events before they cross IPC", async () => {
    invoke.mockResolvedValueOnce(undefined);
    await logFrontendEvent("warn", "test", "password=sample-value");
    expect(invoke).toHaveBeenCalledWith("log_frontend_event", {
      level: "warn", component: "test", message: "password=***REDACTED***",
    });
  });

  it.each([true, false])("redacts rejected IPC values with verbose mode %s", async (verbose) => {
    setVerboseIpcLoggingEnabled(verbose);
    invoke.mockRejectedValueOnce("clash_api_secret=sample-value");
    await expect(getAppSettings()).rejects.toBe("clash_api_secret=***REDACTED***");
    expect(invoke).toHaveBeenCalledTimes(verbose ? 2 : 1);
    expect(JSON.stringify(invoke.mock.calls)).not.toContain("sample-value");
  });
});
