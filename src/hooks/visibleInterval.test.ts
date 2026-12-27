import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readIsVisible, visibleInterval } from "./usePageVisibility";

const native = vi.hoisted(() => ({
  listen: vi.fn(),
  isVisible: vi.fn(),
  stop: vi.fn(),
}));

vi.mock("@tauri-apps/api/event", () => ({ listen: native.listen }));
vi.mock("@tauri-apps/api/window", () => ({ getCurrentWindow: () => native }));

describe("foreground polling", () => {
  let doc: EventTarget & { visibilityState: string };
  const disposers: Array<() => void> = [];
  const poll = vi.fn();
  function setDocumentState(state: string) {
    doc.visibilityState = state;
    doc.dispatchEvent(new Event("visibilitychange"));
  }

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
    doc = Object.assign(new EventTarget(), { visibilityState: "visible" });
    vi.stubGlobal("document", doc);
    vi.stubGlobal("window", new EventTarget());
  });

  afterEach(() => {
    disposers.splice(0).forEach((stop) => stop());
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it.each([1000, 2500, 10000])("cancels %i ms polling while hidden and resumes only once", (ms) => {
    disposers.push(visibleInterval(poll, ms));
    vi.advanceTimersByTime(ms);
    expect(poll).toHaveBeenCalledTimes(1);
    setDocumentState("hidden");
    window.dispatchEvent(new Event("focus"));
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(60000);
    expect(poll).toHaveBeenCalledTimes(1);
    setDocumentState("visible");
    window.dispatchEvent(new Event("focus"));
    window.dispatchEvent(new Event("blur"));
    vi.advanceTimersByTime(ms);
    expect(poll).toHaveBeenCalledTimes(2);
  });

  it("does not create a timer when mounted hidden or after cleanup", () => {
    setDocumentState("hidden");
    const dispose = visibleInterval(poll, 1000);
    expect(vi.getTimerCount()).toBe(0);
    dispose();
    setDocumentState("visible");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("shares tray events across timers and ignores an older startup snapshot", async () => {
    Object.assign(window, { __TAURI_INTERNALS__: {} });
    native.listen.mockResolvedValue(native.stop);
    native.isVisible.mockResolvedValue(true);
    disposers.push(visibleInterval(poll, 1000), visibleInterval(poll, 2500));
    await Promise.resolve();
    expect(native.listen).toHaveBeenCalledTimes(1);
    const event = native.listen.mock.calls[0][1];
    event({ payload: false });
    await Promise.resolve();
    expect(readIsVisible()).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
    setDocumentState("hidden");
    event({ payload: true });
    expect(vi.getTimerCount()).toBe(0);
    setDocumentState("visible");
    expect(vi.getTimerCount()).toBe(2);
    disposers.pop()?.();
    expect(native.stop).not.toHaveBeenCalled();
    disposers.pop()?.();
    expect(native.stop).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("waits for the first desktop snapshot before starting a foreground timer", async () => {
    Object.assign(window, { __TAURI_INTERNALS__: {} });
    native.listen.mockResolvedValue(native.stop);
    let resolve!: (value: boolean) => void;
    native.isVisible.mockReturnValueOnce(new Promise<boolean>((done) => { resolve = done; }));
    disposers.push(visibleInterval(poll, 1000));
    await vi.advanceTimersByTimeAsync(15000);
    expect(vi.getTimerCount()).toBe(0);
    expect(poll).not.toHaveBeenCalled();
    resolve(true);
    await vi.advanceTimersByTimeAsync(1000);
    expect(poll).toHaveBeenCalledTimes(1);
  });

  it("ignores a late startup error after a native tray event", async () => {
    Object.assign(window, { __TAURI_INTERNALS__: {} });
    native.listen.mockResolvedValue(native.stop);
    native.isVisible.mockRejectedValueOnce(new Error("window unavailable"));
    disposers.push(visibleInterval(poll, 1000));
    await Promise.resolve();
    native.listen.mock.calls[0][1]({ payload: false });
    await vi.advanceTimersByTimeAsync(5000);
    expect(readIsVisible()).toBe(false);
    expect(poll).not.toHaveBeenCalled();
  });

  it("discards startup results from a previous mount", async () => {
    Object.assign(window, { __TAURI_INTERNALS__: {} });
    native.listen.mockResolvedValue(native.stop);
    let resolve!: (value: boolean) => void;
    native.isVisible
      .mockReturnValueOnce(new Promise<boolean>((done) => { resolve = done; }))
      .mockResolvedValueOnce(false);
    const stop = visibleInterval(poll, 1000);
    await Promise.resolve();
    stop();
    disposers.push(visibleInterval(poll, 1000));
    await vi.advanceTimersByTimeAsync(0);
    resolve(true);
    await vi.advanceTimersByTimeAsync(5000);
    expect(poll).not.toHaveBeenCalled();
  });

  it("stops timers on start-to-tray even if the document is visible", async () => {
    Object.assign(window, { __TAURI_INTERNALS__: {} });
    native.listen.mockResolvedValue(native.stop);
    native.isVisible.mockResolvedValue(false);
    disposers.push(visibleInterval(poll, 1000));
    await vi.advanceTimersByTimeAsync(60000);
    expect(poll).not.toHaveBeenCalled();
  });

  it("uses document visibility on Android without desktop IPC", () => {
    Object.assign(window, { __TAURI_INTERNALS__: {}, NovaAndroidTheme: {} });
    disposers.push(visibleInterval(poll, 1000));
    expect(native.listen).not.toHaveBeenCalled();
    setDocumentState("hidden");
    vi.advanceTimersByTime(5000);
    expect(poll).not.toHaveBeenCalled();
    setDocumentState("visible");
    vi.advanceTimersByTime(1000);
    expect(poll).toHaveBeenCalledTimes(1);
  });

  it("falls back to document visibility if native subscription is unavailable", async () => {
    Object.assign(window, { __TAURI_INTERNALS__: {} });
    native.listen.mockRejectedValueOnce(new Error("window unavailable"));
    disposers.push(visibleInterval(poll, 1000));
    await vi.advanceTimersByTimeAsync(1000);
    setDocumentState("hidden");
    await vi.advanceTimersByTimeAsync(10000);
    expect(poll).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("releases late native subscriptions after unmount", async () => {
    Object.assign(window, { __TAURI_INTERNALS__: {} });
    native.listen.mockResolvedValue(native.stop);
    const dispose = visibleInterval(poll, 1000);
    dispose();
    await Promise.resolve();
    expect(native.stop).toHaveBeenCalledOnce();
    expect(native.isVisible).not.toHaveBeenCalled();
  });

  it("self-heals visibility when an OS window restores from tray without a tray IPC event", async () => {
    Object.assign(window, { __TAURI_INTERNALS__: {} });
    native.listen.mockResolvedValue(native.stop);
    native.isVisible.mockResolvedValueOnce(false);
    disposers.push(visibleInterval(poll, 1000));
    await vi.advanceTimersByTimeAsync(0);
    expect(readIsVisible()).toBe(false);
    expect(vi.getTimerCount()).toBe(0);

    // Spurious focus while OS window is still hidden must NOT wake timers
    native.isVisible.mockResolvedValueOnce(false);
    window.dispatchEvent(new Event("focus"));
    await vi.advanceTimersByTimeAsync(2000);
    expect(readIsVisible()).toBe(false);
    expect(poll).not.toHaveBeenCalled();

    // OS restores window (e.g. Dock reopen / window manager restore) and dispatches focus
    native.isVisible.mockResolvedValueOnce(true);
    window.dispatchEvent(new Event("focus"));
    await vi.advanceTimersByTimeAsync(0);
    expect(readIsVisible()).toBe(true);
    await vi.advanceTimersByTimeAsync(1000);
    expect(poll).toHaveBeenCalledTimes(1);
  });
});
