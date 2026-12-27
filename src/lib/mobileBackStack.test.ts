import { afterEach, describe, expect, it, vi } from "vitest";
import {
  deferOverlayHistoryPop,
  mobileBackStack,
  pushOverlayBackHandler,
  syncTabBackHistory,
} from "./mobileBackStack";

type PopListener = () => void;

function createMockWindow(asyncBack = false) {
  const stack: Array<unknown> = [null];
  let idx = 0;
  const listeners = new Set<PopListener>();

  const pop = () => {
    if (idx > 0) {
      idx -= 1;
      for (const fn of [...listeners]) fn();
    }
  };

  const mockWin = {
    history: {
      get state() {
        return stack[idx];
      },
      replaceState(state: unknown) {
        stack[idx] = state;
      },
      pushState(state: unknown) {
        stack.splice(idx + 1);
        stack.push(state);
        idx = stack.length - 1;
      },
      back() {
        if (asyncBack) queueMicrotask(pop);
        else pop();
      },
    },
    addEventListener(event: string, fn: PopListener) {
      if (event === "popstate") listeners.add(fn);
    },
    removeEventListener(event: string, fn: PopListener) {
      if (event === "popstate") listeners.delete(fn);
    },
    getStackLength() {
      return idx + 1;
    },
  };

  Object.defineProperty(globalThis, "window", {
    value: mockWin,
    configurable: true,
    writable: true,
  });

  return mockWin;
}

describe("mobileBackStack", () => {
  afterEach(() => {
    mobileBackStack._resetForTests();
    vi.restoreAllMocks();
  });

  it("closes nested overlays in LIFO order before returning from sub-tab to dashboard", () => {
    const win = createMockWindow();
    const returned = vi.fn();
    const closedDrawer = vi.fn();
    const closedConfirm = vi.fn();

    syncTabBackHistory("dashboard", returned);
    syncTabBackHistory("proxies", returned);
    expect(win.getStackLength()).toBe(2);

    pushOverlayBackHandler("drawer", closedDrawer);
    pushOverlayBackHandler("confirm", closedConfirm);
    expect(mobileBackStack.getOverlayDepth()).toBe(2);

    // First Android back closes topmost confirm sheet
    win.history.back();
    expect(closedConfirm).toHaveBeenCalledTimes(1);
    expect(closedDrawer).not.toHaveBeenCalled();
    expect(returned).not.toHaveBeenCalled();

    // Second back closes drawer
    win.history.back();
    expect(closedDrawer).toHaveBeenCalledTimes(1);
    expect(returned).not.toHaveBeenCalled();

    // Third back navigates back from proxies to dashboard
    win.history.back();
    expect(returned).toHaveBeenCalledTimes(1);
    expect(win.getStackLength()).toBe(1);
  });

  it("cleans history cleanly when overlay is dismissed via UI button without firing onBack", () => {
    const win = createMockWindow();
    const onBack = vi.fn();

    syncTabBackHistory("dashboard", vi.fn());
    const release = pushOverlayBackHandler("sheet-1", onBack);
    expect(win.getStackLength()).toBe(2);

    release();
    expect(onBack).not.toHaveBeenCalled();
    expect(mobileBackStack.getOverlayDepth()).toBe(0);
    expect(win.getStackLength()).toBe(1);
  });

  it("replaces sub-tab state so switching multiple tabs returns to dashboard in one swipe", () => {
    const win = createMockWindow();
    const returned = vi.fn();

    syncTabBackHistory("dashboard", returned);
    syncTabBackHistory("proxies", returned);
    syncTabBackHistory("rules", returned);
    syncTabBackHistory("settings", returned);
    expect(win.getStackLength()).toBe(2);

    win.history.back();
    expect(returned).toHaveBeenCalledTimes(1);
    expect(win.getStackLength()).toBe(1);
  });

  it("handles switching from dashboard to sub-tab while drawer overlay is closing without losing back stack", () => {
    const win = createMockWindow();
    const returned = vi.fn();
    const closedDrawer = vi.fn();

    syncTabBackHistory("dashboard", returned);
    const releaseDrawer = pushOverlayBackHandler("nav-drawer", closedDrawer);
    // User taps Settings inside open drawer -> tab changes before drawer finishes closing
    syncTabBackHistory("settings", returned);
    releaseDrawer();

    expect(mobileBackStack.getOverlayDepth()).toBe(0);
    expect(win.getStackLength()).toBe(2);

    win.history.back();
    expect(returned).toHaveBeenCalledTimes(1);
    expect(win.getStackLength()).toBe(1);
  });

  it("waits for asynchronous popstate before updating the tab beneath a dismissed sheet", async () => {
    const win = createMockWindow(true);
    const returned = vi.fn();
    syncTabBackHistory("proxies", returned);
    const release = pushOverlayBackHandler("menu", vi.fn());
    release();
    syncTabBackHistory("rules", returned);
    await Promise.resolve();
    expect(win.history.state).toEqual({ __novaTab: "rules" });
    expect(win.getStackLength()).toBe(2);
    win.history.back();
    await Promise.resolve();
    expect(returned).toHaveBeenCalledOnce();
    expect(win.getStackLength()).toBe(1);
  });

  it("retains a replacement sheet opened while the previous history.back is pending", async () => {
    const win = createMockWindow(true);
    const closed = vi.fn();
    syncTabBackHistory("dashboard", vi.fn());
    const release = pushOverlayBackHandler("node-menu", vi.fn());
    release();
    pushOverlayBackHandler("node-editor", closed);
    await Promise.resolve();
    expect(win.history.state).toEqual({ __novaOverlay: "node-editor" });
    expect(closed).not.toHaveBeenCalled();
    win.history.back();
    await Promise.resolve();
    expect(closed).toHaveBeenCalledOnce();
    expect(win.getStackLength()).toBe(1);
  });

  it("drops both drawer and previous sub-tab entries on a jump home", async () => {
    const win = createMockWindow(true);
    const returned = vi.fn();
    syncTabBackHistory("settings", returned);
    const release = pushOverlayBackHandler("nav-drawer", vi.fn());
    syncTabBackHistory("dashboard", returned);
    release();
    await Promise.resolve();
    await Promise.resolve();
    expect(win.getStackLength()).toBe(1);
    expect(returned).not.toHaveBeenCalled();
  });

  it("keeps a native Android drawer handoff independent of browser history", () => {
    const win = createMockWindow();
    window.NovaAndroidTheme = {};
    syncTabBackHistory("rules", vi.fn());
    const release = pushOverlayBackHandler("drawer", vi.fn());
    deferOverlayHistoryPop("drawer");
    release();
    const close = vi.fn();
    pushOverlayBackHandler("skin", close);
    expect(window.__novaHandleAndroidBack?.()).toBe(true);
    expect(close).toHaveBeenCalledOnce();
    expect(win.getStackLength()).toBe(1);
    expect(win.history.state).toBeNull();
  });

  it("exposes synchronous Android native back handler returning false only on bare dashboard", () => {
    createMockWindow();
    const returned = vi.fn();
    const closedSheet = vi.fn();

    syncTabBackHistory("dashboard", returned);
    expect(window.__novaHandleAndroidBack?.()).toBe(false);

    const releaseDrawer = pushOverlayBackHandler("nav-drawer", vi.fn());
    syncTabBackHistory("settings", returned);
    releaseDrawer();

    pushOverlayBackHandler("sheet-1", closedSheet);
    expect(window.__novaHandleAndroidBack?.()).toBe(true);
    expect(closedSheet).toHaveBeenCalledTimes(1);
    expect(returned).not.toHaveBeenCalled();

    expect(window.__novaHandleAndroidBack?.()).toBe(true);
    expect(returned).toHaveBeenCalledTimes(1);

    expect(window.__novaHandleAndroidBack?.()).toBe(false);
  });

  it("retains overlay on stack when onBack returns false (e.g. ConfirmSheet submitting) (F-13)", () => {
    const win = createMockWindow();
    const returned = vi.fn();
    let submitting = true;
    const onSheetBack = vi.fn(() => {
      if (submitting) return false;
      return true;
    });

    syncTabBackHistory("dashboard", returned);
    syncTabBackHistory("proxies", returned);
    pushOverlayBackHandler("confirm-sheet", onSheetBack);
    expect(mobileBackStack.getOverlayDepth()).toBe(1);

    // Press back while submitting: consumed, but NOT popped from stack!
    expect(window.__novaHandleAndroidBack?.()).toBe(true);
    expect(onSheetBack).toHaveBeenCalledTimes(1);
    expect(mobileBackStack.getOverlayDepth()).toBe(1);
    expect(returned).not.toHaveBeenCalled();

    // Browser popstate while submitting also retains entry and restores history
    win.history.back();
    expect(onSheetBack).toHaveBeenCalledTimes(2);
    expect(mobileBackStack.getOverlayDepth()).toBe(1);

    // Once submission completes, back pops the overlay cleanly
    submitting = false;
    expect(window.__novaHandleAndroidBack?.()).toBe(true);
    expect(onSheetBack).toHaveBeenCalledTimes(3);
    expect(mobileBackStack.getOverlayDepth()).toBe(0);

    // Next back returns to dashboard
    expect(window.__novaHandleAndroidBack?.()).toBe(true);
    expect(returned).toHaveBeenCalledTimes(1);
  });

  it("replaces drawer history entry atomically when handing off to SkinPickerModal", () => {
    const win = createMockWindow();
    const returned = vi.fn();
    const closedDrawer = vi.fn();
    const closedSkinPicker = vi.fn();

    syncTabBackHistory("dashboard", returned);
    const releaseDrawer = pushOverlayBackHandler("nav-drawer", closedDrawer);
    expect(win.getStackLength()).toBe(2);

    deferOverlayHistoryPop("nav-drawer");
    releaseDrawer();
    expect(win.getStackLength()).toBe(2);

    pushOverlayBackHandler("sheet-skin", closedSkinPicker);
    expect(win.getStackLength()).toBe(2);
    expect(win.history.state).toEqual({ __novaOverlay: "sheet-skin" });
    expect(mobileBackStack.getOverlayDepth()).toBe(1);

    win.history.back();
    expect(closedSkinPicker).toHaveBeenCalledTimes(1);
    expect(closedDrawer).not.toHaveBeenCalled();
    expect(win.getStackLength()).toBe(1);
  });
});
