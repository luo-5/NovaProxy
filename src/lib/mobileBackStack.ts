import type { NavTab } from "../stores/appStore";

interface OverlayEntry {
  id: string;
  onBack: () => boolean | void;
}

interface NovaHistoryState {
  __novaBase?: boolean;
  __novaTab?: NavTab;
  __novaOverlay?: string;
}

declare global {
  interface Window {
    __novaHandleAndroidBack?: () => boolean;
    NovaAndroidTheme?: {
      setLightTheme?: (isLight: boolean) => void;
    };
  }
}

class MobileBackStackController {
  private overlayStack: OverlayEntry[] = [];
  private returnToDashboardCb: (() => void) | null = null;
  private currentTab: NavTab = "dashboard";
  private suppressPopCount = 0;
  private pendingHandoffId: string | null = null;
  private handoffSlotAvailable = false;
  private handoffBackTimer: ReturnType<typeof setTimeout> | null = null;
  private initialized = false;

  private clearPendingHandoffTimer() {
    if (this.handoffBackTimer !== null) {
      clearTimeout(this.handoffBackTimer);
      this.handoffBackTimer = null;
    }
    this.handoffSlotAvailable = false;
  }

  public deferNextOverlayPop(id: string) {
    this.pendingHandoffId = id;
  }

  private isAndroidNativeBridge(): boolean {
    return typeof window !== "undefined" && typeof window.NovaAndroidTheme !== "undefined";
  }

  private ensureInitialized() {
    if (this.initialized || typeof window === "undefined") return;
    this.initialized = true;
    window.__novaHandleAndroidBack = () => this.handleNativeBack();
    if (this.isAndroidNativeBridge()) {
      return;
    }
    try {
      const state = window.history.state as NovaHistoryState | null;
      if (!state || (!state.__novaBase && !state.__novaTab && !state.__novaOverlay)) {
        window.history.replaceState({ __novaBase: true } satisfies NovaHistoryState, "");
      }
    } catch {
      // Ignore restricted history environments
    }
    window.addEventListener("popstate", this.handlePopState);
  }

  /**
   * Synchronous back handler invoked directly by MainActivity.kt OnBackPressedCallback
   * (zero WebView.canGoBack / history.pushState race conditions).
   * Returns true if back was consumed (closed an overlay or returned to dashboard);
   * returns false when already on dashboard with no overlays so Android backgrounds the task.
   */
  public handleNativeBack(): boolean {
    if (this.overlayStack.length > 0) {
      const top = this.overlayStack[this.overlayStack.length - 1];
      const result = top.onBack();
      if (result !== false) {
        const idx = this.overlayStack.lastIndexOf(top);
        if (idx !== -1) {
          this.overlayStack.splice(idx, 1);
        }
      }
      return true;
    }

    if (this.currentTab !== "dashboard" && this.returnToDashboardCb) {
      this.currentTab = "dashboard";
      this.returnToDashboardCb();
      return true;
    }

    return false;
  }

  private handlePopState = () => {
    if (this.suppressPopCount > 0) {
      this.suppressPopCount -= 1;
      return;
    }

    const beforeLen = this.overlayStack.length;
    const topBefore = beforeLen > 0 ? this.overlayStack[beforeLen - 1] : null;
    this.handleNativeBack();
    // If the overlay refused to close (e.g. ConfirmSheet is submitting), restore the popped browser history entry
    if (
      topBefore &&
      this.overlayStack.length === beforeLen &&
      this.overlayStack[this.overlayStack.length - 1] === topBefore &&
      typeof window !== "undefined" &&
      !this.isAndroidNativeBridge()
    ) {
      try {
        window.history.pushState(
          { __novaOverlay: topBefore.id } satisfies NovaHistoryState,
          ""
        );
      } catch {
        // Ignore history API failures
      }
    }
  };

  private ensureSubTabHistoryEntry() {
    if (typeof window === "undefined" || this.isAndroidNativeBridge()) return;
    if (this.currentTab === "dashboard" || this.overlayStack.length > 0) return;
    try {
      const state = window.history.state as NovaHistoryState | null;
      if (state?.__novaTab) {
        window.history.replaceState({ __novaTab: this.currentTab } satisfies NovaHistoryState, "");
      } else {
        window.history.pushState({ __novaTab: this.currentTab } satisfies NovaHistoryState, "");
      }
    } catch {
      // Ignore history API failures
    }
  }

  public syncTab(tab: NavTab, onReturnDashboard: () => void) {
    this.ensureInitialized();
    this.returnToDashboardCb = onReturnDashboard;
    const prev = this.currentTab;
    this.currentTab = tab;

    if (typeof window === "undefined" || this.isAndroidNativeBridge()) return;
    try {
      const state = window.history.state as NovaHistoryState | null;
      if (tab === "dashboard") {
        if (prev !== "dashboard" && state?.__novaTab && this.overlayStack.length === 0) {
          this.suppressPopCount += 1;
          window.history.back();
        }
        return;
      }

      if (this.overlayStack.length > 0) {
        return;
      }

      this.ensureSubTabHistoryEntry();
    } catch {
      // Ignore history API failures
    }
  }

  public pushOverlay(id: string, onBack: () => boolean | void): () => void {
    this.ensureInitialized();
    const entry: OverlayEntry = { id, onBack };
    this.overlayStack.push(entry);

    const claimHandoff = this.handoffSlotAvailable;
    if (claimHandoff) {
      this.clearPendingHandoffTimer();
    }

    if (typeof window !== "undefined" && !this.isAndroidNativeBridge()) {
      try {
        if (claimHandoff) {
          window.history.replaceState({ __novaOverlay: id } satisfies NovaHistoryState, "");
        } else {
          window.history.pushState({ __novaOverlay: id } satisfies NovaHistoryState, "");
        }
      } catch {
        // Ignore history API failures
      }
    }

    let cleaned = false;
    return () => {
      if (cleaned) return;
      cleaned = true;
      if (this.pendingHandoffId === id) {
        this.pendingHandoffId = null;
        const idx = this.overlayStack.lastIndexOf(entry);
        if (idx === -1) {
          return;
        }
        this.overlayStack.splice(idx, 1);
        if (typeof window !== "undefined" && !this.isAndroidNativeBridge()) {
          const state = window.history.state as NovaHistoryState | null;
          if (state?.__novaOverlay === id) {
            this.clearPendingHandoffTimer();
            this.handoffSlotAvailable = true;
            this.handoffBackTimer = setTimeout(() => {
              this.clearPendingHandoffTimer();
              try {
                const latest = window.history.state as NovaHistoryState | null;
                if (latest?.__novaOverlay === id && this.overlayStack.length === 0) {
                  this.suppressPopCount += 1;
                  window.history.back();
                }
                if (this.overlayStack.length === 0 && this.currentTab !== "dashboard") {
                  this.ensureSubTabHistoryEntry();
                }
              } catch {
                // Ignore history API failures
              }
            }, 50);
          }
        }
        return;
      }

      const idx = this.overlayStack.lastIndexOf(entry);
      if (idx === -1) {
        // Already popped via browser/Android back gesture
        return;
      }
      this.overlayStack.splice(idx, 1);

      if (typeof window !== "undefined" && !this.isAndroidNativeBridge()) {
        try {
          const state = window.history.state as NovaHistoryState | null;
          if (state?.__novaOverlay === id) {
            this.suppressPopCount += 1;
            window.history.back();
          }
          // If the user switched from Dashboard to a sub-tab while this overlay (e.g. drawer)
          // was still open, ensure the sub-tab history entry exists now that overlays drained.
          if (this.overlayStack.length === 0 && this.currentTab !== "dashboard") {
            this.ensureSubTabHistoryEntry();
          }
        } catch {
          // Ignore history API failures
        }
      }
    };
  }

  public getOverlayDepth(): number {
    return this.overlayStack.length;
  }

  /** Test helper to reset singleton controller state cleanly. */
  public _resetForTests() {
    this.clearPendingHandoffTimer();
    this.pendingHandoffId = null;
    if (typeof window !== "undefined" && this.initialized) {
      window.removeEventListener("popstate", this.handlePopState);
      delete window.__novaHandleAndroidBack;
    }
    this.overlayStack = [];
    this.returnToDashboardCb = null;
    this.currentTab = "dashboard";
    this.suppressPopCount = 0;
    this.initialized = false;
  }
}

export const mobileBackStack = new MobileBackStackController();

export function pushOverlayBackHandler(
  id: string,
  onBack: () => boolean | void
): () => void {
  return mobileBackStack.pushOverlay(id, onBack);
}

export function deferOverlayHistoryPop(id: string): void {
  mobileBackStack.deferNextOverlayPop(id);
}

export function syncTabBackHistory(tab: NavTab, onReturnDashboard: () => void): void {
  mobileBackStack.syncTab(tab, onReturnDashboard);
}
