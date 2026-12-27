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
  private historyBackPending = false;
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
    if (this.historyBackPending) {
      this.historyBackPending = false;
    } else if (this.handoffSlotAvailable) {
      this.clearPendingHandoffTimer();
    } else {
      this.handleNativeBack();
    }
    // Restore a refused dismissal or apply tab/sheet changes that arrived during back().
    this.syncBrowserHistory();
  };

  private syncBrowserHistory() {
    if (typeof window === "undefined" || this.isAndroidNativeBridge()) return;
    // history.back() is asynchronous. Writing an entry before popstate moves the
    // traversal target and can leave the dismissed overlay in browser history.
    if (this.historyBackPending || this.handoffSlotAvailable) return;
    try {
      const state = window.history.state as NovaHistoryState | null;
      let depth = 0;
      if (state?.__novaOverlay) {
        const index = this.overlayStack.findIndex((entry) => entry.id === state.__novaOverlay);
        if (index < 0) {
          this.historyBackPending = true;
          window.history.back();
          return;
        }
        depth = index + 1;
      } else if (this.currentTab === "dashboard") {
        if (state?.__novaTab) {
          this.historyBackPending = true;
          window.history.back();
          return;
        }
      } else if (state?.__novaTab !== this.currentTab) {
        const tab = { __novaTab: this.currentTab } satisfies NovaHistoryState;
        if (state?.__novaTab) window.history.replaceState(tab, "");
        else window.history.pushState(tab, "");
      }

      for (const { id } of this.overlayStack.slice(depth)) {
        window.history.pushState({ __novaOverlay: id } satisfies NovaHistoryState, "");
      }
    } catch {
      this.historyBackPending = false;
    }
  }

  public syncTab(tab: NavTab, onReturnDashboard: () => void) {
    this.ensureInitialized();
    this.returnToDashboardCb = onReturnDashboard;
    this.currentTab = tab;
    this.syncBrowserHistory();
  }

  public pushOverlay(id: string, onBack: () => boolean | void): () => void {
    this.ensureInitialized();
    const entry: OverlayEntry = { id, onBack };
    this.overlayStack.push(entry);

    if (this.handoffSlotAvailable) {
      this.clearPendingHandoffTimer();
      try {
        window.history.replaceState({ __novaOverlay: id } satisfies NovaHistoryState, "");
      } catch {
        this.syncBrowserHistory();
      }
    } else {
      this.syncBrowserHistory();
    }

    return () => {
      const idx = this.overlayStack.lastIndexOf(entry);
      if (idx === -1) return; // Already released or popped via a back gesture.
      this.overlayStack.splice(idx, 1);

      if (this.pendingHandoffId === id) {
        this.pendingHandoffId = null;
        if (typeof window !== "undefined" && !this.isAndroidNativeBridge()) {
          const state = window.history.state as NovaHistoryState | null;
          if (state?.__novaOverlay === id) {
            this.clearPendingHandoffTimer();
            this.handoffSlotAvailable = true;
            this.handoffBackTimer = setTimeout(() => {
              this.clearPendingHandoffTimer();
              this.syncBrowserHistory();
            }, 50);
            return;
          }
        }
      }
      this.syncBrowserHistory();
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
    this.historyBackPending = false;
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
