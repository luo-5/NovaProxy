import { create } from "zustand";
import type {
  AppReleaseCheckResult,
  AppSettings,
  AppUpdateInstallResult,
  AppUpdateProgress,
  CoreStatusInfo,
  PlatformInfo,
  ProxyNode,
  RoutingMode,
} from "../types/bindings";
import {
  cancelAppUpdateDownload as ipcCancelAppUpdateDownload,
  downloadAndInstallAppUpdate as ipcDownloadAndInstallAppUpdate,
  patchAppSettings as ipcPatchAppSettings,
} from "../lib/ipc";
import {
  INITIAL_APP_UPDATE_UI_STATE,
  reduceAppUpdateError,
  reduceAppUpdateInstallResult,
  reduceAppUpdateProgress,
  type AppUpdateUiState,
} from "../lib/appUpdater";
import {
  DEFAULT_UI_THEME,
  normalizeUiTheme,
  type UiThemeId,
} from "../lib/themes";

export type NavTab =
  | "dashboard"
  | "proxies"
  | "subscriptions"
  | "rules"
  | "connections"
  | "logs"
  | "settings";

export interface TrafficPoint {
  time: string;
  up: number;
  down: number;
}

interface AppState {
  currentTab: NavTab;
  setCurrentTab: (tab: NavTab) => void;

  isConnected: boolean;
  setIsConnected: (connected: boolean) => void;

  coreStatus: CoreStatusInfo | null;
  setCoreStatus: (status: CoreStatusInfo | null) => void;

  systemProxy: boolean;
  setSystemProxy: (enabled: boolean) => void;

  tunMode: boolean;
  setTunMode: (enabled: boolean) => void;

  routingMode: RoutingMode;
  setRoutingMode: (mode: RoutingMode) => void;

  theme: "dark" | "light";
  setTheme: (theme: "dark" | "light") => void;

  uiTheme: UiThemeId;
  setUiTheme: (uiTheme: UiThemeId) => void;

  activeNode: ProxyNode | null;
  setActiveNode: (node: ProxyNode | null) => void;

  appSettings: AppSettings | null;
  setAppSettings: (settings: AppSettings) => void;
  patchSettings: (patch: Partial<AppSettings>) => Promise<AppSettings>;

  trafficHistory: TrafficPoint[];
  addTrafficPoint: (up: number, down: number) => void;

  totalTraffic: { up: number; down: number };
  setTotalTraffic: (total: { up: number; down: number }) => void;

  platformInfo: PlatformInfo | null;
  setPlatformInfo: (info: PlatformInfo) => void;

  appUpdateInfo: AppReleaseCheckResult | null;
  setAppUpdateInfo: (info: AppReleaseCheckResult | null) => void;
  appUpdateUi: AppUpdateUiState;
  applyAppUpdateProgress: (progress: AppUpdateProgress) => void;
  startAppUpdate: (useProxy?: boolean) => Promise<AppUpdateInstallResult | null>;
  cancelAppUpdate: () => Promise<void>;
  resetAppUpdateUi: () => void;
}

declare global {
  interface Window {
    NovaAndroidTheme?: {
      setLightTheme?: (isLight: boolean) => void;
    };
  }
}

function getInitialTheme(): "dark" | "light" {
  try {
    if (typeof localStorage !== "undefined") {
      return localStorage.getItem("novaproxy-theme") === "dark" ? "dark" : "light";
    }
  } catch {
    // ignore
  }
  return "light";
}

function getInitialUiTheme(): UiThemeId {
  try {
    if (typeof localStorage !== "undefined") {
      return normalizeUiTheme(localStorage.getItem("novaproxy-ui-theme"));
    }
  } catch {
    // ignore
  }
  return DEFAULT_UI_THEME;
}

function applyUiThemeToDocument(uiTheme: UiThemeId) {
  if (typeof document !== "undefined") {
    document.documentElement.dataset.uiTheme = uiTheme;
  }
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem("novaproxy-ui-theme", uiTheme);
    }
  } catch {
    // ignore
  }
}

function applyThemeToDocument(theme: "dark" | "light") {
  if (typeof document !== "undefined") {
    document.documentElement.classList.toggle("dark", theme === "dark");
    document.documentElement.style.colorScheme = theme === "dark" ? "dark" : "light";
  }
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem("novaproxy-theme", theme);
    }
  } catch {
    // ignore
  }
  try {
    if (typeof window !== "undefined") {
      window.NovaAndroidTheme?.setLightTheme?.(theme === "light");
    }
  } catch {
    // ignore
  }
}

export const useAppStore = create<AppState>((set, get) => ({
  currentTab: "dashboard",
  setCurrentTab: (tab) => set({ currentTab: tab }),

  isConnected: false,
  setIsConnected: (connected) => set({ isConnected: connected }),

  coreStatus: null,
  setCoreStatus: (status) =>
    set((state) => {
      // Settings and Logs can resolve a restart after the supervisor has already
      // reported the result. A completed refill never starts again in-place.
      const current = state.coreStatus;
      if (status?.instance_id != null && current?.instance_id != null &&
          (status.instance_id < current.instance_id ||
           (status.instance_id === current.instance_id && status.ruleset_phase === "fallback_refilling" &&
            (current.ruleset_phase === "refilled_pending_restart" || current.ruleset_phase === "fallback_failed")))) {
        return state;
      }
      return { coreStatus: status, isConnected: status?.lifecycle.state === "running" };
    }),

  systemProxy: false,
  setSystemProxy: (enabled) => set({ systemProxy: enabled }),

  tunMode: false,
  setTunMode: (enabled) => set({ tunMode: enabled }),

  routingMode: "rule",
  setRoutingMode: (mode) => set({ routingMode: mode }),

  theme: getInitialTheme(),
  setTheme: (theme) => {
    applyThemeToDocument(theme);
    set({ theme });
  },

  uiTheme: (() => {
    const initial = getInitialUiTheme();
    applyUiThemeToDocument(initial);
    return initial;
  })(),
  setUiTheme: (uiTheme) => {
    const normalized = normalizeUiTheme(uiTheme);
    applyUiThemeToDocument(normalized);
    set({ uiTheme: normalized });
  },

  activeNode: null,
  setActiveNode: (node) => set({ activeNode: node }),

  appSettings: null,
  setAppSettings: (settings) => set({ appSettings: settings }),
  patchSettings: async (patch) => {
    const saved = await ipcPatchAppSettings(patch);
    set((state) => ({
      appSettings: saved,
      systemProxy: saved.system_proxy,
      tunMode: saved.tun_mode,
      routingMode: saved.routing_mode,
      theme: saved.theme === "light" ? "light" : saved.theme === "dark" ? "dark" : state.theme,
      uiTheme: saved.ui_theme ? normalizeUiTheme(saved.ui_theme) : state.uiTheme,
    }));
    if (saved.theme === "light" || saved.theme === "dark") {
      applyThemeToDocument(saved.theme);
    }
    if (saved.ui_theme) {
      applyUiThemeToDocument(normalizeUiTheme(saved.ui_theme));
    }
    return saved;
  },

  trafficHistory: Array.from({ length: 30 }, (_, i) => ({
    time: `${i}s`,
    up: 0,
    down: 0,
  })),
  addTrafficPoint: (up, down) =>
    set((state) => {
      const now = new Date();
      const timeStr = `${now.getMinutes().toString().padStart(2, "0")}:${now
        .getSeconds()
        .toString()
        .padStart(2, "0")}`;
      const newHistory = [
        ...state.trafficHistory.slice(1),
        { time: timeStr, up, down },
      ];
      return { trafficHistory: newHistory };
    }),

  totalTraffic: { up: 0, down: 0 },
  setTotalTraffic: (total) => set({ totalTraffic: total }),

  platformInfo: null,
  setPlatformInfo: (info) => set({ platformInfo: info }),

  appUpdateInfo: null,
  setAppUpdateInfo: (info) => set({ appUpdateInfo: info }),
  appUpdateUi: INITIAL_APP_UPDATE_UI_STATE,
  applyAppUpdateProgress: (progress) =>
    set((state) => {
      // Terminal events may precede the command reply. Only the reply releases
      // the install lock, and delayed events must not start a new download.
      if (!state.appUpdateUi.running) return state;
      const next = reduceAppUpdateProgress(state.appUpdateUi, progress);
      return next.running ? { appUpdateUi: next } : state;
    }),
  startAppUpdate: async (useProxy) => {
    if (get().appUpdateUi.running) return null;
    set({
      appUpdateUi: {
        running: true,
        stage: "checking",
        downloadedBytes: 0,
        totalBytes: get().appUpdateInfo?.asset_size ?? null,
        percent: null,
        error: null,
        notice: null,
      },
    });
    try {
      const res = await ipcDownloadAndInstallAppUpdate(useProxy);
      set((state) => ({
        appUpdateUi: reduceAppUpdateInstallResult(state.appUpdateUi, res),
      }));
      return res;
    } catch (err) {
      set((state) => ({
        appUpdateUi: reduceAppUpdateError(state.appUpdateUi, err),
      }));
      throw err;
    }
  },
  cancelAppUpdate: async () => {
    try {
      await ipcCancelAppUpdateDownload();
    } catch {
      // ignore cancellation transport errors
    }
  },
  resetAppUpdateUi: () => {
    if (!get().appUpdateUi.running) set({ appUpdateUi: INITIAL_APP_UPDATE_UI_STATE });
  },
}));
