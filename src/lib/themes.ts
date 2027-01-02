/**
 * Declarative UI theme registry for NovaProxy.
 *
 * How to add a new UI theme in 3 steps:
 * 1. Create `src/styles/themes/<your-theme>.css` defining Light
 *    `[data-ui-theme="<your-theme>"]` and Dark `:root.dark[data-ui-theme="<your-theme>"]`
 *    CSS variable & component overrides, then `@import` it in `src/styles/themes/index.css`.
 * 2. Append metadata below and artwork (or null) in SKIN_ARTWORK. Keep the
 *    boot-time allowlist in public/theme-init.js and scripts/test-browser.cjs in sync.
 * 3. Add matching `settings.uiThemes.<camelCase>.{name,desc,badge}` strings in
 *    `src/i18n/locales/zh-CN.json` and `src/i18n/locales/en-US.json`.
 */
import { SKIN_ARTWORK } from "./skinAssets";

export type UiThemeId = keyof typeof SKIN_ARTWORK;

export type UiThemePreviewShape =
  | "mist"
  | "architectural"
  | "soft"
  | "modern"
  | "moonlit"
  | "clean"
  | "celestial"
  | "jade";

export interface UiThemeSwatches {
  canvas: string;
  paper: string;
  primary: string;
  status: string;
}

export interface UiThemeDefinition {
  id: UiThemeId;
  nameKey: string;
  descKey: string;
  badgeKey: string;
  previewShape: UiThemePreviewShape;
  coverImage?: string;
  mobileOnly?: true;
  swatches: {
    light: UiThemeSwatches;
    dark: UiThemeSwatches;
  };
}

export const DESKTOP_DEFAULT_UI_THEME: UiThemeId = "architectural-sketch";
export const MOBILE_DEFAULT_UI_THEME: UiThemeId = "translucent-mist";
export const DEFAULT_UI_THEME: UiThemeId = DESKTOP_DEFAULT_UI_THEME;

export function isMobilePlatformOs(os?: string | null): boolean {
  return os === "android" || os === "ios";
}

export function detectBootMobilePlatform(): boolean {
  if (typeof window !== "undefined" && (window as { NovaAndroidTheme?: unknown }).NovaAndroidTheme) {
    return true;
  }
  if (typeof navigator !== "undefined") {
    const ua = navigator.userAgent || "";
    if (/Android|iPhone|iPad|iPod/i.test(ua)) return true;
    if (navigator.platform === "MacIntel" && (navigator.maxTouchPoints ?? 0) > 1) {
      return true;
    }
  }
  return false;
}

export function resolveMobileUiPlatform(
  platform?: { os?: string | null; is_mobile?: boolean } | null
): boolean {
  if (platform) {
    return Boolean(platform.is_mobile) || isMobilePlatformOs(platform.os);
  }
  return detectBootMobilePlatform();
}

export function getDefaultUiTheme(isMobile = false): UiThemeId {
  return isMobile ? MOBILE_DEFAULT_UI_THEME : DESKTOP_DEFAULT_UI_THEME;
}

const THEME_METADATA: readonly Omit<UiThemeDefinition, "coverImage">[] = [
  {
    id: "translucent-mist",
    nameKey: "settings.uiThemes.translucentMist.name",
    descKey: "settings.uiThemes.translucentMist.desc",
    badgeKey: "settings.uiThemes.translucentMist.badge",
    previewShape: "mist",
    mobileOnly: true,
    swatches: {
      light: {
        canvas: "#EAF3F8",
        paper: "#FFFFFF",
        primary: "#1355C4",
        status: "#076859",
      },
      dark: {
        canvas: "#0A111F",
        paper: "#111B2E",
        primary: "#64A9FF",
        status: "#3ED6BE",
      },
    },
  },
  {
    id: "architectural-sketch",
    nameKey: "settings.uiThemes.architecturalSketch.name",
    descKey: "settings.uiThemes.architecturalSketch.desc",
    badgeKey: "settings.uiThemes.architecturalSketch.badge",
    previewShape: "architectural",
    swatches: {
      light: {
        canvas: "#EFEBE2",
        paper: "#FAF8F3",
        primary: "#1D5A88",
        status: "#1C7C54",
      },
      dark: {
        canvas: "#151514",
        paper: "#1C1B19",
        primary: "#6FB2E6",
        status: "#5CC896",
      },
    },
  },
  {
    id: "soft-sketch",
    nameKey: "settings.uiThemes.softSketch.name",
    descKey: "settings.uiThemes.softSketch.desc",
    badgeKey: "settings.uiThemes.softSketch.badge",
    previewShape: "soft",
    swatches: {
      light: {
        canvas: "#F2EEE6",
        paper: "#FCFBF7",
        primary: "#4B6982",
        status: "#447260",
      },
      dark: {
        canvas: "#161514",
        paper: "#1F1E1C",
        primary: "#8EB2C9",
        status: "#86B39F",
      },
    },
  },
  {
    id: "classic-modern",
    nameKey: "settings.uiThemes.classicModern.name",
    descKey: "settings.uiThemes.classicModern.desc",
    badgeKey: "settings.uiThemes.classicModern.badge",
    previewShape: "modern",
    swatches: {
      light: {
        canvas: "#F3F6FA",
        paper: "#FFFFFF",
        primary: "#1558DC",
        status: "#047857",
      },
      dark: {
        canvas: "#060B16",
        paper: "#0B1221",
        primary: "#5395FF",
        status: "#34D399",
      },
    },
  },
  {
    id: "moonlit-sketch",
    nameKey: "settings.uiThemes.moonlitSketch.name",
    descKey: "settings.uiThemes.moonlitSketch.desc",
    badgeKey: "settings.uiThemes.moonlitSketch.badge",
    previewShape: "moonlit",
    swatches: {
      light: {
        canvas: "#FAFAFB",
        paper: "#FFFFFF",
        primary: "#48647A",
        status: "#805563",
      },
      dark: {
        canvas: "#111215",
        paper: "#17191E",
        primary: "#89A8C4",
        status: "#C49AA6",
      },
    },
  },
  {
    id: "v10-clean",
    nameKey: "settings.uiThemes.v10Clean.name",
    descKey: "settings.uiThemes.v10Clean.desc",
    badgeKey: "settings.uiThemes.v10Clean.badge",
    previewShape: "clean",
    swatches: {
      light: {
        canvas: "#E7D3AE",
        paper: "#FBF3E0",
        primary: "#C4453A",
        status: "#2F6A45",
      },
      dark: {
        canvas: "#1A140F",
        paper: "#241C15",
        primary: "#E07A6C",
        status: "#86C49A",
      },
    },
  },
  {
    id: "celestial-atlas",
    nameKey: "settings.uiThemes.celestialAtlas.name",
    descKey: "settings.uiThemes.celestialAtlas.desc",
    badgeKey: "settings.uiThemes.celestialAtlas.badge",
    previewShape: "celestial",
    swatches: {
      light: {
        canvas: "#F5F1E6",
        paper: "#FCF9F1",
        primary: "#1F4578",
        status: "#1D6F6A",
      },
      dark: {
        canvas: "#0A1020",
        paper: "#11192E",
        primary: "#72B4E8",
        status: "#54C9A4",
      },
    },
  },
  {
    id: "jade-landscape",
    nameKey: "settings.uiThemes.jadeLandscape.name",
    descKey: "settings.uiThemes.jadeLandscape.desc",
    badgeKey: "settings.uiThemes.jadeLandscape.badge",
    previewShape: "jade",
    swatches: {
      light: {
        canvas: "#F3EFE6",
        paper: "#FBF8F1",
        primary: "#1E6B5C",
        status: "#254B63",
      },
      dark: {
        canvas: "#0D1514",
        paper: "#141F1E",
        primary: "#5EC6AE",
        status: "#7BB3CE",
      },
    },
  },
] as const;

export const UI_THEMES: readonly UiThemeDefinition[] = THEME_METADATA.map((theme) => {
  const coverImage = SKIN_ARTWORK[theme.id]?.cover;
  return coverImage ? { ...theme, coverImage } : theme;
});

export const DESKTOP_UI_THEMES: readonly UiThemeDefinition[] = UI_THEMES.filter(
  (theme) => !theme.mobileOnly
);

const UI_THEME_BY_ID = new Map<string, UiThemeDefinition>(
  UI_THEMES.map((item) => [item.id, item])
);

export function getAvailableUiThemes(isMobile: boolean): readonly UiThemeDefinition[] {
  return isMobile ? UI_THEMES : DESKTOP_UI_THEMES;
}

export function isValidUiTheme(value: unknown): value is UiThemeId {
  return typeof value === "string" && UI_THEME_BY_ID.has(value);
}

export function isUiThemeAvailable(value: unknown, isMobile = false): value is UiThemeId {
  if (!isValidUiTheme(value)) return false;
  return isMobile || !UI_THEME_BY_ID.get(value)?.mobileOnly;
}

export function normalizeUiTheme(value: unknown, isMobile = false): UiThemeId {
  return isUiThemeAvailable(value, isMobile) ? value : getDefaultUiTheme(isMobile);
}

export function getUiThemeById(
  id: string | null | undefined,
  isMobile = true
): UiThemeDefinition {
  const normalized = normalizeUiTheme(id, isMobile);
  return UI_THEME_BY_ID.get(normalized) ?? UI_THEMES[0];
}
