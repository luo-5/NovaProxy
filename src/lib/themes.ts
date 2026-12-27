/**
 * Declarative UI theme registry for NovaProxy.
 *
 * How to add a new UI theme in 3 steps:
 * 1. Create `src/styles/themes/<your-theme>.css` defining Light
 *    `[data-ui-theme="<your-theme>"]` and Dark `:root.dark[data-ui-theme="<your-theme>"]`
 *    CSS variable & component overrides, then `@import` it in `src/styles/themes/index.css`.
 * 2. Append one entry below in `UI_THEMES` and add the ID to `UiThemeId`
 *    and the boot-time allowlist in `public/theme-init.js`.
 * 3. Add matching `settings.uiThemes.<camelCase>.{name,desc,badge}` strings in
 *    `src/i18n/locales/zh-CN.json` and `src/i18n/locales/en-US.json`.
 */
import { ARCHITECTURAL_ASSETS, CELESTIAL_ASSETS, JADE_ASSETS, MOONLIT_ASSETS } from "./skinAssets";

export type UiThemeId =
  | "architectural-sketch"
  | "soft-sketch"
  | "classic-modern"
  | "moonlit-sketch"
  | "v10-clean"
  | "celestial-atlas"
  | "jade-landscape";

export type UiThemePreviewShape =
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
  swatches: {
    light: UiThemeSwatches;
    dark: UiThemeSwatches;
  };
}

export const DEFAULT_UI_THEME: UiThemeId = "architectural-sketch";

export const UI_THEMES: readonly UiThemeDefinition[] = [
  {
    id: "architectural-sketch",
    nameKey: "settings.uiThemes.architecturalSketch.name",
    descKey: "settings.uiThemes.architecturalSketch.desc",
    badgeKey: "settings.uiThemes.architecturalSketch.badge",
    previewShape: "architectural",
    coverImage: ARCHITECTURAL_ASSETS.cover,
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
    coverImage: MOONLIT_ASSETS.heroes.cover,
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
    coverImage: CELESTIAL_ASSETS.heroes.cover,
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
    coverImage: JADE_ASSETS.heroes.cover,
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

const UI_THEME_ID_SET = new Set<string>(UI_THEMES.map((item) => item.id));

export function isValidUiTheme(value: unknown): value is UiThemeId {
  return typeof value === "string" && UI_THEME_ID_SET.has(value);
}

export function normalizeUiTheme(value: unknown): UiThemeId {
  return isValidUiTheme(value) ? value : DEFAULT_UI_THEME;
}

export function getUiThemeById(id: string | null | undefined): UiThemeDefinition {
  const normalized = normalizeUiTheme(id);
  return UI_THEMES.find((item) => item.id === normalized) ?? UI_THEMES[0];
}
