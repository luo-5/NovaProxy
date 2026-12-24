import { describe, expect, it } from "vitest";
import zhCN from "../i18n/locales/zh-CN.json";
import enUS from "../i18n/locales/en-US.json";
import {
  DEFAULT_UI_THEME,
  UI_THEMES,
  getUiThemeById,
  isValidUiTheme,
  normalizeUiTheme,
} from "./themes";

function readNestedKey(obj: Record<string, unknown>, path: string): unknown {
  return path.split(".").reduce<unknown>((curr, segment) => {
    if (curr && typeof curr === "object" && segment in (curr as Record<string, unknown>)) {
      return (curr as Record<string, unknown>)[segment];
    }
    return undefined;
  }, obj);
}

describe("UI theme registry", () => {
  it("contains unique theme ids and includes the default theme", () => {
    const ids = UI_THEMES.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toContain(DEFAULT_UI_THEME);
    expect(ids).toEqual([
      "architectural-sketch",
      "soft-sketch",
      "classic-modern",
      "moonlit-sketch",
      "v10-clean",
    ]);
  });

  it("validates and normalizes known and unknown theme values", () => {
    expect(isValidUiTheme("architectural-sketch")).toBe(true);
    expect(isValidUiTheme("soft-sketch")).toBe(true);
    expect(isValidUiTheme("classic-modern")).toBe(true);
    expect(isValidUiTheme("moonlit-sketch")).toBe(true);
    expect(isValidUiTheme("v10-clean")).toBe(true);
    expect(isValidUiTheme("unknown-theme")).toBe(false);
    expect(isValidUiTheme("")).toBe(false);
    expect(isValidUiTheme(null)).toBe(false);

    expect(normalizeUiTheme("architectural-sketch")).toBe("architectural-sketch");
    expect(normalizeUiTheme("soft-sketch")).toBe("soft-sketch");
    expect(normalizeUiTheme("classic-modern")).toBe("classic-modern");
    expect(normalizeUiTheme("moonlit-sketch")).toBe("moonlit-sketch");
    expect(normalizeUiTheme("v10-clean")).toBe("v10-clean");
    expect(normalizeUiTheme("non-existent")).toBe(DEFAULT_UI_THEME);
    expect(normalizeUiTheme(undefined)).toBe(DEFAULT_UI_THEME);

    expect(getUiThemeById("architectural-sketch").previewShape).toBe("architectural");
    expect(getUiThemeById("soft-sketch").previewShape).toBe("soft");
    expect(getUiThemeById("classic-modern").previewShape).toBe("modern");
    expect(getUiThemeById("moonlit-sketch").previewShape).toBe("moonlit");
    expect(getUiThemeById("v10-clean").previewShape).toBe("clean");
    expect(getUiThemeById("missing").id).toBe(DEFAULT_UI_THEME);
  });

  it("defines Moonlit Sketch metadata, swatches, and optional cover images", () => {
    expect(getUiThemeById("moonlit-sketch")).toEqual({
      id: "moonlit-sketch",
      nameKey: "settings.uiThemes.moonlitSketch.name",
      descKey: "settings.uiThemes.moonlitSketch.desc",
      badgeKey: "settings.uiThemes.moonlitSketch.badge",
      previewShape: "moonlit",
      coverImage: "/themes/moonlit-sketch/heroes/A08.webp",
      swatches: {
        light: {
          canvas: "#FAFAFB",
          paper: "#FFFFFF",
          primary: "#5E788E",
          status: "#9E7682",
        },
        dark: {
          canvas: "#111215",
          paper: "#17191E",
          primary: "#89A8C4",
          status: "#C49AA6",
        },
      },
    });

    expect(getUiThemeById("architectural-sketch").coverImage).toBeUndefined();
    expect(getUiThemeById("soft-sketch").coverImage).toBeUndefined();
    expect(getUiThemeById("classic-modern").coverImage).toBeUndefined();
    expect(getUiThemeById("v10-clean").coverImage).toBeUndefined();
  });

  it("defines v10 Clean metadata and cotton/charcoal swatches", () => {
    expect(getUiThemeById("v10-clean")).toEqual({
      id: "v10-clean",
      nameKey: "settings.uiThemes.v10Clean.name",
      descKey: "settings.uiThemes.v10Clean.desc",
      badgeKey: "settings.uiThemes.v10Clean.badge",
      previewShape: "clean",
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
    });
  });

  it("has non-empty zh-CN and en-US i18n labels for every registered theme", () => {
    for (const theme of UI_THEMES) {
      for (const key of [theme.nameKey, theme.descKey, theme.badgeKey]) {
        const zhVal = readNestedKey(zhCN as unknown as Record<string, unknown>, key);
        const enVal = readNestedKey(enUS as unknown as Record<string, unknown>, key);
        expect(typeof zhVal, `zh-CN missing ${key}`).toBe("string");
        expect(typeof enVal, `en-US missing ${key}`).toBe("string");
        expect((zhVal as string).trim().length, `zh-CN empty ${key}`).toBeGreaterThan(0);
        expect((enVal as string).trim().length, `en-US empty ${key}`).toBeGreaterThan(0);
      }
    }
  });
});
