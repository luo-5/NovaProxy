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
    ]);
  });

  it("validates and normalizes known and unknown theme values", () => {
    expect(isValidUiTheme("architectural-sketch")).toBe(true);
    expect(isValidUiTheme("soft-sketch")).toBe(true);
    expect(isValidUiTheme("classic-modern")).toBe(true);
    expect(isValidUiTheme("unknown-theme")).toBe(false);
    expect(isValidUiTheme("")).toBe(false);
    expect(isValidUiTheme(null)).toBe(false);

    expect(normalizeUiTheme("soft-sketch")).toBe("soft-sketch");
    expect(normalizeUiTheme("classic-modern")).toBe("classic-modern");
    expect(normalizeUiTheme("non-existent")).toBe(DEFAULT_UI_THEME);
    expect(normalizeUiTheme(undefined)).toBe(DEFAULT_UI_THEME);

    expect(getUiThemeById("classic-modern").previewShape).toBe("modern");
    expect(getUiThemeById("missing").id).toBe(DEFAULT_UI_THEME);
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
