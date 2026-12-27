import { readFileSync, readdirSync } from "node:fs";
import { resolve, sep } from "node:path";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import zhCN from "../i18n/locales/zh-CN.json";
import enUS from "../i18n/locales/en-US.json";
import { SKIN_ARTWORK } from "./skinAssets";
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
  it("matches the boot allowlist, browser matrix, picker covers and on-disk artwork in both directions", () => {
    // Read only the data literals. Importing the browser runner would start Chromium.
    function literal(script: string, name: string) {
      const source = readFileSync(resolve(__dirname, "../..", script), "utf8");
      const match = source.match(new RegExp("\\b" + name + "\\s*=\\s*([^;]+);"));
      if (!match) throw new Error(script + " missing " + name);
      return JSON.parse(match[1].replace(/,\s*([}\]])/g, "$1"));
    }
    const ids = UI_THEMES.map(({ id }) => id);
    expect(Object.keys(SKIN_ARTWORK)).toEqual(ids);
    expect(literal("public/theme-init.js", "validUiThemes")).toEqual(
      Object.fromEntries(ids.map((id) => [id, true]))
    );
    expect(literal("scripts/test-browser.cjs", "skins")).toEqual(ids);
    expect(literal("scripts/test-browser.cjs", "covers")).toEqual(
      UI_THEMES.flatMap(({ coverImage }) => coverImage ? [coverImage.replace(/^\/themes\//, "")] : [])
    );

    function paths(value: unknown): string[] {
      if (typeof value === "string" && value.startsWith("/themes/")) return [value];
      return value && typeof value === "object" ? Object.values(value).flatMap(paths) : [];
    }
    const declared = ids.flatMap((id) => {
      const art = SKIN_ARTWORK[id];
      const files = paths(art?.assets);
      expect(new Set(paths(art)), id).toEqual(new Set(files));
      expect(files.every((url) => url.startsWith("/themes/" + id + "/")), id).toBe(true);
      return files;
    });
    const installed = readdirSync(resolve(__dirname, "../../public/themes"), { recursive: true, encoding: "utf8" })
      .filter((file) => file.endsWith(".webp"))
      .map((file) => "/themes/" + file.split(sep).join("/"));
    expect(declared.sort()).toEqual(installed.sort());
  });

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
      "celestial-atlas",
      "jade-landscape",
    ]);
  });

  it("uses the same theme before React starts, including unknown stored values", () => {
    const script = readFileSync(resolve(__dirname, "../../public/theme-init.js"), "utf8");
    for (const saved of [...UI_THEMES.map(({ id }) => id), "constructor", "__proto__", null]) {
      const dataset: { uiTheme?: string } = {};
      runInNewContext(script, {
        document: { documentElement: { dataset, style: {}, classList: { toggle() {} } } },
        localStorage: { getItem: (key: string) => key === "novaproxy-ui-theme" ? saved : "dark" },
        window: {},
      });
      expect(dataset.uiTheme).toBe(normalizeUiTheme(saved));
    }
  });

  it("validates and normalizes known and unknown theme values", () => {
    expect(isValidUiTheme("architectural-sketch")).toBe(true);
    expect(isValidUiTheme("soft-sketch")).toBe(true);
    expect(isValidUiTheme("classic-modern")).toBe(true);
    expect(isValidUiTheme("moonlit-sketch")).toBe(true);
    expect(isValidUiTheme("v10-clean")).toBe(true);
    expect(isValidUiTheme("celestial-atlas")).toBe(true);
    expect(isValidUiTheme("jade-landscape")).toBe(true);
    expect(isValidUiTheme("unknown-theme")).toBe(false);
    expect(isValidUiTheme("")).toBe(false);
    expect(isValidUiTheme(null)).toBe(false);

    expect(normalizeUiTheme("architectural-sketch")).toBe("architectural-sketch");
    expect(normalizeUiTheme("soft-sketch")).toBe("soft-sketch");
    expect(normalizeUiTheme("classic-modern")).toBe("classic-modern");
    expect(normalizeUiTheme("moonlit-sketch")).toBe("moonlit-sketch");
    expect(normalizeUiTheme("v10-clean")).toBe("v10-clean");
    expect(normalizeUiTheme("celestial-atlas")).toBe("celestial-atlas");
    expect(normalizeUiTheme("jade-landscape")).toBe("jade-landscape");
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
    });

    expect(getUiThemeById(DEFAULT_UI_THEME).coverImage).toBe("/themes/architectural-sketch/cover.webp");
    expect(getUiThemeById("soft-sketch").coverImage).toBeUndefined();
    expect(getUiThemeById("classic-modern").coverImage).toBeUndefined();
    expect(getUiThemeById("v10-clean").coverImage).toBeUndefined();
  });

  it("keeps both Celestial Atlas color palettes and cover in the registry", () => {
    const atlas = getUiThemeById("celestial-atlas");
    expect(atlas.previewShape).toBe("celestial");
    expect(atlas.coverImage).toBe("/themes/celestial-atlas/heroes/cover.webp");
    expect(readNestedKey(zhCN, atlas.nameKey)).toBe("星穹海图");
    expect(readNestedKey(enUS, atlas.nameKey)).toBe("Celestial Atlas");
    expect(atlas.swatches).toEqual({
      light: { canvas: "#F5F1E6", paper: "#FCF9F1", primary: "#1F4578", status: "#1D6F6A" },
      dark: { canvas: "#0A1020", paper: "#11192E", primary: "#72B4E8", status: "#54C9A4" },
    });
  });

  it("keeps both Jade Ink Scroll color palettes and cover in the registry", () => {
    const jade = getUiThemeById("jade-landscape");
    expect(jade.previewShape).toBe("jade");
    expect(jade.coverImage).toBe("/themes/jade-landscape/heroes/cover.webp");
    expect(readNestedKey(zhCN, jade.nameKey)).toBe("青绿岚卷");
    expect(readNestedKey(enUS, jade.nameKey)).toBe("Jade Ink Scroll");
    expect(jade.swatches).toEqual({
      light: { canvas: "#F3EFE6", paper: "#FBF8F1", primary: "#1E6B5C", status: "#254B63" },
      dark: { canvas: "#0D1514", paper: "#141F1E", primary: "#5EC6AE", status: "#7BB3CE" },
    });
  });

  it("defines v10 Clean metadata and ink-notebook swatches", () => {
    expect(getUiThemeById("v10-clean")).toEqual({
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
