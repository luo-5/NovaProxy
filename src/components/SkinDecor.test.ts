import { readFileSync, readdirSync } from "node:fs";
import { join, sep } from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import {
  ARCHITECTURAL_ASSETS,
  CELESTIAL_ASSETS,
  JADE_ASSETS,
  MOONLIT_ASSETS,
  TRANSLUCENT_MIST_ASSETS,
} from "../lib/skinAssets";
import { UI_THEMES, type UiThemeId } from "../lib/themes";
import {
  getProtocolFrameVariant,
  SkinActiveNodeDecor,
  SkinCornerOrnaments,
  SkinDivider,
  SkinEmptyIllustration,
  SkinIcon,
  SkinPageBanner,
  SkinPowerArtwork,
} from "./SkinDecor";

const state = vi.hoisted(() => ({ uiTheme: "architectural-sketch" as UiThemeId }));
vi.mock("../stores/appStore", () => ({
  useAppStore: (select: (s: typeof state) => unknown) => select(state),
}));

describe("Moonlit protocol frames", () => {
  it("maps protocol families to stable C04 variants", () => {
    expect(getProtocolFrameVariant("shadowsocks")).toBe("stamp");
    expect(getProtocolFrameVariant("vmess")).toBe("ticket");
    expect(getProtocolFrameVariant("hysteria2")).toBe("ribbon");
    expect(getProtocolFrameVariant("wireguard")).toBe("oval");
  });

  it("normalizes aliases, casing, and surrounding whitespace", () => {
    expect(getProtocolFrameVariant(" HY2 ")).toBe("ribbon");
    expect(getProtocolFrameVariant("ss")).toBe("stamp");
    expect(getProtocolFrameVariant("AWG")).toBe("oval");
  });

  it("uses a quiet deterministic frame for unknown protocols", () => {
    expect(getProtocolFrameVariant("future-protocol")).toBe("oval");
  });
});

describe("Illustration delivery", () => {
  it.each(UI_THEMES)("resolves the brand separately from Moonlit sprites for $id", ({ id }) => {
    state.uiTheme = id;
    const brands: Partial<Record<UiThemeId, string>> = {
      "moonlit-sketch": MOONLIT_ASSETS.misc.brandLogo,
      "celestial-atlas": CELESTIAL_ASSETS.misc.brandLogo,
      "jade-landscape": JADE_ASSETS.misc.brandLogo,
    };
    const asset = MOONLIT_ASSETS.nav.dashboard;
    const brand = renderToStaticMarkup(createElement(SkinIcon, { role: "brand", fallback: "default" }));
    const sprite = renderToStaticMarkup(createElement(SkinIcon, { asset, fallback: "default" }));
    expect(brand).toContain(brands[id] ?? "default");
    expect(sprite).toContain(id === "moonlit-sketch" ? asset : "default");
    expect(brand.includes("moonlit-ink-asset")).toBe(id === "moonlit-sketch");
  });

  it.each([
    ["translucent-mist", Object.values(TRANSLUCENT_MIST_ASSETS).flatMap(Object.values), 24, 600_000],
    ["jade-landscape", Object.values(JADE_ASSETS).flatMap(Object.values), 18, 1_800_000],
    ["architectural-sketch", Object.values(ARCHITECTURAL_ASSETS), 8, 900_000],
    ["celestial-atlas", Object.values(CELESTIAL_ASSETS).flatMap(Object.values), 18, 2_500_000],
  ] as const)("keeps the %s manifest complete, transparent and within budget", (id, urls, count, budget) => {
    const root = join(process.cwd(), "public", "themes", id);
    const files = readdirSync(root, { recursive: true, encoding: "utf8" })
      .filter((file) => file.endsWith(".webp"))
      .map((file) => "/themes/" + id + "/" + file.split(sep).join("/"));
    expect(new Set(urls)).toEqual(new Set(files));
    expect(urls.length).toBe(count);
    let bytes = 0;
    for (const url of urls) {
      const data = readFileSync(join(process.cwd(), "public", url));
      bytes += data.length;
      expect(data.toString("ascii", 8, 12)).toBe("WEBP");
      if (!url.endsWith("/cover.webp")) {
        // VP8X stores the alpha flag in bit 4 of the extended header.
        expect(data.toString("ascii", 12, 16), url).toBe("VP8X");
        expect(data[20] & 0x10, url).toBe(0x10);
      }
    }
    expect(bytes).toBeLessThan(budget);
  });

  it.each(UI_THEMES)("only mounts ornaments belonging to $id", ({ id }) => {
    state.uiTheme = id;
    const html = [
      createElement(SkinCornerOrnaments, { layer: "front" }),
      createElement(SkinDivider, { variant: "diamond" }),
      createElement(SkinActiveNodeDecor),
      createElement(SkinEmptyIllustration, { kind: "emptyLogs" }),
      createElement(SkinEmptyIllustration, { kind: "emptyConnections" }),
      createElement(SkinPageBanner, { kind: "headerRules" }),
      createElement(SkinPageBanner, { kind: "headerSubs" }),
    ].map((node) => renderToStaticMarkup(node)).join("");
    if (["classic-modern", "soft-sketch", "v10-clean"].includes(id)) {
      expect(html).toBe("");
    } else {
      const images = [...html.matchAll(/<img [^>]*src="([^"]+)"[^>]*>/g)];
      // Translucent Mist intentionally mounts only its 2 frosted empty-state sculptures (no corner/divider/banner ornaments).
      expect(images.length).toBeGreaterThanOrEqual(id === "translucent-mist" ? 2 : 10);
      for (const [tag, path] of images) {
        expect(path.startsWith("/themes/" + id + "/")).toBe(true);
        expect(tag).toContain('alt=""');
        expect(tag).toContain('aria-hidden="true"');
      }
    }
  });

  it.each([
    ["translucent-mist", TRANSLUCENT_MIST_ASSETS.buttons, "mist-turning"],
    ["celestial-atlas", CELESTIAL_ASSETS.buttons, "atlas-turning"],
    ["jade-landscape", JADE_ASSETS.buttons, "jade-turning"],
  ] as const)("shows one %s ring and gives transitions precedence over connection state", (id, buttons, animation) => {
    const ring = (connected: boolean, busy: boolean) =>
      renderToStaticMarkup(createElement(SkinPowerArtwork, { connected, busy }));
    state.uiTheme = id;
    expect(ring(false, false)).toContain(buttons.powerRingIdle);
    expect(ring(true, false)).toContain(buttons.powerRingConnected);
    for (const connected of [true, false]) {
      const html = ring(connected, true);
      expect(html.match(/<img/g)).toHaveLength(1);
      expect(html).toContain(buttons.powerRingBusy);
      expect(html).toContain(animation);
    }
    state.uiTheme = "architectural-sketch";
    expect(ring(true, false)).toBe("");
  });
});
