import fs from "node:fs";
import path from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider } from "react-i18next";
import { afterEach, describe, expect, it, vi } from "vitest";
import i18n from "../i18n";
import { ALL_PROTOCOLS } from "../lib/protocols";
import { DESKTOP_UI_THEMES, UI_THEMES } from "../lib/themes";
import { useAppStore } from "../stores/appStore";
import { SkinPickerModal } from "../components/SkinPickerModal";
import { Sidebar } from "../components/Sidebar";
import { createDefaultFormState } from "../components/node-modal/hydrateForm";
import { ProtocolFields } from "../components/node-modal/ProtocolFields";
import { TransportTlsSection } from "../components/node-modal/TransportTlsSection";
import { Connections } from "./Connections";
import { Dashboard } from "./Dashboard";
import { Logs } from "./Logs";
import { Proxies } from "./Proxies";
import { NodeGrid } from "./proxies/NodeGrid";
import { useProxies } from "./proxies/useProxies";
import { Rules } from "./Rules";
import { Settings } from "./Settings";
import { Subscriptions } from "./Subscriptions";

// Zustand normally freezes the initial snapshot for server rendering. Use the
// requested theme for each render without running any Tauri side effects.
vi.mock("../stores/appStore", async (importOriginal) => {
  const { useAppStore: store } = await importOriginal<typeof import("../stores/appStore")>();
  const snapshot = (select?: (value: ReturnType<typeof store.getState>) => unknown) =>
    select ? select(store.getState()) : store.getState();
  return { useAppStore: Object.assign(snapshot, store) };
});

afterEach(() => {
  useAppStore.setState(useAppStore.getInitialState());
  vi.unstubAllGlobals();
});

describe("Chinese UI", () => {
  it("renders localized navigation and page controls in all skins and both color schemes", () => {
    for (const { id: uiTheme } of UI_THEMES) {
      for (const theme of ["light", "dark"] as const) {
        useAppStore.setState({ uiTheme, theme });
        for (const innerWidth of [390, 1440]) {
          vi.stubGlobal("window", { innerWidth });
          const html = renderToStaticMarkup(
            <><Sidebar /><Dashboard /><Proxies /><Subscriptions /><Rules /><Connections /><Logs /></>
          );
          expect(html).toContain('aria-label="导航菜单"');
          expect(html).toContain('aria-label="界面主题风格"');
          expect(html).toContain("dashboard-fg-layer");
          if (
            uiTheme === "translucent-mist" ||
            uiTheme === "celestial-atlas" ||
            uiTheme === "jade-landscape"
          ) {
            expect(html).toContain(`/themes/${uiTheme}/`);
          } else {
            expect(html).toContain(uiTheme === "moonlit-sketch" ? "moonlit-stage" : "structural-study-art");
          }
          // Cover thumbnails are the sole exception and only mount in the open picker.
          for (const [, owner] of html.matchAll(/src="\/themes\/([^/]+)\//g)) {
            expect(owner).toBe(uiTheme);
          }
          expect(html).toContain("仅看警告/错误");
          expect(html).not.toMatch(/PLATE|FIG\. 0\d|ACTIVE ROUTE|LIVE \/ SPEED|ROUTE \/ 01|INTAKE \/ 02|SKETCHBOOK|Structural study|结构研究|图版|月光画册|航海图志|山水册|星穹海图|青绿岚卷|分流 \/ 01|接管方式 \/ 02|等轴测图|图 004|图 0[2-7]|>W\/E<|>ERR<|>WARN<|>DBG<|>Info</);
          expect(html).not.toContain(i18n.t("ruleSimulator.title"));
          expect(html).not.toContain(i18n.t("exitCheck.actionBtn"));
          expect(renderToStaticMarkup(<Settings />)).not.toContain(i18n.t("settings.uiTheme"));
        }
      }
    }
  });

  it("shows only desktop skins on desktop and includes mobile-only skins on mobile", () => {
    const desktopPlatform = {
      os: "windows",
      arch: "x86_64",
      is_mobile: false,
      supports_system_proxy: true,
      supports_autostart: true,
      supports_tray: true,
      supports_screen_qr: true,
      supports_core_update: true,
      supports_tun: true,
      distro: null,
      supports_linux_setcap: false,
      is_debug_build: false,
      build_channel: "release",
      distribution_channel: "direct",
      supports_in_app_update: true,
    };
    const mobilePlatform = {
      os: "android",
      arch: "aarch64",
      is_mobile: true,
      supports_system_proxy: false,
      supports_autostart: false,
      supports_tray: false,
      supports_screen_qr: false,
      supports_core_update: false,
      supports_tun: true,
      distro: null,
      supports_linux_setcap: false,
      is_debug_build: false,
      build_channel: "release",
      distribution_channel: "direct",
      supports_in_app_update: true,
    };

    for (const { id: uiTheme } of DESKTOP_UI_THEMES) {
      for (const theme of ["light", "dark"] as const) {
        useAppStore.setState({ uiTheme, theme, platformInfo: desktopPlatform });
        const html = renderToStaticMarkup(<SkinPickerModal isOpen onClose={vi.fn()} />);
        expect(html.match(/aria-pressed="true"/g)).toHaveLength(1);
        expect(html.match(/aria-pressed="false"/g)).toHaveLength(DESKTOP_UI_THEMES.length - 1);
        expect(html).not.toContain("/themes/translucent-mist/");
        expect(html).not.toContain(i18n.t("settings.uiThemes.translucentMist.name"));
        for (const item of DESKTOP_UI_THEMES) {
          expect(html).toContain(i18n.t(item.nameKey));
          if (item.coverImage) expect(html).toContain(`src="${item.coverImage}"`);
        }
        expect(renderToStaticMarkup(<SkinPickerModal isOpen={false} onClose={vi.fn()} />)).toBe("");
      }
    }

    for (const { id: uiTheme } of UI_THEMES) {
      for (const theme of ["light", "dark"] as const) {
        useAppStore.setState({ uiTheme, theme, platformInfo: mobilePlatform });
        const html = renderToStaticMarkup(<SkinPickerModal isOpen onClose={vi.fn()} />);
        expect(html.match(/aria-pressed="true"/g)).toHaveLength(1);
        expect(html.match(/aria-pressed="false"/g)).toHaveLength(UI_THEMES.length - 1);
        for (const item of UI_THEMES) {
          expect(html).toContain(i18n.t(item.nameKey));
          if (item.coverImage) expect(html).toContain(`src="${item.coverImage}"`);
        }
      }
    }
  });

  it.each(["zh-CN", "en-US"])("localizes the jade preview in %s", (lng) => {
    const locale = i18n.cloneInstance({ lng });
    const html = renderToStaticMarkup(
      <I18nextProvider i18n={locale}>
        <SkinPickerModal isOpen onClose={vi.fn()} />
      </I18nextProvider>
    );
    const card = html
      .match(/<button\b[^>]*>.*?<\/button>/gs)
      ?.find((button) => button.includes("/themes/jade-landscape/heroes/cover.webp"));
    for (const key of ["name", "desc", "badge"]) {
      const label = locale.t(`settings.uiThemes.jadeLandscape.${key}`);
      expect(card).toContain(renderToStaticMarkup(<>{label}</>));
    }
  });

  it("names both latency buttons and exposes keyboard batch selection separately from the active node", () => {
    function LoadedGrid() {
      const state = useProxies();
      const nodes: typeof state.nodes = [{
        id: "n1", name: "示例", server: "example.test", port: 443, protocol: "trojan",
        settings: { kind: "trojan", password: "fixture" }, latency: -1, transport: null, tls: null,
        multiplex: null, preferred_core: null, ipv4_only_egress: null, subscription_id: null,
        group_id: null, dialer_proxy: null, sort_order: 0,
      }];
      return <NodeGrid state={{
        ...state, loading: false, nodes, filteredNodes: nodes, visibleNodes: nodes,
        mobileVisibleNodes: nodes, selectedIds: new Set(["n1"]),
      }} />;
    }
    vi.stubGlobal("window", { innerWidth: 1440 });
    const desktopHtml = renderToStaticMarkup(<LoadedGrid />);
    expect(desktopHtml).toMatch(/<button [^>]*aria-label="批量选择节点“示例”" aria-pressed="true"/);
    expect(desktopHtml.match(/aria-label="测试“示例”的延迟（连接超时）"/g)).toHaveLength(1);
    expect(desktopHtml).not.toContain("Timeout");

    vi.stubGlobal("window", { innerWidth: 390 });
    const mobileHtml = renderToStaticMarkup(<LoadedGrid />);
    expect(mobileHtml.match(/aria-label="测试“示例”的延迟（连接超时）"/g)).toHaveLength(1);
    expect(mobileHtml).not.toContain("Timeout");
  });

  it("localizes protocol form hints while retaining transport values", () => {
    for (const { value: protocol } of ALL_PROTOCOLS) {
      const form = { ...createDefaultFormState(), protocol, enableTls: true };
      const html = renderToStaticMarkup(
        <>
          <ProtocolFields form={form} setField={vi.fn()} />
          <TransportTlsSection form={form} setField={vi.fn()} showAdvanced onToggleAdvanced={vi.fn()} chainCandidates={[]} />
        </>
      );
      expect(html, protocol).not.toMatch(/\(optional\)|Health Check|Username|Enter secret|Upstream proxy|Accept Routes|>Padding<|\bnodeForm\./i);
      if (protocol === "vless") {
        expect(html).toContain('value="ws"');
        expect(html).toContain("前置代理名称或标签");
      }
    }
  });

  it("wraps HSL triplets before using them as paint or border colors", () => {
    const root = path.resolve(__dirname, "..");
    const invalid: string[] = [];
    for (const file of fs.readdirSync(root, { recursive: true, encoding: "utf8" })) {
      if (!/\.(css|tsx?|svg)$/.test(file) || file.includes(".test.")) continue;
      const source = fs.readFileSync(path.join(root, file), "utf8");
      for (const match of source.matchAll(/var\(\s*--(?:border|card|secondary|muted-foreground)\s*[,)]/g)) {
        const prefix = source.slice(0, match.index);
        if (!/hsla?\(\s*$/i.test(prefix)) invalid.push(`${file}:${prefix.split("\n").length}`);
      }
    }
    expect(invalid).toEqual([]);
  });
});
