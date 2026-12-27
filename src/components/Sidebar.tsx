import React, { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  LayoutDashboard,
  Server,
  Rss,
  Split,
  Activity,
  Terminal,
  Settings as SettingsIcon,
  Menu,
  X,
  Moon,
  Sun,
  Keyboard,
} from "./icons/SketchIcons";
import { useAppStore, NavTab } from "../stores/appStore";
import { getAppVersion } from "../lib/ipc";
import { deferOverlayHistoryPop, pushOverlayBackHandler } from "../lib/mobileBackStack";
import { SkinDivider, SkinIcon, useIsMoonlitSketch, useStageIllustration } from "./SkinDecor";
import { SkinPickerModal } from "./SkinPickerModal";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { isTauriRuntime } from "../lib/runtime";

export const Sidebar: React.FC = () => {
  const { t } = useTranslation();
  const {
    currentTab,
    setCurrentTab,
    isConnected,
    coreStatus,
    appSettings,
    patchSettings,
    platformInfo,
    theme,
    setTheme,
  } = useAppStore();
  const [appVersion, setAppVersion] = useState<string>("0.2.31");
  const [drawerExpanded, setDrawerExpanded] = useState<boolean>(false);
  const [skinPickerOpen, setSkinPickerOpen] = useState<boolean>(false);
  const isMoonlit = useIsMoonlitSketch();
  const illustration = useStageIllustration();

  const drawerRef = useRef<HTMLDialogElement | null>(null);
  const sheetRef = useRef<HTMLElement | null>(null);
  const pointerDownOutsideRef = useRef<boolean>(false);
  const touchStartRef = useRef<{ x: number; y: number; time: number } | null>(null);
  const swipeOffsetRef = useRef<number>(0);
  const [swipeOffsetX, setSwipeOffsetX] = useState<number>(0);
  const [isSwiping, setIsSwiping] = useState<boolean>(false);
  const releaseBackRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    getAppVersion()
      .then((ver) => setAppVersion(ver))
      .catch(() => {});
  }, []);

  const closeDrawer = useCallback(() => {
    const dialog = drawerRef.current;
    if (dialog && dialog.open) {
      dialog.close();
    }
    swipeOffsetRef.current = 0;
    setSwipeOffsetX(0);
    setIsSwiping(false);
    setDrawerExpanded(false);
    releaseBackRef.current?.();
    releaseBackRef.current = null;
  }, []);

  const openDrawer = useCallback(() => {
    const dialog = drawerRef.current;
    if (!dialog || dialog.open) return;

    swipeOffsetRef.current = 0;
    setSwipeOffsetX(0);
    setIsSwiping(false);
    dialog.showModal();
    setDrawerExpanded(true);

    releaseBackRef.current?.();
    releaseBackRef.current = pushOverlayBackHandler("nav-drawer", () => {
      closeDrawer();
    });
  }, [closeDrawer]);

  useEffect(() => {
    const dialog = drawerRef.current;
    if (!dialog) return;

    const handleCancel = (e: Event) => {
      e.preventDefault();
      closeDrawer();
    };
    dialog.addEventListener("cancel", handleCancel);

    return () => {
      dialog.removeEventListener("cancel", handleCancel);
      releaseBackRef.current?.();
      releaseBackRef.current = null;
    };
  }, [closeDrawer]);

  const isPointOutsideSheet = (clientX: number, clientY: number): boolean => {
    const sheet = sheetRef.current;
    if (!sheet) return false;
    const rect = sheet.getBoundingClientRect();
    return (
      clientX < rect.left ||
      clientX > rect.right ||
      clientY < rect.top ||
      clientY > rect.bottom
    );
  };

  const handleDrawerTouchStart = (e: React.TouchEvent<HTMLElement>) => {
    const touch = e.touches[0];
    if (!touch) return;
    touchStartRef.current = { x: touch.clientX, y: touch.clientY, time: Date.now() };
    swipeOffsetRef.current = 0;
  };

  const handleDrawerTouchMove = (e: React.TouchEvent<HTMLElement>) => {
    const start = touchStartRef.current;
    const touch = e.touches[0];
    if (!start || !touch) return;
    const dx = touch.clientX - start.x;
    const dy = touch.clientY - start.y;
    if (!isSwiping) {
      if (Math.abs(dy) > Math.abs(dx) && Math.abs(dy) > 10) {
        touchStartRef.current = null;
        return;
      }
      if (dx < -10) {
        setIsSwiping(true);
      } else {
        return;
      }
    }
    const clamped = Math.min(0, dx);
    swipeOffsetRef.current = clamped;
    setSwipeOffsetX(clamped);
  };

  const handleDrawerTouchEnd = () => {
    const start = touchStartRef.current;
    touchStartRef.current = null;
    const offset = swipeOffsetRef.current;
    const elapsed = start ? Math.max(1, Date.now() - start.time) : 1000;
    const velocity = Math.abs(offset) / elapsed;
    setIsSwiping(false);
    if (offset < -72 || (offset < -28 && velocity > 0.35)) {
      closeDrawer();
    } else {
      swipeOffsetRef.current = 0;
      setSwipeOffsetX(0);
    }
  };

  const handleToggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    const prev = theme;
    setTheme(next);
    void patchSettings({ theme: next }).catch(() => {
      if (!isTauriRuntime()) return;
      setTheme(prev);
    });
  };

  const navItems: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    {
      id: "dashboard",
      label: t("nav.dashboard"),
      icon: (
        <SkinIcon
          asset={MOONLIT_ASSETS.nav.dashboard}
          fallback={<LayoutDashboard className="w-4 h-4 shrink-0" />}
          className="h-[18px] w-[18px]"
        />
      ),
    },
    {
      id: "proxies",
      label: t("nav.proxies"),
      icon: (
        <SkinIcon
          asset={MOONLIT_ASSETS.nav.proxies}
          fallback={<Server className="w-4 h-4 shrink-0" />}
          className="h-[18px] w-[18px]"
        />
      ),
    },
    {
      id: "subscriptions",
      label: t("nav.subscriptions"),
      icon: (
        <SkinIcon
          asset={MOONLIT_ASSETS.nav.subscriptions}
          fallback={<Rss className="w-4 h-4 shrink-0" />}
          className="h-[18px] w-[18px]"
        />
      ),
    },
    {
      id: "rules",
      label: t("nav.rules"),
      icon: (
        <SkinIcon
          asset={MOONLIT_ASSETS.nav.rules}
          fallback={<Split className="w-4 h-4 shrink-0" />}
          className="h-[18px] w-[18px]"
        />
      ),
    },
    {
      id: "connections",
      label: t("nav.connections"),
      icon: (
        <SkinIcon
          asset={MOONLIT_ASSETS.nav.connections}
          fallback={<Activity className="w-4 h-4 shrink-0" />}
          className="h-[18px] w-[18px]"
        />
      ),
    },
    {
      id: "logs",
      label: t("nav.logs"),
      icon: (
        <SkinIcon
          asset={MOONLIT_ASSETS.nav.logs}
          fallback={<Terminal className="w-4 h-4 shrink-0" />}
          className="h-[18px] w-[18px]"
        />
      ),
    },
    {
      id: "settings",
      label: t("nav.settings"),
      icon: (
        <SkinIcon
          asset={MOONLIT_ASSETS.nav.settings}
          fallback={<SettingsIcon className="w-4 h-4 shrink-0" />}
          className="h-[18px] w-[18px]"
        />
      ),
    },
  ];

  const currentLabel = navItems.find((item) => item.id === currentTab)?.label ?? "NovaProxy";

  return (
    <>
      {/* Desktop Permanent Sidebar (unchanged visual architecture) */}
      <aside className="hidden md:flex w-56 bg-[color:var(--sidebar)] border-r border-ink/60 flex-col justify-between p-3 select-none shrink-0">
        <div>
          <div className="flex items-center gap-2.5 px-3 py-4 mb-2 border-b border-ink/30">
            <button
              type="button"
              onClick={() => setSkinPickerOpen(true)}
              aria-label={t("settings.uiTheme")}
              title={`${t("settings.uiTheme")} · ${t("settings.skinPickerTriggerHint")}`}
              className="group relative flex h-9 w-9 shrink-0 items-center justify-center rounded-[5px] transition-all hover:scale-[1.04] hover:ring-2 hover:ring-[color:var(--accent-blue)]/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[color:var(--accent-blue)] active:scale-95 cursor-pointer"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.misc.brandLogo}
                fallback={
                  <img
                    src="/app-icon.png"
                    alt="NovaProxy"
                    className="w-9 h-9 shrink-0 object-contain rounded-[4px] sidebar-brand-icon"
                  />
                }
                className="h-9 w-9"
              />
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <h1 className="font-serif text-[17px] leading-none text-foreground tracking-tight">
                  NovaProxy
                </h1>
                {platformInfo?.is_debug_build && (
                  <span className="sketch-badge sketch-badge-amber text-[9px] font-bold uppercase tracking-wider">
                    {t("common.debugBuild")}
                  </span>
                )}
              </div>
              <span className="block mt-1 text-[9px] text-muted-foreground font-mono tabular-nums tracking-[0.25px] truncate">
                v{appVersion} {platformInfo ? `· ${platformInfo.os}` : "Multi-Core"}
              </span>
            </div>
          </div>

          <nav className="space-y-1">
            {navItems.map((item, navIdx) => {
              const active = currentTab === item.id;
              const navIndex = String(navIdx + 1).padStart(2, "0");
              const shortcutHint =
                platformInfo?.os === "macos"
                  ? `⌘${navIdx + 1}`
                  : `Ctrl+${navIdx + 1}`;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? "page" : undefined}
                  title={`${item.label} (${shortcutHint})`}
                  onClick={() => setCurrentTab(item.id)}
                  className={`sketch-nav-item w-full text-left text-xs ${
                    active ? "sketch-nav-active" : ""
                  }`}
                >
                  {item.icon}
                  <span className="flex-1 min-w-0 truncate">{item.label}</span>
                  <span
                    aria-hidden="true"
                    className="ml-auto font-mono text-[9px] tabular-nums text-[color:var(--ink-2h)]"
                  >
                    {navIndex}
                  </span>
                </button>
              );
            })}
          </nav>
        </div>

        {illustration && (
          <img src={illustration.heroes.sidebarEmblem} alt="" aria-hidden="true"
            className={`${illustration.prefix}-emblem pointer-events-none mx-auto select-none object-contain`} />
        )}
        {isMoonlit && (
          <div
            className="relative mt-auto hidden [@media(min-height:700px)]:flex flex-col"
            aria-hidden="true"
          >
            <img
              src={MOONLIT_ASSETS.heroes.sidebarPeek}
              alt=""
              aria-hidden="true"
              decoding="async"
              draggable={false}
              loading="lazy"
              className="h-[84px] mx-auto object-contain moonlit-ink-asset pointer-events-none opacity-90"
            />
            <img
              src={MOONLIT_ASSETS.ornaments.swirlBreezeVertical}
              alt=""
              aria-hidden="true"
              decoding="async"
              draggable={false}
              loading="lazy"
              className="moonlit-ink-asset pointer-events-none absolute right-7 top-0 h-9 w-6 -scale-x-100 object-contain opacity-60"
            />
            <SkinDivider variant="bow" className="my-1" />
          </div>
        )}
        <div className="space-y-2 border-t border-ink/40 pt-3">
          <div className="flex items-center gap-2 px-3 text-[11px] whitespace-nowrap">
            <span
              aria-hidden="true"
              className={`inline-block w-1.5 h-1.5 shrink-0 rounded-full border ${
                isConnected
                  ? "border-[color:var(--status)] bg-[color:var(--status)]"
                  : "border-[color:var(--ink-hb)] bg-transparent"
              }`}
            />
            <span className="text-muted-foreground font-medium truncate">
              {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
            </span>
            <span className="ml-auto text-muted-foreground font-mono tabular-nums text-[10px]">
              :{coreStatus?.actual_mixed_port ?? appSettings?.mixed_port ?? 7890}
            </span>
          </div>
          <div className="px-2 text-[10px] text-muted-foreground text-center font-mono tracking-[0.5px]">
            sing-box • mihomo • Xray
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={handleToggleTheme}
              aria-label={t("settings.theme")}
              className="sketch-btn flex-1 min-w-0 text-xs"
            >
              {theme === "dark" ? (
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.themeLight}
                  fallback={<Sun className="w-4 h-4 text-sketch-amber" aria-hidden="true" />}
                  className="h-4 w-4"
                />
              ) : (
                <SkinIcon
                  asset={MOONLIT_ASSETS.utils.themeDark}
                  fallback={<Moon className="w-4 h-4 text-sketch-blue" aria-hidden="true" />}
                  className="h-4 w-4"
                />
              )}
              <span className="truncate">
                {theme === "dark" ? t("settings.lightTheme") : t("settings.darkTheme")}
              </span>
            </button>
            <button
              type="button"
              onClick={() => window.dispatchEvent(new CustomEvent("novaproxy:open-shortcuts"))}
              aria-label={t("nav.shortcuts")}
              title={t("nav.shortcutsHint")}
              className="sketch-btn w-9 shrink-0 px-0 text-muted-foreground hover:text-foreground"
            >
              <Keyboard className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Compact Top App Bar (56px Material 3 rhythm, v2rayNG contextual actions slot) */}
      <header className="md:hidden h-14 flex items-center justify-between gap-2 px-3 border-b border-ink/50 bg-[color:var(--sidebar)] shrink-0 select-none z-30">
        <div className="flex items-center gap-1.5 min-w-0">
          <button
            type="button"
            onClick={openDrawer}
            aria-label={t("nav.openMenu")}
            aria-expanded={drawerExpanded}
            aria-controls="nova-mobile-drawer"
            className="icon-hit-expand flex items-center justify-center w-9 h-9 -ml-1 rounded-sketch-control text-foreground hover:bg-secondary/70 active:scale-95 transition-all shrink-0"
          >
            <Menu className="w-5 h-5" aria-hidden="true" />
          </button>
          <div className="flex items-center gap-1.5 min-w-0">
            <span className="font-semibold text-sm text-foreground truncate">
              {currentLabel}
            </span>
            {platformInfo?.is_debug_build && (
              <span className="sketch-badge sketch-badge-amber text-[9px] font-bold uppercase tracking-wider shrink-0">
                {t("common.debugBuild")}
              </span>
            )}
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {/* Dynamic page-specific contextual actions portal slot */}
          <div id="mobile-header-actions" className="flex items-center gap-1" />

          <button
            type="button"
            onClick={() => setCurrentTab("dashboard")}
            aria-label={isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
              className={`sketch-pill flex items-center gap-1.5 px-2 py-1 text-[11px] shrink-0 whitespace-nowrap active:scale-95 transition-all ${
                isConnected
                ? "border-[color:var(--status)] bg-[color:var(--sketch-green-soft)] text-[color:var(--sketch-green-ink)]"
                : "text-muted-foreground"
              }`}
          >
            <span
              aria-hidden="true"
              className={`w-1.5 h-1.5 rounded-full border ${
                isConnected
                  ? "border-[color:var(--status)] bg-[color:var(--status)]"
                  : "border-[color:var(--ink-hb)] bg-transparent"
              }`}
            />
            {currentTab === "dashboard" && (
              <span className="font-medium">
                {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
              </span>
            )}
          </button>
        </div>
      </header>

      {/* Mobile Native Swipe-to-Dismiss Navigation Drawer (<dialog> + touch drag) */}
      <dialog
        ref={drawerRef}
        id="nova-mobile-drawer"
        aria-label={t("nav.menu")}
        onPointerDown={(e) => {
          pointerDownOutsideRef.current = isPointOutsideSheet(e.clientX, e.clientY);
        }}
        onClick={(e) => {
          const startedOutside = pointerDownOutsideRef.current;
          pointerDownOutsideRef.current = false;
          if (startedOutside && isPointOutsideSheet(e.clientX, e.clientY)) {
            e.stopPropagation();
            closeDrawer();
          }
        }}
        onPointerCancel={() => {
          pointerDownOutsideRef.current = false;
        }}
        className="nova-drawer md:hidden"
      >
        <aside
          ref={sheetRef}
          onTouchStart={handleDrawerTouchStart}
          onTouchMove={handleDrawerTouchMove}
          onTouchEnd={handleDrawerTouchEnd}
          onTouchCancel={handleDrawerTouchEnd}
          style={{
            transform: swipeOffsetX !== 0 ? `translateX(${swipeOffsetX}px)` : undefined,
            transition: isSwiping ? "none" : "transform 180ms ease-out",
          }}
          className="nova-drawer-sheet flex flex-col justify-between p-3.5 select-none"
        >
            <div className="flex flex-col min-h-0">
              <div className="flex items-center justify-between gap-2 px-1.5 pt-1 pb-3.5 mb-2 border-b border-ink/40">
                <div className="flex items-center gap-2.5 min-w-0">
                  <button
                    type="button"
                    onClick={() => {
                      deferOverlayHistoryPop("nav-drawer");
                      closeDrawer();
                      setSkinPickerOpen(true);
                    }}
                    aria-label={t("settings.uiTheme")}
                    title={t("settings.uiTheme")}
                    className="group relative flex h-9 w-9 shrink-0 items-center justify-center rounded-[5px] transition-all hover:scale-[1.04] hover:ring-2 hover:ring-[color:var(--accent-blue)]/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[color:var(--accent-blue)] active:scale-95 cursor-pointer"
                  >
                    <SkinIcon
                      asset={MOONLIT_ASSETS.misc.brandLogo}
                      fallback={
                        <img
                          src="/app-icon.png"
                          alt="NovaProxy"
                          className="w-9 h-9 shrink-0 object-contain rounded-[4px] sidebar-brand-icon"
                        />
                      }
                      className="h-9 w-9"
                    />
                  </button>
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="font-serif text-[17px] leading-none text-foreground tracking-tight">
                        NovaProxy
                      </span>
                      {platformInfo?.is_debug_build && (
                        <span className="sketch-badge sketch-badge-amber text-[9px] font-bold uppercase tracking-wider">
                          {t("common.debugBuild")}
                        </span>
                      )}
                    </div>
                    <span className="block mt-1 text-[9px] text-muted-foreground font-mono tabular-nums tracking-[0.25px] truncate">
                      v{appVersion} · {platformInfo?.os ?? "mobile"}
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  autoFocus
                  onClick={closeDrawer}
                  aria-label={t("common.close")}
                  className="touch-target flex items-center justify-center w-9 h-9 rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary/70 transition-colors"
                >
                  <X className="w-4 h-4" aria-hidden="true" />
                </button>
              </div>

              <nav className="space-y-1 overflow-y-auto py-1">
                {navItems.map((item, navIdx) => {
                  const active = currentTab === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={active ? "page" : undefined}
                      onClick={() => {
                        setCurrentTab(item.id);
                        closeDrawer();
                      }}
                      className={`sketch-nav-item w-full min-h-[44px] text-left text-xs ${
                        active ? "sketch-nav-active" : ""
                      }`}
                    >
                      {item.icon}
                      <span className="flex-1 min-w-0 truncate">{item.label}</span>
                      <span
                        aria-hidden="true"
                        className="ml-auto font-mono text-[9px] tabular-nums text-[color:var(--ink-2h)]"
                      >
                        {String(navIdx + 1).padStart(2, "0")}
                      </span>
                    </button>
                  );
                })}
              </nav>
            </div>

            <div className="space-y-2 border-t border-ink/40 pt-3 pb-[env(safe-area-inset-bottom,0px)]">
              <div className="flex items-center justify-between gap-2">
                <div className="flex-1 flex items-center gap-2 px-1 text-xs min-w-0 whitespace-nowrap">
                  <span
                    aria-hidden="true"
                    className={`inline-block w-1.5 h-1.5 shrink-0 rounded-full border ${
                      isConnected
                        ? "border-[color:var(--status)] bg-[color:var(--status)]"
                        : "border-[color:var(--ink-hb)] bg-transparent"
                    }`}
                  />
                  <span className="text-muted-foreground font-medium truncate">
                    {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
                  </span>
                  <span className="ml-auto text-muted-foreground font-mono tabular-nums text-[10px] shrink-0">
                    :{coreStatus?.actual_mixed_port ?? appSettings?.mixed_port ?? 7890}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleToggleTheme}
                  aria-label={t("settings.theme")}
                  className="touch-target sketch-btn w-10 h-10 px-0 shrink-0"
                >
                  {theme === "dark" ? (
                    <SkinIcon
                      asset={MOONLIT_ASSETS.utils.themeLight}
                      fallback={<Sun className="w-4 h-4 text-sketch-amber" aria-hidden="true" />}
                      className="h-4 w-4"
                    />
                  ) : (
                    <SkinIcon
                      asset={MOONLIT_ASSETS.utils.themeDark}
                      fallback={<Moon className="w-4 h-4 text-sketch-blue" aria-hidden="true" />}
                      className="h-4 w-4"
                    />
                  )}
                </button>
              </div>
              <div className="px-2 text-[10px] text-muted-foreground text-center font-mono">
                sing-box · mihomo · Xray
              </div>
            </div>
        </aside>
      </dialog>

      <SkinPickerModal
        isOpen={skinPickerOpen}
        onClose={() => setSkinPickerOpen(false)}
      />
    </>
  );
};
