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
} from "lucide-react";
import { useAppStore, NavTab } from "../stores/appStore";
import { getAppVersion } from "../lib/ipc";
import { pushOverlayBackHandler } from "../lib/mobileBackStack";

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
  const [appVersion, setAppVersion] = useState<string>("0.0.12");
  const [drawerExpanded, setDrawerExpanded] = useState<boolean>(false);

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
      setTheme(prev);
    });
  };

  const navItems: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    {
      id: "dashboard",
      label: t("nav.dashboard"),
      icon: <LayoutDashboard className="w-4 h-4 shrink-0" />,
    },
    {
      id: "proxies",
      label: t("nav.proxies"),
      icon: <Server className="w-4 h-4 shrink-0" />,
    },
    {
      id: "subscriptions",
      label: t("nav.subscriptions"),
      icon: <Rss className="w-4 h-4 shrink-0" />,
    },
    {
      id: "rules",
      label: t("nav.rules"),
      icon: <Split className="w-4 h-4 shrink-0" />,
    },
    {
      id: "connections",
      label: t("nav.connections"),
      icon: <Activity className="w-4 h-4 shrink-0" />,
    },
    {
      id: "logs",
      label: t("nav.logs"),
      icon: <Terminal className="w-4 h-4 shrink-0" />,
    },
    {
      id: "settings",
      label: t("nav.settings"),
      icon: <SettingsIcon className="w-4 h-4 shrink-0" />,
    },
  ];

  const currentLabel = navItems.find((item) => item.id === currentTab)?.label ?? "NovaProxy";

  return (
    <>
      {/* Desktop Permanent Sidebar (unchanged visual architecture) */}
      <aside className="hidden md:flex w-56 bg-card border-r border-border flex-col justify-between p-3 select-none shrink-0">
        <div>
          <div className="flex items-center gap-2.5 px-3 py-4 mb-2">
            <img
              src="/logo.svg"
              alt="NovaProxy"
              className="w-8 h-8 rounded-xl shadow-sm shrink-0"
            />
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <h1 className="font-bold text-sm leading-none text-foreground tracking-wide">
                  NovaProxy
                </h1>
                {platformInfo?.is_debug_build && (
                  <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-500 dark:text-amber-400 text-[9px] font-bold uppercase tracking-wider leading-none">
                    DEBUG
                  </span>
                )}
              </div>
              <span className="text-[11px] text-muted-foreground">
                v{appVersion} {platformInfo ? `· ${platformInfo.os}` : "Multi-Core"}
              </span>
            </div>
          </div>

          <nav className="space-y-1">
            {navItems.map((item) => {
              const active = currentTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? "page" : undefined}
                  onClick={() => setCurrentTab(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-medium transition-all ${
                    active
                      ? "bg-primary text-primary-foreground shadow-sm"
                      : "text-muted-foreground hover:bg-secondary/70 hover:text-foreground"
                  }`}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="space-y-2 border-t border-border/50 pt-3">
          <div className="flex items-center justify-between px-3 py-1.5 rounded-lg bg-secondary/40 text-[11px]">
            <div className="flex items-center gap-2">
              <span
                className={`w-2 h-2 rounded-full ${
                  isConnected
                    ? "bg-emerald-500 shadow-[0_0_6px_rgba(16,185,129,0.75)]"
                    : "bg-zinc-500"
                }`}
              />
              <span className="text-muted-foreground font-medium">
                {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
              </span>
            </div>
            <span className="text-muted-foreground font-mono tabular-nums">
              :{coreStatus?.actual_mixed_port ?? appSettings?.mixed_port ?? 7890}
            </span>
          </div>
          <div className="px-2 text-[10px] text-muted-foreground/60 text-center">
            sing-box • mihomo • Xray
          </div>
        </div>
      </aside>

      {/* Mobile Compact Top App Bar (56px Material 3 rhythm, v2rayNG contextual actions slot) */}
      <header className="md:hidden h-14 flex items-center justify-between gap-2 px-3 border-b border-border bg-card shrink-0 select-none z-30">
        <div className="flex items-center gap-1.5 min-w-0">
          <button
            type="button"
            onClick={openDrawer}
            aria-label={t("nav.openMenu")}
            aria-expanded={drawerExpanded}
            aria-controls="nova-mobile-drawer"
            className="icon-hit-expand flex items-center justify-center w-9 h-9 -ml-1 rounded-xl text-foreground hover:bg-secondary/70 active:scale-95 transition-all shrink-0"
          >
            <Menu className="w-5 h-5" aria-hidden="true" />
          </button>
          <div className="flex items-center gap-1.5 min-w-0">
            <span className="font-semibold text-sm text-foreground truncate">
              {currentLabel}
            </span>
            {platformInfo?.is_debug_build && (
              <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-500 dark:text-amber-400 text-[9px] font-bold uppercase tracking-wider leading-none shrink-0">
                DBG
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
            className={`flex items-center gap-1.5 px-2 py-1 rounded-full border text-[11px] shrink-0 active:scale-95 transition-all ${
              isConnected
                ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-600 dark:text-emerald-400"
                : "bg-secondary/60 border-border/60 text-muted-foreground"
            }`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                isConnected
                  ? "bg-emerald-500 shadow-[0_0_6px_rgba(16,185,129,0.75)]"
                  : "bg-zinc-500"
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
        aria-label="Navigation menu"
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
          className="nova-drawer-sheet bg-card border-r border-border shadow-2xl flex flex-col justify-between p-3.5 select-none animate-in slide-in-from-left duration-200"
        >
            <div className="flex flex-col min-h-0">
              <div className="flex items-center justify-between gap-2 px-1.5 pt-1 pb-3.5 mb-2 border-b border-border/60">
                <div className="flex items-center gap-2.5 min-w-0">
                  <img
                    src="/logo.svg"
                    alt="NovaProxy"
                    className="w-8 h-8 rounded-xl shadow-sm shrink-0"
                  />
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="font-bold text-sm leading-none text-foreground tracking-wide">
                        NovaProxy
                      </span>
                      {platformInfo?.is_debug_build && (
                        <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-500 dark:text-amber-400 text-[9px] font-bold uppercase tracking-wider leading-none">
                          DEBUG
                        </span>
                      )}
                    </div>
                    <span className="text-[11px] text-muted-foreground font-mono">
                      v{appVersion} · {platformInfo?.os ?? "mobile"}
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  autoFocus
                  onClick={closeDrawer}
                  aria-label={t("common.close")}
                  className="touch-target flex items-center justify-center w-9 h-9 rounded-xl text-muted-foreground hover:text-foreground hover:bg-secondary/70 transition-colors"
                >
                  <X className="w-4 h-4" aria-hidden="true" />
                </button>
              </div>

              <nav className="space-y-1 overflow-y-auto py-1">
                {navItems.map((item) => {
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
                      className={`w-full min-h-[44px] flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-medium transition-all relative ${
                        active
                          ? "bg-primary/12 text-primary font-semibold"
                          : "text-muted-foreground hover:bg-secondary/70 hover:text-foreground"
                      }`}
                    >
                      {active && (
                        <span className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r-full bg-primary" />
                      )}
                      {item.icon}
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </nav>
            </div>

            <div className="space-y-2 border-t border-border/50 pt-3 pb-[env(safe-area-inset-bottom,0px)]">
              <div className="flex items-center justify-between gap-2">
                <div className="flex-1 flex items-center justify-between px-3 py-2 rounded-xl bg-secondary/40 text-xs min-w-0">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        isConnected
                          ? "bg-emerald-500 shadow-[0_0_6px_rgba(16,185,129,0.75)]"
                          : "bg-zinc-500"
                      }`}
                    />
                    <span className="text-muted-foreground font-medium truncate">
                      {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
                    </span>
                  </div>
                  <span className="text-muted-foreground font-mono tabular-nums shrink-0 ml-1">
                    :{coreStatus?.actual_mixed_port ?? appSettings?.mixed_port ?? 7890}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleToggleTheme}
                  aria-label={t("settings.theme")}
                  className="touch-target flex items-center justify-center w-10 h-10 rounded-xl bg-secondary/50 hover:bg-secondary text-foreground transition-colors shrink-0"
                >
                  {theme === "dark" ? (
                    <Sun className="w-4 h-4 text-amber-400" aria-hidden="true" />
                  ) : (
                    <Moon className="w-4 h-4 text-indigo-500" aria-hidden="true" />
                  )}
                </button>
              </div>
              <div className="px-2 text-[10px] text-muted-foreground/60 text-center font-mono">
                sing-box · mihomo · Xray
              </div>
            </div>
        </aside>
      </dialog>
    </>
  );
};
