import React, { useEffect, useState } from "react";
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
} from "lucide-react";
import { useAppStore, NavTab } from "../stores/appStore";
import { getAppVersion } from "../lib/ipc";

export const Sidebar: React.FC = () => {
  const { t } = useTranslation();
  const { currentTab, setCurrentTab, isConnected, appSettings, platformInfo } = useAppStore();
  const [appVersion, setAppVersion] = useState<string>("0.0.4");
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);

  useEffect(() => {
    getAppVersion()
      .then((ver) => setAppVersion(ver))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [mobileMenuOpen]);

  const navItems: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    {
      id: "dashboard",
      label: t("nav.dashboard"),
      icon: <LayoutDashboard className="w-4 h-4" />,
    },
    {
      id: "proxies",
      label: t("nav.proxies"),
      icon: <Server className="w-4 h-4" />,
    },
    {
      id: "subscriptions",
      label: t("nav.subscriptions"),
      icon: <Rss className="w-4 h-4" />,
    },
    {
      id: "rules",
      label: t("nav.rules"),
      icon: <Split className="w-4 h-4" />,
    },
    {
      id: "connections",
      label: t("nav.connections"),
      icon: <Activity className="w-4 h-4" />,
    },
    {
      id: "logs",
      label: t("nav.logs"),
      icon: <Terminal className="w-4 h-4" />,
    },
    {
      id: "settings",
      label: t("nav.settings"),
      icon: <SettingsIcon className="w-4 h-4" />,
    },
  ];

  return (
    <>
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
                  <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-400 text-[9px] font-bold uppercase tracking-wider leading-none">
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
                  isConnected ? "bg-emerald-500 animate-pulse" : "bg-zinc-500"
                }`}
              />
              <span className="text-muted-foreground font-medium">
                {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
              </span>
            </div>
            <span className="text-muted-foreground font-mono">
              :{appSettings?.mixed_port ?? 7890}
            </span>
          </div>
          <div className="px-2 text-[10px] text-muted-foreground/60 text-center">
            sing-box • mihomo • Xray
          </div>
        </div>
      </aside>

      {/* Mobile Top Bar (v2rayNG-style header + slide-out navigation drawer) */}
      <header className="md:hidden flex items-center justify-between gap-3 px-3 py-2.5 border-b border-border bg-card/95 backdrop-blur-md shrink-0 select-none z-30">
        <div className="flex items-center gap-2.5 min-w-0">
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            aria-label="Open navigation menu"
            className="p-2 -ml-1 rounded-xl text-foreground hover:bg-secondary/70 active:scale-95 transition-all"
          >
            <Menu className="w-5 h-5" />
          </button>
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-semibold text-sm text-foreground truncate">
              {navItems.find((item) => item.id === currentTab)?.label ?? "NovaProxy"}
            </span>
            {platformInfo?.is_debug_build && (
              <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-400 text-[9px] font-bold uppercase tracking-wider leading-none shrink-0">
                DEBUG
              </span>
            )}
          </div>
        </div>

        <button
          type="button"
          onClick={() => setCurrentTab("dashboard")}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-secondary/60 border border-border/60 text-[11px] text-muted-foreground shrink-0 active:scale-95 transition-all"
        >
          <span
            className={`w-2 h-2 rounded-full ${
              isConnected ? "bg-emerald-500 animate-pulse" : "bg-zinc-500"
            }`}
          />
          <span className="font-medium">
            {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
          </span>
        </button>
      </header>

      {/* Mobile Slide-Out Navigation Drawer */}
      <div
        className={`md:hidden fixed inset-0 z-50 transition-opacity duration-200 ${
          mobileMenuOpen ? "opacity-100 pointer-events-auto" : "opacity-0 pointer-events-none"
        }`}
        aria-hidden={!mobileMenuOpen}
      >
        {/* Backdrop */}
        <div
          className="absolute inset-0 bg-black/60 backdrop-blur-[2px]"
          onClick={() => setMobileMenuOpen(false)}
        />

        {/* Drawer Panel */}
        <aside
          className={`relative h-full w-72 max-w-[82vw] bg-card border-r border-border shadow-2xl flex flex-col justify-between p-4 select-none transition-transform duration-200 ease-out ${
            mobileMenuOpen ? "translate-x-0" : "-translate-x-full"
          }`}
        >
          <div className="flex flex-col min-h-0">
            <div className="flex items-center justify-between gap-2 px-2 pt-1 pb-4 mb-2 border-b border-border/60">
              <div className="flex items-center gap-2.5 min-w-0">
                <img
                  src="/logo.svg"
                  alt="NovaProxy"
                  className="w-9 h-9 rounded-xl shadow-sm shrink-0"
                />
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <h1 className="font-bold text-sm leading-none text-foreground tracking-wide">
                      NovaProxy
                    </h1>
                    {platformInfo?.is_debug_build && (
                      <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-400 text-[9px] font-bold uppercase tracking-wider leading-none">
                        DEBUG
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] text-muted-foreground">
                    v{appVersion} {platformInfo ? `· ${platformInfo.os}` : "Multi-Core"}
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="p-2 rounded-xl text-muted-foreground hover:text-foreground hover:bg-secondary/70 transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <nav className="space-y-1.5 overflow-y-auto py-1">
              {navItems.map((item) => {
                const active = currentTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setCurrentTab(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-3.5 px-3.5 py-3 rounded-xl text-sm font-medium transition-all ${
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
            <div className="flex items-center justify-between px-3 py-2 rounded-xl bg-secondary/40 text-xs">
              <div className="flex items-center gap-2">
                <span
                  className={`w-2 h-2 rounded-full ${
                    isConnected ? "bg-emerald-500 animate-pulse" : "bg-zinc-500"
                  }`}
                />
                <span className="text-muted-foreground font-medium">
                  {isConnected ? t("dashboard.connected") : t("dashboard.disconnected")}
                </span>
              </div>
              <span className="text-muted-foreground font-mono">
                :{appSettings?.mixed_port ?? 7890}
              </span>
            </div>
            <div className="px-2 text-[10px] text-muted-foreground/60 text-center">
              sing-box • mihomo • Xray
            </div>
          </div>
        </aside>
      </div>
    </>
  );
};
