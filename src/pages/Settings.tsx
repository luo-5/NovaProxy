import React from "react";
import { ShieldAlert } from "../components/icons/SketchIcons";
import { useIsDesktopViewport } from "../hooks/useIsDesktopViewport";
import { LanAuthConfirmModal } from "../components/LanAuthConfirmModal";
import { AndroidPerAppModal } from "../components/AndroidPerAppModal";
import { MobileSettings } from "./settings/MobileSettings";
import { NetworkSettings } from "./settings/NetworkSettings";
import { SystemSettings } from "./settings/SystemSettings";
import { CoreUpdates } from "./settings/CoreUpdates";
import { PreferencesAndRecovery } from "./settings/PreferencesAndRecovery";
import { useSettings } from "./settings/useSettings";

export const Settings: React.FC = () => {
  const isDesktop = useIsDesktopViewport();
  const state = useSettings();
  const {
    t, appSettings, lanUsername, setLanUsername, lanPassword, setLanPassword,
    lanPasswordVisible, lanConfirmOpen, setLanConfirmOpen, lanSaving, perAppModalOpen,
    setPerAppModalOpen, scrollToSection, handleSavePerApp, handleToggleAllowLan,
    handleConfirmEnableLan, lanAuthNeedsAttention, toggleLanPasswordVisible,
  } = state;

  return (
    <div className="p-3.5 md:p-8 max-w-5xl mx-auto space-y-4 md:space-y-6 overflow-x-clip">
      <div className="hidden md:flex flex-col">
        <h2 className="text-2xl">{t("settings.title")}</h2>
        <p className="text-xs text-muted-foreground font-mono mt-1">{t("settings.subtitle")}</p>
      </div>

      {/* Quick Section Jump Pills (kept OUTSIDE .settings-page-grid so v10-clean 2-col layout stays aligned) */}
      <nav
        aria-label={t("settings.jumpNavLabel")}
        className="flex items-center gap-1.5 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden pb-0.5"
      >
        {[
          { key: "core", label: t("settings.sectionCore") },
          { key: "system", label: t("settings.sectionSystem") },
          { key: "cores", label: t("settings.sectionCores"), desktopOnly: true },
          { key: "language", label: t("settings.sectionLanguage") },
          { key: "diagnostics", label: t("settings.sectionDiagnostics") },
          { key: "about", label: t("settings.sectionAbout") },
        ].map((item) => (
          <button
            key={item.key}
            type="button"
            onClick={() => scrollToSection(item.key)}
            className={`sketch-pill min-h-[30px] px-2.5 py-1 text-[11px] shrink-0 text-muted-foreground hover:text-foreground hover:border-[color:var(--accent-blue)] transition-colors ${
              item.desktopOnly ? "hidden md:inline-flex" : ""
            }`}
          >
            {item.label}
          </button>
        ))}
      </nav>

      {/* WP-03: LAN sharing is ON but the stored credentials are missing or invalid */}
      {lanAuthNeedsAttention && (
        <div
          role="alert"
          className="sketch-banner-danger relative z-20 p-3.5 md:p-4 text-xs flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="font-semibold block">
                {t("settings.lanAuthMissingBannerTitle")}
              </span>
              <span className="text-[11px] block">
                {t("settings.lanAuthMissingBannerDesc")}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={lanSaving}
            onClick={() => handleToggleAllowLan(false)}
            className="sketch-btn sketch-btn-danger px-3 py-1.5 text-xs shrink-0 disabled:opacity-50"
          >
            {t("settings.lanAuthTurnOff")}
          </button>
        </div>
      )}

      {isDesktop ? (
        /* Desktop Layout (100% intact, single-viewport mount) */
        <div className="settings-page-grid space-y-6">
          <NetworkSettings state={state} />
          <SystemSettings state={state} />
          <CoreUpdates state={state} />
          <PreferencesAndRecovery state={state} />
        </div>
      ) : (
        <MobileSettings state={state} />
      )}

      {/* WP-03: risk confirmation with mandatory credentials before enabling LAN sharing */}
      <LanAuthConfirmModal
        isOpen={lanConfirmOpen}
        saving={lanSaving}
        username={lanUsername}
        password={lanPassword}
        passwordVisible={lanPasswordVisible}
        onUsernameChange={setLanUsername}
        onPasswordChange={setLanPassword}
        onTogglePasswordVisible={toggleLanPasswordVisible}
        onConfirm={handleConfirmEnableLan}
        onCancel={() => setLanConfirmOpen(false)}
      />
      <AndroidPerAppModal
        isOpen={perAppModalOpen}
        onClose={() => setPerAppModalOpen(false)}
        initialMode={appSettings?.android_per_app_mode ?? "all"}
        initialPackages={appSettings?.android_per_app_packages ?? []}
        onSave={handleSavePerApp}
      />
    </div>
  );
};
