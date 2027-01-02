import React, { useState } from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import { Check, Sparkles } from "./icons/SketchIcons";
import { MobileSheet } from "./MobileSheet";
import {
  getAvailableUiThemes,
  resolveMobileUiPlatform,
  type UiThemeId,
  type UiThemeDefinition,
} from "../lib/themes";
import { useAppStore } from "../stores/appStore";
import {
  SkinIcon,
  SkinOrnament,
  useIsMoonlitSketch,
} from "./SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { isTauriRuntime } from "../lib/runtime";

export interface SkinPickerModalProps {
  isOpen: boolean;
  onClose: () => void;
}

function ThemePreview({ item, dark, wide }: { item: UiThemeDefinition; dark: boolean; wide: boolean }) {
  const { canvas, paper, primary, status } = dark ? item.swatches.dark : item.swatches.light;
  const radius = item.previewShape === "architectural" ? 1 : item.previewShape === "soft" ? 5 : 8;
  const ink = item.previewShape === "clean";

  return (
    <span
      aria-hidden="true"
      className={`pointer-events-none block aspect-video w-24 shrink-0 overflow-hidden border border-black/10 dark:border-white/10 ${wide ? "sm:w-36" : "sm:w-full"}`}
      style={{ backgroundColor: canvas, borderRadius: radius }}
    >
      {item.coverImage ? (
        <img
          src={item.coverImage}
          alt=""
          decoding="async"
          draggable={false}
          className={`h-full w-full object-cover ${item.previewShape === "moonlit" ? "object-[58%_25%] bg-[#F4F5F8] dark:bg-[#C3CBDA]" : ""}`}
        />
      ) : (
        <svg viewBox="0 0 160 90" className="h-full w-full" fill={paper}>
          {/* Use a miniature dashboard for skins without an illustrated cover. */}
          <path d="M0 0h31v90H0z" />
          <circle cx="11" cy="11" r="4" fill={primary} />
          <path d="M6 24h18m-18 9h14m-14 9h17m-17 9h15" stroke={primary} strokeWidth="2.5" opacity=".4" />
          <path d="M6 24h18M40 10h37" stroke={primary} strokeWidth="3" />
          <circle cx="149" cy="10" r="3" fill={status} />
          <g stroke={primary} strokeOpacity={ink ? 0.8 : 0.25} strokeWidth={ink ? 1.5 : 0.75}>
            <rect x="39" y="19" width="47" height="63" rx={radius} />
            <rect x="93" y="19" width="59" height="28" rx={radius} />
            <rect x="93" y="54" width="59" height="28" rx={radius} />
          </g>
          <circle cx="62.5" cy="46" r="14" stroke={primary} strokeOpacity=".4" />
          <circle cx="62.5" cy="46" r="10" fill={primary} />
          <path d="M53 70h19m28-42h36m-36 9h23" stroke={primary} strokeWidth="3" opacity=".55" />
          <path d="M99 73l9-5 6 2 8-8 7 6 5-3 5 4 8-7" stroke={status} strokeWidth="2" fill="none" />
        </svg>
      )}
    </span>
  );
}

export const SkinPickerModal: React.FC<SkinPickerModalProps> = ({
  isOpen,
  onClose,
}) => {
  const { t } = useTranslation();
  const { theme, uiTheme, platformInfo, setUiTheme, patchSettings } = useAppStore(
    useShallow((s) => ({
      theme: s.theme,
      uiTheme: s.uiTheme,
      platformInfo: s.platformInfo,
      setUiTheme: s.setUiTheme,
      patchSettings: s.patchSettings,
    }))
  );
  const availableThemes = getAvailableUiThemes(resolveMobileUiPlatform(platformInfo));
  const isMoonlit = useIsMoonlitSketch();
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleClose = () => {
    setErrorMsg(null);
    onClose();
  };

  const handleSelectTheme = async (nextUiTheme: UiThemeId) => {
    if (uiTheme === nextUiTheme) return;
    const prevUiTheme = uiTheme;
    setErrorMsg(null);
    setUiTheme(nextUiTheme);
    try {
      await patchSettings({ ui_theme: nextUiTheme });
    } catch (err) {
      if (!isTauriRuntime()) return;
      setUiTheme(prevUiTheme);
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <MobileSheet
      isOpen={isOpen}
      onClose={handleClose}
      title={t("settings.uiTheme")}
      subtitle={t("settings.skinPickerHint")}
      size="lg"
      bodyClassName="p-3 sm:p-4"
      fullHeightOnMobile
      icon={
        <SkinIcon
          role="brand"
          fallback={<Sparkles className="w-4 h-4 text-primary" aria-hidden="true" />}
          className="h-5 w-5"
        />
      }
    >
      <div className="space-y-3">
        {errorMsg && (
          <div
            role="alert"
            className="sketch-banner-warn px-3 py-2 text-xs break-words"
          >
            {errorMsg}
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          {availableThemes.map((item, index) => {
            // Let an unpaired final cover use both columns, with the caption beside it.
            const wide = index % 2 === 0 && index === availableThemes.length - 1;
            const selected = uiTheme === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-pressed={selected}
                onClick={() => void handleSelectTheme(item.id)}
                className={`sketch-card-flat relative w-full text-left p-2 flex items-center ${wide ? "sm:col-span-2 sm:gap-4" : "sm:flex-col sm:items-stretch sm:gap-1.5 sm:p-1.5"} gap-2 transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary ${
                  selected
                    ? "border-primary bg-[color:var(--accent-blue-wash)] ring-1 ring-primary"
                    : "hover:border-[color:var(--ink-hb)]"
                }`}
              >
                <ThemePreview item={item} dark={theme === "dark"} wide={wide} />

                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-x-1 gap-y-0.5">
                    <span className="text-[13px] font-semibold text-foreground">
                      {t(item.nameKey)}
                    </span>
                    <div className="flex items-center gap-1 shrink-0">
                      <span
                        className={`sketch-badge text-[10px] shrink-0 ${
                          selected ? "sketch-badge-blue" : "text-muted-foreground"
                        }`}
                      >
                        {selected ? t("settings.uiThemeActive") : t(item.badgeKey)}
                      </span>
                      {selected && (
                        <Check
                          className="w-3.5 h-3.5 shrink-0 text-[color:var(--accent-blue)]"
                          aria-hidden="true"
                        />
                      )}
                    </div>
                  </div>
                  <p className="text-xs text-muted-foreground leading-4">
                    {t(item.descKey)}
                  </p>
                </div>

                {isMoonlit && selected && (
                  <SkinOrnament
                    src={MOONLIT_ASSETS.ornaments.ornamentRibbonBow}
                    className="absolute left-1 top-1 sm:left-auto sm:right-1 h-8 w-8 opacity-[0.38]"
                  />
                )}
              </button>
            );
          })}
        </div>
      </div>
    </MobileSheet>
  );
};
