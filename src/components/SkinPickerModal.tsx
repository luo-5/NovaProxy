import React, { useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Sparkles } from "./icons/SketchIcons";
import { MobileSheet } from "./MobileSheet";
import {
  UI_THEMES,
  type UiThemeId,
  type UiThemePreviewShape,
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

const renderUiThemePreview = (
  shape: UiThemePreviewShape,
  swatches: { canvas: string; paper: string; primary: string; status: string },
  className = "h-12"
) => {
  const cardRadius =
    shape === "architectural"
      ? "1px"
      : shape === "clean"
      ? "12px 6px 11px 7px"
      : shape === "soft"
      ? "6px"
      : shape === "moonlit"
      ? "10px"
      : "8px";
  const chipRadius =
    shape === "architectural"
      ? "1px"
      : shape === "clean"
      ? "8px 4px 7px 5px"
      : shape === "soft"
      ? "4px"
      : shape === "moonlit"
      ? "6px"
      : "999px";
  return (
    <div
      aria-hidden="true"
      className={`w-full ${className} p-1.5 border flex items-center gap-1.5 relative overflow-hidden`}
      style={{
        backgroundColor: swatches.canvas,
        borderColor:
          shape === "architectural" ? swatches.primary : "rgba(120,120,120,0.28)",
        borderRadius: cardRadius,
      }}
    >
      <div
        className="flex-1 h-full border px-1.5 flex items-center justify-between gap-1"
        style={{
          backgroundColor: swatches.paper,
          borderColor: "rgba(120,120,120,0.22)",
          borderRadius: cardRadius,
        }}
      >
        <span
          className="inline-block w-5 h-1.5"
          style={{ backgroundColor: swatches.primary, borderRadius: chipRadius }}
        />
        <span
          className="inline-block w-3 h-3 rounded-full"
          style={{ backgroundColor: swatches.status }}
        />
      </div>
      <div className="flex flex-col gap-1 shrink-0">
        <span
          className="w-2.5 h-2.5 border border-black/10"
          style={{ backgroundColor: swatches.primary, borderRadius: chipRadius }}
        />
        <span
          className="w-2.5 h-2.5 border border-black/10"
          style={{ backgroundColor: swatches.status, borderRadius: chipRadius }}
        />
      </div>
    </div>
  );
};

const renderUiThemeCover = (coverImage: string, className: string) => (
  <div
    className={`overflow-hidden bg-[#FAFAFB] dark:bg-[#111215] ${className}`}
    aria-hidden="true"
  >
    <img
      src={coverImage}
      alt=""
      aria-hidden="true"
      decoding="async"
      draggable={false}
      loading="lazy"
      className="moonlit-ink-asset h-full w-full object-cover object-[58%_25%]"
    />
  </div>
);

export const SkinPickerModal: React.FC<SkinPickerModalProps> = ({
  isOpen,
  onClose,
}) => {
  const { t } = useTranslation();
  const { theme, uiTheme, setUiTheme, patchSettings } = useAppStore();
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
      icon={
        <SkinIcon
          asset={MOONLIT_ASSETS.misc.brandLogo}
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

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {UI_THEMES.map((item) => {
            const selected = uiTheme === item.id;
            const swatches =
              theme === "dark" ? item.swatches.dark : item.swatches.light;
            return (
              <button
                key={item.id}
                type="button"
                aria-pressed={selected}
                onClick={() => void handleSelectTheme(item.id)}
                className={`sketch-card-flat relative w-full text-left p-3 flex items-center sm:flex-col sm:items-stretch gap-3 transition-colors ${
                  selected
                    ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)]"
                    : "hover:border-[color:var(--ink-hb)]"
                }`}
              >
                <div className="w-20 sm:w-full shrink-0">
                  {isMoonlit && item.coverImage
                    ? renderUiThemeCover(
                        item.coverImage,
                        "h-16 w-20 sm:h-auto sm:aspect-[16/9] sm:w-full rounded-md"
                      )
                    : renderUiThemePreview(
                        item.previewShape,
                        swatches,
                        "h-12 sm:h-14"
                      )}
                </div>

                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex items-center justify-between gap-2 min-w-0">
                    <span className="text-xs font-semibold text-foreground truncate">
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
                  <p className="text-[11px] text-muted-foreground leading-relaxed line-clamp-2 sm:line-clamp-none">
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
