import React from "react";
import { useTranslation } from "react-i18next";
import { Keyboard } from "./icons/SketchIcons";
import { MobileSheet } from "./MobileSheet";
import { useAppStore } from "../stores/appStore";

export interface ShortcutsModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const ShortcutsModal: React.FC<ShortcutsModalProps> = ({
  isOpen,
  onClose,
}) => {
  const { t } = useTranslation();
  const platformInfo = useAppStore((s) => s.platformInfo);
  const modKey = platformInfo?.os === "macos" ? "⌘" : "Ctrl";

  const rows: Array<{ id: string; keys: string[]; desc: string }> = [
    {
      id: "tabs",
      keys: [modKey, "1–7"],
      desc: t("shortcuts.switchTabs"),
    },
    {
      id: "search",
      keys: [modKey, "K", "/", "/"],
      desc: t("shortcuts.focusSearch"),
    },
    {
      id: "escape",
      keys: ["Esc"],
      desc: t("shortcuts.closeOrClear"),
    },
    {
      id: "submit",
      keys: [modKey, "Enter"],
      desc: t("shortcuts.quickSubmit"),
    },
    {
      id: "help",
      keys: ["?"],
      desc: t("shortcuts.openHelp"),
    },
  ];

  return (
    <MobileSheet
      isOpen={isOpen}
      onClose={onClose}
      title={t("shortcuts.title")}
      subtitle={t("shortcuts.subtitle")}
      icon={<Keyboard className="w-4 h-4 text-primary" aria-hidden="true" />}
      size="md"
    >
      <div className="space-y-2.5">
        <ul className="divide-y divide-border/60 sketch-card-flat">
          {rows.map((row) => (
            <li
              key={row.id}
              className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs"
            >
              <span className="text-foreground/90 leading-snug">{row.desc}</span>
              <span className="flex shrink-0 items-center gap-1">
                {row.id === "search" ? (
                  <>
                    <kbd className="sketch-kbd">{modKey}</kbd>
                    <span className="text-[10px] text-muted-foreground">+</span>
                    <kbd className="sketch-kbd">K</kbd>
                    <span className="px-0.5 text-[10px] text-muted-foreground">/</span>
                    <kbd className="sketch-kbd">/</kbd>
                  </>
                ) : (
                  row.keys.map((keyLabel, idx) => (
                    <React.Fragment key={keyLabel}>
                      {idx > 0 && (
                        <span className="text-[10px] text-muted-foreground">+</span>
                      )}
                      <kbd className="sketch-kbd">{keyLabel}</kbd>
                    </React.Fragment>
                  ))
                )}
              </span>
            </li>
          ))}
        </ul>

        <p className="text-[11px] text-muted-foreground leading-relaxed px-0.5">
          {t("shortcuts.hintFooter")}
        </p>
      </div>
    </MobileSheet>
  );
};
