import React, { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, X } from "./icons/SketchIcons";
import { pushOverlayBackHandler } from "../lib/mobileBackStack";
import { SkinDivider, SkinOrnament } from "./SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";

export interface MobileSheetProps {
  isOpen: boolean;
  dismissDisabled?: boolean;
  onClose: () => boolean | void;
  title: string;
  subtitle?: string;
  icon?: React.ReactNode;
  headerActions?: React.ReactNode;
  footer?: React.ReactNode;
  size?: "sm" | "md" | "lg";
  fullHeightOnMobile?: boolean;
  bodyClassName?: string;
  children: React.ReactNode;
}

const SIZE_CLASSES: Record<NonNullable<MobileSheetProps["size"]>, string> = {
  sm: "md:max-w-sm",
  md: "md:max-w-md",
  lg: "md:max-w-lg",
};

type MobileSheetContentProps = Omit<MobileSheetProps, "isOpen">;

// Close before React detaches the native dialog. A passive cleanup runs too
// late for the browser to restore focus to the trigger (or an outer sheet).
const useDialogEffect = typeof document === "undefined" ? useEffect : React.useLayoutEffect;

const MobileSheetContent: React.FC<MobileSheetContentProps> = ({
  onClose,
  dismissDisabled = false,
  title,
  subtitle,
  icon,
  headerActions,
  footer,
  size = "md",
  fullHeightOnMobile = false,
  bodyClassName,
  children,
}) => {
  const { t } = useTranslation();
  const titleId = useId();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const pointerDownOutsideRef = useRef(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = dismissDisabled ? () => false : onClose;

  useDialogEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (!dialog.open) {
      dialog.showModal();
    }

    const handleCancel = (event: Event) => {
      event.preventDefault();
      onCloseRef.current();
    };

    dialog.addEventListener("cancel", handleCancel);
    const releaseBackHandler = pushOverlayBackHandler(`sheet-${titleId}`, () =>
      onCloseRef.current()
    );

    return () => {
      dialog.removeEventListener("cancel", handleCancel);
      releaseBackHandler();
      if (dialog.open) {
        dialog.close();
      }
    };
  }, [titleId]);

  const isPointOutsidePanel = (clientX: number, clientY: number): boolean => {
    const panel = panelRef.current;
    if (!panel) return false;
    const rect = panel.getBoundingClientRect();
    return (
      clientX < rect.left ||
      clientX > rect.right ||
      clientY < rect.top ||
      clientY > rect.bottom
    );
  };

  const handlePointerDown = (event: React.PointerEvent<HTMLDialogElement>) => {
    pointerDownOutsideRef.current = isPointOutsidePanel(
      event.clientX,
      event.clientY
    );
  };

  const handleClick = (event: React.MouseEvent<HTMLDialogElement>) => {
    const startedOutside = pointerDownOutsideRef.current;
    pointerDownOutsideRef.current = false;
    if (startedOutside && isPointOutsidePanel(event.clientX, event.clientY)) {
      event.stopPropagation();
      onCloseRef.current();
    }
  };

  const handlePointerCancel = () => {
    pointerDownOutsideRef.current = false;
  };

  const sizeClass = SIZE_CLASSES[size];
  const heightClass = fullHeightOnMobile ? "max-h-[92dvh]" : "max-h-[84dvh]";
  const resolvedBodyClass = bodyClassName ?? "p-4 md:p-5";
  const bodySafeAreaClass = footer
    ? ""
    : " pb-[max(1rem,env(safe-area-inset-bottom,0px))]";

  return (
    <dialog
      ref={dialogRef}
      className="nova-modal-dialog items-end md:items-center justify-center p-0 md:p-4"
      aria-labelledby={titleId}
      onPointerDown={handlePointerDown}
      onClick={handleClick}
      onPointerCancel={handlePointerCancel}
    >
      <div
        ref={panelRef}
        className={`sketch-modal-panel w-full ${sizeClass} ${heightClass} flex flex-col`}
      >
        <div
          className="md:hidden flex justify-center pt-2 pb-0.5 shrink-0"
          aria-hidden="true"
        >
          <div className="w-8 h-[3px] bg-ink/45" />
        </div>

        <div className="relative flex shrink-0 items-center justify-between gap-3 border-b border-ink/35 px-4 py-3">
          <SkinDivider variant="header" className="absolute inset-x-0 -bottom-2.5" />
          <SkinOrnament
            src={MOONLIT_ASSETS.ornaments.sparkleSingle}
            className="absolute -top-1 left-1.5 h-3 w-3 opacity-[0.24] md:left-1 md:top-1 md:h-2.5 md:w-2.5"
          />
          <div className="relative z-10 flex min-w-0 flex-1 items-center gap-2.5">
            {icon && <span className="shrink-0 flex items-center">{icon}</span>}
            <div className="min-w-0 flex-1">
              <h2
                id={titleId}
                className="text-sm font-semibold text-foreground truncate"
              >
                {title}
              </h2>
              {subtitle && (
                <p className="text-xs text-muted-foreground truncate mt-0.5">
                  {subtitle}
                </p>
              )}
            </div>
          </div>

          <div className="relative z-10 flex shrink-0 items-center gap-2">
            {headerActions}
            <button
              type="button"
              disabled={dismissDisabled}
              onClick={() => onCloseRef.current()}
              aria-label={t("common.close")}
              className="touch-target flex items-center justify-center w-8 h-8 rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary/80 transition-colors shrink-0"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div
          className={`flex-1 min-h-0 overflow-y-auto overscroll-contain ${resolvedBodyClass}${bodySafeAreaClass}`}
        >
          {children}
        </div>

        {footer && (
          <div className="px-4 py-3 border-t border-ink/35 bg-secondary/25 shrink-0 pb-[max(0.75rem,env(safe-area-inset-bottom,0px))]">
            {footer}
          </div>
        )}
      </div>
    </dialog>
  );
};

export const MobileSheet: React.FC<MobileSheetProps> = ({
  isOpen,
  ...props
}) => {
  if (!isOpen) return null;
  return <MobileSheetContent {...props} />;
};

export interface ConfirmSheetProps {
  isOpen: boolean;
  title: string;
  description?: string;
  confirmLabel: string;
  cancelLabel?: string;
  destructive?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

export const ConfirmSheet: React.FC<ConfirmSheetProps> = ({
  isOpen,
  title,
  description,
  confirmLabel,
  cancelLabel,
  destructive = false,
  onConfirm,
  onCancel,
}) => {
  const { t } = useTranslation();
  const [submitting, setSubmitting] = useState(false);

  const handleConfirm = async () => {
    if (submitting) return;
    setSubmitting(true);
    try {
      await onConfirm();
    } finally {
      setSubmitting(false);
    }
  };

  const handleClose = () => {
    if (submitting) return false;
    onCancel();
    return true;
  };

  const confirmColorClass = destructive
    ? "sketch-btn-danger"
    : "sketch-btn-primary";

  return (
    <MobileSheet
      isOpen={isOpen}
      dismissDisabled={submitting}
      onClose={handleClose}
      title={title}
      size="sm"
      bodyClassName={description ? "p-4 md:p-5" : "p-0"}
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            autoFocus
            disabled={submitting}
            onClick={handleClose}
            className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs text-muted-foreground"
          >
            {cancelLabel ?? t("common.cancel")}
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={handleConfirm}
            className={`sketch-btn min-h-[44px] md:min-h-[36px] text-xs ${confirmColorClass}`}
          >
            {submitting && <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />}
            <span>{confirmLabel}</span>
          </button>
        </div>
      }
    >
      {description ? (
        <p className="text-xs text-muted-foreground leading-relaxed">
          {description}
        </p>
      ) : null}
    </MobileSheet>
  );
};
