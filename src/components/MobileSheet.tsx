import React, { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, X } from "lucide-react";
import { pushOverlayBackHandler } from "../lib/mobileBackStack";

export interface MobileSheetProps {
  isOpen: boolean;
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

const MobileSheetContent: React.FC<MobileSheetContentProps> = ({
  onClose,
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
  onCloseRef.current = onClose;

  useEffect(() => {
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
        className={`bg-card text-card-foreground border border-border rounded-t-2xl md:rounded-2xl w-full ${sizeClass} ${heightClass} flex flex-col shadow-2xl overflow-hidden`}
      >
        <div
          className="md:hidden flex justify-center pt-2 pb-0.5 shrink-0"
          aria-hidden="true"
        >
          <div className="w-9 h-1 rounded-full bg-border" />
        </div>

        <div className="px-4 py-3 border-b border-border/60 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0 flex-1">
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

          <div className="flex items-center gap-2 shrink-0">
            {headerActions}
            <button
              type="button"
              onClick={onClose}
              aria-label={t("common.close")}
              className="touch-target flex items-center justify-center w-8 h-8 rounded-lg text-muted-foreground hover:text-foreground hover:bg-secondary/80 transition-colors shrink-0"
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
          <div className="px-4 py-3 border-t border-border/60 bg-secondary/20 shrink-0 pb-[max(0.75rem,env(safe-area-inset-bottom,0px))]">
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
    ? "bg-destructive text-destructive-foreground hover:bg-destructive/90"
    : "bg-primary text-primary-foreground hover:bg-primary/90";

  return (
    <MobileSheet
      isOpen={isOpen}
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
            className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors disabled:opacity-50"
          >
            {cancelLabel ?? t("common.cancel")}
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={handleConfirm}
            className={`min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium inline-flex items-center justify-center gap-1.5 transition-colors disabled:opacity-50 ${confirmColorClass}`}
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
