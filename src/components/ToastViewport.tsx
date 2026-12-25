import React, { useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Info,
  X,
} from "./icons/SketchIcons";
import { useToastStore, type ToastItem, type ToastTone } from "../lib/toastStore";

const TONE_ICON: Record<ToastTone, React.ReactNode> = {
  success: <CheckCircle2 className="w-4 h-4 shrink-0 text-[color:var(--sketch-green-ink)]" aria-hidden="true" />,
  warn: <AlertTriangle className="w-4 h-4 shrink-0 text-[color:var(--sketch-amber-ink)]" aria-hidden="true" />,
  error: <AlertCircle className="w-4 h-4 shrink-0 text-[color:var(--sketch-red-ink)]" aria-hidden="true" />,
  info: <Info className="w-4 h-4 shrink-0 text-[color:var(--sketch-blue-ink)]" aria-hidden="true" />,
};

interface ToastCardProps {
  item: ToastItem;
  onDismiss: (id: string) => void;
}

const ToastCard: React.FC<ToastCardProps> = ({ item, onDismiss }) => {
  const { t } = useTranslation();
  const timerRef = useRef<number | null>(null);
  const startedAtRef = useRef<number>(Date.now());
  const remainingRef = useRef<number>(item.durationMs);
  const pausedRef = useRef<boolean>(false);

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  };

  const schedule = (delayMs: number) => {
    clearTimer();
    startedAtRef.current = Date.now();
    remainingRef.current = delayMs;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      onDismiss(item.id);
    }, delayMs);
  };

  useEffect(() => {
    pausedRef.current = false;
    schedule(item.durationMs);
    return clearTimer;
  }, [item.id, item.createdAt, item.durationMs]);

  const handlePause = () => {
    if (pausedRef.current) return;
    pausedRef.current = true;
    const elapsed = Date.now() - startedAtRef.current;
    remainingRef.current = Math.max(1200, remainingRef.current - elapsed);
    clearTimer();
  };

  const handleResume = () => {
    if (!pausedRef.current) return;
    pausedRef.current = false;
    schedule(remainingRef.current);
  };

  return (
    <div
      data-tone={item.tone}
      onMouseEnter={handlePause}
      onMouseLeave={handleResume}
      onFocus={handlePause}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
          handleResume();
        }
      }}
      className="nova-toast nova-toast-enter pointer-events-auto flex items-start gap-2.5 px-3.5 py-2.5 text-xs"
    >
      <span className="mt-0.5 shrink-0">{TONE_ICON[item.tone]}</span>
      <div className="min-w-0 flex-1 space-y-1.5">
        <p className="font-medium leading-snug text-foreground break-words">
          {item.message}
        </p>
        {item.action && (
          <button
            type="button"
            onClick={() => {
              item.action?.onClick();
              onDismiss(item.id);
            }}
            className="sketch-btn min-h-[28px] px-2.5 py-1 text-[11px] font-semibold"
          >
            {item.action.label}
          </button>
        )}
      </div>
      <button
        type="button"
        onClick={() => onDismiss(item.id)}
        aria-label={t("common.close")}
        className="touch-target -mr-1.5 -mt-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-sketch-control text-muted-foreground hover:bg-secondary/70 hover:text-foreground transition-colors"
      >
        <X className="w-3.5 h-3.5" aria-hidden="true" />
      </button>
    </div>
  );
};

export const ToastViewport: React.FC = () => {
  const { t } = useTranslation();
  const items = useToastStore((s) => s.items);
  const announcement = useToastStore((s) => s.announcement);
  const dismissToast = useToastStore((s) => s.dismissToast);
  const lastAnnouncedIdRef = useRef<string | null>(null);

  useEffect(() => {
    if (!announcement || announcement.id === lastAnnouncedIdRef.current) return;
    lastAnnouncedIdRef.current = announcement.id;
    const doc = document as Document & {
      ariaNotify?: (text: string, opts?: { priority?: "normal" | "high" }) => void;
    };
    if (typeof doc.ariaNotify === "function") {
      try {
        doc.ariaNotify(announcement.text, { priority: "normal" });
      } catch {
        // Fallback live region below remains populated.
      }
    }
  }, [announcement]);

  return (
    <>
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {announcement?.text ?? ""}
      </div>
      {items.length > 0 && (
        <div
          role="region"
          aria-label={t("common.notifications")}
          className="fixed top-[calc(4rem+env(safe-area-inset-top,0px))] bottom-auto left-3 right-3 md:top-auto md:bottom-5 md:left-auto md:right-5 z-[60] flex flex-col gap-2 md:w-full md:max-w-sm pointer-events-none"
        >
          {items.map((item) => (
            <ToastCard key={item.id} item={item} onDismiss={dismissToast} />
          ))}
        </div>
      )}
    </>
  );
};
