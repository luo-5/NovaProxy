import { redactSensitiveText } from "./diagnosticText";
import { create } from "zustand";

export type ToastTone = "info" | "success" | "warn" | "error";

export interface ToastAction {
  label: string;
  onClick: () => void;
}

export interface ToastItem {
  id: string;
  message: string;
  tone: ToastTone;
  durationMs: number;
  action?: ToastAction;
  createdAt: number;
}

export interface PushToastOptions {
  message: string;
  tone?: ToastTone;
  durationMs?: number;
  action?: ToastAction;
  dedupeKey?: string;
}

export const MAX_VISIBLE_TOASTS = 3;

export function defaultToastDuration(tone: ToastTone, hasAction: boolean): number {
  if (hasAction) return 5500;
  return tone === "warn" || tone === "error" ? 4800 : 3000;
}

let toastSeq = 0;

function nextToastId(): string {
  toastSeq += 1;
  return `toast-${toastSeq}-${Date.now()}`;
}

interface ToastState {
  items: ToastItem[];
  announcement: { id: string; text: string } | null;
  pushToast: (options: PushToastOptions) => string;
  dismissToast: (id: string) => void;
  clearToasts: () => void;
}

export const useToastStore = create<ToastState>((set) => ({
  items: [],
  announcement: null,
  pushToast: ({ message, tone = "info", durationMs, action, dedupeKey }) => {
    const cleanMessage = redactSensitiveText(message.trim());
    if (action) action = { ...action, label: redactSensitiveText(action.label) };
    if (!cleanMessage) return "";

    const resolvedDuration =
      typeof durationMs === "number" && Number.isFinite(durationMs) && durationMs > 0
        ? durationMs
        : defaultToastDuration(tone, Boolean(action));

    const matchKey = dedupeKey ?? `${tone}::${cleanMessage}`;
    const now = Date.now();
    let resultId = "";

    set((state) => {
      const existingIndex = state.items.findIndex(
        (item) => (dedupeKey ? item.id === dedupeKey : `${item.tone}::${item.message}` === matchKey)
      );

      let nextItems: ToastItem[];
      if (existingIndex >= 0) {
        const existing = state.items[existingIndex];
        resultId = existing.id;
        const updated: ToastItem = {
          ...existing,
          message: cleanMessage,
          tone,
          durationMs: resolvedDuration,
          action,
          createdAt: now,
        };
        nextItems = [...state.items];
        nextItems.splice(existingIndex, 1);
        nextItems.push(updated);
      } else {
        resultId = dedupeKey ?? nextToastId();
        const created: ToastItem = {
          id: resultId,
          message: cleanMessage,
          tone,
          durationMs: resolvedDuration,
          action,
          createdAt: now,
        };
        nextItems = [...state.items, created];
        if (nextItems.length > MAX_VISIBLE_TOASTS) {
          nextItems = nextItems.slice(nextItems.length - MAX_VISIBLE_TOASTS);
        }
      }

      const announcementText = action ? `${cleanMessage}. ${action.label}` : cleanMessage;
      return {
        items: nextItems,
        announcement: { id: `${resultId}-${now}`, text: announcementText },
      };
    });

    return resultId;
  },
  dismissToast: (id) =>
    set((state) => ({
      items: state.items.filter((item) => item.id !== id),
    })),
  clearToasts: () => set({ items: [], announcement: null }),
}));

export const toast = {
  show: (options: PushToastOptions): string =>
    useToastStore.getState().pushToast(options),
  info: (message: string, opts?: Omit<PushToastOptions, "message" | "tone">): string =>
    useToastStore.getState().pushToast({ ...opts, message, tone: "info" }),
  success: (message: string, opts?: Omit<PushToastOptions, "message" | "tone">): string =>
    useToastStore.getState().pushToast({ ...opts, message, tone: "success" }),
  warn: (message: string, opts?: Omit<PushToastOptions, "message" | "tone">): string =>
    useToastStore.getState().pushToast({ ...opts, message, tone: "warn" }),
  error: (message: string, opts?: Omit<PushToastOptions, "message" | "tone">): string =>
    useToastStore.getState().pushToast({ ...opts, message, tone: "error" }),
  dismiss: (id: string): void => useToastStore.getState().dismissToast(id),
  clear: (): void => useToastStore.getState().clearToasts(),
};
