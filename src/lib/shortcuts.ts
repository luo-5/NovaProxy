import type { NavTab } from "../stores/appStore";

export const SHORTCUT_TABS: readonly NavTab[] = [
  "dashboard",
  "proxies",
  "subscriptions",
  "rules",
  "connections",
  "logs",
  "settings",
];

export interface ShortcutKeyEvent {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  defaultPrevented?: boolean;
  isComposing?: boolean;
  keyCode?: number;
  target: EventTarget | null;
}

export type GlobalShortcutAction =
  | { type: "switch-tab"; tab: NavTab }
  | { type: "focus-search" }
  | { type: "open-shortcuts" };

/**
 * IME composition guard matching Modern Web Guidance (handles Safari WebKit 165004 `keyCode: 229`).
 */
export function isImeComposing(event: {
  isComposing?: boolean;
  keyCode?: number;
  nativeEvent?: { isComposing?: boolean; keyCode?: number };
}): boolean {
  if (event.isComposing || event.nativeEvent?.isComposing) return true;
  return event.keyCode === 229 || event.nativeEvent?.keyCode === 229;
}

/** Leave Enter/Space on an embedded action to the focused control. */
export function isRowActivation(event: {
  key: string;
  target: EventTarget;
  currentTarget: EventTarget;
  repeat: boolean;
  defaultPrevented: boolean;
  nativeEvent: { isComposing?: boolean; keyCode?: number };
}): boolean {
  return event.target === event.currentTarget &&
    !event.defaultPrevented && !event.repeat && !isImeComposing(event) &&
    (event.key === "Enter" || event.key === " ");
}

/**
 * Returns true when an event target is a form control or content-editable element
 * where plain character shortcuts like `/` should be ignored.
 */
export function isEditableTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as {
    tagName?: unknown;
    isContentEditable?: unknown;
    getAttribute?: (name: string) => string | null;
  };
  if (el.isContentEditable === true) return true;
  if (typeof el.getAttribute === "function") {
    const attr = el.getAttribute("contenteditable");
    if (attr === "" || attr === "true") return true;
  }
  if (typeof el.tagName !== "string") return false;
  const tag = el.tagName.toUpperCase();
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

/**
 * Resolves a global desktop keyboard shortcut without hijacking modal dialogs or typing.
 * - `Ctrl/Cmd + 1..7` switches between the 7 primary tabs.
 * - `Ctrl/Cmd + K` or non-editable `/` focuses the active page's visible search box.
 * - Non-editable `?` opens the keyboard shortcuts guide modal.
 */
export function resolveGlobalShortcut(
  event: ShortcutKeyEvent,
  hasOpenDialog: boolean
): GlobalShortcutAction | null {
  if (hasOpenDialog || event.defaultPrevented || isImeComposing(event)) {
    return null;
  }

  const hasPrimaryModifier = event.ctrlKey || event.metaKey;
  if (hasPrimaryModifier && !event.altKey && !event.shiftKey) {
    if (event.key.length === 1 && event.key >= "1" && event.key <= "7") {
      const idx = Number(event.key) - 1;
      const tab = SHORTCUT_TABS[idx];
      return tab ? { type: "switch-tab", tab } : null;
    }
    if (event.key.toLowerCase() === "k") {
      return { type: "focus-search" };
    }
    return null;
  }

  if (!hasPrimaryModifier && !event.altKey) {
    if (event.key === "/") {
      if (isEditableTarget(event.target)) return null;
      return { type: "focus-search" };
    }
    if (event.key === "?") {
      if (isEditableTarget(event.target)) return null;
      return { type: "open-shortcuts" };
    }
  }

  return null;
}

/**
 * Finds the first visible `[data-page-search="true"]` input on the current page.
 */
export function findVisiblePageSearch(root: ParentNode = document): HTMLInputElement | null {
  const candidates = Array.from(
    root.querySelectorAll<HTMLInputElement>('input[data-page-search="true"]')
  );
  for (const input of candidates) {
    if (input.disabled) continue;
    const style = window.getComputedStyle(input);
    if (style.display === "none" || style.visibility === "hidden") continue;
    const rects = input.getClientRects();
    if (rects.length === 0) continue;
    return input;
  }
  return null;
}

/**
 * Focuses the first visible `[data-page-search="true"]` input on the current page.
 */
export function focusVisiblePageSearch(root: ParentNode = document): boolean {
  const input = findVisiblePageSearch(root);
  if (!input) return false;
  input.focus();
  input.select();
  return true;
}
