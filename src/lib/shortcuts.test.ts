import { describe, expect, it } from "vitest";
import {
  isEditableTarget,
  isImeComposing,
  isRowActivation,
  resolveGlobalShortcut,
  SHORTCUT_TABS,
  type ShortcutKeyEvent,
} from "./shortcuts";

function makeEvent(overrides: Partial<ShortcutKeyEvent>): ShortcutKeyEvent {
  return {
    key: "",
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    defaultPrevented: false,
    isComposing: false,
    target: null,
    ...overrides,
  };
}

describe("Global Keyboard Shortcuts", () => {
  it("detects editable form controls and contentEditable targets", () => {
    expect(isEditableTarget(null)).toBe(false);
    expect(isEditableTarget({ tagName: "DIV" } as unknown as EventTarget)).toBe(false);
    expect(isEditableTarget({ tagName: "BUTTON" } as unknown as EventTarget)).toBe(false);
    expect(isEditableTarget({ tagName: "INPUT" } as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget({ tagName: "textarea" } as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget({ tagName: "SELECT" } as unknown as EventTarget)).toBe(true);
    expect(
      isEditableTarget({ tagName: "DIV", isContentEditable: true } as unknown as EventTarget)
    ).toBe(true);
    expect(
      isEditableTarget({
        tagName: "DIV",
        getAttribute: (name: string) => (name === "contenteditable" ? "true" : null),
      } as unknown as EventTarget)
    ).toBe(true);
  });

  it("maps Ctrl/Cmd + 1..7 to the 7 navigation tabs", () => {
    SHORTCUT_TABS.forEach((tab, index) => {
      const key = String(index + 1);
      expect(resolveGlobalShortcut(makeEvent({ key, ctrlKey: true }), false)).toEqual({
        type: "switch-tab",
        tab,
      });
      expect(resolveGlobalShortcut(makeEvent({ key, metaKey: true }), false)).toEqual({
        type: "switch-tab",
        tab,
      });
    });

    expect(resolveGlobalShortcut(makeEvent({ key: "8", ctrlKey: true }), false)).toBeNull();
    expect(resolveGlobalShortcut(makeEvent({ key: "1", ctrlKey: true, shiftKey: true }), false)).toBeNull();
    expect(resolveGlobalShortcut(makeEvent({ key: "1", ctrlKey: true, altKey: true }), false)).toBeNull();
  });

  it("maps Ctrl/Cmd + K and non-editable / to focus-search", () => {
    expect(resolveGlobalShortcut(makeEvent({ key: "k", ctrlKey: true }), false)).toEqual({
      type: "focus-search",
    });
    expect(resolveGlobalShortcut(makeEvent({ key: "K", metaKey: true }), false)).toEqual({
      type: "focus-search",
    });
    expect(
      resolveGlobalShortcut(
        makeEvent({ key: "k", ctrlKey: true, target: { tagName: "INPUT" } as unknown as EventTarget }),
        false
      )
    ).toEqual({
      type: "focus-search",
    });
    expect(
      resolveGlobalShortcut(
        makeEvent({ key: "/", target: { tagName: "DIV" } as unknown as EventTarget }),
        false
      )
    ).toEqual({
      type: "focus-search",
    });
    expect(
      resolveGlobalShortcut(
        makeEvent({ key: "/", target: { tagName: "INPUT" } as unknown as EventTarget }),
        false
      )
    ).toBeNull();
  });

  it("ignores shortcuts when a modal dialog is open, event is prevented, or IME is composing", () => {
    expect(resolveGlobalShortcut(makeEvent({ key: "1", ctrlKey: true }), true)).toBeNull();
    expect(resolveGlobalShortcut(makeEvent({ key: "k", ctrlKey: true }), true)).toBeNull();
    expect(resolveGlobalShortcut(makeEvent({ key: "/" }), true)).toBeNull();
    expect(
      resolveGlobalShortcut(makeEvent({ key: "1", ctrlKey: true, defaultPrevented: true }), false)
    ).toBeNull();
    expect(
      resolveGlobalShortcut(makeEvent({ key: "/", isComposing: true }), false)
    ).toBeNull();
  });

  it("opens keyboard shortcuts modal on non-editable ? only", () => {
    expect(
      resolveGlobalShortcut(
        makeEvent({ key: "?", shiftKey: true, target: { tagName: "DIV" } as unknown as EventTarget }),
        false
      )
    ).toEqual({ type: "open-shortcuts" });

    expect(
      resolveGlobalShortcut(
        makeEvent({ key: "?", shiftKey: true, target: { tagName: "INPUT" } as unknown as EventTarget }),
        false
      )
    ).toBeNull();
    expect(resolveGlobalShortcut(makeEvent({ key: "?" }), true)).toBeNull();
    expect(resolveGlobalShortcut(makeEvent({ key: "?", ctrlKey: true }), false)).toBeNull();
  });

  it("leaves nested actions and held keys alone when activating node rows", () => {
    const row = new EventTarget();
    for (const key of ["Enter", " "]) {
      const event = {
        target: row, currentTarget: row, key, nativeEvent: {},
        defaultPrevented: false, repeat: false,
      };
      expect(isRowActivation(event)).toBe(true);
      expect(isRowActivation({ ...event, target: new EventTarget() })).toBe(false);
      expect(isRowActivation({ ...event, repeat: true })).toBe(false);
      expect(isRowActivation({ ...event, nativeEvent: { isComposing: true } })).toBe(false);
    }
  });

  it("guards IME composition including Safari keyCode 229", () => {
    expect(resolveGlobalShortcut(makeEvent({ key: "1", ctrlKey: true, keyCode: 229 }), false)).toBeNull();
    expect(isImeComposing({ keyCode: 0, nativeEvent: { keyCode: 229 } })).toBe(true);
    expect(isImeComposing({ isComposing: true, keyCode: 13 })).toBe(true);
    expect(isImeComposing({ isComposing: false, keyCode: 229 })).toBe(true);
    expect(isImeComposing({ nativeEvent: { isComposing: true } })).toBe(true);
    expect(isImeComposing({ nativeEvent: { keyCode: 229 } })).toBe(true);
    expect(isImeComposing({ isComposing: false, keyCode: 13 })).toBe(false);
  });
});
