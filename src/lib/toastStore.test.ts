import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  defaultToastDuration,
  MAX_VISIBLE_TOASTS,
  toast,
  useToastStore,
} from "./toastStore";

describe("Global Toast Store", () => {
  beforeEach(() => {
    toast.clear();
  });

  it("caps visible toasts at MAX_VISIBLE_TOASTS by evicting the oldest", () => {
    toast.info("First");
    toast.info("Second");
    toast.info("Third");
    toast.success("Fourth");

    const items = useToastStore.getState().items;
    expect(items).toHaveLength(MAX_VISIBLE_TOASTS);
    expect(items.map((i) => i.message)).toEqual(["Second", "Third", "Fourth"]);
  });

  it("deduplicates identical tone+message notifications by refreshing them", () => {
    const id1 = toast.success("Copied");
    toast.info("Other");
    const id2 = toast.success("Copied");

    const items = useToastStore.getState().items;
    expect(id2).toBe(id1);
    expect(items).toHaveLength(2);
    expect(items[items.length - 1].message).toBe("Copied");
  });

  it("assigns longer default durations to warn/error and actionable toasts", () => {
    expect(defaultToastDuration("info", false)).toBe(3000);
    expect(defaultToastDuration("success", false)).toBe(3000);
    expect(defaultToastDuration("warn", false)).toBe(4800);
    expect(defaultToastDuration("error", false)).toBe(4800);
    expect(defaultToastDuration("success", true)).toBe(5500);
  });

  it("preserves optional actions, announces text, and supports dismiss/clear", () => {
    const onClick = vi.fn();
    const id = toast.success("Imported", {
      action: { label: "View Proxies", onClick },
    });

    const state = useToastStore.getState();
    expect(state.announcement?.text).toBe("Imported. View Proxies");
    expect(state.items[0].action?.label).toBe("View Proxies");
    state.items[0].action?.onClick();
    expect(onClick).toHaveBeenCalledTimes(1);

    toast.dismiss(id);
    expect(useToastStore.getState().items).toHaveLength(0);

    toast.warn("Warn");
    expect(useToastStore.getState().items).toHaveLength(1);
    toast.clear();
    expect(useToastStore.getState().items).toHaveLength(0);
    expect(useToastStore.getState().announcement).toBeNull();
  });

  it("ignores blank toast messages", () => {
    expect(toast.info("   ")).toBe("");
    expect(useToastStore.getState().items).toHaveLength(0);
  });
});
