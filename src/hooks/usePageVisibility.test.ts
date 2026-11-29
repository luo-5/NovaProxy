import { afterEach, describe, expect, it } from "vitest";
import { usePageVisibility } from "./usePageVisibility";

describe("usePageVisibility module", () => {
  afterEach(() => {
    delete (globalThis as Record<string, unknown>).document;
  });

  it("exports a callable React hook", () => {
    expect(typeof usePageVisibility).toBe("function");
  });
});
