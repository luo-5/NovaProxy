import { afterEach, describe, expect, it, vi } from "vitest";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { usePageVisibility } from "./usePageVisibility";

describe("usePageVisibility hook", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete (globalThis as Record<string, unknown>).document;
  });

  it("returns true when document is undefined (SSR/node environment)", () => {
    let observed = false;
    function Probe() {
      observed = usePageVisibility();
      return React.createElement("span", null, String(observed));
    }
    const html = renderToStaticMarkup(React.createElement(Probe));
    expect(observed).toBe(true);
    expect(html).toContain("true");
  });

  it("reflects document.visibilityState for visible vs hidden", () => {
    const fakeDoc = {
      visibilityState: "hidden",
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    };
    (globalThis as Record<string, unknown>).document = fakeDoc;

    let observedHidden = true;
    function HiddenProbe() {
      observedHidden = usePageVisibility();
      return React.createElement("span", null, String(observedHidden));
    }
    renderToStaticMarkup(React.createElement(HiddenProbe));
    expect(observedHidden).toBe(false);

    fakeDoc.visibilityState = "visible";
    let observedVisible = false;
    function VisibleProbe() {
      observedVisible = usePageVisibility();
      return React.createElement("span", null, String(observedVisible));
    }
    renderToStaticMarkup(React.createElement(VisibleProbe));
    expect(observedVisible).toBe(true);
  });
});
