import { lazy } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import { LazyModalBoundary } from "./LazyModalBoundary";
import { MobileSheet } from "./MobileSheet";

describe("sheet dismissal", () => {
  it("keeps a pending lazy import in a labelled, dismissible dialog", () => {
    const Pending = lazy(() => new Promise<never>(() => {}));
    const markup = renderToStaticMarkup(
      <LazyModalBoundary onClose={vi.fn()}><Pending /></LazyModalBoundary>
    );
    expect(markup).toMatch(/<dialog [^>]*aria-labelledby=/);
    expect(markup).toContain("加载中");
    expect(markup).toContain('aria-label="关闭"');
  });

  it("disables the close action only while dismissal is blocked", () => {
    const render = (busy: boolean) => renderToStaticMarkup(
      <MobileSheet isOpen title="保存" onClose={vi.fn()} dismissDisabled={busy}>
        内容
      </MobileSheet>
    );
    expect(render(true)).toMatch(/<button [^>]*disabled=""[^>]*aria-label="关闭"/);
    expect(render(false)).not.toContain('disabled=""');
  });
});
