import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { StructuralStudyArt } from "./StructuralStudyArt";

describe("StructuralStudyArt", () => {
  it("keeps both calibrated rings anchored to the survey origin", () => {
    const markup = renderToStaticMarkup(<StructuralStudyArt connected={false} />);

    expect(markup).toContain('data-state="standby"');
    // Both rotating rings rely on CSS transform-box/transform-origin (see index.css),
    // so no per-element inline origins are emitted; the 72 ticks instead rotate via
    // the SVG transform attribute, which is exact in every engine.
    expect(markup).not.toContain("transform-origin");
    expect(markup.match(/transform="rotate\(/g)).toHaveLength(72);
    expect(markup).not.toContain('class="structural-ripple');
  });

  it("mounts exactly two phase-offset wavefronts only while connected", () => {
    const markup = renderToStaticMarkup(<StructuralStudyArt connected />);

    expect(markup).toContain('data-state="connected"');
    expect(markup.match(/<circle class="structural-ripple/g)).toHaveLength(2);
    expect(markup).toContain("structural-ripple-secondary");
    expect(markup.match(/vector-effect="non-scaling-stroke"/g)).toHaveLength(2);
  });
});
