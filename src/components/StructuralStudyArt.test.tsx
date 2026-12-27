import "../i18n";
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { StructuralStudyArt } from "./StructuralStudyArt";

const AXIS_X = 230;

function extractPathPoints(d: string): Array<[number, number]> {
  const nums = d.match(/-?\d+(?:\.\d+)?/g)?.map(Number) ?? [];
  const points: Array<[number, number]> = [];
  for (let i = 0; i < nums.length; i += 2) {
    points.push([nums[i], nums[i + 1]]);
  }
  return points;
}

function assertMirrorSymmetric(points: Array<[number, number]>, label: string) {
  const key = (x: number, y: number) => `${x.toFixed(2)},${y.toFixed(2)}`;
  const pointSet = new Set(points.map(([x, y]) => key(x, y)));
  for (const [x, y] of points) {
    const mirroredX = 2 * AXIS_X - x;
    expect(
      pointSet.has(key(mirroredX, y)),
      `${label}: missing mirror point (${mirroredX.toFixed(2)}, ${y.toFixed(2)}) for (${x.toFixed(2)}, ${y.toFixed(2)})`
    ).toBe(true);
  }
}

function extractAttrByPart(markup: string, part: string, attr = "d"): string {
  const match = markup.match(new RegExp(`<[^>]*data-part="${part}"[^>]*>`));
  expect(match, `missing data-part="${part}"`).toBeTruthy();
  const attrMatch = match![0].match(new RegExp(`\\b${attr}="([^"]+)"`));
  expect(attrMatch, `missing ${attr} on data-part="${part}"`).toBeTruthy();
  return attrMatch![1];
}

function extractCirclePointsByPart(
  markup: string,
  part: string
): Array<[number, number]> {
  const groupMatch = markup.match(
    new RegExp(`<g data-part="${part}"[^>]*>([\\s\\S]*?)</g>`)
  );
  expect(groupMatch, `missing circle group data-part="${part}"`).toBeTruthy();
  const circles = [...groupMatch![1].matchAll(/cx="([^"]+)" cy="([^"]+)"/g)];
  return circles.map((m) => [Number(m[1]), Number(m[2])]);
}

function extractPathDsByPartGroup(markup: string, part: string): string[] {
  const groupMatch = markup.match(
    new RegExp(`<g data-part="${part}"[^>]*>([\\s\\S]*?)</g>`)
  );
  expect(groupMatch, `missing path group data-part="${part}"`).toBeTruthy();
  return [...groupMatch![1].matchAll(/d="([^"]+)"/g)].map((m) => m[1]);
}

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

  it("replaces the crooked inner graphic with symmetric basis-derived geometry", () => {
    const markup = renderToStaticMarkup(<StructuralStudyArt connected={false} />);

    expect(markup).not.toContain("m156 251");

    assertMirrorSymmetric(
      extractPathPoints(extractAttrByPart(markup, "outer-cube-visible")),
      "outer-cube-visible"
    );
    assertMirrorSymmetric(
      extractPathPoints(extractAttrByPart(markup, "outer-cube-hidden")),
      "outer-cube-hidden"
    );
    assertMirrorSymmetric(
      extractPathPoints(extractAttrByPart(markup, "inner-cube-visible")),
      "inner-cube-visible"
    );
    assertMirrorSymmetric(
      extractPathPoints(extractAttrByPart(markup, "inner-cube-hidden")),
      "inner-cube-hidden"
    );
    assertMirrorSymmetric(
      extractPathPoints(extractAttrByPart(markup, "projection-diagonals")),
      "projection-diagonals"
    );

    const markerPaths = extractPathDsByPartGroup(markup, "face-markers");
    expect(markerPaths).toHaveLength(3);
    assertMirrorSymmetric(
      markerPaths.flatMap(extractPathPoints),
      "face-markers"
    );

    const innerDots = extractCirclePointsByPart(markup, "inner-cube-dots");
    const outerDots = extractCirclePointsByPart(markup, "outer-cube-dots");
    expect(innerDots).toHaveLength(7);
    expect(outerDots).toHaveLength(7);
    assertMirrorSymmetric(innerDots, "inner-cube-dots");
    assertMirrorSymmetric(outerDots, "outer-cube-dots");
  });
});
