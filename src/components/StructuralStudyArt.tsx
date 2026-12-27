import { useTranslation } from "react-i18next";
import React, { useId } from "react";

interface StructuralStudyArtProps {
  connected: boolean;
  className?: string;
}

interface Point {
  readonly x: number;
  readonly y: number;
}

const COMPASS_TICKS = Array.from({ length: 72 }, (_, index) => ({
  angle: index * 5,
  major: index % 6 === 0,
  medium: index % 3 === 0,
}));

// Exact outer-cube center and parallel half-edge basis vectors.
// Matches outer T=(230,169), M=(230,290), B=(230,401), H=(230,280) exactly,
// with L/R=(125|335, 229.5) and BL/BR=(125|335, 340.5) so every opposite edge
// pair is strictly parallel and symmetric across the x=230 axis.
const CUBE_CENTER: Point = { x: 230, y: 285 };
const BASIS_X: Point = { x: 52.5, y: 30.25 };
const BASIS_Y: Point = { x: -52.5, y: 30.25 };
const BASIS_Z: Point = { x: 0, y: -55.5 };
const INNER_SCALE = 0.44;
const FACE_MARKER_SCALE = 0.12;

const projectCubePoint = (
  sx: number,
  sy: number,
  sz: number,
  scale = 1
): Point => ({
  x: CUBE_CENTER.x + scale * (sx * BASIS_X.x + sy * BASIS_Y.x + sz * BASIS_Z.x),
  y: CUBE_CENTER.y + scale * (sx * BASIS_X.y + sy * BASIS_Y.y + sz * BASIS_Z.y),
});

interface CubeVertices {
  readonly T: Point;
  readonly L: Point;
  readonly R: Point;
  readonly M: Point;
  readonly BL: Point;
  readonly BR: Point;
  readonly B: Point;
  readonly H: Point;
}

const buildCube = (scale: number): CubeVertices => ({
  T: projectCubePoint(-1, -1, 1, scale),
  L: projectCubePoint(-1, 1, 1, scale),
  R: projectCubePoint(1, -1, 1, scale),
  M: projectCubePoint(1, 1, 1, scale),
  BL: projectCubePoint(-1, 1, -1, scale),
  BR: projectCubePoint(1, -1, -1, scale),
  B: projectCubePoint(1, 1, -1, scale),
  H: projectCubePoint(-1, -1, -1, scale),
});

const OUTER_CUBE = buildCube(1);
const INNER_CUBE = buildCube(INNER_SCALE);

const ALL_VERTEX_KEYS: ReadonlyArray<keyof CubeVertices> = [
  "T",
  "L",
  "R",
  "M",
  "BL",
  "BR",
  "B",
  "H",
];

const VISIBLE_VERTEX_KEYS: ReadonlyArray<keyof CubeVertices> = [
  "T",
  "L",
  "R",
  "M",
  "BL",
  "BR",
  "B",
];

const fmt = (value: number): string => Number(value.toFixed(2)).toString();
const pt = (p: Point): string => `${fmt(p.x)} ${fmt(p.y)}`;
const linePath = (a: Point, b: Point): string => `M${pt(a)}L${pt(b)}`;
const polyPath = (points: ReadonlyArray<Point>, closed = false): string =>
  `M${points.map(pt).join("L")}${closed ? "Z" : ""}`;

const OUTER_BOTTOM_FACE = polyPath(
  [OUTER_CUBE.BL, OUTER_CUBE.H, OUTER_CUBE.BR, OUTER_CUBE.B],
  true
);
const OUTER_SILHOUETTE_HATCH = polyPath(
  [
    OUTER_CUBE.L,
    OUTER_CUBE.M,
    OUTER_CUBE.R,
    OUTER_CUBE.BR,
    OUTER_CUBE.B,
    OUTER_CUBE.BL,
  ],
  true
);
const OUTER_VISIBLE_EDGES = [
  polyPath([OUTER_CUBE.BL, OUTER_CUBE.B, OUTER_CUBE.BR]),
  linePath(OUTER_CUBE.M, OUTER_CUBE.B),
  polyPath([
    OUTER_CUBE.BL,
    OUTER_CUBE.L,
    OUTER_CUBE.T,
    OUTER_CUBE.R,
    OUTER_CUBE.BR,
  ]),
  polyPath([OUTER_CUBE.L, OUTER_CUBE.M, OUTER_CUBE.R]),
].join("");
const OUTER_HIDDEN_EDGES = [
  linePath(OUTER_CUBE.H, OUTER_CUBE.T),
  linePath(OUTER_CUBE.H, OUTER_CUBE.BL),
  linePath(OUTER_CUBE.H, OUTER_CUBE.BR),
].join("");

const INNER_SILHOUETTE = polyPath(
  [
    INNER_CUBE.L,
    INNER_CUBE.T,
    INNER_CUBE.R,
    INNER_CUBE.BR,
    INNER_CUBE.B,
    INNER_CUBE.BL,
  ],
  true
);
const INNER_VISIBLE_EDGES = [
  polyPath([INNER_CUBE.BL, INNER_CUBE.B, INNER_CUBE.BR]),
  linePath(INNER_CUBE.M, INNER_CUBE.B),
  polyPath([
    INNER_CUBE.BL,
    INNER_CUBE.L,
    INNER_CUBE.T,
    INNER_CUBE.R,
    INNER_CUBE.BR,
  ]),
  polyPath([INNER_CUBE.L, INNER_CUBE.M, INNER_CUBE.R]),
].join("");
const INNER_HIDDEN_EDGES = [
  linePath(INNER_CUBE.H, INNER_CUBE.T),
  linePath(INNER_CUBE.H, INNER_CUBE.BL),
  linePath(INNER_CUBE.H, INNER_CUBE.BR),
].join("");

const PROJECTION_DIAGONALS = ALL_VERTEX_KEYS.map((key) =>
  linePath(OUTER_CUBE[key], INNER_CUBE[key])
).join("");

const buildFaceDiamond = (
  normal: readonly [number, number, number],
  u: readonly [number, number, number],
  v: readonly [number, number, number]
): string => {
  const s = FACE_MARKER_SCALE;
  return polyPath(
    [
      projectCubePoint(normal[0] + s * u[0], normal[1] + s * u[1], normal[2] + s * u[2]),
      projectCubePoint(normal[0] + s * v[0], normal[1] + s * v[1], normal[2] + s * v[2]),
      projectCubePoint(normal[0] - s * u[0], normal[1] - s * u[1], normal[2] - s * u[2]),
      projectCubePoint(normal[0] - s * v[0], normal[1] - s * v[1], normal[2] - s * v[2]),
    ],
    true
  );
};

// In-plane isometric diamond markers centered on the 3 visible outer faces.
const FACE_CENTER_MARKERS = [
  buildFaceDiamond([0, 0, 1], [1, 0, 0], [0, 1, 0]),
  buildFaceDiamond([0, 1, 0], [1, 0, 0], [0, 0, 1]),
  buildFaceDiamond([1, 0, 0], [0, 1, 0], [0, 0, 1]),
];

/**
 * Editorial isometric cube & compass linework sketch (Scheme 4 · PLATE — 04).
 * Motion is deliberately layered: calibrated rings counter-rotate around the
 * survey origin, while the solid study floats independently above its datum.
 */
export const StructuralStudyArt: React.FC<StructuralStudyArtProps> = ({
  connected,
  className = "",
}) => {
  const { t } = useTranslation();
  const hatchId = `structural-hatch-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;

  return (
    <svg
      className={`structural-study-art pointer-events-none select-none ${className}`}
      data-connected={connected}
      data-state={connected ? "connected" : "standby"}
      viewBox="0 0 460 560"
      role="img"
      aria-label={t("art.compass")}
    >
      <defs>
        <pattern
          id={hatchId}
          width="6"
          height="6"
          patternUnits="userSpaceOnUse"
          patternTransform="rotate(45)"
        >
          <line
            x1="0"
            y1="0"
            x2="0"
            y2="6"
            stroke="var(--ink-4b, var(--ink))"
            strokeWidth="1"
            opacity={connected ? "0.24" : "0.14"}
          />
        </pattern>
      </defs>

      <g
        fill="none"
        stroke="currentColor"
        strokeWidth="1"
        className="text-[color:var(--ink-hb,var(--ink))]"
      >
        {/* Fixed datum lines keep the rotating instrument visually grounded. */}
        <circle cx="230" cy="275" r="108" opacity="0.16" />
        <path
          d="M230 74v402M29 275h402M88 133l284 284M88 417l284-284"
          opacity="0.22"
        />

        {/* 72 calibrated ticks rotate about the true SVG survey origin. The
         * origin is anchored in CSS next to transform-box (see .structural-*
         * rules) so the pair can never drift apart across engines. */}
        <g className="structural-compass-outer">
          <circle cx="230" cy="275" r="171" opacity={connected ? "0.3" : "0.22"} />
          {COMPASS_TICKS.map(({ angle, major, medium }) => (
            <line
              key={angle}
              x1="230"
              y1="105"
              x2="230"
              y2={major ? "118" : medium ? "114" : "110"}
              transform={`rotate(${angle} 230 275)`}
              opacity={major ? "0.64" : medium ? "0.42" : "0.25"}
              strokeWidth={major ? "1.15" : "0.8"}
            />
          ))}
        </g>

        <g className="structural-compass-inner">
          <circle
            cx="230"
            cy="275"
            r="147"
            opacity={connected ? "0.48" : "0.35"}
            stroke={connected ? "var(--status, currentColor)" : "currentColor"}
            strokeDasharray="2 7"
            strokeLinecap="round"
          />
          <circle
            cx="230"
            cy="275"
            r="153"
            opacity="0.15"
            strokeDasharray="1 15"
          />
        </g>

        <path
          d="M230 92v22M230 436v22M47 275h22M391 275h22"
          opacity="0.72"
        />
        <g
          className={`structural-direction-arrows ${
            connected ? "structural-direction-arrows-connected" : ""
          }`}
        >
          <path d="m230 108 9 22-9-5-9 5Z" fill="currentColor" opacity="0.8" />
          <path d="m230 442 9-22-9 5-9-5Z" opacity="0.62" />
          <path
            d="m63 275 22-9-5 9 5 9ZM397 275l-22-9 5 9-5 9Z"
            opacity="0.62"
          />
        </g>

        {/* Connected-only twin wavefronts, phase-shifted by half a cycle. */}
        {connected && (
          <g stroke="var(--status, currentColor)" strokeWidth="1.15">
            <circle
              className="structural-ripple"
              cx="230"
              cy="275"
              r="8"
              vectorEffect="non-scaling-stroke"
            />
            <circle
              className="structural-ripple structural-ripple-secondary"
              cx="230"
              cy="275"
              r="8"
              vectorEffect="non-scaling-stroke"
            />
          </g>
        )}

        {/* The solid study breathes without moving the fixed survey datum. */}
        <g className="structural-cube">
          <path
            d={OUTER_BOTTOM_FACE}
            fill="var(--paper)"
            opacity="0.88"
          />
          <path
            d={OUTER_HIDDEN_EDGES}
            data-part="outer-cube-hidden"
            opacity="0.28"
            strokeWidth="0.75"
            strokeDasharray="3 4"
          />
          <path
            d={PROJECTION_DIAGONALS}
            data-part="projection-diagonals"
            opacity="0.34"
            strokeWidth="0.7"
            strokeDasharray="2 3"
          />
          <g data-part="inner-cube">
            <path
              d={INNER_SILHOUETTE}
              fill="var(--paper)"
              stroke="none"
              opacity="0.48"
            />
            <path
              d={INNER_HIDDEN_EDGES}
              data-part="inner-cube-hidden"
              opacity="0.3"
              strokeWidth="0.75"
              strokeDasharray="2 3"
            />
            <path
              d={INNER_VISIBLE_EDGES}
              data-part="inner-cube-visible"
              opacity="0.78"
              strokeWidth="0.95"
            />
          </g>
          <path
            d={OUTER_SILHOUETTE_HATCH}
            fill={`url(#${hatchId})`}
            stroke="none"
            className={
              connected ? "structural-hatch-connected" : "structural-hatch-idle"
            }
          />
          <path
            d={OUTER_VISIBLE_EDGES}
            data-part="outer-cube-visible"
            opacity="0.86"
          />
          <g data-part="face-markers" opacity="0.58" strokeWidth="0.8">
            {FACE_CENTER_MARKERS.map((d, index) => (
              <path key={index} d={d} />
            ))}
          </g>
          <g data-part="inner-cube-dots" fill="currentColor" stroke="none" opacity="0.68">
            {VISIBLE_VERTEX_KEYS.map((key) => (
              <circle
                key={key}
                cx={fmt(INNER_CUBE[key].x)}
                cy={fmt(INNER_CUBE[key].y)}
                r="1.25"
              />
            ))}
          </g>
          <g data-part="outer-cube-dots" fill="currentColor" stroke="none" opacity="0.74">
            {VISIBLE_VERTEX_KEYS.map((key) => (
              <circle
                key={key}
                cx={fmt(OUTER_CUBE[key].x)}
                cy={fmt(OUTER_CUBE[key].y)}
                r="1.8"
              />
            ))}
          </g>
        </g>

        <path d="M105 390h250M126 407h208M151 424h158" opacity="0.28" />
        <path
          d="M78 152v-27h27M355 125h27v27M78 398v27h27M355 425h27v-27"
          opacity="0.5"
        />
        <path
          d="m283 134 22-26M293 139l28-22M110 351l-24 31M118 361l-25 34"
          opacity="0.4"
        />
        {connected && (
          <circle
            cx="230"
            cy="275"
            r="7"
            stroke="var(--status, currentColor)"
            opacity="0.28"
          />
        )}
        <circle
          className={connected ? "structural-anchor-connected" : "structural-anchor-idle"}
          cx="230"
          cy="275"
          r="4"
          fill={connected ? "var(--status, currentColor)" : "currentColor"}
        />
        <path d="M222 475h16M230 467v16M222 67h16M230 59v16" opacity="0.6" />
      </g>

      {/* Lettering remains still and readable while the instrument moves. */}
      <g
        fill="currentColor"
        fontFamily="ui-monospace, Consolas, monospace"
        fontSize="8"
        opacity="0.58"
        className="text-[color:var(--ink-hb,var(--ink))]"
      >
        <text x="222" y="55">N / 00</text>
        <text x="403" y="278">E</text>
        <text x="225" y="507">S</text>
        <text x="31" y="278">W</text>
        <text x="27" y="536">{t("art.isometric")}</text>
        <text x="339" y="536">{t("art.figure")}</text>
      </g>
    </svg>
  );
};
