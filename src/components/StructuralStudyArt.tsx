import React, { useId } from "react";

interface StructuralStudyArtProps {
  connected: boolean;
  className?: string;
}

const COMPASS_TICKS = Array.from({ length: 72 }, (_, index) => ({
  angle: index * 5,
  major: index % 6 === 0,
  medium: index % 3 === 0,
}));

/**
 * Editorial isometric cube & compass linework sketch (Scheme 4 · PLATE — 04).
 * Motion is deliberately layered: calibrated rings counter-rotate around the
 * survey origin, while the solid study floats independently above its datum.
 */
export const StructuralStudyArt: React.FC<StructuralStudyArtProps> = ({
  connected,
  className = "",
}) => {
  const hatchId = `structural-hatch-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;

  return (
    <svg
      className={`structural-study-art pointer-events-none select-none ${className}`}
      data-connected={connected}
      data-state={connected ? "connected" : "standby"}
      viewBox="0 0 460 560"
      role="img"
      aria-label="Structural study isometric compass sketch"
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
            d="m125 340 105-61 105 61-105 61Z"
            fill="var(--paper, var(--card))"
            opacity="0.88"
          />
          <path
            d="m125 340 105 61 105-61M230 401V274M125 340V229l105-60 105 60v111M125 229l105 61 105-61M230 290V169"
            opacity="0.86"
          />
          <path
            d="m156 251 44-25 44 25-44 26ZM260 251l44-25 22 13-44 25M156 251v53l44 26v-53M260 251v53l44-26v-52"
            opacity="0.55"
          />
          <path
            d="m125 229 105 61 105-61v111l-105 61-105-61Z"
            fill={`url(#${hatchId})`}
            stroke="none"
            className={
              connected ? "structural-hatch-connected" : "structural-hatch-idle"
            }
          />
          <circle cx="125" cy="229" r="2" fill="currentColor" />
          <circle cx="335" cy="340" r="2" fill="currentColor" />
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
        <text x="27" y="536">ISOMETRIC STUDY · 1:100</text>
        <text x="339" y="536">PL. 004</text>
      </g>
    </svg>
  );
};
