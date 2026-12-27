import { useTranslation } from "react-i18next";
import React, { useEffect, useId, useMemo, useState } from "react";
import { formatBytes } from "../lib/utils";
import type { TrafficPoint } from "../stores/appStore";
import { useIsV10Clean } from "./SkinDecor";

interface SpeedChartProps {
  data: TrafficPoint[];
  heightClassName?: string;
}

interface ChartPoint {
  x: number;
  y: number;
}

interface HoverState {
  index: number;
  left: number;
  top: number;
}

const VIEW_W = 600;
const VIEW_H = 146;
const PAD_TOP = 8;
const BASELINE_Y = 140;
const X_AXIS_SPACE = 16;
const TOOLTIP_WIDTH = 148;
const TOOLTIP_HEIGHT = 62;
const DOWN_COLOR = "var(--down, var(--sketch-blue))";
const UP_COLOR = "var(--up, var(--sketch-green))";
const LINE_COLOR = "var(--line, var(--sketch-grid))";
const MUTED_INK_COLOR = "var(--ink-hb, var(--sketch-charcoal))";

function clamp(value: number, min: number, max: number) {
  return Math.max(min, Math.min(max, value));
}

function safeValue(value: number) {
  return Number.isFinite(value) ? Math.max(0, value) : 0;
}

function buildSmoothPath(points: ChartPoint[]): string {
  if (points.length === 0) return "";
  if (points.length === 1) {
    return `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}`;
  }

  let path = `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}`;
  for (let index = 1; index < points.length; index += 1) {
    const previous = points[index - 1];
    const current = points[index];
    const midX = ((previous.x + current.x) / 2).toFixed(2);
    path += ` C ${midX} ${previous.y.toFixed(2)}, ${midX} ${current.y.toFixed(2)}, ${current.x.toFixed(2)} ${current.y.toFixed(2)}`;
  }
  return path;
}

function buildAreaPath(line: string, points: ChartPoint[]): string {
  if (points.length === 0) return "";
  const first = points[0];
  const last = points[points.length - 1];
  return `${line} L ${last.x.toFixed(2)} ${BASELINE_Y} L ${first.x.toFixed(2)} ${BASELINE_Y} Z`;
}

export const SpeedChart: React.FC<SpeedChartProps> = ({
  data,
  heightClassName = "h-20 md:h-44",
}) => {
  const { t } = useTranslation();
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const [hover, setHover] = useState<HoverState | null>(null);
  const isV10Clean = useIsV10Clean();

  const { maxScale, downLine, downArea, upLine, upArea, downPts, upPts } = useMemo(() => {
    let peak = 0;
    for (const point of data) {
      peak = Math.max(peak, safeValue(point.down), safeValue(point.up));
    }

    const nextMaxScale = peak > 0 ? peak * 1.15 : 0;
    const yScale = nextMaxScale > 0 ? nextMaxScale : 1;
    const usableHeight = BASELINE_Y - PAD_TOP;
    const stepX = data.length > 1 ? VIEW_W / (data.length - 1) : 0;
    const toY = (value: number) =>
      BASELINE_Y - clamp(safeValue(value) / yScale, 0, 1) * usableHeight;

    const nextDownPts = data.map((point, index) => ({
      x: data.length === 1 ? VIEW_W / 2 : index * stepX,
      y: toY(point.down),
    }));
    const nextUpPts = data.map((point, index) => ({
      x: data.length === 1 ? VIEW_W / 2 : index * stepX,
      y: toY(point.up),
    }));
    const nextDownLine = buildSmoothPath(nextDownPts);
    const nextUpLine = buildSmoothPath(nextUpPts);

    return {
      maxScale: nextMaxScale,
      downLine: nextDownLine,
      downArea: buildAreaPath(nextDownLine, nextDownPts),
      upLine: nextUpLine,
      upArea: buildAreaPath(nextUpLine, nextUpPts),
      downPts: nextDownPts,
      upPts: nextUpPts,
    };
  }, [data]);

  useEffect(() => {
    const clearHover = () => setHover(null);
    window.addEventListener("resize", clearHover, { passive: true });
    return () => window.removeEventListener("resize", clearHover);
  }, []);

  const activeIndex =
    hover && data[hover.index] && downPts[hover.index] && upPts[hover.index]
      ? hover.index
      : null;
  const activePoint = activeIndex !== null ? data[activeIndex] : null;
  const activeDownPt = activeIndex !== null ? downPts[activeIndex] : null;
  const activeUpPt = activeIndex !== null ? upPts[activeIndex] : null;

  const handleMouseMove = (event: React.MouseEvent<HTMLDivElement>) => {
    if (data.length === 0) {
      setHover(null);
      return;
    }

    const rect = event.currentTarget.getBoundingClientRect();
    if (rect.width <= 0) return;

    const mouseRatio = clamp((event.clientX - rect.left) / rect.width, 0, 1);
    const index = data.length === 1 ? 0 : Math.round(mouseRatio * (data.length - 1));
    const pointRatio = data.length === 1 ? 0.5 : index / (data.length - 1);
    const anchorX = pointRatio * rect.width;
    const tooltipWidth = Math.min(TOOLTIP_WIDTH, Math.max(0, rect.width - 8));
    const preferredLeft =
      anchorX + 10 + tooltipWidth <= rect.width - 4
        ? anchorX + 10
        : anchorX - tooltipWidth - 10;
    const left = clamp(preferredLeft, 4, Math.max(4, rect.width - tooltipWidth - 4));

    const svgHeight = Math.max(0, rect.height - X_AXIS_SPACE);
    const pointY =
      (Math.min(downPts[index].y, upPts[index].y) / VIEW_H) * svgHeight;
    const aboveY = pointY - TOOLTIP_HEIGHT - 8;
    const preferredTop = aboveY >= 4 ? aboveY : pointY + 10;
    const maxTop = Math.max(4, rect.height - X_AXIS_SPACE - TOOLTIP_HEIGHT - 4);
    const top = clamp(preferredTop, 4, maxTop);

    setHover({ index, left, top });
  };

  const middleIndex = data.length > 0 ? Math.floor((data.length - 1) / 2) : 0;
  const timeLabels =
    data.length > 0
      ? [data[0].time, data[middleIndex].time, data[data.length - 1].time]
      : ["—", "—", "—"];
  const minorGridId = `speed-chart-${uid}-minor-grid`;
  const downHatchId = `speed-chart-${uid}-down-hatch`;
  const upHatchId = `speed-chart-${uid}-up-hatch`;
  const downFillId = `speed-chart-${uid}-down-fill`;
  const upFillId = `speed-chart-${uid}-up-fill`;

  return (
    <div
      className={`grid w-full min-w-0 select-none grid-cols-[54px_minmax(0,1fr)] ${heightClassName}`}
    >
      <div
        className="relative h-[calc(100%-1rem)] border-r font-mono text-[7px] leading-none tabular-nums text-muted-foreground md:text-[8px]"
        style={{ borderRightColor: "var(--line-soft, rgb(var(--ink-rgb) / 0.18))" }}
        aria-hidden="true"
      >
        <span
          className="absolute right-2 -translate-y-1/2 whitespace-nowrap"
          style={{ top: `${(PAD_TOP / VIEW_H) * 100}%` }}
        >
          {formatBytes(maxScale, 0)}/s
        </span>
        <span
          className="absolute right-2 -translate-y-1/2 whitespace-nowrap"
          style={{ top: `${(((PAD_TOP + BASELINE_Y) / 2) / VIEW_H) * 100}%` }}
        >
          {formatBytes(maxScale / 2, 0)}/s
        </span>
        <span
          className="absolute right-2 -translate-y-1/2"
          style={{ top: `${(BASELINE_Y / VIEW_H) * 100}%` }}
        >
          0
        </span>
      </div>

      <div
        className="relative min-w-0 cursor-crosshair touch-pan-y"
        role="img"
        aria-label={t("art.speedChart")}
        onMouseMove={handleMouseMove}
        onMouseLeave={() => setHover(null)}
      >
        <svg
          viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
          preserveAspectRatio="none"
          className="block h-[calc(100%-1rem)] w-full overflow-hidden"
          aria-hidden="true"
        >
          <defs>
            <pattern
              id={minorGridId}
              width="30"
              height="16.5"
              patternUnits="userSpaceOnUse"
            >
              <path
                d="M 30 0 H 0 V 16.5"
                fill="none"
                stroke={LINE_COLOR}
                strokeWidth="0.5"
                strokeOpacity="0.24"
                vectorEffect="non-scaling-stroke"
              />
            </pattern>
            {isV10Clean ? (
              <>
                <linearGradient id={downFillId} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={DOWN_COLOR} stopOpacity="0.22" />
                  <stop offset="100%" stopColor={DOWN_COLOR} stopOpacity="0" />
                </linearGradient>
                <linearGradient id={upFillId} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={UP_COLOR} stopOpacity="0.18" />
                  <stop offset="100%" stopColor={UP_COLOR} stopOpacity="0" />
                </linearGradient>
              </>
            ) : (
              <>
                <pattern
                  id={downHatchId}
                  width="4"
                  height="4"
                  patternUnits="userSpaceOnUse"
                  patternTransform="rotate(45)"
                >
                  <line
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="4"
                    stroke={DOWN_COLOR}
                    strokeWidth="0.55"
                    strokeOpacity="var(--hatch-opacity, 0.16)"
                    vectorEffect="non-scaling-stroke"
                  />
                </pattern>
                <pattern
                  id={upHatchId}
                  width="4"
                  height="4"
                  patternUnits="userSpaceOnUse"
                  patternTransform="rotate(135)"
                >
                  <line
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="4"
                    stroke={UP_COLOR}
                    strokeWidth="0.5"
                    strokeOpacity="var(--hatch-opacity, 0.12)"
                    vectorEffect="non-scaling-stroke"
                  />
                </pattern>
              </>
            )}
          </defs>

          {!isV10Clean && (
            <rect
              x="0"
              y={PAD_TOP}
              width={VIEW_W}
              height={BASELINE_Y - PAD_TOP}
              fill={`url(#${minorGridId})`}
            />
          )}
          <path
            d={`M 0 ${PAD_TOP} H ${VIEW_W} M 0 ${(PAD_TOP + BASELINE_Y) / 2} H ${VIEW_W}`}
            fill="none"
            stroke={LINE_COLOR}
            strokeWidth="0.65"
            strokeOpacity="0.52"
            strokeDasharray={isV10Clean ? "5 3.5" : "4 4"}
            vectorEffect="non-scaling-stroke"
          />
          <path
            d={
              isV10Clean
                ? `M 0 ${PAD_TOP + (BASELINE_Y - PAD_TOP) / 4} H ${VIEW_W} M 0 ${PAD_TOP + ((BASELINE_Y - PAD_TOP) * 3) / 4} H ${VIEW_W}`
                : `M 0 ${PAD_TOP + (BASELINE_Y - PAD_TOP) / 4} H ${VIEW_W} M 0 ${PAD_TOP + ((BASELINE_Y - PAD_TOP) * 3) / 4} H ${VIEW_W} M 120 ${PAD_TOP} V ${BASELINE_Y} M 240 ${PAD_TOP} V ${BASELINE_Y} M 360 ${PAD_TOP} V ${BASELINE_Y} M 480 ${PAD_TOP} V ${BASELINE_Y}`
            }
            fill="none"
            stroke={LINE_COLOR}
            strokeWidth="0.55"
            strokeOpacity="0.3"
            vectorEffect="non-scaling-stroke"
          />

          <path d={downArea} fill={isV10Clean ? `url(#${downFillId})` : `url(#${downHatchId})`} />
          <path d={upArea} fill={isV10Clean ? `url(#${upFillId})` : `url(#${upHatchId})`} />
          <path
            d={upLine}
            fill="none"
            stroke={UP_COLOR}
            strokeWidth={isV10Clean ? "1.85" : "1.5"}
            strokeLinecap={isV10Clean ? "round" : "square"}
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
          />
          <path
            d={downLine}
            fill="none"
            stroke={DOWN_COLOR}
            strokeWidth={isV10Clean ? "2.15" : "1.8"}
            strokeLinecap={isV10Clean ? "round" : "square"}
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
          />
          <line
            x1="0"
            y1={BASELINE_Y}
            x2={VIEW_W}
            y2={BASELINE_Y}
            stroke={MUTED_INK_COLOR}
            strokeWidth="0.8"
            strokeOpacity="0.58"
            vectorEffect="non-scaling-stroke"
          />

          {data.length === 1 && activeIndex === null && (
            <g>
              <circle
                cx={downPts[0].x}
                cy={downPts[0].y}
                r="2.8"
                fill="var(--paper)"
                stroke={DOWN_COLOR}
                strokeWidth="1.2"
                vectorEffect="non-scaling-stroke"
              />
              <circle
                cx={upPts[0].x}
                cy={upPts[0].y}
                r="2.5"
                fill="var(--paper)"
                stroke={UP_COLOR}
                strokeWidth="1.2"
                vectorEffect="non-scaling-stroke"
              />
            </g>
          )}

          {activeIndex !== null && activeDownPt && activeUpPt && (
            <g className="hidden md:block">
              <line
                x1={activeDownPt.x}
                y1={PAD_TOP}
                x2={activeDownPt.x}
                y2={BASELINE_Y}
                stroke={MUTED_INK_COLOR}
                strokeWidth="0.7"
                strokeDasharray="2 3"
                strokeOpacity="0.65"
                vectorEffect="non-scaling-stroke"
              />
              <circle
                cx={activeDownPt.x}
                cy={activeDownPt.y}
                r="2.8"
                fill="var(--paper)"
                stroke={DOWN_COLOR}
                strokeWidth="1.2"
                vectorEffect="non-scaling-stroke"
              />
              <circle
                cx={activeUpPt.x}
                cy={activeUpPt.y}
                r="2.5"
                fill="var(--paper)"
                stroke={UP_COLOR}
                strokeWidth="1.2"
                vectorEffect="non-scaling-stroke"
              />
            </g>
          )}
        </svg>

        <div
          className="pointer-events-none absolute inset-x-0 bottom-0 grid grid-cols-3 gap-1 whitespace-nowrap font-mono text-[7px] leading-none tracking-[0.25px] tabular-nums text-muted-foreground"
          aria-hidden="true"
        >
          <span className="min-w-0 truncate text-left">{timeLabels[0]}</span>
          <span className="min-w-0 truncate text-center">{timeLabels[1]}</span>
          <span className="min-w-0 truncate text-right">{timeLabels[2]}</span>
        </div>

        {activePoint && hover && (
          <div
            className="pointer-events-none absolute z-10 hidden h-[62px] w-[148px] max-w-[calc(100%-8px)] whitespace-nowrap rounded-none border px-2 py-1.5 font-mono text-[8px] leading-[1.65] tabular-nums md:block"
            role="tooltip"
            style={{
              left: hover.left,
              top: hover.top,
              borderColor: "var(--key-line, var(--sketch-grid))",
              backgroundColor: "var(--paper)",
              boxShadow: "0 4px 14px var(--graphite-shadow, rgb(0 0 0 / 0.14))",
              color: "var(--ink-2b, hsl(var(--foreground)))",
            }}
          >
            <span
              className="mb-[3px] block border-b pb-[3px] tracking-[0.7px] text-muted-foreground"
              style={{ borderBottomColor: "var(--line-soft, rgb(var(--ink-rgb) / 0.18))" }}
            >
              {activePoint.time || "—"}
            </span>
            <div className="flex justify-between gap-3">
              <span>{t("art.down")}</span>
              <strong className="font-medium" style={{ color: DOWN_COLOR }}>
                {formatBytes(safeValue(activePoint.down), 1)}/s
              </strong>
            </div>
            <div className="flex justify-between gap-3">
              <span>{t("art.up")}</span>
              <strong className="font-medium" style={{ color: UP_COLOR }}>
                {formatBytes(safeValue(activePoint.up), 1)}/s
              </strong>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
