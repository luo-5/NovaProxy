import React, { useId, useMemo, useState } from "react";
import { formatBytes } from "../lib/utils";
import type { TrafficPoint } from "../stores/appStore";

interface SpeedChartProps {
  data: TrafficPoint[];
  heightClassName?: string;
}

const VIEW_W = 300;
const VIEW_H = 100;
const PAD_TOP = 8;
const PAD_BOTTOM = 4;

function buildSmoothPath(points: { x: number; y: number }[]): string {
  if (points.length === 0) return "";
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 1; i < points.length; i += 1) {
    const prev = points[i - 1];
    const curr = points[i];
    const midX = ((prev.x + curr.x) / 2).toFixed(1);
    d += ` C ${midX} ${prev.y.toFixed(1)}, ${midX} ${curr.y.toFixed(1)}, ${curr.x.toFixed(1)} ${curr.y.toFixed(1)}`;
  }
  return d;
}

export const SpeedChart: React.FC<SpeedChartProps> = ({
  data,
  heightClassName = "h-20 md:h-44",
}) => {
  const uid = useId().replace(/:/g, "");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const { maxVal, downLine, downArea, upLine, upArea, downPts, upPts } = useMemo(() => {
    const safe = data.length >= 2 ? data : [{ time: "0s", up: 0, down: 0 }, { time: "1s", up: 0, down: 0 }];
    let peak = 0;
    for (const pt of safe) {
      if (pt.down > peak) peak = pt.down;
      if (pt.up > peak) peak = pt.up;
    }
    const maxScale = peak > 0 ? peak * 1.15 : 1024;
    const usableH = VIEW_H - PAD_TOP - PAD_BOTTOM;
    const stepX = VIEW_W / Math.max(1, safe.length - 1);

    const toY = (val: number) => {
      const ratio = Math.max(0, Math.min(1, val / maxScale));
      return VIEW_H - PAD_BOTTOM - ratio * usableH;
    };

    const dPts = safe.map((pt, i) => ({ x: i * stepX, y: toY(pt.down) }));
    const uPts = safe.map((pt, i) => ({ x: i * stepX, y: toY(pt.up) }));

    const dLine = buildSmoothPath(dPts);
    const uLine = buildSmoothPath(uPts);
    const baseY = (VIEW_H - PAD_BOTTOM).toFixed(1);

    return {
      maxVal: peak,
      downLine: dLine,
      downArea: `${dLine} L ${VIEW_W} ${baseY} L 0 ${baseY} Z`,
      upLine: uLine,
      upArea: `${uLine} L ${VIEW_W} ${baseY} L 0 ${baseY} Z`,
      downPts: dPts,
      upPts: uPts,
    };
  }, [data]);

  const activePoint = hoverIdx !== null && data[hoverIdx] ? data[hoverIdx] : null;
  const activeDownPt = hoverIdx !== null && downPts[hoverIdx] ? downPts[hoverIdx] : null;
  const activeUpPt = hoverIdx !== null && upPts[hoverIdx] ? upPts[hoverIdx] : null;

  const handlePointerMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (data.length < 2) return;
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0) return;
    const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    setHoverIdx(Math.round(ratio * (data.length - 1)));
  };

  return (
    <div
      className={`relative w-full ${heightClassName} select-none`}
      onMouseMove={handlePointerMove}
      onMouseLeave={() => setHoverIdx(null)}
    >
      {/* Compact peak scale overlay */}
      <div className="pointer-events-none absolute top-1 left-1.5 z-10 flex flex-col justify-between h-[calc(100%-8px)] text-[9px] font-mono tabular-nums text-muted-foreground/75">
        <span>{maxVal > 0 ? `${formatBytes(maxVal, 0)}/s` : "0 B/s"}</span>
        {maxVal > 0 && <span>{`${formatBytes(maxVal / 2, 0)}/s`}</span>}
      </div>

      {/* Desktop hover readout */}
      {activePoint && (
        <div className="pointer-events-none hidden md:flex items-center gap-3 absolute top-1 right-2 z-10 px-2 py-0.5 rounded-md bg-popover/90 border border-border text-[10px] font-mono tabular-nums shadow-sm">
          <span className="text-sky-400">↓ {formatBytes(activePoint.down, 1)}/s</span>
          <span className="text-emerald-400">↑ {formatBytes(activePoint.up, 1)}/s</span>
        </div>
      )}

      <svg
        viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
        preserveAspectRatio="none"
        className="w-full h-full block overflow-visible"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id={`downGrad-${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.35" />
            <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.0" />
          </linearGradient>
          <linearGradient id={`upGrad-${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#34d399" stopOpacity="0.3" />
            <stop offset="100%" stopColor="#34d399" stopOpacity="0.0" />
          </linearGradient>
        </defs>

        {/* Subtle horizontal reference midline */}
        <line
          x1="0"
          y1={VIEW_H / 2}
          x2={VIEW_W}
          y2={VIEW_H / 2}
          stroke="currentColor"
          strokeOpacity="0.07"
          strokeDasharray="3 3"
          vectorEffect="non-scaling-stroke"
        />

        <path d={downArea} fill={`url(#downGrad-${uid})`} />
        <path d={upArea} fill={`url(#upGrad-${uid})`} />
        <path
          d={downLine}
          fill="none"
          stroke="#38bdf8"
          strokeWidth="1.75"
          vectorEffect="non-scaling-stroke"
          strokeLinecap="round"
        />
        <path
          d={upLine}
          fill="none"
          stroke="#34d399"
          strokeWidth="1.5"
          vectorEffect="non-scaling-stroke"
          strokeLinecap="round"
        />

        {activeDownPt && activeUpPt && (
          <>
            <line
              x1={activeDownPt.x}
              y1={PAD_TOP}
              x2={activeDownPt.x}
              y2={VIEW_H - PAD_BOTTOM}
              stroke="currentColor"
              strokeOpacity="0.2"
              vectorEffect="non-scaling-stroke"
            />
            <circle cx={activeDownPt.x} cy={activeDownPt.y} r="2.6" fill="#38bdf8" />
            <circle cx={activeUpPt.x} cy={activeUpPt.y} r="2.2" fill="#34d399" />
          </>
        )}
      </svg>
    </div>
  );
};
