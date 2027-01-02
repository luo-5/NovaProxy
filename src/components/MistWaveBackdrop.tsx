import { useId } from "react";
import { usePageVisibility } from "../hooks/usePageVisibility";

interface MistWaveBackdropProps {
  connected: boolean;
  busy?: boolean;
}

/**
 * Three-layer periodic translucent glass-silk wave backdrop for Translucent Mist.
 * - Strictly C1-continuous 800px period repeated twice across a 1600px viewBox (200% width)
 * - Uses pure vertical/horizontal linear gradients without SVG <mask> or non-scaling-stroke
 *   to keep mobile WebView GPU rasterization lightweight
 * - Automatically pauses animations when backgrounded/hidden or idle
 */
export function MistWaveBackdrop({ connected, busy = false }: MistWaveBackdropProps) {
  const isPageVisible = usePageVisibility();
  const paused = !isPageVisible || (!connected && !busy);
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const gradBack = `mist-w-back-${uid}`;
  const gradMid = `mist-w-mid-${uid}`;
  const gradFront = `mist-w-front-${uid}`;
  const strokeMid = `mist-w-rim-mid-${uid}`;
  const strokeTop = `mist-w-rim-top-${uid}`;

  return (
    <div
      className="mist-wave-stage pointer-events-none absolute inset-0 overflow-hidden"
      data-connected={connected ? "true" : "false"}
      data-busy={busy ? "true" : "false"}
      data-paused={paused ? "true" : "false"}
      aria-hidden="true"
    >
      {/* Layer 1: Broad rear mist undercurrent (22s glide) */}
      <div className="mist-wave-band mist-wave-band-back">
        <div className="mist-wave-sway mist-wave-sway-1">
          <svg
            viewBox="0 0 1600 320"
            preserveAspectRatio="none"
            className="mist-wave-track mist-wave-track-1"
          >
            <defs>
              <linearGradient id={gradBack} x1="0%" y1="18%" x2="0%" y2="92%">
                <stop offset="0%" stopColor="var(--mist-wave-b)" stopOpacity="0.28" />
                <stop offset="55%" stopColor="var(--mist-wave-a)" stopOpacity="0.14" />
                <stop offset="100%" stopColor="var(--mist-wave-a)" stopOpacity="0" />
              </linearGradient>
            </defs>
            <path
              d="M 0 116 C 146 66, 254 66, 400 116 C 546 166, 654 166, 800 116 C 946 66, 1054 66, 1200 116 C 1346 166, 1454 166, 1600 116 L 1600 296 L 0 296 Z"
              fill={`url(#${gradBack})`}
            />
            <path
              d="M 0 116 C 146 66, 254 66, 400 116 C 546 166, 654 166, 800 116 C 946 66, 1054 66, 1200 116 C 1346 166, 1454 166, 1600 116"
              fill="none"
              stroke="var(--mist-wave-rim)"
              strokeOpacity="0.34"
              strokeWidth="1.4"
            />
          </svg>
        </div>
      </div>

      {/* Layer 2: Mid flowing translucent glass veil (15s glide, luminous crest highlights) */}
      <div className="mist-wave-band mist-wave-band-mid">
        <div className="mist-wave-sway mist-wave-sway-2">
          <svg
            viewBox="0 0 1600 320"
            preserveAspectRatio="none"
            className="mist-wave-track mist-wave-track-2"
          >
            <defs>
              <linearGradient id={gradMid} x1="0%" y1="22%" x2="0%" y2="90%">
                <stop offset="0%" stopColor="var(--mist-wave-c)" stopOpacity="0.30" />
                <stop offset="52%" stopColor="var(--mist-wave-b)" stopOpacity="0.14" />
                <stop offset="100%" stopColor="var(--mist-wave-b)" stopOpacity="0" />
              </linearGradient>
              <linearGradient id={strokeMid} x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="var(--mist-wave-rim)" stopOpacity="0.62" />
                <stop offset="25%" stopColor="var(--mist-wave-rim)" stopOpacity="0.16" />
                <stop offset="50%" stopColor="var(--mist-wave-rim)" stopOpacity="0.62" />
                <stop offset="75%" stopColor="var(--mist-wave-rim)" stopOpacity="0.16" />
                <stop offset="100%" stopColor="var(--mist-wave-rim)" stopOpacity="0.62" />
              </linearGradient>
            </defs>
            <path
              d="M 0 148 C 146 198, 254 198, 400 148 C 546 98, 654 98, 800 148 C 946 198, 1054 198, 1200 148 C 1346 98, 1454 98, 1600 148 L 1600 292 L 0 292 Z"
              fill={`url(#${gradMid})`}
            />
            <path
              d="M 0 148 C 146 198, 254 198, 400 148 C 546 98, 654 98, 800 148 C 946 198, 1054 198, 1200 148 C 1346 98, 1454 98, 1600 148"
              fill="none"
              stroke={`url(#${strokeMid})`}
              strokeWidth="1.6"
            />
          </svg>
        </div>
      </div>

      {/* Layer 3: Front silky refractive ribbon with traveling light highlights (10.5s glide) */}
      <div className="mist-wave-band mist-wave-band-front">
        <div className="mist-wave-sway mist-wave-sway-3">
          <svg
            viewBox="0 0 1600 320"
            preserveAspectRatio="none"
            className="mist-wave-track mist-wave-track-3"
          >
            <defs>
              <linearGradient id={gradFront} x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="var(--mist-wave-sheen)" stopOpacity="0.08" />
                <stop offset="25%" stopColor="var(--mist-wave-a)" stopOpacity="0.24" />
                <stop offset="50%" stopColor="var(--mist-wave-sheen)" stopOpacity="0.08" />
                <stop offset="75%" stopColor="var(--mist-wave-b)" stopOpacity="0.24" />
                <stop offset="100%" stopColor="var(--mist-wave-sheen)" stopOpacity="0.08" />
              </linearGradient>
              <linearGradient id={strokeTop} x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="var(--mist-wave-rim)" stopOpacity="0.14" />
                <stop offset="25%" stopColor="var(--mist-wave-rim)" stopOpacity="0.78" />
                <stop offset="50%" stopColor="var(--mist-wave-rim)" stopOpacity="0.14" />
                <stop offset="75%" stopColor="var(--mist-wave-rim)" stopOpacity="0.78" />
                <stop offset="100%" stopColor="var(--mist-wave-rim)" stopOpacity="0.14" />
              </linearGradient>
            </defs>
            <path
              d="M 0 160 C 146 116, 254 116, 400 160 C 546 204, 654 204, 800 160 C 946 116, 1054 116, 1200 160 C 1346 204, 1454 204, 1600 160 L 1600 202 C 1454 234, 1346 234, 1200 202 C 1054 170, 946 170, 800 202 C 654 234, 546 234, 400 202 C 254 170, 146 170, 0 202 Z"
              fill={`url(#${gradFront})`}
            />
            <path
              d="M 0 160 C 146 116, 254 116, 400 160 C 546 204, 654 204, 800 160 C 946 116, 1054 116, 1200 160 C 1346 204, 1454 204, 1600 160"
              fill="none"
              stroke={`url(#${strokeTop})`}
              strokeWidth="1.6"
            />
          </svg>
        </div>
      </div>
    </div>
  );
}
