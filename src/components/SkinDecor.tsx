import type { ReactNode } from "react";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { useAppStore } from "../stores/appStore";

function joinClassNames(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(" ");
}

export function useIsMoonlitSketch(): boolean {
  return useAppStore((state) => state.uiTheme) === "moonlit-sketch";
}

const PROTOCOL_FRAME_VARIANTS = ["stamp", "ticket", "ribbon", "oval"] as const;

export type MoonlitFrameVariant = (typeof PROTOCOL_FRAME_VARIANTS)[number];

/** Deterministic C04 frame (stamp / ticket / ribbon) for a protocol badge. */
export function getProtocolFrameVariant(protocol: string): MoonlitFrameVariant {
  const index = protocol.length % PROTOCOL_FRAME_VARIANTS.length;
  return PROTOCOL_FRAME_VARIANTS[index];
}

interface SkinIconProps {
  asset: string;
  fallback: ReactNode;
  className?: string;
  imgClassName?: string;
}

export function SkinIcon({
  asset,
  fallback,
  className,
  imgClassName,
}: SkinIconProps) {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return <>{fallback}</>;

  return (
    <span
      className={joinClassNames("inline-flex shrink-0 items-center justify-center", className)}
      aria-hidden="true"
    >
      <img
        src={asset}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        className={joinClassNames(
          "moonlit-ink-asset h-full w-full object-contain",
          imgClassName
        )}
      />
    </span>
  );
}

interface SkinPowerArtworkProps {
  connected: boolean;
  busy: boolean;
  className?: string;
}

export function SkinPowerArtwork({
  connected,
  busy,
  className,
}: SkinPowerArtworkProps) {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return null;

  const asset = busy
    ? MOONLIT_ASSETS.buttons.powerConnecting
    : connected
      ? MOONLIT_ASSETS.buttons.powerConnected
      : MOONLIT_ASSETS.buttons.powerIdle;

  return (
    <img
      src={asset}
      alt=""
      aria-hidden="true"
      decoding="async"
      draggable={false}
      className={joinClassNames(
        "object-contain",
        connected && !busy ? "moonlit-power-connected" : "moonlit-ink-asset",
        busy && "moonlit-spin-slow",
        className
      )}
    />
  );
}

type CornerVariant = "lace" | "ribbon" | "leaf" | "dotted";

interface SkinCornerOrnamentsProps {
  variant?: CornerVariant;
  className?: string;
}

const CORNER_ASSETS: Record<CornerVariant, string> = {
  lace: MOONLIT_ASSETS.ornaments.cornerLaceSwirl,
  ribbon: MOONLIT_ASSETS.ornaments.cornerRibbonBow,
  leaf: MOONLIT_ASSETS.ornaments.cornerLeafSprig,
  dotted: MOONLIT_ASSETS.ornaments.cornerDottedSwirl,
};

const CORNER_POSITIONS = [
  "left-1 top-1",
  "right-1 top-1 -scale-x-100",
  "bottom-1 left-1 -scale-y-100",
  "bottom-1 right-1 -scale-x-100 -scale-y-100",
] as const;

export function SkinCornerOrnaments({
  variant = "lace",
  className,
}: SkinCornerOrnamentsProps) {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return null;

  return (
    <span
      className={joinClassNames(
        "pointer-events-none absolute inset-0 z-10 overflow-hidden",
        className
      )}
      aria-hidden="true"
    >
      {CORNER_POSITIONS.map((position) => (
        <img
          key={position}
          src={CORNER_ASSETS[variant]}
          alt=""
          aria-hidden="true"
          decoding="async"
          draggable={false}
          className={joinClassNames(
            "moonlit-ink-asset pointer-events-none absolute h-12 w-12 object-contain opacity-30 dark:opacity-25",
            position
          )}
        />
      ))}
    </span>
  );
}

interface SkinDividerProps {
  variant?: "bow" | "diamond";
  className?: string;
}

export function SkinDivider({ variant = "diamond", className }: SkinDividerProps) {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return null;

  const asset =
    variant === "bow"
      ? MOONLIT_ASSETS.ornaments.dividerRibbonBow
      : MOONLIT_ASSETS.ornaments.dividerDiamondKnot;

  return (
    <div
      className={joinClassNames(
        "pointer-events-none flex items-center justify-center opacity-[0.55]",
        className
      )}
      aria-hidden="true"
    >
      <img
        src={asset}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        className="moonlit-ink-asset h-5 w-36 object-contain"
      />
    </div>
  );
}

interface SkinEmptyIllustrationProps {
  src: string;
  /** Accessible description; omit (or pass "") for a purely decorative illustration. */
  alt?: string;
  caption?: string;
  className?: string;
}

export function SkinEmptyIllustration({
  src,
  alt = "",
  caption,
  className,
}: SkinEmptyIllustrationProps) {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return null;

  // Decorative by default: the surrounding empty-state copy already carries the meaning.
  const decorative = alt.trim().length === 0;
  const hiddenFromAt = decorative && !caption;

  return (
    <figure
      className={joinClassNames("m-0 flex flex-col items-center", className)}
      aria-hidden={hiddenFromAt ? "true" : undefined}
    >
      <span className="relative block w-full">
        <img
          src={src}
          alt={alt}
          aria-hidden={decorative ? "true" : undefined}
          decoding="async"
          draggable={false}
          loading="lazy"
          className="moonlit-ink-asset moonlit-empty-illustration mx-auto block max-h-56 w-full object-contain"
        />
        {/* A single pencil sparkle drifting off the upper-right corner of the sketch. */}
        <img
          src={MOONLIT_ASSETS.ornaments.sparkleSingle}
          alt=""
          aria-hidden="true"
          decoding="async"
          draggable={false}
          className="moonlit-ink-asset moonlit-float pointer-events-none absolute right-[14%] top-0 h-5 w-5 object-contain opacity-70"
        />
      </span>
      {caption && (
        <figcaption className="mt-2 text-center text-xs text-muted-foreground">
          {caption}
        </figcaption>
      )}
    </figure>
  );
}

interface SkinPageBannerProps {
  src: string;
  className?: string;
}

export function SkinPageBanner({ src, className }: SkinPageBannerProps) {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return null;

  return (
    <div
      className={joinClassNames(
        "moonlit-page-banner pointer-events-none absolute inset-y-0 right-0 w-[46%] overflow-hidden",
        className
      )}
      aria-hidden="true"
    >
      <img
        src={src}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        loading="lazy"
        className="moonlit-ink-asset h-full w-full object-contain object-right"
      />
    </div>
  );
}
