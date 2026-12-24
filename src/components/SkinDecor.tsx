import type { ReactNode } from "react";
import type { ProtocolType } from "../lib/ipc";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { useAppStore } from "../stores/appStore";

function joinClassNames(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(" ");
}

export function useIsMoonlitSketch(): boolean {
  return useAppStore((state) => state.uiTheme) === "moonlit-sketch";
}

export function useIsV10Clean(): boolean {
  return useAppStore((state) => state.uiTheme) === "v10-clean";
}

export function useDraftingKicker(legacy: string, clean: string): string {
  return useIsV10Clean() ? clean : legacy;
}

export type MoonlitFrameVariant = "stamp" | "ticket" | "ribbon" | "oval";

const PROTOCOL_FRAME_BY_PROTOCOL: Record<ProtocolType, MoonlitFrameVariant> = {
  shadowsocks: "stamp",
  shadowsocksr: "stamp",
  socks5: "stamp",
  http: "stamp",
  vmess: "ticket",
  vless: "ticket",
  trojan: "ticket",
  snell: "ticket",
  naive: "ticket",
  shadowtls: "ticket",
  hysteria: "ribbon",
  hysteria2: "ribbon",
  tuic: "ribbon",
  anytls: "ribbon",
  trusttunnel: "ribbon",
  masque: "ribbon",
  mieru: "ribbon",
  sudoku: "ribbon",
  wireguard: "oval",
  amneziawg: "oval",
  tailscale: "oval",
  tor: "oval",
  ssh: "oval",
};

const PROTOCOL_ALIASES: Record<string, ProtocolType> = {
  ss: "shadowsocks",
  ssr: "shadowsocksr",
  hy: "hysteria",
  hy2: "hysteria2",
  wg: "wireguard",
  awg: "amneziawg",
};

/** Stable C04 frame family: classic, TLS, next-generation UDP, or tunnel/mesh. */
export function getProtocolFrameVariant(protocol: string): MoonlitFrameVariant {
  const normalized = protocol.trim().toLowerCase();
  const canonical = PROTOCOL_ALIASES[normalized] ?? normalized;
  return PROTOCOL_FRAME_BY_PROTOCOL[canonical as ProtocolType] ?? "oval";
}

interface SkinOrnamentProps {
  src: string;
  className?: string;
}

/** A decorative C06/D-series image that never mounts for the other themes. */
export function SkinOrnament({ src, className }: SkinOrnamentProps) {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return null;

  return (
    <img
      src={src}
      alt=""
      aria-hidden="true"
      decoding="async"
      draggable={false}
      className={joinClassNames(
        "moonlit-ink-asset pointer-events-none select-none object-contain",
        className
      )}
    />
  );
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
  positions?: "all" | "top" | "diagonal";
  /** "back" keeps ink behind card content (-z-[1]); "front" places corners above full-bleed stage art (z-10). */
  layer?: "back" | "front";
}

const CORNER_ASSETS: Record<CornerVariant, string> = {
  lace: MOONLIT_ASSETS.ornaments.cornerLaceSwirl,
  ribbon: MOONLIT_ASSETS.ornaments.cornerRibbonBow,
  leaf: MOONLIT_ASSETS.ornaments.cornerLeafSprig,
  dotted: MOONLIT_ASSETS.ornaments.cornerDottedSwirl,
};

const CORNER_POSITIONS = {
  topLeft: "left-1 top-1",
  topRight: "right-1 top-1 -scale-x-100",
  bottomLeft: "bottom-1 left-1 -scale-y-100",
  bottomRight: "bottom-1 right-1 -scale-x-100 -scale-y-100",
} as const;

const CORNER_SETS = {
  all: ["topLeft", "topRight", "bottomLeft", "bottomRight"],
  top: ["topLeft", "topRight"],
  diagonal: ["topLeft", "bottomRight"],
} as const;

export function SkinCornerOrnaments({
  variant = "lace",
  className,
  positions = "all",
  layer = "back",
}: SkinCornerOrnamentsProps) {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return null;

  return (
    <span
      className={joinClassNames(
        "skin-corner-ornaments pointer-events-none absolute inset-0 select-none overflow-hidden rounded-[inherit]",
        layer === "front" ? "z-10" : "-z-[1]",
        className
      )}
      aria-hidden="true"
    >
      {CORNER_SETS[positions].map((position) => (
        <img
          key={position}
          src={CORNER_ASSETS[variant]}
          alt=""
          aria-hidden="true"
          decoding="async"
          draggable={false}
          className={joinClassNames(
            "moonlit-ink-asset pointer-events-none absolute h-11 w-11 select-none object-contain opacity-[0.22] dark:opacity-[0.16]",
            CORNER_POSITIONS[position]
          )}
        />
      ))}
    </span>
  );
}

/** Restrained rose-grey flourish reserved for the currently selected node. */
export function SkinActiveNodeDecor() {
  const isMoonlit = useIsMoonlitSketch();
  if (!isMoonlit) return null;

  return (
    <span
      className="pointer-events-none absolute inset-0 z-0 select-none overflow-hidden rounded-[inherit]"
      aria-hidden="true"
    >
      <img
        src={MOONLIT_ASSETS.ornaments.ornamentRibbonBow}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        className="moonlit-ink-asset pointer-events-none absolute -left-1 -top-1 h-8 w-8 select-none object-contain opacity-[0.24]"
      />
      <img
        src={MOONLIT_ASSETS.ornaments.ornamentRibbonBow}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        className="moonlit-ink-asset pointer-events-none absolute -right-1 -top-1 h-8 w-8 -scale-x-100 select-none object-contain opacity-[0.24]"
      />
      <img
        src={MOONLIT_ASSETS.ornaments.sparkleSingle}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        className="moonlit-ink-asset pointer-events-none absolute bottom-1.5 right-9 h-3 w-3 select-none object-contain opacity-[0.3]"
      />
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
        "pointer-events-none flex select-none items-center justify-center overflow-hidden opacity-[0.36]",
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
        className="moonlit-ink-asset pointer-events-none h-4 max-w-full select-none object-contain md:h-5"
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
          className="moonlit-ink-asset moonlit-float pointer-events-none absolute right-[14%] top-0 h-5 w-5 select-none object-contain opacity-[0.38]"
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
        "moonlit-page-banner pointer-events-none absolute inset-y-0 right-0 w-[46%] select-none overflow-hidden",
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
        className="moonlit-ink-asset pointer-events-none h-full w-full select-none object-contain object-right"
      />
    </div>
  );
}
