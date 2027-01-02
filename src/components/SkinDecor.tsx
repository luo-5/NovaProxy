import type { ReactNode } from "react";
import type { ProtocolType } from "../lib/ipc";
import { SKIN_ARTWORK, type CornerVariant, type MoonlitIconPath, type SkinArtwork } from "../lib/skinAssets";
import { useAppStore } from "../stores/appStore";

function joinClassNames(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(" ");
}

export function useIsMoonlitSketch(): boolean {
  return useAppStore((state) => state.uiTheme) === "moonlit-sketch";
}

// Only resolve assets for the active theme. Picker covers are deliberately separate.
export function useArtwork(): SkinArtwork | null {
  return useAppStore((state) => SKIN_ARTWORK[state.uiTheme]);
}

export function useStageIllustration() {
  const stage = useArtwork()?.stage;
  return stage?.kind === "plate" ? stage : null;
}

export function useHasIllustrations() {
  return useArtwork() !== null;
}

export function useIsV10Clean(): boolean {
  return useAppStore((state) => state.uiTheme) === "v10-clean";
}

export function useIsTranslucentMist(): boolean {
  return useAppStore((state) => state.uiTheme) === "translucent-mist";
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

type SkinIconProps = {
  fallback: ReactNode;
  className?: string;
  imgClassName?: string;
} & ({ role: "brand"; asset?: never } | { role?: "sprite"; asset: MoonlitIconPath });

export function SkinIcon({
  role,
  asset,
  fallback,
  className,
  imgClassName,
}: SkinIconProps) {
  const art = useArtwork();
  const src = role === "brand" ? art?.brand : art?.ink ? asset : null;
  if (!src) return <>{fallback}</>;

  return (
    <span
      className={joinClassNames("inline-flex shrink-0 items-center justify-center", className)}
      aria-hidden="true"
    >
      <img
        src={src}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        className={joinClassNames(
          art?.ink && "moonlit-ink-asset",
          "h-full w-full object-contain",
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
  const art = useArtwork();
  if (!art?.power) return null;
  const asset = busy ? art.power.busy : connected ? art.power.connected : art.power.idle;
  if (art.stage?.kind === "mist") {
    return (
      <img
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        src={asset}
        className={joinClassNames(
          "mist-power-rim pointer-events-none",
          busy && "mist-turning",
          connected && !busy && "mist-breathing",
          className
        )}
      />
    );
  }

  if (art.stage?.kind === "plate") {
    const { prefix } = art.stage;
    return (
      <img
        alt="" aria-hidden="true" draggable={false}
        src={asset}
        className={joinClassNames(`${prefix}-power-rim pointer-events-none`, busy && `${prefix}-turning`)}
      />
    );
  }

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

interface SkinCornerOrnamentsProps {
  variant?: CornerVariant;
  className?: string;
  positions?: "all" | "top" | "diagonal" | "start";
  /** "back" keeps ink behind card content (-z-[1]); "front" places corners above full-bleed stage art (z-10). */
  layer?: "back" | "front";
}

const CORNER_POSITIONS = {
  topLeft: "left-1 top-1",
  topRight: "right-1 top-1 -scale-x-100",
  bottomLeft: "bottom-1 left-1 -scale-y-100",
  bottomRight: "bottom-1 right-1 -scale-x-100 -scale-y-100",
} as const;

const CORNER_SETS = {
  start: ["topLeft"],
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
  const art = useArtwork();
  if (!art?.ornaments) return null;
  const { corner, front } = art.ornaments;
  const src = layer === "front" && front ? front : typeof corner === "string" ? corner : corner[variant];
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
          src={src}
          alt=""
          aria-hidden="true"
          decoding="async"
          draggable={false}
          className={joinClassNames(
            "pointer-events-none absolute select-none object-contain",
            art.ink ? "moonlit-ink-asset h-11 w-11 opacity-[0.22] dark:opacity-[0.16]" : "skin-engraving skin-corner",
            CORNER_POSITIONS[position]
          )}
        />
      ))}
    </span>
  );
}

export function SkinActiveNodeDecor() {
  const art = useArtwork();
  if (!art?.ornaments) return null;
  const { active, sparkle } = art.ornaments;
  if (!sparkle) {
    return <img alt="" aria-hidden="true" draggable={false} src={active}
      className="skin-engraving skin-active-stamp pointer-events-none absolute select-none object-contain" />;
  }

  return (
    <span
      className="pointer-events-none absolute inset-0 z-0 select-none overflow-hidden rounded-[inherit]"
      aria-hidden="true"
    >
      <img
        src={active}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        className="moonlit-ink-asset pointer-events-none absolute -left-1 -top-1 h-8 w-8 select-none object-contain opacity-[0.24]"
      />
      <img
        src={active}
        alt=""
        aria-hidden="true"
        decoding="async"
        draggable={false}
        className="moonlit-ink-asset pointer-events-none absolute -right-1 -top-1 h-8 w-8 -scale-x-100 select-none object-contain opacity-[0.24]"
      />
      <img
        src={sparkle}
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
  variant?: "bow" | "diamond" | "header";
  className?: string;
}

export function SkinDivider({ variant = "diamond", className }: SkinDividerProps) {
  const art = useArtwork();
  const divider = art?.ornaments?.divider;
  if (!divider) return null;
  const asset = typeof divider === "string" ? divider : variant === "header" ? null : divider[variant];
  if (!asset) return null;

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
        className={joinClassNames("pointer-events-none h-4 max-w-full select-none object-contain md:h-5",
          art?.ink ? "moonlit-ink-asset" : "skin-engraving")}
      />
    </div>
  );
}

interface SkinEmptyIllustrationProps {
  kind: "emptyConnections" | "emptyLogs" | "empty";
  /** Accessible description; omit (or pass "") for a purely decorative illustration. */
  alt?: string;
  caption?: string;
  className?: string;
}

export function SkinEmptyIllustration({
  kind,
  alt = "",
  caption,
  className,
}: SkinEmptyIllustrationProps) {
  const art = useArtwork();
  const src = art?.empty?.[kind];
  const sparkle = art?.ornaments?.sparkle;
  if (!src) return null;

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
          className={joinClassNames("mx-auto block max-h-56 w-full object-contain",
            art?.ink ? "moonlit-ink-asset moonlit-empty-illustration" : "skin-empty-art")}
        />
        {/* A single pencil sparkle drifting off the upper-right corner of the sketch. */}
        {sparkle && <img
          src={sparkle}
          alt=""
          aria-hidden="true"
          decoding="async"
          draggable={false}
          className="moonlit-ink-asset moonlit-float pointer-events-none absolute right-[14%] top-0 h-5 w-5 select-none object-contain opacity-[0.38]"
        />}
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
  kind: "headerRules" | "headerSubs";
  className?: string;
}

export function SkinPageBanner({ kind, className }: SkinPageBannerProps) {
  const art = useArtwork();
  const src = art?.headers?.[kind];
  if (!src) return null;
  if (!art?.ink) {
    return <img alt="" aria-hidden="true" draggable={false} src={src}
      className="skin-page-study pointer-events-none absolute right-0 top-0 hidden select-none object-contain object-right md:block" />;
  }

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
