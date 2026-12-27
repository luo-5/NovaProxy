import type { TFunction } from "i18next";
import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number, decimals = 2) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const k = 1024;
  const dm = Math.max(0, Math.min(100, decimals));
  const sizes = ["B", "KB", "MB", "GB", "TB", "PB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  const idx = Math.max(0, Math.min(i, sizes.length - 1));
  return parseFloat((bytes / Math.pow(k, idx)).toFixed(dm)) + " " + sizes[idx];
}

export function formatSpeed(bytesPerSec: number) {
  return `${formatBytes(bytesPerSec, 1)}/s`;
}

export function formatLatency(ms: number | null | undefined, timeoutLabel: string): {
  text: string;
  badgeClass: string;
  textClass: string;
} {
  if (ms === null || ms === undefined) {
    return {
      text: "-- ms",
      badgeClass: "!rounded-[1px] border border-[#757068]/55 bg-[#FAF8F3]/30 text-[#5A554E] dark:border-[#A39D91]/55 dark:bg-[#1C1B19]/30 dark:text-[#A39D91]",
      textClass: "text-[#5A554E] dark:text-[#A39D91]",
    };
  }
  if (ms < 0) {
    return {
      text: timeoutLabel,
      badgeClass: "!rounded-[1px] border border-dashed border-[#A63029]/55 bg-[#FAF8F3] text-[#A63029] dark:border-[#E47D75]/55 dark:bg-[#1C1B19] dark:text-[#E47D75]",
      textClass: "text-[#A63029] dark:text-[#E47D75]",
    };
  }
  if (ms < 250) {
    return {
      text: `${ms} ms`,
      badgeClass: "!rounded-[1px] border border-[#1C7C54]/55 bg-[#FAF8F3] text-[#1C7C54] dark:border-[#5CC896]/55 dark:bg-[#1C1B19] dark:text-[#5CC896]",
      textClass: "text-[#1C7C54] dark:text-[#5CC896]",
    };
  }
  if (ms < 600) {
    return {
      text: `${ms} ms`,
      badgeClass: "!rounded-[1px] border border-dashed border-[#B56812]/55 bg-[#FAF8F3] text-[#9A5810] dark:border-[#E5A952]/55 dark:bg-[#1C1B19] dark:text-[#E5A952]",
      textClass: "text-[#9A5810] dark:text-[#E5A952]",
    };
  }
  return {
    text: `${ms} ms`,
    badgeClass: "!rounded-[1px] border border-dashed border-[#A63029]/55 bg-[#FAF8F3] text-[#A63029] dark:border-[#E47D75]/55 dark:bg-[#1C1B19] dark:text-[#E47D75]",
    textClass: "text-[#A63029] dark:text-[#E47D75]",
  };
}

type ProtocolTone = "neutral" | "blue" | "green" | "amber";

const protocolTones: Record<ProtocolTone, { bg: string; text: string }> = {
  neutral: {
    bg: "!rounded-[1px] border border-[#757068]/55 bg-[#FAF8F3] dark:border-[#A39D91]/55 dark:bg-[#1C1B19]",
    text: "text-[#45423C] dark:text-[#C8C1B5]",
  },
  blue: {
    bg: "!rounded-[1px] border border-[#1D5A88]/55 bg-[#FAF8F3] dark:border-[#6FB2E6]/55 dark:bg-[#1C1B19]",
    text: "text-[#1D5A88] dark:text-[#6FB2E6]",
  },
  green: {
    bg: "!rounded-[1px] border border-[#1C7C54]/55 bg-[#FAF8F3] dark:border-[#5CC896]/55 dark:bg-[#1C1B19]",
    text: "text-[#1C7C54] dark:text-[#5CC896]",
  },
  amber: {
    bg: "!rounded-[1px] border border-[#B56812]/55 bg-[#FAF8F3] dark:border-[#E5A952]/55 dark:bg-[#1C1B19]",
    text: "text-[#9A5810] dark:text-[#E5A952]",
  },
};

function protocolBadge(label: string, tone: ProtocolTone = "neutral") {
  return { label, ...protocolTones[tone] };
}

export function getProtocolBadge(protocol: string): {
  label: string;
  bg: string;
  text: string;
} {
  const p = protocol.toLowerCase();
  switch (p) {
    case "vmess":
      return protocolBadge("VMess", "blue");
    case "vless":
      return protocolBadge("VLESS", "blue");
    case "trojan":
      return protocolBadge("Trojan");
    case "shadowsocks":
    case "ss":
      return protocolBadge("SS");
    case "shadowsocksr":
    case "ssr":
      return protocolBadge("SSR");
    case "hysteria":
    case "hy":
      return protocolBadge("Hy1");
    case "hysteria2":
    case "hy2":
      return protocolBadge("Hy2", "green");
    case "tuic":
      return protocolBadge("TUIC", "amber");
    case "wireguard":
    case "wg":
      return protocolBadge("WG", "green");
    case "shadowtls":
      return protocolBadge("ShadowTLS");
    case "naive":
      return protocolBadge("Naive");
    case "mieru":
      return protocolBadge("Mieru");
    case "anytls":
      return protocolBadge("AnyTLS");
    case "snell":
      return protocolBadge("Snell");
    case "ssh":
      return protocolBadge("SSH");
    case "socks5":
      return protocolBadge("SOCKS5");
    case "http":
      return protocolBadge("HTTP");
    case "amneziawg":
    case "awg":
      return protocolBadge("AWG");
    case "trusttunnel":
      return protocolBadge("TrustTunnel");
    case "masque":
      return protocolBadge("MASQUE");
    case "tailscale":
      return protocolBadge("Tailscale");
    case "tor":
      return protocolBadge("Tor");
    case "sudoku":
      return protocolBadge("Sudoku");
    default:
      return protocolBadge(protocol.toUpperCase());
  }
}

export function formatRelativeTime(
  timestampSec: number | null | undefined, t: TFunction
): string {
  if (!timestampSec || !Number.isFinite(timestampSec) || timestampSec <= 0) return t("subscriptions.neverUpdated");
  // Older database rows store milliseconds, matching the scheduler's compatibility path.
  if (timestampSec > 10_000_000_000) timestampSec = Math.floor(timestampSec / 1000);
  if (timestampSec > 8_640_000_000_000) return t("subscriptions.neverUpdated");
  const now = Math.floor(Date.now() / 1000);
  const diff = now - timestampSec;
  if (diff < -5) {
    return new Date(timestampSec * 1000).toISOString().slice(0, 10);
  }
  if (diff < 60) return t("subscriptions.justUpdated");
  if (diff < 3600) return t("subscriptions.minutesAgo", { value: Math.floor(diff / 60) });
  if (diff < 86400) return t("subscriptions.hoursAgo", { value: Math.floor(diff / 3600) });
  return t("subscriptions.daysAgo", { value: Math.floor(diff / 86400) });
}
