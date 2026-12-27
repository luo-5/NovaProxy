import i18n from "../i18n";
import { describe, it, expect } from "vitest";
import {
  formatBytes,
  formatSpeed,
  formatLatency,
  getProtocolBadge,
  formatRelativeTime as formatTime,
  cn,
} from "./utils";

const formatRelativeTime = (stamp: number | null | undefined) =>
  formatTime(stamp, i18n.getFixedT("en-US"));

describe("Frontend Utility Functions", () => {
  it("renders subscription timestamps in the current language", () => {
    const now = Math.floor(Date.now() / 1000);
    const zh = i18n.getFixedT("zh-CN");
    expect([0, 120, 7200, 172800].map((age) => formatTime(now - age, zh)))
      .toEqual(["刚刚", "2 分钟前", "2 小时前", "2 天前"]);
    expect(formatTime(null, zh)).toBe("尚未更新");
  });

  it("formats byte values accurately across scales", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(-10)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1 KB");
    expect(formatBytes(1024 * 1024)).toBe("1 MB");
    expect(formatBytes(1024 * 1024 * 1024)).toBe("1 GB");
    expect(formatBytes(1536)).toBe("1.5 KB");
  });

  it("formats transmission speed with /s suffix", () => {
    expect(formatSpeed(0)).toBe("0 B/s");
    expect(formatSpeed(1024)).toBe("1 KB/s");
    expect(formatSpeed(1024 * 1024 * 2.5)).toBe("2.5 MB/s");
  });

  it("categorizes latency with Scheme A drafting-line badges", () => {
    const unknown = formatLatency(null, "连接超时");
    expect(unknown.text).toBe("-- ms");
    expect(unknown.textClass).toBe("text-[#5A554E] dark:text-[#A39D91]");
    expect(unknown.badgeClass).toContain("border-[#757068]/55");
    expect(unknown.badgeClass).toContain("bg-[#FAF8F3]/30");
    expect(unknown.badgeClass).toContain("dark:bg-[#1C1B19]/30");

    const timeout = formatLatency(-1, "连接超时");
    expect(timeout.text).toBe("连接超时");
    expect(formatLatency(-1, "Timeout").text).toBe("Timeout");
    expect(timeout.textClass).toBe("text-[#A63029] dark:text-[#E47D75]");
    expect(timeout.badgeClass).toContain("border-dashed");

    const fast = formatLatency(80, "连接超时");
    expect(fast.text).toBe("80 ms");
    expect(fast.textClass).toBe("text-[#1C7C54] dark:text-[#5CC896]");
    expect(fast.badgeClass).toContain("border-[#1C7C54]/55");
    expect(fast.badgeClass).toContain("dark:border-[#5CC896]/55");
    expect(fast.badgeClass).not.toContain("border-dashed");

    const fastEdge = formatLatency(240, "连接超时");
    expect(fastEdge.text).toBe("240 ms");
    expect(fastEdge.textClass).toBe("text-[#1C7C54] dark:text-[#5CC896]");

    const mediumStart = formatLatency(250, "连接超时");
    expect(mediumStart.text).toBe("250 ms");
    expect(mediumStart.textClass).toBe("text-[#9A5810] dark:text-[#E5A952]");
    expect(mediumStart.badgeClass).toContain("border-dashed");

    const medium = formatLatency(420, "连接超时");
    expect(medium.text).toBe("420 ms");
    expect(medium.textClass).toBe("text-[#9A5810] dark:text-[#E5A952]");

    const highStart = formatLatency(600, "连接超时");
    expect(highStart.text).toBe("600 ms");
    expect(highStart.textClass).toBe("text-[#A63029] dark:text-[#E47D75]");
    expect(highStart.badgeClass).toContain("border-dashed");

    const high = formatLatency(650, "连接超时");
    expect(high.text).toBe("650 ms");
    expect(high.textClass).toBe("text-[#A63029] dark:text-[#E47D75]");
  });

  it("returns distinct badges for all proxy protocols", () => {
    const protocols = [
      "vmess",
      "vless",
      "trojan",
      "shadowsocks",
      "shadowsocksr",
      "hysteria",
      "hysteria2",
      "tuic",
      "wireguard",
      "shadowtls",
      "naive",
      "mieru",
      "anytls",
      "ssh",
      "socks5",
      "http",
      "snell",
    ];

    for (const proto of protocols) {
      const badge = getProtocolBadge(proto);
      expect(badge.label).toBeDefined();
      expect(badge.bg).toBeDefined();
      expect(badge.text).toBeDefined();
      expect(badge.bg).toContain("!rounded-[1px]");
    }

    expect(getProtocolBadge("vmess").text).toBe("text-[#1D5A88] dark:text-[#6FB2E6]");
    expect(getProtocolBadge("hy2").text).toBe("text-[#1C7C54] dark:text-[#5CC896]");
    expect(getProtocolBadge("tuic").text).toBe("text-[#9A5810] dark:text-[#E5A952]");
    expect(getProtocolBadge("trojan").text).toBe("text-[#45423C] dark:text-[#C8C1B5]");
  });

  it("formats relative timestamps gracefully", () => {
    expect(formatRelativeTime(null)).toBe("Never");
    expect(formatRelativeTime(undefined)).toBe("Never");
    expect(formatRelativeTime(0)).toBe("Never");
    expect(formatRelativeTime(NaN)).toBe("Never");

    const nowSec = Math.floor(Date.now() / 1000);
    expect(formatRelativeTime(nowSec - 10)).toBe("Just now");
    expect(formatRelativeTime(nowSec - 120)).toBe("2m ago");
    expect(formatRelativeTime(nowSec - 7200)).toBe("2h ago");
    expect(formatRelativeTime(nowSec - 172800)).toBe("2d ago");
    // Future timestamps should not misleadingly report "Just now"
    expect(formatRelativeTime(nowSec + 86400)).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("merges tailwind classnames with clsx and twMerge", () => {
    const isHidden = false;
    const res = cn("px-2 py-1", isHidden && "hidden", "px-4");
    expect(res).toBe("py-1 px-4");
  });
});

it("formats partial byte rates and legacy subscription dates without invalid units or dates", () => {
  expect(formatSpeed(0.5)).toBe("0.5 B/s");
  expect(formatBytes(Infinity)).toBe("0 B");
  expect(formatRelativeTime(Date.now() - 120_000)).toBe("2m ago");
  expect(formatRelativeTime(Number.MAX_SAFE_INTEGER)).toBe("Never");
  expect(formatRelativeTime(Infinity)).toBe("Never");
});
