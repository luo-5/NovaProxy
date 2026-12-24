import { describe, expect, it } from "vitest";
import { getProtocolFrameVariant } from "./SkinDecor";

describe("Moonlit protocol frames", () => {
  it("maps protocol families to stable C04 variants", () => {
    expect(getProtocolFrameVariant("shadowsocks")).toBe("stamp");
    expect(getProtocolFrameVariant("vmess")).toBe("ticket");
    expect(getProtocolFrameVariant("hysteria2")).toBe("ribbon");
    expect(getProtocolFrameVariant("wireguard")).toBe("oval");
  });

  it("normalizes aliases, casing, and surrounding whitespace", () => {
    expect(getProtocolFrameVariant(" HY2 ")).toBe("ribbon");
    expect(getProtocolFrameVariant("ss")).toBe("stamp");
    expect(getProtocolFrameVariant("AWG")).toBe("oval");
  });

  it("uses a quiet deterministic frame for unknown protocols", () => {
    expect(getProtocolFrameVariant("future-protocol")).toBe("oval");
  });
});
