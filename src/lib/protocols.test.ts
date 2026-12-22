import { describe, expect, it } from "vitest";
import { ALL_PROTOCOLS, countNodesByProtocol } from "./protocols";

describe("protocols helpers", () => {
  it("lists all 23 unique supported protocols", () => {
    expect(ALL_PROTOCOLS).toHaveLength(23);
    const uniqueValues = new Set(ALL_PROTOCOLS.map((p) => p.value));
    expect(uniqueValues.size).toBe(23);
    expect(uniqueValues.has("vless")).toBe(true);
    expect(uniqueValues.has("hysteria2")).toBe(true);
    expect(uniqueValues.has("wireguard")).toBe(true);
    expect(uniqueValues.has("amneziawg")).toBe(true);
  });

  it("counts nodes by normalized protocol in a single pass", () => {
    const counts = countNodesByProtocol([
      { protocol: "vless" },
      { protocol: "hysteria2" },
      { protocol: "vless" },
      { protocol: "wireguard" },
      { protocol: "vless" },
    ]);
    expect(counts.get("vless")).toBe(3);
    expect(counts.get("hysteria2")).toBe(1);
    expect(counts.get("wireguard")).toBe(1);
    expect(counts.get("trojan")).toBeUndefined();
    expect(Array.from(counts.keys())).toEqual(["vless", "hysteria2", "wireguard"]);
  });

  it("returns an empty map for empty node lists", () => {
    expect(countNodesByProtocol([]).size).toBe(0);
  });
});
