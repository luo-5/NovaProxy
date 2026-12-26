import { describe, expect, it } from "vitest";
import { parseStrictPortInput } from "./RuleSimulatorPanel";

describe("parseStrictPortInput", () => {
  it("accepts empty input as null and valid integer ports in 1..65535", () => {
    expect(parseStrictPortInput("")).toBeNull();
    expect(parseStrictPortInput("   ")).toBeNull();
    expect(parseStrictPortInput("1")).toBe(1);
    expect(parseStrictPortInput(" 443 ")).toBe(443);
    expect(parseStrictPortInput("65535")).toBe(65535);
  });

  it("rejects trailing characters, decimals, scientific notation, and out-of-range numbers", () => {
    expect(parseStrictPortInput("443abc")).toBe("invalid");
    expect(parseStrictPortInput("80.5")).toBe("invalid");
    expect(parseStrictPortInput("1e2")).toBe("invalid");
    expect(parseStrictPortInput("0")).toBe("invalid");
    expect(parseStrictPortInput("-443")).toBe("invalid");
    expect(parseStrictPortInput("+443")).toBe("invalid");
    expect(parseStrictPortInput("65536")).toBe("invalid");
    expect(parseStrictPortInput("abc")).toBe("invalid");
  });
});
