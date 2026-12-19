import { describe, expect, it } from "vitest";
import zhCN from "./locales/zh-CN.json";
import enUS from "./locales/en-US.json";

function flattenKeys(obj: Record<string, unknown>, prefix = ""): string[] {
  const keys: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const full = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      keys.push(...flattenKeys(v as Record<string, unknown>, full));
    } else {
      keys.push(full);
    }
  }
  return keys.sort();
}

describe("i18n locale key parity", () => {
  it("keeps zh-CN.json and en-US.json key sets identical", () => {
    const zhKeys = flattenKeys(zhCN as Record<string, unknown>);
    const enKeys = flattenKeys(enUS as Record<string, unknown>);
    expect(zhKeys).toEqual(enKeys);
  });

  it("contains no empty translation values", () => {
    const checkNonEmpty = (obj: Record<string, unknown>, path = "") => {
      for (const [k, v] of Object.entries(obj)) {
        const full = path ? `${path}.${k}` : k;
        if (v && typeof v === "object" && !Array.isArray(v)) {
          checkNonEmpty(v as Record<string, unknown>, full);
        } else {
          expect(typeof v, `key ${full}`).toBe("string");
          expect((v as string).trim().length, `empty value at ${full}`).toBeGreaterThan(0);
        }
      }
    };
    checkNonEmpty(zhCN as Record<string, unknown>);
    checkNonEmpty(enUS as Record<string, unknown>);
  });
});
