import fs from "node:fs";
import path from "node:path";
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

function collectSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectSourceFiles(full));
    } else if (
      (full.endsWith(".ts") || full.endsWith(".tsx")) &&
      !full.endsWith(".test.ts") &&
      !full.endsWith(".test.tsx")
    ) {
      out.push(full);
    }
  }
  return out;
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

  it("resolves every literal t('...') key referenced in src/ against both locales", () => {
    const zhSet = new Set(flattenKeys(zhCN as Record<string, unknown>));
    const srcRoot = path.resolve(__dirname, "..");
    const files = collectSourceFiles(srcRoot);
    const missing: string[] = [];
    // Matches standalone t("section.key" ...) or t('section.key' ...) calls
    const callRegex = /(?<![A-Za-z0-9_.$])t\(\s*["']([a-zA-Z0-9_]+\.[a-zA-Z0-9_.]+)["']/g;

    for (const file of files) {
      const text = fs.readFileSync(file, "utf8");
      for (const m of text.matchAll(callRegex)) {
        const key = m[1];
        if (!zhSet.has(key)) {
          missing.push(`${path.relative(srcRoot, file)} -> ${key}`);
        }
      }
    }

    expect(missing).toEqual([]);
  });
});
