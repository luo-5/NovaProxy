import { describe, it, expect } from "vitest";
import { backupValidationError, canSubmitBackup, readBackupText, MAX_BACKUP_BYTES } from "./backupTransfer";

const restore = {
  busy: false, action: "import", content: "encrypted fixture", previewed: true,
  mode: "replace", acknowledged: false,
} as const;

describe("backup transfer", () => {
  it("requires a separate acknowledgement for replacement", () => {
    expect(canSubmitBackup(restore)).toBe(false);
    expect(canSubmitBackup({ ...restore, acknowledged: true })).toBe(true);
  });

  it("allows preview before acknowledgement", () => {
    expect(canSubmitBackup({ ...restore, previewed: false })).toBe(true);
  });

  it("permits merge without overwriting confirmation", () => {
    expect(canSubmitBackup({ ...restore, mode: "merge" })).toBe(true);
  });

  it("does not submit an empty pasted backup", () => {
    expect(canSubmitBackup({ ...restore, previewed: false, content: "  \n" })).toBe(false);
  });

  it("rejects duplicate submission while the restore runs", () => {
    expect(canSubmitBackup({ ...restore, acknowledged: true, busy: true })).toBe(false);
  });

  it("does not export again while a previous result is present", () => {
    const exporting = { ...restore, action: "export" as const, previewed: false };
    expect(canSubmitBackup(exporting)).toBe(false);
    expect(canSubmitBackup({ ...exporting, content: "" })).toBe(true);
  });

  it("compares confirmation exactly on export", () => {
    expect(backupValidationError("eight字🌍a", "eight字🌍A", "")).toBe("backup.mismatch");
    expect(backupValidationError("eight字🌍a", "eight字🌍a", "")).toBeNull();
  });

  it("counts Unicode code points, not UTF-16 units", () => {
    expect(backupValidationError("🌍".repeat(7), null, "data")).toBe("backup.length");
    expect(backupValidationError("🌍".repeat(8), null, "data")).toBeNull();
  });

  it("enforces the native byte limit on a multibyte passphrase", () => {
    const limit = "🌍".repeat(1024);
    expect(backupValidationError(limit, null, "data")).toBeNull();
    expect(backupValidationError(limit + "a", null, "data")).toBe("backup.length");
  });

  it("measures the transfer limit in UTF-8 bytes after pasting", () => {
    const payload = "🌍".repeat(MAX_BACKUP_BYTES / 4);
    expect(backupValidationError("fixture1", null, payload)).toBeNull();
    expect(backupValidationError("fixture1", null, payload + "a")).toBe("backup.tooLarge");
  });
});

it("passes the original backup text to native validation and rejects invalid UTF-8", async () => {
  await expect(readBackupText(new Blob(["\uFEFF{}"]))).resolves.toBe("\uFEFF{}");
  await expect(readBackupText(new Blob([new Uint8Array([0xff, 0x7b, 0x7d])]))).rejects.toThrow();
});
