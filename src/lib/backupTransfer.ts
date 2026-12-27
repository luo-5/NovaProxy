export const MAX_BACKUP_BYTES = 16 * 1024 * 1024;
export type RestoreMode = "merge" | "replace";

interface Submission {
  busy: boolean;
  action: "import" | "export";
  content: string;
  previewed: boolean;
  mode: RestoreMode;
  acknowledged: boolean;
}

export function canSubmitBackup(state: Submission): boolean {
  if (state.busy) return false;
  if (state.action === "export") return !state.content;
  return Boolean(state.content.trim()) &&
    (!state.previewed || state.mode === "merge" || state.acknowledged);
}

/** Keep the same character minimum and UTF-8 byte limit as the native backup service. */
export function backupValidationError(
  passphrase: string,
  confirmation: string | null,
  content: string
): "backup.length" | "backup.mismatch" | "backup.tooLarge" | null {
  const encoded = new TextEncoder().encode(passphrase);
  const valid = encoded.byteLength <= 4096 && Array.from(passphrase).length >= 8;
  encoded.fill(0);
  if (!valid) return "backup.length";
  if (confirmation !== null) return passphrase === confirmation ? null : "backup.mismatch";
  return new Blob([content]).size > MAX_BACKUP_BYTES ? "backup.tooLarge" : null;
}

/** Do not replace malformed bytes or strip a BOM before native validation. */
export async function readBackupText(file: Blob) {
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer());
}
