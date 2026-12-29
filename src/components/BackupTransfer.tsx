import { useRef, useState } from "react";
import { useBackupOperation } from "../hooks/useBackupOperation";
import { invoke } from "@tauri-apps/api/core";
import { useTranslation } from "react-i18next";
import { MobileSheet } from "./MobileSheet";
import { Database } from "./icons/SketchIcons";
import { writeClipboardText } from "../lib/clipboard";
import {
  backupValidationError, canSubmitBackup, readBackupText, MAX_BACKUP_BYTES as maxBytes, type RestoreMode,
} from "../lib/backupTransfer";

const inputStyle = "sketch-input w-full px-3 py-2 text-sm";
const buttonStyle = "sketch-btn px-3 py-2 text-xs disabled:opacity-50";

interface Counts {
  subscriptions: number;
  nodes: number;
  groups: number;
  rules: number;
}
interface Preview extends Counts {
  scene_routing_enabled: boolean;
  warnings: string[];
}

export function BackupFilePicker({
  label,
  fileName,
  onSelect,
}: {
  label: string;
  fileName: string;
  onSelect: (file?: File) => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <label className={buttonStyle + " cursor-pointer inline-flex items-center"}>
        <span>{label}</span>
        <input
          type="file"
          aria-label={label}
          accept=".nvpbackup,.json,application/json,application/octet-stream"
          className="sr-only"
          onChange={(event) => {
            onSelect(event.currentTarget.files?.[0]);
            event.currentTarget.value = "";
          }}
        />
      </label>
      {fileName && (
        <span className="text-xs font-mono text-muted-foreground break-all" role="status">
          {fileName}
        </span>
      )}
    </div>
  );
}

// Unmounting the sheet drops the encrypted buffer. The passphrase stays in
// native password inputs, outside React state and diagnostic IPC tracing.
export function BackupTransfer({ mobile = false }: { mobile?: boolean }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}
        className={mobile
          ? "w-full px-3.5 py-2.5 min-h-[48px] flex items-center gap-2.5 text-xs font-medium text-foreground hover:bg-secondary/50 text-left"
          : "sketch-btn justify-center gap-2 px-4 py-2.5 text-xs"}>
        <Database className="w-4 h-4 text-primary shrink-0" />
        {t("backup.title")}
      </button>
      {open && <TransferSheet close={() => setOpen(false)} />}
    </>
  );
}

function TransferSheet({ close }: { close: () => void }) {
  const { t } = useTranslation();
  const pass = useRef<HTMLInputElement>(null);
  const confirm = useRef<HTMLInputElement>(null);
  const [action, setAction] = useState<"export" | "import">("export");
  const [mode, setMode] = useState<RestoreMode>("merge");
  const [ack, setAck] = useState(false);
  const operation = useBackupOperation();
  const { busy } = operation;
  const [fileName, setFileName] = useState("");
  const [content, setContent] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [result, setResult] = useState<Counts | null>(null);
  const [message, setMessage] = useState("");
  const exporting = action === "export";
  const exported = exporting && !!content;
  const canSubmit = canSubmitBackup({
    busy, action, content, previewed: !!preview, mode, acknowledged: ack,
  });

  function invalidate() {
    setPreview(null);
    setAck(false);
    setMessage("");
  }

  function clearPasswords() {
    if (pass.current) pass.current.value = "";
    if (confirm.current) confirm.current.value = "";
  }

  function changeAction(next: typeof action) {
    if (busy || next === action) return;
    invalidate();
    clearPasswords();
    setFileName("");
    setContent("");
    setMode("merge");
    setAction(next);
  }

  async function chooseFile(file?: File) {
    if (!file || !operation.begin()) return;
    invalidate();
    setFileName("");
    setContent("");
    try {
      if (file.size > maxBytes) {
        setMessage(t("backup.tooLarge"));
        return;
      }
      setContent(await readBackupText(file));
      setFileName(file.name);
    } catch {
      setMessage(t("backup.fileError"));
    } finally {
      operation.finish();
    }
  }

  function download() {
    const url = URL.createObjectURL(new Blob([content], { type: "application/octet-stream" }));
    const link = document.createElement("a");
    link.download = "NovaProxy-" + new Date().toISOString().slice(0, 10) + ".nvpbackup";
    link.href = url;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 30000);
  }

  async function submit() {
    if (!canSubmit) return;
    const passphrase = pass.current?.value ?? "";
    const issue = backupValidationError(passphrase, exporting ? confirm.current?.value ?? "" : null, content);
    if (issue) {
      setMessage(t(issue));
      return;
    }
    if (!operation.begin()) return;
    setMessage("");
    try {
      if (exporting) {
        setContent(await invoke<string>("export_encrypted_backup_file", { passphrase }));
        clearPasswords();
      } else if (!preview) {
        setPreview(await invoke<Preview>("preview_encrypted_backup_file", { content, passphrase }));
      } else {
        setResult(await invoke<Counts>("import_encrypted_backup_file", { content, passphrase, mode }));
        setFileName("");
        setContent("");
        clearPasswords();
      }
    } catch (error) {
      // Never render backend exception text or the submitted input.
      clearPasswords();
      invalidate();
      setMessage(
        error === "Stop the core before restoring a backup"
          ? t("backup.stop")
          : exporting
          ? t("backup.exportError")
          : t("backup.error")
      );
    } finally {
      operation.finish();
    }
  }

  function dismiss() {
    return operation.dismiss(() => {
      clearPasswords();
      if (result) window.location.reload();
      else close();
    });
  }

  function counts(c: Counts) {
    return t("backup.counts", { subscriptions: c.subscriptions, nodes: c.nodes, groups: c.groups, rules: c.rules });
  }

  return (
    <MobileSheet isOpen dismissDisabled={busy} onClose={dismiss} title={t("backup.title")} icon={<Database className="w-4 h-4" />}>
      {result ? (
        <div className="space-y-3 text-sm" role="status">
          <p>{t("backup.restored")}</p>
          <p>{counts(result)}</p>
          <button type="button" className={buttonStyle} onClick={dismiss}>{t("backup.reload")}</button>
        </div>
      ) : (
        <fieldset disabled={busy} className="space-y-3 min-w-0 text-sm">
          <div className="flex gap-2">
            {(["export", "import"] as const).map((key) => (
              <button type="button" key={key} aria-pressed={action === key} onClick={() => changeAction(key)}
                className={buttonStyle + (action === key ? " sketch-btn-primary" : "")}>
                {key === "export" ? t("backup.export") : t("backup.import")}
              </button>
            ))}
          </div>
          <p className="text-xs leading-relaxed text-muted-foreground">{t("backup.description")}</p>
          {!exporting && (
            <BackupFilePicker
              label={t("backup.file")}
              fileName={fileName}
              onSelect={(file) => {
                void chooseFile(file);
              }}
            />
          )}
          {(!exporting || exported) && (
            <label className="block space-y-1">
              <span>{exported ? t("backup.saved") : t("backup.paste")}</span>
              <textarea readOnly={exported} spellCheck={false} rows={3} value={content}
                className={inputStyle + " font-mono break-all"} maxLength={maxBytes + 1}
                onChange={(event) => {
                  invalidate();
                  setFileName("");
                  setContent(event.target.value);
                }} />
            </label>
          )}
          {exported ? (
            <div className="flex flex-wrap gap-2">
              <button type="button" className={buttonStyle} onClick={download}>{t("backup.download")}</button>
              <button type="button" className={buttonStyle} onClick={() => {
                void writeClipboardText(content)
                  .then(() => setMessage(t("common.copied")))
                  .catch(() => setMessage(t("common.clipboardUnavailable")));
              }}>{t("backup.copy")}</button>
            </div>
          ) : (
            <>
              <label className="block space-y-1">
                <span>{t("backup.pass")}</span>
                <input ref={pass} type="password" autoComplete="new-password" maxLength={4097}
                  onChange={invalidate} className={inputStyle} />
              </label>
              {exporting && (
                <label className="block space-y-1">
                  <span>{t("backup.confirm")}</span>
                  <input ref={confirm} type="password" autoComplete="new-password" maxLength={4097} onChange={invalidate} className={inputStyle} />
                </label>
              )}
              {preview && (
                <div className="space-y-2">
                  <p>{counts(preview)}</p>
                  <p>{t("backup.scenes")} {preview.scene_routing_enabled ? t("common.enabled") : t("common.disabled")}</p>
                  {preview.warnings.includes("insecure_http") && <p className="sketch-banner-warn">{t("backup.http")}</p>}
                  {preview.warnings.includes("selection_reset") && <p>{t("backup.selection")}</p>}
                  <label className="block space-y-1">
                    <span>{t("backup.mode")}</span>
                    <select className={inputStyle} value={mode} onChange={(event) => {
                      setMode(event.target.value === "replace" ? "replace" : "merge");
                      setAck(false);
                    }}>
                      <option value="merge">{t("backup.merge")}</option>
                      <option value="replace">{t("backup.replace")}</option>
                    </select>
                  </label>
                  {mode === "replace" && (
                    <label className="sketch-banner-warn flex gap-2 p-2">
                      <input type="checkbox" checked={ack} onChange={(event) => setAck(event.target.checked)} />
                      {t("backup.warning")}
                    </label>
                  )}
                </div>
              )}
              <button type="button" className={buttonStyle + " sketch-btn-primary"}
                disabled={!canSubmit}
                onClick={() => void submit()}>
                {busy ? t("common.loading") : exporting ? t("backup.encrypt") : preview ? t("backup.restore") : t("backup.inspect")}
              </button>
            </>
          )}
          {message && <p role="status" className="text-xs">{message}</p>}
        </fieldset>
      )}
    </MobileSheet>
  );
}
