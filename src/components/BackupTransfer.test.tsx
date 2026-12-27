import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import "../i18n";
import { BackupFilePicker } from "./BackupTransfer";

describe("BackupFilePicker", () => {
  it("hides the native file input status text and shows the chosen filename when loaded", () => {
    const emptyHtml = renderToStaticMarkup(
      <BackupFilePicker label="选择 .nvpbackup 文件" fileName="" onSelect={() => {}} />
    );
    expect(emptyHtml).toContain("选择 .nvpbackup 文件");
    expect(emptyHtml).toContain("sr-only");
    expect(emptyHtml).not.toContain('role="status"');
    expect(emptyHtml).not.toContain("未选择任何文件");

    const selectedHtml = renderToStaticMarkup(
      <BackupFilePicker
        label="选择 .nvpbackup 文件"
        fileName="sample-backup.nvpbackup"
        onSelect={() => {}}
      />
    );
    expect(selectedHtml).toContain('role="status"');
    expect(selectedHtml).toContain("sample-backup.nvpbackup");
  });
});
