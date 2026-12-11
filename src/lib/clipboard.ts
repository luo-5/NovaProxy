import { useAppStore } from "../stores/appStore";
import { readNativeClipboardText, writeNativeClipboardText } from "./ipc";

function isAndroidPlatform(): boolean {
  return useAppStore.getState().platformInfo?.os === "android";
}

export async function readClipboardText(): Promise<string> {
  if (isAndroidPlatform()) {
    try {
      return await readNativeClipboardText();
    } catch (nativeErr) {
      if (typeof navigator !== "undefined" && navigator.clipboard?.readText) {
        try {
          return await navigator.clipboard.readText();
        } catch {
          throw nativeErr;
        }
      }
      throw nativeErr;
    }
  }

  if (typeof navigator === "undefined" || !navigator.clipboard?.readText) {
    throw new Error("Clipboard read API is unavailable");
  }
  return await navigator.clipboard.readText();
}

export async function writeClipboardText(text: string): Promise<void> {
  if (isAndroidPlatform()) {
    try {
      await writeNativeClipboardText(text);
      return;
    } catch (nativeErr) {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(text);
          return;
        } catch {
          throw nativeErr;
        }
      }
      throw nativeErr;
    }
  }

  if (typeof navigator === "undefined" || !navigator.clipboard?.writeText) {
    throw new Error("Clipboard write API is unavailable");
  }
  await navigator.clipboard.writeText(text);
}
