/** True when the UI is running inside the Tauri webview rather than a plain browser. */
export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}
