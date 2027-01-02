import type { AppSettings } from "../../types/bindings";
import { dedupeInflight, trackedInvoke } from "./transport";

export async function getAppSettings(): Promise<AppSettings> {
  return await dedupeInflight("get_app_settings", () =>
    trackedInvoke<AppSettings>("get_app_settings")
  );
}

export async function saveAppSettings(
  settings: AppSettings
): Promise<AppSettings> {
  return await trackedInvoke<AppSettings>("save_app_settings", { settings });
}

let settingsPatchChain: Promise<unknown> = Promise.resolve();

/**
 * Serialized partial update against backend `patch_app_settings` (F-02):
 * eliminates stale frontend snapshots overwriting `active_node_id` or concurrent edits.
 */
export function patchAppSettings(
  patch: Partial<AppSettings>
): Promise<AppSettings> {
  const run = settingsPatchChain.then(() =>
    trackedInvoke<AppSettings>("patch_app_settings", { patch })
  );
  settingsPatchChain = run.catch(() => {});
  return run;
}
