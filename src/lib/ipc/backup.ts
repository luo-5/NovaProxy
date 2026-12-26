import type { DiagnosticBundleResult } from "../../types/bindings";
import { trackedInvoke } from "./transport";

export async function checkDatabaseIntegrity(): Promise<boolean> {
  return await trackedInvoke<boolean>("check_database_integrity");
}

export async function backupDatabase(targetPath: string): Promise<void> {
  return await trackedInvoke<void>("backup_database", { targetPath });
}

export async function exportDiagnosticsReport(): Promise<Record<string, unknown>> {
  return await trackedInvoke<Record<string, unknown>>("export_diagnostics_report");
}

export async function exportDiagnosticBundle(): Promise<DiagnosticBundleResult> {
  return await trackedInvoke<DiagnosticBundleResult>("export_diagnostic_bundle");
}
