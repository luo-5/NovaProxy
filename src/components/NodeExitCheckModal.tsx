import { redactSensitiveText } from "../lib/diagnosticText";
import React, { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Globe,
} from "./icons/SketchIcons";
import {
  cancelNodeExitCheck,
  checkNodeExitHealth,
  type NodeExitCheckReport,
  type ProxyNode,
  type ServiceCheckStatus,
} from "../lib/ipc";
import { formatBytes } from "../lib/utils";
import { MobileSheet } from "./MobileSheet";

interface NodeExitCheckModalProps {
  isOpen: boolean;
  node: ProxyNode | null;
  onClose: () => void;
}

export const NodeExitCheckModal: React.FC<NodeExitCheckModalProps> = ({
  isOpen,
  node,
  onClose,
}) => {
  const { t } = useTranslation();
  const [includeSpeedTest, setIncludeSpeedTest] = useState<boolean>(false);
  const [running, setRunning] = useState<boolean>(false);
  const [report, setReport] = useState<NodeExitCheckReport | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const runGenRef = useRef<number>(0);
  const runningRef = useRef<boolean>(false);

  const cancelActiveRun = () => {
    if (!runningRef.current) return;
    runningRef.current = false;
    void cancelNodeExitCheck().catch(() => {
      // Ignore cancel IPC failures while closing/switching
    });
  };

  useEffect(() => {
    cancelActiveRun();
    runGenRef.current += 1;
    setReport(null);
    setErrorMsg(null);
    setRunning(false);
    return () => {
      runGenRef.current += 1;
      cancelActiveRun();
    };
  }, [isOpen, node?.id]);

  const handleRun = async () => {
    if (!node || runningRef.current) return;
    const gen = ++runGenRef.current;
    runningRef.current = true;
    setRunning(true);
    setErrorMsg(null);
    try {
      const res = await checkNodeExitHealth(node.id, includeSpeedTest);
      if (runGenRef.current === gen) {
        setReport(res);
      }
    } catch (err) {
      if (runGenRef.current === gen) {
        setErrorMsg(String(err));
      }
    } finally {
      if (runGenRef.current === gen) {
        runningRef.current = false;
        setRunning(false);
      }
    }
  };

  const handleCancel = async () => {
    runGenRef.current += 1;
    runningRef.current = false;
    setRunning(false);
    try {
      await cancelNodeExitCheck();
    } catch {
      // Ignore cancel IPC failures while closing
    }
  };

  const statusBadge = (status: ServiceCheckStatus) => {
    switch (status) {
      case "reachable":
        return {
          cls: "sketch-badge-green",
          label: t("exitCheck.statusReachable"),
        };
      case "region_restricted":
        return {
          cls: "sketch-badge-amber",
          label: t("exitCheck.statusRestricted"),
        };
      case "blocked":
        return {
          cls: "sketch-badge-red",
          label: t("exitCheck.statusBlocked"),
        };
      case "timeout":
        return {
          cls: "sketch-badge-amber",
          label: t("exitCheck.statusTimeout"),
        };
      default:
        return {
          cls: "sketch-badge-red",
          label: t("exitCheck.statusError"),
        };
    }
  };

  return (
    <MobileSheet
      isOpen={isOpen}
      onClose={() => {
        if (running) {
          void handleCancel();
        }
        onClose();
      }}
      title={t("exitCheck.modalTitle", { name: node?.name ?? "" })}
      icon={<Activity className="w-4 h-4 text-primary" aria-hidden="true" />}
      size="md"
      footer={
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="inline-flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
            <input
              type="checkbox"
              checked={includeSpeedTest}
              onChange={(e) => setIncludeSpeedTest(e.target.checked)}
              disabled={running}
              className="rounded border-[color:var(--control-line)] accent-[color:var(--accent-blue)]"
            />
            <span>{t("exitCheck.includeSpeedTest")}</span>
          </label>
          <div className="flex items-center gap-2">
            {running && (
              <button
                type="button"
                onClick={() => void handleCancel()}
                className="sketch-btn text-xs px-3 py-1.5"
              >
                {t("common.cancel")}
              </button>
            )}
            <button
              type="button"
              disabled={running || !node}
              onClick={() => void handleRun()}
              className="sketch-btn sketch-btn-primary text-xs px-3.5 py-1.5 gap-1.5 disabled:opacity-50"
            >
              {running ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <RefreshCw className="w-3.5 h-3.5" />
              )}
              <span>{running ? t("exitCheck.checking") : t("exitCheck.startBtn")}</span>
            </button>
          </div>
        </div>
      }
    >
      <div className="space-y-3">
        <p className="text-[11px] text-muted-foreground leading-relaxed">
          {t("exitCheck.privacyHint")}
        </p>

        {errorMsg && (
          <div className="sketch-banner-danger p-3 text-xs flex items-start gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}

        {report && (
          <div className="space-y-3">
            {/* Exit IP card */}
            <div className="sketch-card-flat p-3 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                  <Globe className="w-3.5 h-3.5" />
                  <span>{t("exitCheck.exitIpLabel")}</span>
                </div>
                <span className="text-[10px] font-mono text-muted-foreground">
                  {report.duration_ms} ms ·{" "}
                  {new Date(report.checked_at * 1000).toLocaleTimeString()}
                </span>
              </div>
              {report.exit_ip ? (
                <div className="space-y-1">
                  <div className="text-sm font-mono font-semibold text-foreground select-all">
                    {report.exit_ip}
                  </div>
                  <div className="text-[11px] text-muted-foreground flex flex-wrap gap-x-3 gap-y-0.5">
                    <span>
                      {[report.country_code, report.country, report.city]
                        .filter(Boolean)
                        .join(" · ") || "--"}
                    </span>
                    {report.asn && <span className="font-mono">{report.asn}</span>}
                    {report.org && <span>{report.org}</span>}
                  </div>
                </div>
              ) : (
                <div className="text-xs text-[color:var(--sketch-amber-ink)]">
                  {redactSensitiveText(report.ip_error ?? t("exitCheck.statusError"))}
                </div>
              )}
            </div>

            {/* Services grid */}
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-foreground">
                {t("exitCheck.servicesTitle")}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {report.services.map((svc) => {
                  const badge = statusBadge(svc.status);
                  return (
                    <div
                      key={svc.id}
                      className="sketch-card-flat p-2.5 flex items-center justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-foreground truncate flex items-center gap-1.5">
                          {svc.status === "reachable" ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-[color:var(--sketch-green-ink)] shrink-0" />
                          ) : (
                            <ShieldAlert className="w-3.5 h-3.5 text-[color:var(--sketch-amber-ink)] shrink-0" />
                          )}
                          <span className="truncate">{svc.label}</span>
                        </div>
                        <div className="text-[10px] font-mono text-muted-foreground mt-0.5">
                          {[
                            svc.http_status ? `HTTP ${svc.http_status}` : null,
                            svc.latency_ms != null ? `${svc.latency_ms}ms` : null,
                            svc.region ?? null,
                          ]
                            .filter(Boolean)
                            .join(" · ") || redactSensitiveText(svc.note || "--")}
                        </div>
                      </div>
                      <span className={`sketch-badge text-[10px] shrink-0 ${badge.cls}`}>
                        {badge.label}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Optional throughput */}
            {report.throughput && (
              <div className="sketch-card-flat p-3 flex items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-foreground">
                    {t("exitCheck.throughputTitle")}
                  </div>
                  <div className="text-[10px] font-mono text-muted-foreground mt-0.5">
                    {report.throughput.error
                      ? redactSensitiveText(report.throughput.error)
                      : `${formatBytes(report.throughput.bytes_downloaded)} · ${
                          report.throughput.duration_ms
                        } ms`}
                  </div>
                </div>
                <span className="text-sm font-mono font-semibold text-foreground">
                  {report.throughput.mbps != null ? `${report.throughput.mbps} Mbps` : "--"}
                </span>
              </div>
            )}
          </div>
        )}
      </div>
    </MobileSheet>
  );
};
