import React, { useEffect, useRef, useState, useMemo } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  Search,
  Trash2,
  X,
  ArrowUp,
  ArrowDown,
  Radio,
} from "lucide-react";
import { useAppStore } from "../stores/appStore";
import {
  getCoreConnections,
  closeCoreConnection,
  type ConnectionItem,
} from "../lib/ipc";
import { formatBytes } from "../lib/utils";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { ConfirmSheet } from "../components/MobileSheet";
import { usePageVisibility } from "../hooks/usePageVisibility";

function formatConnDuration(startIso?: string): string {
  if (!startIso) return "";
  const startMs = Date.parse(startIso);
  if (Number.isNaN(startMs)) return "";
  const totalSec = Math.max(0, Math.floor((Date.now() - startMs) / 1000));
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return `${mins}m${secs}s`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hours}h${remMins}m`;
}

export const Connections: React.FC = () => {
  const { t } = useTranslation();
  const { isConnected, coreStatus } = useAppStore();
  const isPageVisible = usePageVisibility();
  const isStandaloneXray = isConnected && coreStatus?.active_core === "xray";

  const [connections, setConnections] = useState<ConnectionItem[]>([]);
  const [downloadTotal, setDownloadTotal] = useState<number>(0);
  const [uploadTotal, setUploadTotal] = useState<number>(0);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedNetwork, setSelectedNetwork] = useState<string>("all");
  const [confirmCloseAllOpen, setConfirmCloseAllOpen] = useState<boolean>(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const pollSeqRef = useRef<number>(0);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!isConnected || isStandaloneXray) {
      setConnections([]);
      setDownloadTotal(0);
      setUploadTotal(0);
      return;
    }
    if (!isPageVisible) {
      return;
    }

    let cancelled = false;
    let inFlight = false;

    const fetchConns = () => {
      if (inFlight || cancelled) return;
      inFlight = true;
      const reqSeq = ++pollSeqRef.current;
      getCoreConnections()
        .then((report) => {
          if (cancelled || reqSeq !== pollSeqRef.current) return;
          setConnections(report.connections || []);
          setDownloadTotal(report.downloadTotal || 0);
          setUploadTotal(report.uploadTotal || 0);
        })
        .catch(() => {})
        .finally(() => {
          inFlight = false;
        });
    };

    fetchConns();
    const interval = setInterval(fetchConns, 2500);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [isConnected, isPageVisible, isStandaloneXray]);

  const showToast = (msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg(null);
      toastTimerRef.current = null;
    }, 2500);
  };

  const handleCloseOne = async (id: string) => {
    try {
      pollSeqRef.current += 1;
      await closeCoreConnection(id);
      pollSeqRef.current += 1;
      setConnections((prev) => prev.filter((c) => c.id !== id));
      showToast(t("connections.connectionClosed"));
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleCloseAll = async () => {
    try {
      pollSeqRef.current += 1;
      await closeCoreConnection();
      pollSeqRef.current += 1;
      setConnections([]);
      showToast(t("connections.allConnectionsClosed"));
    } catch (err) {
      showToast(String(err));
    }
  };

  const filtered = useMemo(() => {
    return connections.filter((c) => {
      if (selectedNetwork !== "all") {
        if (c.metadata.network?.toLowerCase() !== selectedNetwork.toLowerCase()) {
          return false;
        }
      }
      if (searchQuery.trim()) {
        const q = searchQuery.trim().toLowerCase();
        const haystack = [
          c.metadata.host || "",
          c.metadata.destinationIP || "",
          c.metadata.sourceIP || "",
          c.metadata.process || "",
          c.metadata.processPath || "",
          c.rule || "",
          (c.chains || []).join(" "),
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(q)) {
          return false;
        }
      }
      return true;
    });
  }, [connections, selectedNetwork, searchQuery]);

  return (
    <div className="p-3 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-6">
      <MobileHeaderActions>
        <button
          type="button"
          disabled={!isConnected || connections.length === 0}
          onClick={() => setConfirmCloseAllOpen(true)}
          aria-label={t("connections.closeAll")}
          className="icon-hit-expand inline-flex items-center gap-1 px-2.5 h-8 rounded-lg bg-destructive/15 text-destructive text-xs font-medium hover:bg-destructive/25 transition-colors disabled:bg-secondary/60 disabled:text-muted-foreground/60"
        >
          <Trash2 className="w-3.5 h-3.5 shrink-0" />
          <span>{t("connections.closeAll")}</span>
        </button>
      </MobileHeaderActions>

      {/* Toast Notification */}
      {toastMsg && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-20 md:bottom-6 right-4 md:right-6 z-50 px-4 py-2.5 rounded-xl bg-card border border-border text-foreground shadow-2xl text-xs font-medium animate-in fade-in slide-in-from-bottom-2"
        >
          {toastMsg}
        </div>
      )}

      {/* Header (Desktop) */}
      <div className="hidden md:flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold">{t("connections.title")}</h2>
          <p className="text-xs text-muted-foreground">{t("connections.subtitle")}</p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-4 text-xs font-mono bg-secondary/50 px-4 py-1.5 rounded-xl border border-border/50">
            <span className="flex items-center gap-1 text-sky-600 dark:text-sky-400">
              <ArrowDown className="w-3.5 h-3.5" />
              <span>{formatBytes(downloadTotal)}</span>
            </span>
            <span className="flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
              <ArrowUp className="w-3.5 h-3.5" />
              <span>{formatBytes(uploadTotal)}</span>
            </span>
          </div>

          <button
            type="button"
            disabled={!isConnected || connections.length === 0}
            onClick={() => setConfirmCloseAllOpen(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-destructive/10 text-destructive text-xs font-medium rounded-xl hover:bg-destructive/20 transition-colors disabled:opacity-50"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>{t("connections.closeAll")}</span>
          </button>
        </div>
      </div>

      {/* Filter toolbar */}
      <div className="bg-card border border-border rounded-2xl p-3 md:p-4 shadow-sm flex flex-col md:flex-row md:flex-wrap md:items-center md:justify-between gap-2.5 md:gap-3">
        {/* Mobile compact stats line */}
        <div className="flex md:hidden items-center justify-between gap-2 pb-2 border-b border-border/60 text-xs">
          <span className="text-muted-foreground font-medium">
            {t("connections.activeCount")}:{" "}
            <span className="font-mono font-semibold text-foreground">{connections.length}</span>
          </span>
          <div className="flex items-center gap-3 font-mono text-[11px]">
            <span className="flex items-center gap-0.5 text-sky-600 dark:text-sky-400">
              <ArrowDown className="w-3 h-3" />
              <span>{formatBytes(downloadTotal)}</span>
            </span>
            <span className="flex items-center gap-0.5 text-emerald-600 dark:text-emerald-400">
              <ArrowUp className="w-3 h-3" />
              <span>{formatBytes(uploadTotal)}</span>
            </span>
          </div>
        </div>

        <div className="relative w-full md:flex-1 md:min-w-[240px]">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={t("connections.searchPlaceholder")}
            className="w-full pl-9 pr-3 min-h-[40px] md:min-h-0 py-1.5 rounded-xl bg-secondary/50 border border-border text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
          />
        </div>

        <div className="grid grid-cols-3 md:flex items-center gap-1.5 p-1 bg-secondary/60 rounded-xl border border-border/50">
          <button
            type="button"
            onClick={() => setSelectedNetwork("all")}
            className={`min-h-[36px] md:min-h-0 px-3 py-1 text-xs font-medium rounded-lg transition-all ${
              selectedNetwork === "all"
                ? "bg-primary text-primary-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            {t("common.all")} ({connections.length})
          </button>
          <button
            type="button"
            onClick={() => setSelectedNetwork("tcp")}
            className={`min-h-[36px] md:min-h-0 px-3 py-1 text-xs font-medium rounded-lg transition-all ${
              selectedNetwork === "tcp"
                ? "bg-primary text-primary-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            TCP
          </button>
          <button
            type="button"
            onClick={() => setSelectedNetwork("udp")}
            className={`min-h-[36px] md:min-h-0 px-3 py-1 text-xs font-medium rounded-lg transition-all ${
              selectedNetwork === "udp"
                ? "bg-primary text-primary-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            UDP
          </button>
        </div>
      </div>

      {/* Connections List / Table */}
      {!isConnected ? (
        <div className="bg-card border border-border rounded-2xl p-8 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center">
          <Radio className="w-10 h-10 md:w-12 md:h-12 stroke-[1.5] mb-3 text-muted-foreground/60" />
          <p className="text-sm font-medium text-foreground">{t("connections.notConnectedTitle")}</p>
          <p className="text-xs text-muted-foreground/80 mt-1">
            {t("connections.notConnectedDesc")}
          </p>
        </div>
      ) : isStandaloneXray ? (
        <div className="bg-card border border-border rounded-2xl p-8 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center">
          <Radio className="w-10 h-10 md:w-12 md:h-12 stroke-[1.5] mb-3 text-amber-500/80" />
          <p className="text-sm font-medium text-foreground">{t("connections.xrayUnsupportedTitle")}</p>
          <p className="text-xs text-muted-foreground/80 mt-1 max-w-md">
            {t("connections.xrayUnsupportedDesc")}
          </p>
        </div>
      ) : filtered.length === 0 ? (
        <div className="bg-card border border-border rounded-2xl p-8 md:p-12 text-center text-muted-foreground flex flex-col items-center justify-center">
          <Activity className="w-10 h-10 md:w-12 md:h-12 stroke-[1.5] mb-3 text-muted-foreground/60" />
          <p className="text-sm font-medium text-foreground">{t("connections.noActiveTitle")}</p>
          <p className="text-xs text-muted-foreground/80 mt-1">
            {t("connections.noActiveDesc")}
          </p>
        </div>
      ) : (
        <>
          {/* Mobile high-density 2-line card list */}
          <div className="md:hidden bg-card border border-border rounded-2xl divide-y divide-border/60 overflow-hidden shadow-sm">
            {filtered.map((c) => {
              const targetHost = c.metadata.host || c.metadata.destinationIP || "unknown";
              const targetPort = c.metadata.destinationPort || "";
              const net = (c.metadata.network || "tcp").toUpperCase();
              const chain = c.chains && c.chains.length > 0 ? c.chains.join(" → ") : "DIRECT";
              const proc = c.metadata.process;
              const duration = formatConnDuration(c.start);

              return (
                <div key={c.id} className="px-3 py-2 flex items-center gap-2 min-w-0">
                  <div className="flex-1 min-w-0 space-y-1">
                    {/* Line 1: target host + protocol pill + rule badge */}
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span
                        className="font-mono text-xs font-medium text-foreground truncate"
                        title={targetPort ? `${targetHost}:${targetPort}` : targetHost}
                      >
                        {targetHost}
                        {targetPort && (
                          <span className="text-muted-foreground font-normal">:{targetPort}</span>
                        )}
                      </span>
                      <span className="shrink-0 text-[10px] font-mono px-1.5 py-0.5 rounded bg-secondary text-foreground">
                        {net}
                      </span>
                      <span className="shrink-0 max-w-[96px] truncate px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-primary/10 text-primary">
                        {c.rule || "Match"}
                      </span>
                    </div>

                    {/* Line 2: process / chain + right-aligned traffic & duration */}
                    <div className="flex items-center justify-between gap-2 min-w-0 text-[11px] text-muted-foreground">
                      <span className="truncate min-w-0">
                        {proc ? `${proc} · ${chain}` : chain}
                      </span>
                      <span className="shrink-0 font-mono text-[11px] whitespace-nowrap">
                        ↓{formatBytes(c.download)} ↑{formatBytes(c.upload)}
                        {duration ? ` · ${duration}` : ""}
                      </span>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleCloseOne(c.id)}
                    aria-label={t("connections.closeConn")}
                    title={t("connections.closeConn")}
                    className="touch-target shrink-0 flex items-center justify-center w-11 h-11 -mr-1.5 rounded-xl text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              );
            })}
          </div>

          {/* Desktop Table */}
          <div className="hidden md:block bg-card border border-border rounded-2xl overflow-hidden shadow-sm">
            <div
              role="region"
              tabIndex={0}
              aria-label={t("connections.title")}
              className="overflow-x-auto overflow-y-auto max-h-[calc(100vh-260px)] focus:outline-none"
            >
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 z-10 bg-secondary/95 backdrop-blur-sm border-b border-border text-muted-foreground uppercase text-[10px] tracking-wider">
                  <tr>
                    <th className="py-3 px-4">{t("connections.host")}</th>
                    <th className="py-3 px-3">{t("connections.network")}</th>
                    <th className="py-3 px-3">{t("connections.chains")}</th>
                    <th className="py-3 px-3">{t("connections.rule")}</th>
                    <th className="py-3 px-3">{t("connections.traffic")}</th>
                    <th className="py-3 px-4 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {filtered.map((c) => {
                    const targetHost = c.metadata.host || c.metadata.destinationIP || "unknown";
                    const targetPort = c.metadata.destinationPort || "";
                    const net = (c.metadata.network || "tcp").toUpperCase();
                    const chain = c.chains && c.chains.length > 0 ? c.chains.join(" → ") : "DIRECT";

                    return (
                      <tr
                        key={c.id}
                        className="hover:bg-secondary/20 transition-colors group"
                      >
                        <td className="py-3 px-4 font-mono font-medium max-w-[260px] truncate" title={targetHost}>
                          <span>{targetHost}</span>
                          {targetPort && (
                            <span className="text-muted-foreground font-normal">:{targetPort}</span>
                          )}
                        </td>
                        <td className="py-3 px-3">
                          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-secondary text-foreground">
                            {net}
                          </span>
                        </td>
                        <td className="py-3 px-3 text-muted-foreground truncate max-w-[180px]" title={chain}>
                          {chain}
                        </td>
                        <td className="py-3 px-3">
                          <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-primary/10 text-primary">
                            {c.rule || "Match"}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-mono text-[11px] text-muted-foreground">
                          ↓ {formatBytes(c.download)} / ↑ {formatBytes(c.upload)}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => handleCloseOne(c.id)}
                            title={t("connections.closeConn")}
                            aria-label={t("connections.closeConn")}
                            className="p-1 rounded-lg text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors"
                          >
                            <X className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      <ConfirmSheet
        isOpen={confirmCloseAllOpen}
        title={t("connections.closeAllTitle")}
        description={t("connections.closeAllConfirm", { count: connections.length })}
        confirmLabel={t("connections.closeAll")}
        destructive
        onConfirm={() => {
          setConfirmCloseAllOpen(false);
          void handleCloseAll();
        }}
        onCancel={() => setConfirmCloseAllOpen(false)}
      />
    </div>
  );
};
