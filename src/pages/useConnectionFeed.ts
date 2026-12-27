import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { visibleInterval } from "../hooks/usePageVisibility";
import {
  closeCoreConnection, getCoreConnections, type ConnectionItem, type CoreConnectionsReport,
} from "../lib/ipc";
import { toast } from "../lib/toastStore";

const empty: CoreConnectionsReport = { connections: [], uploadTotal: 0, downloadTotal: 0 };

// Match Tailwind md. The live feed can refresh 80 rows every 2.5s; mounting
// two lists would also format, reconcile and retain every hidden row.
export function useConnectionTable() {
  const [query] = useState(() =>
    typeof window === "undefined" ? null : window.matchMedia?.("(min-width: 768px)")
  );
  const [table, setTable] = useState(query?.matches ?? true);
  useEffect(() => {
    if (!query) return;
    const sync = () => setTable(query.matches);
    query.addEventListener("change", sync);
    sync();
    return () => query.removeEventListener("change", sync);
  }, [query]);
  return table;
}

export function useConnectionFeed(session: string | null, visible: boolean) {
  const { t } = useTranslation();
  const [report, setReport] = useState(empty);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [paused, setPaused] = useState(false);
  const [closing, setClosing] = useState(false);
  const [confirmCloseAllOpen, setConfirmCloseAllOpen] = useState(false);
  const generation = useRef(0);
  const busy = useRef(false);

  useEffect(() => {
    setReport(empty);
    setRefreshFailed(false);
    setPaused(false);
    setClosing(false);
    setConfirmCloseAllOpen(false);
    return () => {
      generation.current++;
      busy.current = false;
    };
  }, [session]);

  useEffect(() => {
    if (!session || !visible || paused) return;
    let cancelled = false;
    let inFlight = false;
    const refresh = async () => {
      if (inFlight || cancelled || busy.current) return;
      inFlight = true;
      const seq = generation.current;
      try {
        const snapshot = await getCoreConnections();
        if (!cancelled && seq === generation.current) {
          setReport(snapshot);
          setRefreshFailed(false);
        }
      } catch {
        // Keep the last snapshot, but never present a failed read as a healthy empty list.
        if (!cancelled && seq === generation.current) setRefreshFailed(true);
      } finally {
        inFlight = false;
      }
    };
    void refresh();
    const stop = visibleInterval(refresh, 2500);
    return () => {
      cancelled = true;
      stop();
    };
  }, [session, visible, paused]);

  const close = async (id?: string) => {
    if (!session || busy.current || (id !== undefined && !id.trim())) return;
    const seq = ++generation.current;
    busy.current = true;
    setClosing(true);
    try {
      await closeCoreConnection(id);
      if (generation.current !== seq) return;
      setReport((prev) => ({
        ...prev,
        connections: id === undefined ? [] : prev.connections.filter((c) => c.id !== id),
      }));
      toast.show({ message: t(id === undefined ? "connections.allConnectionsClosed" : "connections.connectionClosed") });
    } catch {
      if (generation.current === seq) toast.error(t("connections.closeFailed"));
    } finally {
      if (generation.current === seq) {
        busy.current = false;
        setClosing(false);
      }
    }
  };

  return { ...report, refreshFailed, paused, setPaused, closing, close, confirmCloseAllOpen, setConfirmCloseAllOpen };
}

export function connectionAddress(host: string, port?: string) {
  if (!port) return host;
  return host.includes(":") && !host.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`;
}

export function connectionPage(rows: ConnectionItem[], requested: number) {
  const size = 80;
  const count = Math.max(1, Math.ceil(rows.length / size));
  const page = Math.min(count, Math.max(1, requested));
  return { page, count, rows: rows.slice((page - 1) * size, page * size) };
}
