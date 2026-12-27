import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { visibleInterval } from "../hooks/usePageVisibility";
import {
  closeCoreConnection, getCoreConnections, type ConnectionItem, type CoreConnectionsReport,
} from "../lib/ipc";
import { toast } from "../lib/toastStore";

const empty: CoreConnectionsReport = { connections: [], uploadTotal: 0, downloadTotal: 0 };

export function useConnectionFeed(session: string | null, visible: boolean) {
  const { t } = useTranslation();
  const [report, setReport] = useState(empty);
  const [paused, setPaused] = useState(false);
  const [closing, setClosing] = useState(false);
  const [confirmCloseAllOpen, setConfirmCloseAllOpen] = useState(false);
  const generation = useRef(0);
  const busy = useRef(false);

  useEffect(() => {
    setReport(empty);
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
        if (!cancelled && seq === generation.current) setReport(snapshot);
      } catch {
        // Retain the previous snapshot until the next successful refresh.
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

  return { ...report, paused, setPaused, closing, close, confirmCloseAllOpen, setConfirmCloseAllOpen };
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
