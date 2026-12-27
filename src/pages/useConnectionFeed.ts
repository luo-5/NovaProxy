import { useEffect, useMemo, useRef, useState } from "react";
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

export function useConnectionFeed(session: string | null, visible: boolean, instanceId?: number | null) {
  const { t } = useTranslation();
  // A new owner invalidates rendered rows synchronously, before effect cleanup.
  const owner = useMemo(() => ({ session, instanceId }), [session, instanceId]);
  type Feed = { owner: typeof owner; snapshot?: { report: CoreConnectionsReport; at: number }; failed: boolean };
  const [feed, setFeed] = useState<Feed>();
  const live = useRef<Feed>();
  const current = feed?.owner === owner ? feed : undefined;
  const snapshot = current?.snapshot;
  const [paused, setPaused] = useState(false);
  const [closing, setClosing] = useState(false);
  const [confirmCloseAllOpen, setConfirmCloseAllOpen] = useState(false);
  const generation = useRef(0);
  const busy = useRef(false);
  const refreshNow = useRef<() => void>();

  function publish(next: Feed) {
    live.current = next;
    setFeed(next);
  }

  useEffect(() => {
    setFeed(undefined);
    setPaused(false);
    setClosing(false);
    setConfirmCloseAllOpen(false);
    return () => {
      generation.current++;
      busy.current = false;
      live.current = undefined;
    };
  }, [owner]);

  useEffect(() => {
    if (!owner.session || !visible || paused) return;
    let cancelled = false;
    let inFlight = false;
    const refresh = async () => {
      if (inFlight || cancelled || busy.current) return;
      inFlight = true;
      const seq = generation.current;
      try {
        const report = await getCoreConnections(owner.instanceId);
        if (!cancelled && seq === generation.current) {
          publish({ owner, snapshot: { report, at: Date.now() }, failed: false });
        }
      } catch {
        if (!cancelled && seq === generation.current) {
          publish({ owner, snapshot: live.current?.snapshot, failed: true });
          setConfirmCloseAllOpen(false);
        }
      } finally {
        inFlight = false;
      }
    };
    refreshNow.current = refresh;
    void refresh();
    const stop = visibleInterval(refresh, 2500);
    return () => {
      cancelled = true;
      refreshNow.current = undefined;
      stop();
    };
  }, [owner, visible, paused]);

  const retry = () => paused ? setPaused(false) : refreshNow.current?.();
  const closeDisabled = !snapshot || current?.failed || closing;
  const close = async (id?: string) => {
    // Also reject callbacks retained by an older row or confirmation sheet.
    if (closeDisabled || !current || current !== live.current || busy.current || !snapshot) return;
    if (id !== undefined && (!id.trim() || !snapshot.report.connections.some((row) => row.id === id))) return;
    const seq = ++generation.current;
    busy.current = true;
    setClosing(true);
    try {
      await closeCoreConnection(id, owner.instanceId);
      if (generation.current !== seq) return;
      const report = {
        ...snapshot.report,
        connections: id === undefined ? [] : snapshot.report.connections.filter((c) => c.id !== id),
      };
      publish({ ...current, snapshot: { ...snapshot, report } });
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

  // Failed polls already trigger renders. No additional age timer is needed.
  const staleSeconds = current?.failed && snapshot
    ? Math.max(0, Math.floor((Date.now() - snapshot.at) / 1000))
    : null;
  return {
    ...(snapshot?.report ?? empty), hasSnapshot: !!snapshot, refreshFailed: current?.failed ?? false,
    staleSeconds, retry, paused, setPaused, closing, closeDisabled, close,
    confirmCloseAllOpen: confirmCloseAllOpen && !closeDisabled, setConfirmCloseAllOpen,
  };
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
