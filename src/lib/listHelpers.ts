import type { AppSettings, CoreLifecycleState, CoreStatusInfo, ProxyNode } from "../types/bindings";

/** A deleted preference may differ from the node currently serving traffic. */
export function clearDeletedSelection<T extends Pick<AppSettings, "active_node_id">>(
  settings: T,
  deleted: ReadonlySet<string>
) {
  return settings.active_node_id && deleted.has(settings.active_node_id)
    ? { ...settings, active_node_id: null }
    : settings;
}

/**
 * Resolves the node the UI should treat as selected.
 * Failover and a successful switch followed by a failed save can both leave the
 * running node different from the preference for the next start.
 * An unset or stale stored id falls back to the first listed node, matching auto-planned start.
 */
export function resolveActiveNode(
  nodes: ProxyNode[],
  activeNodeId: string | null | undefined,
  status?: Pick<CoreStatusInfo, "lifecycle" | "is_failover_active" | "runtime_active_node_id"> | null
): ProxyNode | null {
  if (nodes.length === 0) return null;
  if (status?.lifecycle.state === "running" && status.runtime_active_node_id) {
    const runtime = nodes.find((node) => node.id === status.runtime_active_node_id);
    if (runtime) return runtime;
  }
  const trimmed = activeNodeId?.trim() || "";
  if (!trimmed) return nodes[0] ?? null;
  return (
    nodes.find((n) => n.id === trimmed) ??
    nodes.find((n) => n.name.trim() === trimmed) ??
    nodes[0] ??
    null
  );
}

export interface VirtualGridWindow {
  startIndex: number;
  endIndex: number;
  paddingTop: number;
  paddingBottom: number;
  totalRows: number;
  columns: number;
  rowHeight: number;
}

/**
 * Computes the visible slice and spacer padding for a uniform-row-height virtual grid.
 */
export function computeVirtualGridWindow(params: {
  totalItems: number;
  columns: number;
  rowHeight: number;
  scrollTop: number;
  viewportHeight: number;
  overscanRows?: number;
}): VirtualGridWindow {
  const columns = Math.max(1, Math.floor(params.columns));
  const rowHeight = Math.max(1, Math.floor(params.rowHeight));
  const totalItems = Math.max(0, Math.floor(params.totalItems));
  const overscanRows = Math.max(0, Math.floor(params.overscanRows ?? 3));

  if (totalItems === 0) {
    return {
      startIndex: 0,
      endIndex: 0,
      paddingTop: 0,
      paddingBottom: 0,
      totalRows: 0,
      columns,
      rowHeight,
    };
  }

  const totalRows = Math.ceil(totalItems / columns);
  const safeViewport = Math.max(rowHeight, params.viewportHeight);
  const maxScrollTop = Math.max(0, totalRows * rowHeight - safeViewport);
  const safeScrollTop = Math.min(Math.max(0, params.scrollTop), maxScrollTop);

  const firstVisibleRow = Math.floor(safeScrollTop / rowHeight);
  const visibleRowCount = Math.ceil(safeViewport / rowHeight);

  const startRow = Math.max(0, firstVisibleRow - overscanRows);
  const endRow = Math.min(totalRows, firstVisibleRow + visibleRowCount + overscanRows);

  const startIndex = Math.min(totalItems, startRow * columns);
  const endIndex = Math.min(totalItems, endRow * columns);

  return {
    startIndex,
    endIndex,
    paddingTop: startRow * rowHeight,
    paddingBottom: Math.max(0, (totalRows - endRow) * rowHeight),
    totalRows,
    columns,
    rowHeight,
  };
}

/**
 * Reorders items by index without mutating the source array.
 */
export function reorderItemsByIndex<T>(
  items: readonly T[],
  fromIndex: number,
  toIndex: number
): T[] {
  if (
    fromIndex < 0 ||
    toIndex < 0 ||
    fromIndex >= items.length ||
    toIndex >= items.length ||
    fromIndex === toIndex
  ) {
    return [...items];
  }
  const next = [...items];
  const [moved] = next.splice(fromIndex, 1);
  next.splice(toIndex, 0, moved);
  return next;
}

/**
 * Reorders items by dragging `draggedId` onto `targetId`.
 */
export function reorderItemsById<T extends { id: string }>(
  items: readonly T[],
  draggedId: string,
  targetId: string
): T[] {
  if (!draggedId || !targetId || draggedId === targetId) {
    return [...items];
  }
  const fromIndex = items.findIndex((item) => item.id === draggedId);
  const toIndex = items.findIndex((item) => item.id === targetId);
  return reorderItemsByIndex(items, fromIndex, toIndex);
}

export interface NodeCapabilityHints {
  hoppingPorts: string | null;
  engineLabel: string | null;
  isRelayRequired: boolean;
}

/**
 * Extracts display badges for Hysteria2 port hopping and specialized/relay cores.
 */
export function getNodeCapabilityHints(node: ProxyNode): NodeCapabilityHints {
  const hoppingPorts =
    node.settings.kind === "hysteria2" && node.settings.ports
      ? node.settings.ports
      : null;

  const transportType = node.transport?.type;
  if (transportType === "xhttp" || transportType === "mkcp") {
    return {
      hoppingPorts,
      engineLabel: "Xray",
      isRelayRequired: true,
    };
  }

  if (
    node.protocol === "shadowsocksr" ||
    node.protocol === "snell" ||
    node.protocol === "mieru" ||
    node.protocol === "amneziawg" ||
    node.protocol === "trusttunnel" ||
    node.protocol === "masque" ||
    node.protocol === "sudoku"
  ) {
    return {
      hoppingPorts,
      engineLabel: "Mihomo",
      isRelayRequired: false,
    };
  }

  if (node.protocol === "tailscale" || node.protocol === "tor") {
    return {
      hoppingPorts,
      engineLabel: "sing-box",
      isRelayRequired: false,
    };
  }

  if (node.preferred_core) {
    return {
      hoppingPorts,
      engineLabel: node.preferred_core,
      isRelayRequired: false,
    };
  }

  return {
    hoppingPorts,
    engineLabel: null,
    isRelayRequired: false,
  };
}

/**
 * Picks the fastest node with a positive, finite measured latency.
 * Ties break by `sort_order` ascending, then node name.
 */
export function pickFastestNode(nodes: readonly ProxyNode[]): ProxyNode | null {
  let best: ProxyNode | null = null;
  for (const node of nodes) {
    const lat = node.latency;
    if (typeof lat !== "number" || !Number.isFinite(lat) || lat <= 0) {
      continue;
    }
    if (!best) {
      best = node;
      continue;
    }
    const bestLat = best.latency as number;
    if (lat < bestLat) {
      best = node;
    } else if (lat === bestLat) {
      if (node.sort_order !== best.sort_order) {
        if (node.sort_order < best.sort_order) best = node;
      } else if (node.name.localeCompare(best.name) < 0) {
        best = node;
      }
    }
  }
  return best;
}

/**
 * Formats connection uptime as `MM:SS` (< 1h) or `H:MM:SS` (>= 1h).
 * Accepts unix epoch timestamps in either seconds or milliseconds.
 */
export function formatUptime(
  startedAt: number | null | undefined,
  nowMs: number = Date.now()
): string | null {
  if (typeof startedAt !== "number" || !Number.isFinite(startedAt) || startedAt <= 0) {
    return null;
  }
  const startMs = startedAt > 1e12 ? startedAt : startedAt * 1000;
  const elapsedSec = Math.max(0, Math.floor((nowMs - startMs) / 1000));
  const hours = Math.floor(elapsedSec / 3600);
  const mins = Math.floor((elapsedSec % 3600) / 60);
  const secs = elapsedSec % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  if (hours > 0) {
    return `${hours}:${pad(mins)}:${pad(secs)}`;
  }
  return `${pad(mins)}:${pad(secs)}`;
}

/**
 * Formats a Clash API connection outbound chain for human display:
 * resolves stored proxy node UUIDs to readable node names and normalizes
 * built-in `direct` / `block` tags while preserving policy group labels.
 */
export function formatConnectionChains(
  chains: readonly string[] | undefined | null,
  nodeNameById: ReadonlyMap<string, string>
): string {
  if (!chains || chains.length === 0) return "DIRECT";
  const mapped: string[] = [];
  for (const raw of chains) {
    const seg = raw.trim();
    if (!seg) continue;
    const resolved = nodeNameById.get(seg);
    if (resolved) {
      mapped.push(resolved);
      continue;
    }
    const lower = seg.toLowerCase();
    if (lower === "direct") {
      mapped.push("DIRECT");
    } else if (lower === "block" || lower === "reject") {
      mapped.push("REJECT");
    } else {
      mapped.push(seg);
    }
  }
  return mapped.length > 0 ? mapped.join(" → ") : "DIRECT";
}

export type DashboardPendingOp = "starting" | "stopping" | "updating" | null;
export type DashboardConnectionPhase =
  | "connecting"
  | "stopping"
  | "connected"
  | "disconnected";

/**
 * Resolves the Dashboard connection phase from backend lifecycle state, current
 * connected flag, and the explicit intent of any in-flight UI operation so a
 * still-resolving `coreStart()` never flashes "stopping" once `isConnected` flips true.
 */
export function resolveDashboardConnectionPhase({
  lifecycleState,
  isConnected,
  pendingOp,
}: {
  lifecycleState?: CoreLifecycleState["state"] | null;
  isConnected: boolean;
  pendingOp: DashboardPendingOp;
}): DashboardConnectionPhase {
  if (lifecycleState === "starting") return "connecting";
  if (lifecycleState === "stopping") return "stopping";
  if (lifecycleState === "running") {
    return pendingOp === "stopping" ? "stopping" : "connected";
  }
  if (lifecycleState === "stopped" || lifecycleState === "crashed") {
    return pendingOp === "starting" ? "connecting" : "disconnected";
  }
  if (pendingOp === "starting") return "connecting";
  if (pendingOp === "stopping") return "stopping";
  return isConnected ? "connected" : "disconnected";
}
