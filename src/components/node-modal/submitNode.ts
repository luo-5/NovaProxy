import type { MultiplexConfig, ProxyNode } from "../../lib/ipc";
import { hydrateFormFromNode } from "./hydrateForm";
import { buildProtocolSettingsFromForm } from "./buildProtocol";
import { buildTlsFromForm, buildTransportFromForm } from "./buildTransport";
import {
  mergeEditedMultiplex, mergeEditedProtocolSettings, mergeEditedTls, mergeEditedTransport,
} from "./mergeEdits";
import type { NodeFormState } from "./types";

type Submission = { ok: true; node: ProxyNode } | { ok: false; errorKey: string };

function project(form: NodeFormState, editNode?: ProxyNode | null): Submission {
  const cleanServer = form.server.trim();
  const parsedPort = Number(form.port);
  if (!cleanServer || !/^\d+$/.test(form.port.trim()) || !Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
    return { ok: false, errorKey: "proxies.invalidServerPort" };
  }
  const built = buildProtocolSettingsFromForm(form, editNode);
  if (!built.ok) return built;
  const mux: MultiplexConfig | null = form.muxEnabled ? {
    enabled: true, protocol: form.muxProtocol || "h2mux", max_connections: null, min_streams: null,
    padding: form.muxPadding, brutal_up_mbps: null, brutal_down_mbps: null,
  } : null;
  const node: ProxyNode = {
    id: editNode?.id ?? `node-${Date.now()}`,
    name: form.name.trim() || `${form.protocol.toUpperCase()}-${cleanServer}`,
    server: cleanServer,
    port: parsedPort,
    protocol: form.protocol,
    settings: mergeEditedProtocolSettings(editNode?.settings, built.settings),
    tls: mergeEditedTls(editNode?.tls, buildTlsFromForm(form, cleanServer, editNode)),
    transport: mergeEditedTransport(editNode?.transport, buildTransportFromForm(form)),
    multiplex: mergeEditedMultiplex(editNode?.multiplex, mux),
    subscription_id: editNode?.subscription_id ?? null,
    group_id: editNode?.group_id ?? null,
    latency: editNode?.latency ?? null,
    dialer_proxy: form.dialerProxy.trim() || null,
    preferred_core: editNode?.preferred_core ?? null,
    sort_order: editNode?.sort_order ?? 0,
    ipv4_only_egress: form.ipv4OnlyEgress ? true : null,
  };
  return { ok: true, node };
}

// Form controls project optional values onto defaults (e.g. MTU 1420,
// service name GunService). Compare the two projections, and write only
// changed fields onto the newest node. Arrays are single editable values.
function patchFields<T extends object>(latest: T, initial: T, edit: T): T {
  const result = { ...latest };
  for (const key of Object.keys(edit) as Array<keyof T>) {
    const before = initial[key];
    const after = edit[key];
    if (before !== after && JSON.stringify(before) !== JSON.stringify(after)) result[key] = after;
  }
  return result;
}

function patchOptional<T extends object>(latest: T | null, initial: T | null, edit: T | null): T | null {
  if (latest && initial && edit) return patchFields(latest, initial, edit);
  return JSON.stringify(initial) === JSON.stringify(edit) ? latest : edit;
}

export function submitNode(
  form: NodeFormState, editNode?: ProxyNode | null, existingNodes?: ProxyNode[]
): Submission {
  const result = project(form, editNode);
  if (!result.ok || !editNode) return result;
  const latest = existingNodes ? existingNodes.find((row) => row.id === editNode.id) : editNode;
  if (!latest || latest.protocol !== editNode.protocol) {
    return { ok: false, errorKey: "proxies.staleNode" };
  }
  const edited = result.node;
  const projection = project(hydrateFormFromNode(editNode), editNode);
  if (!projection.ok || edited.protocol !== editNode.protocol) {
    return { ok: true, node: {
      ...edited, subscription_id: latest.subscription_id, group_id: latest.group_id,
      sort_order: latest.sort_order, preferred_core: latest.preferred_core, latency: latest.latency,
    } };
  }
  const initial = projection.node;
  const node = patchFields(latest, initial, edited);
  node.settings = patchFields(latest.settings, initial.settings, edited.settings);
  node.tls = patchOptional(latest.tls, initial.tls, edited.tls);
  node.multiplex = patchOptional(latest.multiplex, initial.multiplex, edited.multiplex);
  if (initial.transport?.type === edited.transport?.type) {
    if (latest.transport?.type === initial.transport?.type) {
      node.transport = patchOptional(latest.transport, initial.transport, edited.transport);
    } else if (node.transport !== latest.transport) {
      // An in-progress edit cannot safely merge into another transport shape.
      return { ok: false, errorKey: "proxies.staleNode" };
    }
  }
  return { ok: true, node };
}
