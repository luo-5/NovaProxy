import { describe, expect, it } from "vitest";
import type { ProtocolConfig, ProxyNode, TransportConfig } from "../../lib/ipc";
import { ALL_PROTOCOLS } from "../../lib/protocols";
import {
  buildProtocolSettingsFromForm, buildTransportFromForm, buildTlsFromForm,
  createDefaultFormState, hydrateFormFromNode, mergeEditedProtocolSettings, mergeEditedTransport,
} from "./helpers";

function node(settings: ProtocolConfig, transport: TransportConfig | null = null): ProxyNode {
  return {
    id: "entry-1", name: "东京 🌐", server: "2001:db8::5", port: 8443,
    protocol: settings.kind, settings, transport, tls: null, multiplex: null, preferred_core: null,
    ipv4_only_egress: true, subscription_id: null, group_id: null, latency: null,
    sort_order: 0, dialer_proxy: "relay",
  };
}

describe("node form edit round trips", () => {
  it.each(ALL_PROTOCOLS)("preserves $label settings, dialer and endpoint", ({ value }) => {
    const form = {
      ...createDefaultFormState(), protocol: value, password: "fixture", username: "account",
      ssPlugin: "plugin", ssPluginOpts: "a=b", ssrObfs: "http_simple", ssrObfsParam: "host.test",
      vmessAlterId: "8", vlessFlow: "xtls-rprx-vision", upMbps: "24", downMbps: "100",
      hyPorts: "5000-5050", hyHopInterval: "8", hy2DisableMtuDiscovery: true,
      wgPublicKey: "fixture-public", wgLocalAddress: "10.0.0.2/32, fd00::2/128", awgJc: "7",
      anytlsMinIdle: "4", shadowtlsInnerPass: "fixture-inner", naiveQuic: true,
      snellObfsHost: "host.test", mieruPortRange: "8000-8020", trustHealthCheck: false,
      masqueCongestion: "bbr", tsAcceptRoutes: true, tsExitNode: "exit.test",
      torExtraArgs: '--DataDirectory "folder with spaces"', sudokuPadMin: "0", sudokuPadMax: "255",
      sshPrivateKey: "fixture-key", tuicZeroRtt: true,
    };
    const first = buildProtocolSettingsFromForm(form);
    if (!first.ok) throw new Error(first.errorKey);
    expect(first.settings.kind).toBe(value);
    const saved = node(first.settings);
    const hydrated = hydrateFormFromNode(saved);
    expect(hydrated).toMatchObject({
      name: saved.name, server: saved.server, port: "8443", protocol: value,
      dialerProxy: "relay", ipv4OnlyEgress: true,
    });
    const next = buildProtocolSettingsFromForm(hydrated, saved);
    if (!next.ok) throw new Error(next.errorKey);
    expect(mergeEditedProtocolSettings(first.settings, next.settings)).toEqual(first.settings);
  });

  it.each(["tcp", "ws", "grpc", "http", "httpupgrade", "xhttp", "mkcp", "quic"] as const)(
    "rebuilds %s transport without losing its fields",
    (transportType) => {
      const transport = buildTransportFromForm({
        ...createDefaultFormState(), transportType, transHost: "relay.test", transPath: "/path",
        transServiceName: "service", mkcpSeed: "seed", mkcpHeader: "wechat-video", xhttpMode: "packet-up",
      });
      expect(transport?.type).toBe(transportType);
      const saved = node({kind: "trojan", password: "fixture"}, transport);
      const next = buildTransportFromForm(hydrateFormFromNode(saved));
      expect(next).toEqual(transport);
    }
  );

  it("preserves imported WebSocket headers and early data when the path changes", () => {
    const transport: TransportConfig = {
      type: "ws", path: "/initial", host: "relay.test", headers: { "X-Route": "a" },
      max_early_data: 2048, early_data_header_name: "Sec-WebSocket-Protocol",
    };
    const next = buildTransportFromForm({
      ...createDefaultFormState(), transportType: "ws", transHost: "relay.test", transPath: "/new",
    });
    expect(mergeEditedTransport(transport, next)).toEqual({ ...transport, path: "/new" });
  });

  it("does not carry the old protocol into a changed node type", () => {
    const changed: ProtocolConfig = { kind: "socks5", username: null, password: null, udp: true };
    expect(mergeEditedProtocolSettings({kind: "trojan", password: "fixture"}, changed)).toEqual(changed);
  });

  it("uses the server name when TLS is mandatory", () => {
    const form = { ...createDefaultFormState(), protocol: "trojan" as const, enableTls: false };
    expect(buildTlsFromForm(form, "relay.test")).toMatchObject({ enabled: true, server_name: "relay.test" });
  });

  it("ignores a previous TLS toggle on a WireGuard node", () => {
    const form = { ...createDefaultFormState(), protocol: "wireguard" as const, enableTls: true };
    expect(buildTlsFromForm(form, "relay.test")).toBeNull();
  });

  it("does not restore a disabled transport", () => {
    expect(mergeEditedTransport({ type: "grpc", authority: null, service_name: "svc", multi_mode: true }, null)).toBeNull();
  });
});
