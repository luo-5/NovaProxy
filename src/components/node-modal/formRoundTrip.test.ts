import { submitNode } from "./submitNode";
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
    expect(submitNode(hydrated, saved)).toEqual({ ok: true, node: saved });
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

describe("manual node submission", () => {
  const imported: ProxyNode = {
    ...node({kind: "vless", uuid: "sample", encryption: "none", flow: null, packet_encoding: "xudp"}),
    group_id: "g", subscription_id: "sub", sort_order: 81, preferred_core: "xray",
    latency: 24, ipv4_only_egress: false,
    tls: {
      enabled: true, server_name: null, fragment: false, ech_config: "fixture", insecure: false,
      fingerprint: "firefox", alpn: ["h2", "http/1.1"],
      reality: { public_key: "pub", short_id: "0102", spider_x: "/path", support_x25519mlkem768: false },
    },
    multiplex: {
      enabled: false, protocol: "smux", padding: true, max_connections: 4, min_streams: 2,
      brutal_down_mbps: 300, brutal_up_mbps: 40,
    },
  };

  it.each<TransportConfig>([
    { type: "grpc", service_name: "", multi_mode: true, authority: "edge.test" },
    { type: "xhttp", path: "/edge", host: "", mode: null, extra: '{"noSSEHeader":true}' },
    { type: "httpupgrade", path: "", host: null, headers: {"x-header": "test"} },
    { type: "ws", path: "", host: "edge.test", headers: { "x-header": "test" }, max_early_data: 0, early_data_header_name: "x-data" },
  ])("renames a $type node without synthesizing defaults or dropping disabled options", (transport) => {
    const saved = { ...imported, transport };
    const edit = { ...hydrateFormFromNode(saved), name: "重命名" };
    expect(submitNode(edit, saved, [saved])).toEqual({ ok: true, node: { ...saved, name: edit.name } });
  });

  it("applies the edited WireGuard key without inventing a new MTU or addresses", () => {
    const saved = node({kind: "wireguard", private_key: "key", public_key: "old", local_address: [],
      mtu: null, reserved: [0, 1, 2], workers: 3, persistent_keepalive: 5, preshared_key: null});
    const edit = { ...hydrateFormFromNode(saved), wgPublicKey: "next" };
    expect(submitNode(edit, saved)).toEqual({ok: true, node: {...saved, settings:{...saved.settings, public_key:"next"}}});
  });

  it("rebases an edited field on refreshed credentials and current metadata", () => {
    const saved = node({ kind: "hysteria2", password: "old", up_mbps: 150, down_mbps: 400,
      obfs_type: "salamander", obfs_password: " spaced ", disable_mtu_discovery: false,
      ports: "1000-1100", hop_interval: 5 });
    const latest = {...saved, server: "new.test", latency: 7, dialer_proxy: "other", preferred_core: "mihomo" as const,
      subscription_id: "sub", group_id: "group", sort_order: 5, settings: {...saved.settings, password:"rotated"}};
    const edit = {...hydrateFormFromNode(saved), upMbps:"200"};
    expect(submitNode(edit, saved, [latest])).toEqual({ok:true,node:{...latest,settings:{...latest.settings,up_mbps:200}}});
  });

  it("applies explicit edits to optional controls, including toggles and cleared fields", () => {
    const saved: ProxyNode = { ...imported, transport: {
      type: "grpc", service_name: "", authority: "first.test", multi_mode: true,
    } };
    const form = { ...hydrateFormFromNode(saved), muxEnabled: true, muxPadding: false,
      realityShortId: "03", dialerProxy: "", transHost: "" };
    expect(submitNode(form, saved)).toEqual({ ok: true, node: {
      ...saved, dialer_proxy: null,
      multiplex: { ...saved.multiplex, enabled: true, padding: false },
      tls: { ...saved.tls, reality: { ...saved.tls?.reality, short_id: "03" } },
      transport: { ...saved.transport, authority: null },
    } });
  });

  it("keeps an implicit SNI and rebases a short ID edit on refreshed Reality parameters", () => {
    const latest: ProxyNode = { ...imported, tls: { ...imported.tls!, reality: {
      ...imported.tls!.reality!, public_key: "rotated", spider_x: "/new",
    } } };
    const edit = { ...hydrateFormFromNode(imported), server: "new.test", realityShortId: "a1" };
    expect(submitNode(edit, imported, [latest])).toEqual({ ok: true, node: {
      ...latest, server: edit.server, tls: { ...latest.tls, reality: { ...latest.tls?.reality, short_id: "a1" } },
    } });
  });

  it.each<TransportConfig>([
    { type: "ws", path: "/", host: "old.test", headers: { Host: "old.test", "X-Route": "old" },
      max_early_data: 2048, early_data_header_name: "x-data" },
    { type: "httpupgrade", path: "/", host: null, headers: { hOSt: "old.test", "X-Route": "old" } },
  ])("clears $type Host aliases while retaining refreshed extra headers", (transport) => {
    if (transport.type !== "ws" && transport.type !== "httpupgrade") throw new Error("unexpected transport");
    const saved = { ...imported, transport };
    const latest = { ...saved, transport: { ...transport, headers: { ...transport.headers, "X-Route": "new" } } };
    const initial = hydrateFormFromNode(saved);
    expect(initial.transHost).toBe("old.test");
    const changed = { ...saved, transport: { ...transport, host: "new.test", headers: { Host: "new.test" } } };
    expect(submitNode(initial, saved, [changed])).toEqual({ ok: true, node: changed });
    expect(submitNode({ ...initial, transHost: "" }, saved, [latest])).toEqual({ ok: true, node: {
      ...latest, transport: { ...transport, host: null, headers: { "X-Route": "new" } },
    } });
  });

  it("distinguishes an explicit TCP host and path clear from untouched defaults", () => {
    const saved: ProxyNode = { ...imported, transport: {
      type: "tcp", header_type: "http", http_host: ["old.test"], http_path: "/old",
    } };
    const edit = { ...hydrateFormFromNode(saved), transHost: "", transPath: "" };
    expect(submitNode(edit, saved)).toEqual({ ok: true, node: {
      ...saved, transport: { type: "tcp", header_type: null, http_host: [], http_path: null },
    } });
  });

  it("does not resurrect a removed node or overwrite a changed protocol", () => {
    const edit = hydrateFormFromNode(imported);
    const changed = node({kind:"trojan", password: "fixture"});
    for (const rows of [[], [changed]]) expect(submitNode(edit, imported, rows)).toEqual({ok:false,errorKey:"proxies.staleNode"});
  });

  it("rejects a non-decimal port before submitting", () => {
    const form = hydrateFormFromNode(imported);
    for (const port of ["0x50", "1e3", "0", "65536"]) {
      expect(submitNode({...form, port}, imported)).toEqual({ok:false,errorKey:"proxies.invalidServerPort"});
    }
  });
});

describe("literal credentials in the editor", () => {
  it.each(["http", "socks5", "ssh", "mieru", "naive", "trusttunnel"] as const)(
    "keeps encoded separators, IPv6 and intentional spaces when changing %s credentials",
    (protocol) => {
      const username = " 用户 @ : % # ? ";
      const password = " @:%25 # ? 中文 ";
      const form = {
        ...createDefaultFormState(), name: "入口", server: "2001:db8::1", port: "443",
        protocol, username, password,
      };
      const created = submitNode(form);
      if (!created.ok) throw new Error(created.errorKey);
      const key = protocol === "ssh" ? "user" : "username";
      expect(created.node.settings).toMatchObject({ [key]: username, password });
      const edited = submitNode({ ...hydrateFormFromNode(created.node), password: password + " " }, created.node);
      if (!edited.ok) throw new Error(edited.errorKey);
      expect(edited.node.settings).toMatchObject({ [key]: username, password: password + " " });
      expect(edited.node.server).toBe(form.server);
    }
  );
});
