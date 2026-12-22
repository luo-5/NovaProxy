import { describe, expect, it } from "vitest";
import {
  mergeEditedMultiplex,
  mergeEditedProtocolSettings,
  mergeEditedTls,
  mergeEditedTransport,
} from "./AddNodeModal";
import type {
  MultiplexConfig,
  ProtocolConfig,
  TlsConfig,
  TransportConfig,
} from "../lib/ipc";

describe("AddNodeModal lossless edit merge helpers (F-01)", () => {
  it("preserves WireGuard reserved, workers, and persistent_keepalive when renaming/editing", () => {
    const prev: ProtocolConfig = {
      kind: "wireguard",
      private_key: "old-priv",
      public_key: "old-pub",
      preshared_key: "old-psk",
      local_address: ["172.16.0.2/32"],
      mtu: 1280,
      reserved: [12, 34, 56],
      workers: 4,
      persistent_keepalive: 25,
    };
    const next: ProtocolConfig = {
      kind: "wireguard",
      private_key: "new-priv",
      public_key: "old-pub",
      preshared_key: null,
      local_address: ["172.16.0.2/32"],
      mtu: 1420,
      reserved: null,
      workers: null,
      persistent_keepalive: null,
    };

    const merged = mergeEditedProtocolSettings(prev, next);
    expect(merged.kind).toBe("wireguard");
    if (merged.kind === "wireguard") {
      expect(merged.private_key).toBe("new-priv");
      expect(merged.mtu).toBe(1420);
      expect(merged.reserved).toEqual([12, 34, 56]);
      expect(merged.workers).toBe(4);
      expect(merged.persistent_keepalive).toBe(25);
    }
  });

  it("preserves Shadowsocks uot=false and VLESS encryption/packet_encoding", () => {
    const ssPrev: ProtocolConfig = {
      kind: "shadowsocks",
      method: "2022-blake3-aes-128-gcm",
      password: "secret",
      plugin: null,
      plugin_opts: null,
      uot: false,
    };
    const ssNext: ProtocolConfig = {
      kind: "shadowsocks",
      method: "2022-blake3-aes-128-gcm",
      password: "secret",
      plugin: null,
      plugin_opts: null,
      uot: true,
    };
    const ssMerged = mergeEditedProtocolSettings(ssPrev, ssNext);
    expect(ssMerged.kind === "shadowsocks" && ssMerged.uot).toBe(false);

    const vlessPrev: ProtocolConfig = {
      kind: "vless",
      uuid: "11111111-1111-1111-1111-111111111111",
      flow: "xtls-rprx-vision",
      encryption: "mlkem768x25519plus.native",
      packet_encoding: "xudp",
    };
    const vlessNext: ProtocolConfig = {
      kind: "vless",
      uuid: "11111111-1111-1111-1111-111111111111",
      flow: "xtls-rprx-vision",
      encryption: "none",
      packet_encoding: null,
    };
    const vlessMerged = mergeEditedProtocolSettings(vlessPrev, vlessNext);
    expect(vlessMerged.kind).toBe("vless");
    if (vlessMerged.kind === "vless") {
      expect(vlessMerged.encryption).toBe("mlkem768x25519plus.native");
      expect(vlessMerged.packet_encoding).toBe("xudp");
    }
  });

  it("preserves WS headers/early_data and XHTTP extra JSON", () => {
    const wsPrev: TransportConfig = {
      type: "ws",
      path: "/ws",
      host: "cdn.example.com",
      headers: { "X-Custom": "1" },
      max_early_data: 2048,
      early_data_header_name: "Sec-WebSocket-Protocol",
    };
    const wsNext: TransportConfig = {
      type: "ws",
      path: "/ws2",
      host: "cdn.example.com",
      headers: {},
      max_early_data: null,
      early_data_header_name: null,
    };
    const wsMerged = mergeEditedTransport(wsPrev, wsNext);
    expect(wsMerged?.type).toBe("ws");
    if (wsMerged?.type === "ws") {
      expect(wsMerged.path).toBe("/ws2");
      expect(wsMerged.headers).toEqual({ "X-Custom": "1" });
      expect(wsMerged.max_early_data).toBe(2048);
      expect(wsMerged.early_data_header_name).toBe("Sec-WebSocket-Protocol");
    }

    const xhttpPrev: TransportConfig = {
      type: "xhttp",
      path: "/x",
      host: "x.example.com",
      mode: "packet-up",
      extra: '{"scMaxEachPostBytes":1000000}',
    };
    const xhttpNext: TransportConfig = {
      type: "xhttp",
      path: "/x2",
      host: "x.example.com",
      mode: "packet-up",
      extra: null,
    };
    const xhttpMerged = mergeEditedTransport(xhttpPrev, xhttpNext);
    expect(xhttpMerged?.type === "xhttp" && xhttpMerged.extra).toBe(
      '{"scMaxEachPostBytes":1000000}'
    );
  });

  it("preserves TLS alpn, ech_config, reality.spider_x and Multiplex brutal settings", () => {
    const tlsPrev: TlsConfig = {
      enabled: true,
      server_name: "example.com",
      insecure: false,
      alpn: ["h2", "http/1.1"],
      fingerprint: null,
      reality: {
        public_key: "pub",
        short_id: "abcd",
        spider_x: "/secret-spider",
        support_x25519mlkem768: true,
      },
      ech_config: "ech-base64",
      fragment: true,
    };
    const tlsNext: TlsConfig = {
      enabled: true,
      server_name: "new.example.com",
      insecure: false,
      alpn: [],
      fingerprint: null,
      reality: {
        public_key: "pub",
        short_id: "abcd",
        spider_x: null,
        support_x25519mlkem768: null,
      },
      ech_config: null,
      fragment: true,
    };
    const tlsMerged = mergeEditedTls(tlsPrev, tlsNext);
    expect(tlsMerged?.server_name).toBe("new.example.com");
    expect(tlsMerged?.alpn).toEqual(["h2", "http/1.1"]);
    expect(tlsMerged?.ech_config).toBe("ech-base64");
    expect(tlsMerged?.fingerprint).toBeNull();
    expect(tlsMerged?.reality?.spider_x).toBe("/secret-spider");
    expect(tlsMerged?.reality?.support_x25519mlkem768).toBe(true);

    const hy2Prev: ProtocolConfig = {
      kind: "hysteria2",
      password: "pw",
      up_mbps: null,
      down_mbps: null,
      obfs_type: "salamander",
      obfs_password: "obfs",
      ports: "20000-50000",
      hop_interval: 45,
      disable_mtu_discovery: true,
    };
    const hy2Next: ProtocolConfig = {
      ...hy2Prev,
      disable_mtu_discovery: null,
    };
    const hy2Merged = mergeEditedProtocolSettings(hy2Prev, hy2Next);
    expect(hy2Merged.kind === "hysteria2" && hy2Merged.disable_mtu_discovery).toBe(true);

    const muxPrev: MultiplexConfig = {
      enabled: true,
      protocol: "h2mux",
      max_connections: 4,
      min_streams: 2,
      padding: true,
      brutal_up_mbps: 100,
      brutal_down_mbps: 500,
    };
    const muxNext: MultiplexConfig = {
      enabled: true,
      protocol: "smux",
      max_connections: null,
      min_streams: null,
      padding: false,
      brutal_up_mbps: null,
      brutal_down_mbps: null,
    };
    const muxMerged = mergeEditedMultiplex(muxPrev, muxNext);
    expect(muxMerged?.protocol).toBe("smux");
    expect(muxMerged?.max_connections).toBe(4);
    expect(muxMerged?.min_streams).toBe(2);
    expect(muxMerged?.brutal_down_mbps).toBe(500);
  });

  it("hydrates and rebuilds VLESS + REALITY + XHTTP and Hysteria2 forms cleanly", async () => {
    const {
      buildProtocolSettingsFromForm,
      buildTlsFromForm,
      buildTransportFromForm,
      createDefaultFormState,
      hydrateFormFromNode,
    } = await import("./node-modal/helpers");

    const vlessNode = {
      id: "n-vless",
      name: "US Reality XHTTP",
      server: "example.com",
      port: 443,
      protocol: "vless" as const,
      settings: {
        kind: "vless" as const,
        uuid: "11111111-2222-3333-4444-555555555555",
        flow: "xtls-rprx-vision",
        encryption: "none",
        packet_encoding: "xudp",
      },
      tls: {
        enabled: true,
        server_name: "www.microsoft.com",
        insecure: false,
        alpn: ["h2"],
        fingerprint: "chrome",
        reality: {
          public_key: "pub-key-123",
          short_id: "abcd",
          spider_x: "/",
          support_x25519mlkem768: true,
        },
        ech_config: null,
        fragment: true,
      },
      transport: {
        type: "xhttp" as const,
        host: "cdn.example.com",
        path: "/xhttp",
        mode: "stream-up",
        extra: null,
      },
      multiplex: null,
      subscription_id: null,
      group_id: null,
      latency: null,
      dialer_proxy: "Relay-HK",
      preferred_core: null,
      sort_order: 0,
      ipv4_only_egress: true,
    };

    const hydrated = hydrateFormFromNode(vlessNode);
    expect(hydrated.password).toBe("11111111-2222-3333-4444-555555555555");
    expect(hydrated.vlessFlow).toBe("xtls-rprx-vision");
    expect(hydrated.realityPubKey).toBe("pub-key-123");
    expect(hydrated.realitySupportPq).toBe(true);
    expect(hydrated.transportType).toBe("xhttp");
    expect(hydrated.xhttpMode).toBe("stream-up");
    expect(hydrated.dialerProxy).toBe("Relay-HK");
    expect(hydrated.ipv4OnlyEgress).toBe(true);

    const rebuiltSettings = buildProtocolSettingsFromForm(hydrated, vlessNode);
    expect(rebuiltSettings.ok).toBe(true);
    if (rebuiltSettings.ok && rebuiltSettings.settings.kind === "vless") {
      expect(rebuiltSettings.settings.uuid).toBe("11111111-2222-3333-4444-555555555555");
      expect(rebuiltSettings.settings.flow).toBe("xtls-rprx-vision");
    }

    const rebuiltTls = buildTlsFromForm(hydrated, "example.com", vlessNode);
    expect(rebuiltTls?.reality?.public_key).toBe("pub-key-123");
    expect(rebuiltTls?.reality?.support_x25519mlkem768).toBe(true);
    expect(rebuiltTls?.fragment).toBe(true);

    const rebuiltTr = buildTransportFromForm(hydrated);
    expect(rebuiltTr?.type).toBe("xhttp");

    // Validation error when required secret is missing
    const blank = createDefaultFormState();
    blank.protocol = "vless";
    const missingSecret = buildProtocolSettingsFromForm(blank, null);
    expect(missingSecret).toEqual({ ok: false, errorKey: "proxies.uuidRequired" });
  });

  it("enforces strict decimal optInt, preserves TCP header_type, and round-trips quoted Tor extra_args (M-34/M-45/M-54)", async () => {
    const {
      optInt,
      buildProtocolSettingsFromForm,
      createDefaultFormState,
      hydrateFormFromNode,
    } = await import("./node-modal/helpers");

    expect(optInt("1420", 128, 9000)).toBe(1420);
    expect(optInt("12abc")).toBeNull();
    expect(optInt("-5")).toBeNull();
    expect(optInt("12.3")).toBeNull();
    expect(optInt("70000", 1, 65535)).toBeNull();

    const tcpPrev: TransportConfig = {
      type: "tcp",
      header_type: "http",
      http_host: ["cdn.example.com"],
      http_path: "/tcp",
    };
    const tcpNext: TransportConfig = {
      type: "tcp",
      header_type: null,
      http_host: [],
      http_path: null,
    };
    const tcpMerged = mergeEditedTransport(tcpPrev, tcpNext);
    expect(tcpMerged).toEqual({
      type: "tcp",
      header_type: "http",
      http_host: ["cdn.example.com"],
      http_path: "/tcp",
    });

    const torForm = createDefaultFormState();
    torForm.protocol = "tor";
    torForm.torExecPath = "/usr/bin/tor";
    torForm.torExtraArgs = '--DataDirectory "/path with spaces/tor data" --SocksPort 9050';
    const builtTor = buildProtocolSettingsFromForm(torForm, null);
    expect(builtTor.ok).toBe(true);
    if (builtTor.ok && builtTor.settings.kind === "tor") {
      expect(builtTor.settings.extra_args).toEqual([
        "--DataDirectory",
        "/path with spaces/tor data",
        "--SocksPort",
        "9050",
      ]);
      const rehydrated = hydrateFormFromNode({
        id: "tor-1",
        name: "Tor",
        server: "127.0.0.1",
        port: 9050,
        protocol: "tor",
        settings: builtTor.settings,
        tls: null,
        transport: null,
        multiplex: null,
        subscription_id: null,
        group_id: null,
        latency: null,
        dialer_proxy: null,
        preferred_core: null,
        sort_order: 0,
        ipv4_only_egress: null,
      });
      const rebuiltAgain = buildProtocolSettingsFromForm(rehydrated, null);
      expect(rebuiltAgain.ok).toBe(true);
      if (rebuiltAgain.ok && rebuiltAgain.settings.kind === "tor") {
        expect(rebuiltAgain.settings.extra_args).toEqual(builtTor.settings.extra_args);
      }
    }
  });
});
