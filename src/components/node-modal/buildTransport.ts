import type { ProxyNode, TlsConfig, TransportConfig } from "../../lib/ipc";
import { TLS_FORCED_PROTOCOLS, TLS_UNSUPPORTED_PROTOCOLS } from "./constants";
import type { NodeFormState } from "./types";

export function buildTransportFromForm(form: NodeFormState): TransportConfig | null {
  if (form.transportType === "none") return null;
  const hosts = form.transHost
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  switch (form.transportType) {
    case "tcp":
      return {
        type: "tcp",
        header_type: hosts.length > 0 || form.transPath.trim() ? "http" : null,
        http_host: hosts,
        http_path: form.transPath.trim() || null,
      };
    case "ws":
      return {
        type: "ws",
        path: form.transPath.trim() || "/",
        host: form.transHost.trim() || null,
        headers: {},
        max_early_data: null,
        early_data_header_name: null,
      };
    case "grpc":
      return {
        type: "grpc",
        service_name: form.transServiceName.trim() || "GunService",
        multi_mode: false,
        authority: form.transHost.trim() || null,
      };
    case "http":
      return {
        type: "http",
        host: hosts,
        path: form.transPath.trim() || "/",
        method: null,
        headers: {},
      };
    case "httpupgrade":
      return {
        type: "httpupgrade",
        host: form.transHost.trim() || null,
        path: form.transPath.trim() || "/",
        headers: {},
      };
    case "xhttp":
      return {
        type: "xhttp",
        host: form.transHost.trim() || null,
        path: form.transPath.trim() || "/",
        mode: form.xhttpMode.trim() || "auto",
        extra: null,
      };
    case "mkcp":
      return {
        type: "mkcp",
        seed: form.mkcpSeed.trim() || null,
        header_type: form.mkcpHeader.trim() || null,
        mtu: null,
        tti: null,
        uplink_capacity: null,
        downlink_capacity: null,
        congestion: false,
      };
    case "quic":
      return {
        type: "quic",
        security: null,
        key: null,
        header_type: null,
      };
    default:
      return null;
  }
}

export function buildTlsFromForm(
  form: NodeFormState,
  cleanServer: string,
  editNode?: ProxyNode | null
): TlsConfig | null {
  if (TLS_UNSUPPORTED_PROTOCOLS.has(form.protocol)) return null;
  const forced = TLS_FORCED_PROTOCOLS.has(form.protocol);
  if (!forced && !form.enableTls) return null;

  const hasReality = Boolean(form.realityPubKey.trim());
  return {
    enabled: true,
    server_name: form.sni.trim() || cleanServer || null,
    insecure: form.tlsInsecure,
    alpn: [],
    fingerprint: form.tlsFingerprint.trim() || null,
    reality: hasReality
      ? {
          public_key: form.realityPubKey.trim(),
          short_id: form.realityShortId.trim(),
          spider_x: null,
          support_x25519mlkem768: form.realitySupportPq
            ? true
            : editNode?.tls?.reality?.support_x25519mlkem768 === true
              ? false
              : null,
        }
      : null,
    ech_config: null,
    fragment: form.tlsFragment ? true : null,
  };
}
