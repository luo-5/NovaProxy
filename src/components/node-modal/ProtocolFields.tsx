import React from "react";
import { useTranslation } from "react-i18next";
import type { NodeFormFieldSetter, NodeFormState } from "./types";

interface ProtocolFieldsProps {
  form: NodeFormState;
  setField: NodeFormFieldSetter;
}

export const ProtocolFields: React.FC<ProtocolFieldsProps> = ({ form, setField }) => {
  const { t } = useTranslation();
  const { protocol } = form;

  const showUsername =
    protocol === "tuic" ||
    protocol === "socks5" ||
    protocol === "http" ||
    protocol === "naive" ||
    protocol === "mieru" ||
    protocol === "ssh" ||
    protocol === "trusttunnel";

  const showSecret = protocol !== "tor";

  const secretLabel = (() => {
    if (protocol === "vless" || protocol === "vmess") return "UUID";
    if (protocol === "wireguard" || protocol === "amneziawg" || protocol === "masque") {
      return t("proxies.privateKey");
    }
    if (protocol === "snell") return "PSK";
    if (protocol === "sudoku") return "Sudoku Key";
    if (protocol === "tailscale") return "Auth Key (Optional)";
    if (
      protocol === "socks5" ||
      protocol === "http" ||
      protocol === "ssh" ||
      protocol === "hysteria"
    ) {
      return t("proxies.passwordOptional");
    }
    return t("proxies.passwordLabel");
  })();

  return (
    <>
      {/* Shadowsocks / SSR Cipher */}
      {(protocol === "shadowsocks" || protocol === "shadowsocksr") && (
        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {t("proxies.cipherMethod")}
          </label>
          <select
            value={form.ssMethod}
            onChange={(e) => setField("ssMethod", e.target.value)}
            className="sketch-input text-xs"
          >
            <option value="chacha20-ietf-poly1305">chacha20-ietf-poly1305</option>
            <option value="aes-256-gcm">aes-256-gcm</option>
            <option value="aes-128-gcm">aes-128-gcm</option>
            <option value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</option>
            <option value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</option>
            {![
              "chacha20-ietf-poly1305",
              "aes-256-gcm",
              "aes-128-gcm",
              "2022-blake3-aes-128-gcm",
              "2022-blake3-aes-256-gcm",
              "aes-256-cfb",
              "rc4-md5",
            ].includes(form.ssMethod) &&
              form.ssMethod && <option value={form.ssMethod}>{form.ssMethod}</option>}
            {protocol === "shadowsocksr" && (
              <>
                <option value="aes-256-cfb">aes-256-cfb</option>
                <option value="rc4-md5">rc4-md5</option>
              </>
            )}
          </select>
        </div>
      )}

      {protocol === "shadowsocks" && (
        <div className="grid grid-cols-2 gap-3">
          <input
            type="text"
            value={form.ssPlugin}
            onChange={(e) => setField("ssPlugin", e.target.value)}
            placeholder="Plugin (e.g. obfs-local)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.ssPluginOpts}
            onChange={(e) => setField("ssPluginOpts", e.target.value)}
            placeholder="Plugin opts"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {protocol === "shadowsocksr" && (
        <div className="grid grid-cols-2 gap-3">
          <input
            type="text"
            value={form.ssrProtocol}
            onChange={(e) => setField("ssrProtocol", e.target.value)}
            placeholder="SSR protocol (origin)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.ssrProtocolParam}
            onChange={(e) => setField("ssrProtocolParam", e.target.value)}
            placeholder="Protocol param"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.ssrObfs}
            onChange={(e) => setField("ssrObfs", e.target.value)}
            placeholder="Obfs (plain)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.ssrObfsParam}
            onChange={(e) => setField("ssrObfsParam", e.target.value)}
            placeholder="Obfs param"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {showUsername && (
        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {protocol === "tuic"
              ? "UUID"
              : protocol === "socks5" || protocol === "http"
                ? t("proxies.usernameOptional")
                : "Username"}
          </label>
          <input
            type="text"
            value={form.username}
            onChange={(e) => setField("username", e.target.value)}
            placeholder={
              protocol === "tuic" ? "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" : ""
            }
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {showSecret && (
        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {secretLabel}
          </label>
          <input
            type="text"
            value={form.password}
            onChange={(e) => setField("password", e.target.value)}
            placeholder={
              protocol === "vless" || protocol === "vmess"
                ? "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                : "Enter secret or key"
            }
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* VLESS Flow */}
      {protocol === "vless" && (
        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            Flow (e.g. xtls-rprx-vision)
          </label>
          <input
            type="text"
            value={form.vlessFlow}
            onChange={(e) => setField("vlessFlow", e.target.value)}
            placeholder="xtls-rprx-vision (optional)"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* VMess */}
      {protocol === "vmess" && (
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              Alter ID
            </label>
            <input
              type="number"
              value={form.vmessAlterId}
              onChange={(e) => setField("vmessAlterId", e.target.value)}
              className="sketch-input text-xs font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              Security
            </label>
            <select
              value={form.vmessSecurity}
              onChange={(e) => setField("vmessSecurity", e.target.value)}
              className="sketch-input text-xs"
            >
              <option value="auto">auto</option>
              <option value="aes-128-gcm">aes-128-gcm</option>
              <option value="chacha20-poly1305">chacha20-poly1305</option>
              <option value="none">none</option>
            </select>
          </div>
        </div>
      )}

      {/* Hysteria v1 */}
      {protocol === "hysteria" && (
        <div className="grid grid-cols-2 gap-3">
          <select
            value={form.hyProtocol}
            onChange={(e) => setField("hyProtocol", e.target.value)}
            className="sketch-input text-xs"
          >
            <option value="udp">udp</option>
            <option value="wechat-video">wechat-video</option>
            <option value="faketcp">faketcp</option>
          </select>
          <input
            type="text"
            value={form.hyObfs}
            onChange={(e) => setField("hyObfs", e.target.value)}
            placeholder="Obfs (optional)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.upMbps}
            onChange={(e) => setField("upMbps", e.target.value)}
            placeholder="Up Mbps (50)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.downMbps}
            onChange={(e) => setField("downMbps", e.target.value)}
            placeholder="Down Mbps (100)"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* Hysteria 2 */}
      {protocol === "hysteria2" && (
        <div className="grid grid-cols-2 gap-3">
          <input
            type="text"
            value={form.hyPorts}
            onChange={(e) => setField("hyPorts", e.target.value)}
            placeholder="Port hop (e.g. 20000-30000)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.hyHopInterval}
            onChange={(e) => setField("hyHopInterval", e.target.value)}
            placeholder="Hop interval (s)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.hyObfs}
            onChange={(e) => setField("hyObfs", e.target.value)}
            placeholder="Obfs type (salamander)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.hyObfsPassword}
            onChange={(e) => setField("hyObfsPassword", e.target.value)}
            placeholder="Obfs password"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.upMbps}
            onChange={(e) => setField("upMbps", e.target.value)}
            placeholder="Up Mbps (optional)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.downMbps}
            onChange={(e) => setField("downMbps", e.target.value)}
            placeholder="Down Mbps (optional)"
            className="sketch-input text-xs font-mono"
          />
          <label className="col-span-2 flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
            <input
              type="checkbox"
              checked={form.hy2DisableMtuDiscovery}
              onChange={(e) => setField("hy2DisableMtuDiscovery", e.target.checked)}
              className="w-4 h-4 accent-primary"
            />
            <span>{t("proxies.hy2DisableMtuDiscovery")}</span>
          </label>
        </div>
      )}

      {/* TUIC */}
      {protocol === "tuic" && (
        <div className="grid grid-cols-2 gap-3 items-center">
          <select
            value={form.tuicCongestion}
            onChange={(e) => setField("tuicCongestion", e.target.value)}
            className="sketch-input text-xs"
          >
            <option value="bbr">bbr</option>
            <option value="cubic">cubic</option>
            <option value="new_reno">new_reno</option>
          </select>
          <select
            value={form.tuicUdpMode}
            onChange={(e) => setField("tuicUdpMode", e.target.value)}
            className="sketch-input text-xs"
          >
            <option value="native">native</option>
            <option value="quic">quic</option>
          </select>
          <label className="col-span-2 flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
            <input
              type="checkbox"
              checked={form.tuicZeroRtt}
              onChange={(e) => setField("tuicZeroRtt", e.target.checked)}
              className="w-4 h-4 accent-primary"
            />
            <span>0-RTT Handshake</span>
          </label>
        </div>
      )}

      {/* WireGuard / AmneziaWG / MASQUE shared keys */}
      {(protocol === "wireguard" ||
        protocol === "amneziawg" ||
        protocol === "masque") && (
        <div className="space-y-3">
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("proxies.publicKey")}
            </label>
            <input
              type="text"
              value={form.wgPublicKey}
              onChange={(e) => setField("wgPublicKey", e.target.value)}
              placeholder="Base64 public key"
              className="sketch-input text-xs font-mono"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <input
              type="text"
              value={form.wgLocalAddress}
              onChange={(e) => setField("wgLocalAddress", e.target.value)}
              placeholder="Local CIDR (10.0.0.2/32)"
              className="sketch-input text-xs font-mono"
            />
            <input
              type="number"
              value={form.wgMtu}
              onChange={(e) => setField("wgMtu", e.target.value)}
              placeholder="MTU (1420)"
              className="sketch-input text-xs font-mono"
            />
          </div>
          {protocol !== "masque" && (
            <input
              type="text"
              value={form.wgPresharedKey}
              onChange={(e) => setField("wgPresharedKey", e.target.value)}
              placeholder="Preshared Key (optional)"
              className="sketch-input text-xs font-mono"
            />
          )}
          {protocol === "masque" && (
            <input
              type="text"
              value={form.masqueCongestion}
              onChange={(e) => setField("masqueCongestion", e.target.value)}
              placeholder="Congestion control (optional)"
              className="sketch-input text-xs font-mono"
            />
          )}
        </div>
      )}

      {/* AmneziaWG obfuscation parameters */}
      {protocol === "amneziawg" && (
        <div className="sketch-card-flat p-3 space-y-2">
          <p className="text-[11px] font-semibold text-muted-foreground">
            AmneziaWG Obfuscation (Jc / Jmin / Jmax / S1-S2 / H1-H4)
          </p>
          <div className="grid grid-cols-3 gap-2">
            <input
              type="number"
              value={form.awgJc}
              onChange={(e) => setField("awgJc", e.target.value)}
              placeholder="Jc"
              className="sketch-input text-xs font-mono"
            />
            <input
              type="number"
              value={form.awgJmin}
              onChange={(e) => setField("awgJmin", e.target.value)}
              placeholder="Jmin"
              className="sketch-input text-xs font-mono"
            />
            <input
              type="number"
              value={form.awgJmax}
              onChange={(e) => setField("awgJmax", e.target.value)}
              placeholder="Jmax"
              className="sketch-input text-xs font-mono"
            />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <input
              type="number"
              value={form.awgS1}
              onChange={(e) => setField("awgS1", e.target.value)}
              placeholder="S1"
              className="sketch-input text-xs font-mono"
            />
            <input
              type="number"
              value={form.awgS2}
              onChange={(e) => setField("awgS2", e.target.value)}
              placeholder="S2"
              className="sketch-input text-xs font-mono"
            />
          </div>
          <div className="grid grid-cols-4 gap-2">
            <input
              type="number"
              value={form.awgH1}
              onChange={(e) => setField("awgH1", e.target.value)}
              placeholder="H1"
              className="sketch-input text-xs font-mono"
            />
            <input
              type="number"
              value={form.awgH2}
              onChange={(e) => setField("awgH2", e.target.value)}
              placeholder="H2"
              className="sketch-input text-xs font-mono"
            />
            <input
              type="number"
              value={form.awgH3}
              onChange={(e) => setField("awgH3", e.target.value)}
              placeholder="H3"
              className="sketch-input text-xs font-mono"
            />
            <input
              type="number"
              value={form.awgH4}
              onChange={(e) => setField("awgH4", e.target.value)}
              placeholder="H4"
              className="sketch-input text-xs font-mono"
            />
          </div>
        </div>
      )}

      {/* AnyTLS */}
      {protocol === "anytls" && (
        <div className="grid grid-cols-3 gap-2">
          <input
            type="text"
            value={form.anytlsCheckInterval}
            onChange={(e) => setField("anytlsCheckInterval", e.target.value)}
            placeholder="Check (30s)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.anytlsTimeout}
            onChange={(e) => setField("anytlsTimeout", e.target.value)}
            placeholder="Timeout (30s)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.anytlsMinIdle}
            onChange={(e) => setField("anytlsMinIdle", e.target.value)}
            placeholder="Min idle"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* ShadowTLS */}
      {protocol === "shadowtls" && (
        <div className="grid grid-cols-2 gap-3">
          <select
            value={form.shadowtlsVersion}
            onChange={(e) => setField("shadowtlsVersion", e.target.value)}
            className="sketch-input text-xs"
          >
            <option value="3">Version 3</option>
            <option value="2">Version 2</option>
            <option value="1">Version 1</option>
          </select>
          <input
            type="text"
            value={form.shadowtlsInnerProto}
            onChange={(e) => setField("shadowtlsInnerProto", e.target.value)}
            placeholder="Inner proto (shadowsocks)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.shadowtlsInnerMethod}
            onChange={(e) => setField("shadowtlsInnerMethod", e.target.value)}
            placeholder="Inner method"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.shadowtlsInnerPass}
            onChange={(e) => setField("shadowtlsInnerPass", e.target.value)}
            placeholder="Inner password"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* Naive */}
      {protocol === "naive" && (
        <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
          <input
            type="checkbox"
            checked={form.naiveQuic}
            onChange={(e) => setField("naiveQuic", e.target.checked)}
            className="w-4 h-4 accent-primary"
          />
          <span>Enable QUIC (HTTP/3)</span>
        </label>
      )}

      {/* Snell */}
      {protocol === "snell" && (
        <div className="grid grid-cols-3 gap-2">
          <select
            value={form.snellVersion}
            onChange={(e) => setField("snellVersion", e.target.value)}
            className="sketch-input text-xs"
          >
            <option value="4">v4</option>
            <option value="5">v5</option>
            <option value="6">v6</option>
            <option value="3">v3</option>
          </select>
          <input
            type="text"
            value={form.snellObfsMode}
            onChange={(e) => setField("snellObfsMode", e.target.value)}
            placeholder="Obfs (http/tls)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.snellObfsHost}
            onChange={(e) => setField("snellObfsHost", e.target.value)}
            placeholder="Obfs host"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* Mieru */}
      {protocol === "mieru" && (
        <div className="grid grid-cols-3 gap-2">
          <select
            value={form.mieruTransport}
            onChange={(e) => setField("mieruTransport", e.target.value)}
            className="sketch-input text-xs"
          >
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
          </select>
          <input
            type="text"
            value={form.mieruPortRange}
            onChange={(e) => setField("mieruPortRange", e.target.value)}
            placeholder="Port range"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.mieruMux}
            onChange={(e) => setField("mieruMux", e.target.value)}
            placeholder="Multiplexing"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* SSH */}
      {protocol === "ssh" && (
        <div className="space-y-2">
          <textarea
            rows={2}
            value={form.sshPrivateKey}
            onChange={(e) => setField("sshPrivateKey", e.target.value)}
            placeholder="SSH Private Key (optional)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.sshPassphrase}
            onChange={(e) => setField("sshPassphrase", e.target.value)}
            placeholder="Private Key Passphrase (optional)"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* TrustTunnel */}
      {protocol === "trusttunnel" && (
        <div className="flex items-center gap-4">
          <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
            <input
              type="checkbox"
              checked={form.trustQuic}
              onChange={(e) => setField("trustQuic", e.target.checked)}
              className="w-4 h-4 accent-primary"
            />
            <span>QUIC</span>
          </label>
          <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
            <input
              type="checkbox"
              checked={form.trustHealthCheck}
              onChange={(e) => setField("trustHealthCheck", e.target.checked)}
              className="w-4 h-4 accent-primary"
            />
            <span>Health Check</span>
          </label>
        </div>
      )}

      {/* Tailscale */}
      {protocol === "tailscale" && (
        <div className="space-y-2.5">
          <input
            type="text"
            value={form.tsControlUrl}
            onChange={(e) => setField("tsControlUrl", e.target.value)}
            placeholder="Headscale / Control URL (optional)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.tsExitNode}
            onChange={(e) => setField("tsExitNode", e.target.value)}
            placeholder="Exit Node IP or Name (optional)"
            className="sketch-input text-xs font-mono"
          />
          <div className="flex items-center gap-4">
            <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
              <input
                type="checkbox"
                checked={form.tsAcceptRoutes}
                onChange={(e) => setField("tsAcceptRoutes", e.target.checked)}
                className="w-4 h-4 accent-primary"
              />
              <span>Accept Routes</span>
            </label>
            <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
              <input
                type="checkbox"
                checked={form.tsEphemeral}
                onChange={(e) => setField("tsEphemeral", e.target.checked)}
                className="w-4 h-4 accent-primary"
              />
              <span>Ephemeral</span>
            </label>
          </div>
        </div>
      )}

      {/* Tor */}
      {protocol === "tor" && (
        <div className="space-y-2.5">
          <input
            type="text"
            value={form.torExecPath}
            onChange={(e) => setField("torExecPath", e.target.value)}
            placeholder="Tor executable path (optional)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.torExtraArgs}
            onChange={(e) => setField("torExtraArgs", e.target.value)}
            placeholder="Extra args (space-separated)"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* Sudoku */}
      {protocol === "sudoku" && (
        <div className="grid grid-cols-2 gap-2.5">
          <input
            type="text"
            value={form.sudokuAead}
            onChange={(e) => setField("sudokuAead", e.target.value)}
            placeholder="AEAD method (chacha20-poly1305)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.sudokuTableType}
            onChange={(e) => setField("sudokuTableType", e.target.value)}
            placeholder="Table type (optional)"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.sudokuPadMin}
            onChange={(e) => setField("sudokuPadMin", e.target.value)}
            placeholder="Padding min"
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.sudokuPadMax}
            onChange={(e) => setField("sudokuPadMax", e.target.value)}
            placeholder="Padding max"
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}
    </>
  );
};
