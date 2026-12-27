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
    if (protocol === "sudoku") return t("nodeForm.sudokuKey");
    if (protocol === "tailscale") return t("nodeForm.authKey");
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
            aria-label={t("nodeForm.ssPlugin")}
            placeholder={t("nodeForm.ssPlugin")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.ssPluginOpts}
            onChange={(e) => setField("ssPluginOpts", e.target.value)}
            aria-label={t("nodeForm.ssPluginOpts")}
            placeholder={t("nodeForm.ssPluginOpts")}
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
            aria-label={t("nodeForm.ssrProtocol")}
            placeholder={t("nodeForm.ssrProtocol")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.ssrProtocolParam}
            onChange={(e) => setField("ssrProtocolParam", e.target.value)}
            aria-label={t("nodeForm.ssrProtocolParam")}
            placeholder={t("nodeForm.ssrProtocolParam")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.ssrObfs}
            onChange={(e) => setField("ssrObfs", e.target.value)}
            aria-label={t("nodeForm.ssrObfs")}
            placeholder={t("nodeForm.ssrObfs")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.ssrObfsParam}
            onChange={(e) => setField("ssrObfsParam", e.target.value)}
            aria-label={t("nodeForm.ssrObfsParam")}
            placeholder={t("nodeForm.ssrObfsParam")}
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
                : t("nodeForm.username")}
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
                : t("nodeForm.secret")
            }
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* VLESS Flow */}
      {protocol === "vless" && (
        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {t("nodeForm.flow")}
          </label>
          <input
            type="text"
            value={form.vlessFlow}
            onChange={(e) => setField("vlessFlow", e.target.value)}
            aria-label={t("nodeForm.vlessFlow")}
            placeholder={t("nodeForm.vlessFlow")}
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}

      {/* VMess */}
      {protocol === "vmess" && (
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("nodeForm.alterId")}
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
              {t("nodeForm.security")}
            </label>
            <select
              value={form.vmessSecurity}
              onChange={(e) => setField("vmessSecurity", e.target.value)}
              className="sketch-input text-xs"
            >
              <option value="auto">{t("common.auto")}</option>
              <option value="aes-128-gcm">aes-128-gcm</option>
              <option value="chacha20-poly1305">chacha20-poly1305</option>
              <option value="none">{t("common.none")}</option>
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
            aria-label={t("nodeForm.hyObfs")}
            placeholder={t("nodeForm.hyObfs")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.upMbps}
            onChange={(e) => setField("upMbps", e.target.value)}
            aria-label={t("nodeForm.upMbps")}
            placeholder={t("nodeForm.upMbps")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.downMbps}
            onChange={(e) => setField("downMbps", e.target.value)}
            aria-label={t("nodeForm.downMbps")}
            placeholder={t("nodeForm.downMbps")}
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
            aria-label={t("nodeForm.hyPorts")}
            placeholder={t("nodeForm.hyPorts")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.hyHopInterval}
            onChange={(e) => setField("hyHopInterval", e.target.value)}
            aria-label={t("nodeForm.hyHopInterval")}
            placeholder={t("nodeForm.hyHopInterval")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.hyObfs}
            onChange={(e) => setField("hyObfs", e.target.value)}
            aria-label={t("nodeForm.hy2Obfs")}
            placeholder={t("nodeForm.hy2Obfs")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.hyObfsPassword}
            onChange={(e) => setField("hyObfsPassword", e.target.value)}
            aria-label={t("nodeForm.hyObfsPassword")}
            placeholder={t("nodeForm.hyObfsPassword")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.upMbps}
            onChange={(e) => setField("upMbps", e.target.value)}
            aria-label={t("nodeForm.hy2Up")}
            placeholder={t("nodeForm.hy2Up")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.downMbps}
            onChange={(e) => setField("downMbps", e.target.value)}
            aria-label={t("nodeForm.hy2Down")}
            placeholder={t("nodeForm.hy2Down")}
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
            <option value="native">{t("nodeForm.native")}</option>
            <option value="quic">quic</option>
          </select>
          <label className="col-span-2 flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
            <input
              type="checkbox"
              checked={form.tuicZeroRtt}
              onChange={(e) => setField("tuicZeroRtt", e.target.checked)}
              className="w-4 h-4 accent-primary"
            />
            <span>{t("nodeForm.zeroRtt")}</span>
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
              aria-label={t("nodeForm.wgPublicKey")}
              placeholder={t("nodeForm.wgPublicKey")}
              className="sketch-input text-xs font-mono"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <input
              type="text"
              value={form.wgLocalAddress}
              onChange={(e) => setField("wgLocalAddress", e.target.value)}
              aria-label={t("nodeForm.wgLocalAddress")}
              placeholder={t("nodeForm.wgLocalAddress")}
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
              aria-label={t("nodeForm.wgPresharedKey")}
              placeholder={t("nodeForm.wgPresharedKey")}
              className="sketch-input text-xs font-mono"
            />
          )}
          {protocol === "masque" && (
            <input
              type="text"
              value={form.masqueCongestion}
              onChange={(e) => setField("masqueCongestion", e.target.value)}
              aria-label={t("nodeForm.masqueCongestion")}
              placeholder={t("nodeForm.masqueCongestion")}
              className="sketch-input text-xs font-mono"
            />
          )}
        </div>
      )}

      {/* AmneziaWG obfuscation parameters */}
      {protocol === "amneziawg" && (
        <div className="sketch-card-flat p-3 space-y-2">
          <p className="text-[11px] font-semibold text-muted-foreground">
            {t("nodeForm.awgObfs")}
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
            aria-label={t("nodeForm.anytlsCheckInterval")}
            placeholder={t("nodeForm.anytlsCheckInterval")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.anytlsTimeout}
            onChange={(e) => setField("anytlsTimeout", e.target.value)}
            aria-label={t("nodeForm.anytlsTimeout")}
            placeholder={t("nodeForm.anytlsTimeout")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.anytlsMinIdle}
            onChange={(e) => setField("anytlsMinIdle", e.target.value)}
            aria-label={t("nodeForm.anytlsMinIdle")}
            placeholder={t("nodeForm.anytlsMinIdle")}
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
            <option value="3">v3</option>
            <option value="2">v2</option>
            <option value="1">v1</option>
          </select>
          <input
            type="text"
            value={form.shadowtlsInnerProto}
            onChange={(e) => setField("shadowtlsInnerProto", e.target.value)}
            aria-label={t("nodeForm.shadowtlsInnerProto")}
            placeholder={t("nodeForm.shadowtlsInnerProto")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.shadowtlsInnerMethod}
            onChange={(e) => setField("shadowtlsInnerMethod", e.target.value)}
            aria-label={t("nodeForm.shadowtlsInnerMethod")}
            placeholder={t("nodeForm.shadowtlsInnerMethod")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.shadowtlsInnerPass}
            onChange={(e) => setField("shadowtlsInnerPass", e.target.value)}
            aria-label={t("nodeForm.shadowtlsInnerPass")}
            placeholder={t("nodeForm.shadowtlsInnerPass")}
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
          <span>{t("nodeForm.quic")}</span>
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
            aria-label={t("nodeForm.snellObfsMode")}
            placeholder={t("nodeForm.snellObfsMode")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.snellObfsHost}
            onChange={(e) => setField("snellObfsHost", e.target.value)}
            aria-label={t("nodeForm.snellObfsHost")}
            placeholder={t("nodeForm.snellObfsHost")}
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
            aria-label={t("nodeForm.mieruPortRange")}
            placeholder={t("nodeForm.mieruPortRange")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.mieruMux}
            onChange={(e) => setField("mieruMux", e.target.value)}
            aria-label={t("nodeForm.mieruMux")}
            placeholder={t("nodeForm.mieruMux")}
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
            aria-label={t("nodeForm.sshPrivateKey")}
            placeholder={t("nodeForm.sshPrivateKey")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.sshPassphrase}
            onChange={(e) => setField("sshPassphrase", e.target.value)}
            aria-label={t("nodeForm.sshPassphrase")}
            placeholder={t("nodeForm.sshPassphrase")}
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
            <span>{t("nodeForm.health")}</span>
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
            aria-label={t("nodeForm.tsControlUrl")}
            placeholder={t("nodeForm.tsControlUrl")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.tsExitNode}
            onChange={(e) => setField("tsExitNode", e.target.value)}
            aria-label={t("nodeForm.tsExitNode")}
            placeholder={t("nodeForm.tsExitNode")}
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
              <span>{t("nodeForm.acceptRoutes")}</span>
            </label>
            <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
              <input
                type="checkbox"
                checked={form.tsEphemeral}
                onChange={(e) => setField("tsEphemeral", e.target.checked)}
                className="w-4 h-4 accent-primary"
              />
              <span>{t("nodeForm.ephemeral")}</span>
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
            aria-label={t("nodeForm.torExecPath")}
            placeholder={t("nodeForm.torExecPath")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.torExtraArgs}
            onChange={(e) => setField("torExtraArgs", e.target.value)}
            aria-label={t("nodeForm.torExtraArgs")}
            placeholder={t("nodeForm.torExtraArgs")}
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
            aria-label={t("nodeForm.sudokuAead")}
            placeholder={t("nodeForm.sudokuAead")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="text"
            value={form.sudokuTableType}
            onChange={(e) => setField("sudokuTableType", e.target.value)}
            aria-label={t("nodeForm.sudokuTableType")}
            placeholder={t("nodeForm.sudokuTableType")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.sudokuPadMin}
            onChange={(e) => setField("sudokuPadMin", e.target.value)}
            aria-label={t("nodeForm.sudokuPadMin")}
            placeholder={t("nodeForm.sudokuPadMin")}
            className="sketch-input text-xs font-mono"
          />
          <input
            type="number"
            value={form.sudokuPadMax}
            onChange={(e) => setField("sudokuPadMax", e.target.value)}
            aria-label={t("nodeForm.sudokuPadMax")}
            placeholder={t("nodeForm.sudokuPadMax")}
            className="sketch-input text-xs font-mono"
          />
        </div>
      )}
    </>
  );
};
