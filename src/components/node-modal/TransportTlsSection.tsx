import React from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { ProxyNode, TransportKind } from "../../lib/ipc";
import { TLS_FORCED_PROTOCOLS, TLS_UNSUPPORTED_PROTOCOLS } from "./constants";
import type { NodeFormFieldSetter, NodeFormState } from "./types";

interface TransportTlsSectionProps {
  form: NodeFormState;
  setField: NodeFormFieldSetter;
  showAdvanced: boolean;
  onToggleAdvanced: () => void;
  chainCandidates: ProxyNode[];
}

export const TransportTlsSection: React.FC<TransportTlsSectionProps> = ({
  form,
  setField,
  showAdvanced,
  onToggleAdvanced,
  chainCandidates,
}) => {
  const { t } = useTranslation();
  const { protocol, transportType } = form;
  const tlsSupported = !TLS_UNSUPPORTED_PROTOCOLS.has(protocol);
  const tlsForced = TLS_FORCED_PROTOCOLS.has(protocol);

  return (
    <>
      {/* Quick TLS row when supported */}
      {tlsSupported && (
        <div className="grid grid-cols-2 gap-3 items-center">
          <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
            <input
              type="checkbox"
              checked={tlsForced ? true : form.enableTls}
              disabled={tlsForced}
              onChange={(e) => setField("enableTls", e.target.checked)}
              className="rounded border-border text-primary focus:ring-0"
            />
            <span>TLS</span>
          </label>
          {(form.enableTls || tlsForced) && (
            <input
              type="text"
              value={form.sni}
              onChange={(e) => setField("sni", e.target.value)}
              placeholder="SNI (optional)"
              className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-1.5 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
            />
          )}
        </div>
      )}

      {/* Collapsible Advanced Transport / TLS / Multiplex / Chain */}
      <div className="border border-border rounded-xl overflow-hidden">
        <button
          type="button"
          onClick={onToggleAdvanced}
          className="w-full px-3.5 py-2.5 bg-secondary/30 hover:bg-secondary/50 flex items-center justify-between text-xs font-medium transition-colors"
        >
          <span>{t("proxies.advancedSection")}</span>
          {showAdvanced ? (
            <ChevronDown className="w-4 h-4 text-muted-foreground" />
          ) : (
            <ChevronRight className="w-4 h-4 text-muted-foreground" />
          )}
        </button>

        {showAdvanced && (
          <div className="p-3.5 space-y-3 border-t border-border bg-secondary/10">
            {/* Transport */}
            <div className="space-y-2">
              <label className="block text-[11px] font-medium text-muted-foreground">
                {t("proxies.transportType")}
              </label>
              <select
                value={transportType}
                onChange={(e) =>
                  setField("transportType", e.target.value as "none" | TransportKind)
                }
                className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
              >
                <option value="none">None (Raw)</option>
                <option value="tcp">TCP</option>
                <option value="ws">WebSocket (ws)</option>
                <option value="grpc">gRPC</option>
                <option value="http">HTTP/2 (h2)</option>
                <option value="httpupgrade">HTTPUpgrade</option>
                <option value="xhttp">XHTTP (SplitHTTP)</option>
                <option value="mkcp">mKCP</option>
                <option value="quic">QUIC</option>
              </select>

              {(transportType === "tcp" ||
                transportType === "ws" ||
                transportType === "http" ||
                transportType === "httpupgrade" ||
                transportType === "xhttp") && (
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={form.transHost}
                    onChange={(e) => setField("transHost", e.target.value)}
                    placeholder="Host (optional)"
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={form.transPath}
                    onChange={(e) => setField("transPath", e.target.value)}
                    placeholder="Path (/)"
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
              )}

              {transportType === "xhttp" && (
                <input
                  type="text"
                  value={form.xhttpMode}
                  onChange={(e) => setField("xhttpMode", e.target.value)}
                  placeholder="XHTTP mode (auto)"
                  className="w-full rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                />
              )}

              {transportType === "grpc" && (
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={form.transServiceName}
                    onChange={(e) => setField("transServiceName", e.target.value)}
                    placeholder="gRPC serviceName"
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={form.transHost}
                    onChange={(e) => setField("transHost", e.target.value)}
                    placeholder="Authority (optional)"
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
              )}

              {transportType === "mkcp" && (
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={form.mkcpSeed}
                    onChange={(e) => setField("mkcpSeed", e.target.value)}
                    placeholder="mKCP Seed"
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={form.mkcpHeader}
                    onChange={(e) => setField("mkcpHeader", e.target.value)}
                    placeholder="Header type (none)"
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
              )}
            </div>

            {/* Advanced TLS / REALITY */}
            {tlsSupported && (form.enableTls || tlsForced) && (
              <div className="space-y-2 pt-2 border-t border-border/60">
                <div className="grid grid-cols-2 gap-2 items-center">
                  <select
                    value={form.tlsFingerprint}
                    onChange={(e) => setField("tlsFingerprint", e.target.value)}
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  >
                    <option value="">uTLS: None (Default)</option>
                    <option value="chrome">uTLS: chrome</option>
                    <option value="firefox">uTLS: firefox</option>
                    <option value="safari">uTLS: safari</option>
                    <option value="ios">uTLS: ios</option>
                    <option value="android">uTLS: android</option>
                    <option value="edge">uTLS: edge</option>
                    <option value="random">uTLS: random</option>
                  </select>
                  <div className="flex items-center gap-3">
                    <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground cursor-pointer">
                      <input
                        type="checkbox"
                        checked={form.tlsInsecure}
                        onChange={(e) => setField("tlsInsecure", e.target.checked)}
                        className="rounded border-border text-primary focus:ring-0"
                      />
                      <span>Insecure</span>
                    </label>
                    <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground cursor-pointer">
                      <input
                        type="checkbox"
                        checked={form.tlsFragment}
                        onChange={(e) => setField("tlsFragment", e.target.checked)}
                        className="rounded border-border text-primary focus:ring-0"
                      />
                      <span>Fragment</span>
                    </label>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={form.realityPubKey}
                    onChange={(e) => setField("realityPubKey", e.target.value)}
                    placeholder="REALITY Public Key"
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={form.realityShortId}
                    onChange={(e) => setField("realityShortId", e.target.value)}
                    placeholder="REALITY Short ID"
                    className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
                {form.realityPubKey.trim() && (
                  <label className="flex items-center gap-2 text-[11px] text-muted-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={form.realitySupportPq}
                      onChange={(e) => setField("realitySupportPq", e.target.checked)}
                      className="rounded border-border text-primary focus:ring-0"
                    />
                    <span>{t("proxies.realitySupportPq")}</span>
                  </label>
                )}
              </div>
            )}

            {/* Multiplex */}
            <div className="space-y-2 pt-2 border-t border-border/60">
              <div className="flex items-center justify-between gap-2">
                <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={form.muxEnabled}
                    onChange={(e) => setField("muxEnabled", e.target.checked)}
                    className="rounded border-border text-primary focus:ring-0"
                  />
                  <span>{t("proxies.multiplexEnabled")}</span>
                </label>
                {form.muxEnabled && (
                  <div className="flex items-center gap-2">
                    <select
                      value={form.muxProtocol}
                      onChange={(e) => setField("muxProtocol", e.target.value)}
                      className="rounded-lg bg-secondary/50 border border-border px-2 py-1 text-xs font-mono"
                    >
                      <option value="h2mux">h2mux</option>
                      <option value="smux">smux</option>
                      <option value="yamux">yamux</option>
                    </select>
                    <label className="flex items-center gap-1 text-[11px] text-muted-foreground cursor-pointer">
                      <input
                        type="checkbox"
                        checked={form.muxPadding}
                        onChange={(e) => setField("muxPadding", e.target.checked)}
                        className="rounded border-border text-primary focus:ring-0"
                      />
                      <span>Padding</span>
                    </label>
                  </div>
                )}
              </div>
            </div>

            {/* IPv4-Only Egress Flag */}
            <div className="pt-2 border-t border-border/60">
              <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={form.ipv4OnlyEgress}
                  onChange={(e) => setField("ipv4OnlyEgress", e.target.checked)}
                  className="rounded border-border text-primary focus:ring-0"
                />
                <span>{t("rules.ipv4OnlyEgress")}</span>
              </label>
            </div>

            {/* Proxy Chain (dialer_proxy) */}
            <div className="pt-2 border-t border-border/60">
              <label className="block text-[11px] font-medium text-muted-foreground mb-1">
                {t("proxies.dialerProxy")}
              </label>
              <input
                type="text"
                list="novaproxy-dialer-candidates"
                value={form.dialerProxy}
                onChange={(e) => setField("dialerProxy", e.target.value)}
                placeholder="Upstream proxy name/tag (optional)"
                className="w-full rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
              />
              <datalist id="novaproxy-dialer-candidates">
                {chainCandidates.map((n) => (
                  <option key={n.id} value={n.name} />
                ))}
              </datalist>
            </div>
          </div>
        )}
      </div>
    </>
  );
};
