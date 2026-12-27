import React from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, ChevronDown, ChevronRight } from "../../components/icons/SketchIcons";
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
              className="w-4 h-4 accent-primary"
            />
            <span>TLS</span>
          </label>
          {(form.enableTls || tlsForced) && (
            <input
              type="text"
              value={form.sni}
              onChange={(e) => setField("sni", e.target.value)}
              aria-label={t("nodeForm.sni")}
              placeholder={t("nodeForm.sni")}
              className="sketch-input text-xs font-mono"
            />
          )}
        </div>
      )}

      {/* Collapsible Advanced Transport / TLS / Multiplex / Chain */}
      <div className="sketch-card-flat overflow-hidden">
        <button
          type="button"
          onClick={onToggleAdvanced}
          className="sketch-btn sketch-btn-ghost w-full justify-between text-xs text-foreground"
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
                className="sketch-input text-xs"
              >
                <option value="none">{t("nodeForm.raw")}</option>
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
                    aria-label={t("nodeForm.transHost")}
                    placeholder={t("nodeForm.transHost")}
                    className="sketch-input text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={form.transPath}
                    onChange={(e) => setField("transPath", e.target.value)}
                    aria-label={t("nodeForm.transPath")}
                    placeholder={t("nodeForm.transPath")}
                    className="sketch-input text-xs font-mono"
                  />
                </div>
              )}

              {transportType === "xhttp" && (
                <input
                  type="text"
                  value={form.xhttpMode}
                  onChange={(e) => setField("xhttpMode", e.target.value)}
                  aria-label={t("nodeForm.xhttpMode")}
                  placeholder={t("nodeForm.xhttpMode")}
                  className="sketch-input text-xs font-mono"
                />
              )}

              {transportType === "grpc" && (
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={form.transServiceName}
                    onChange={(e) => setField("transServiceName", e.target.value)}
                    aria-label={t("nodeForm.transServiceName")}
                    placeholder={t("nodeForm.transServiceName")}
                    className="sketch-input text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={form.transHost}
                    onChange={(e) => setField("transHost", e.target.value)}
                    aria-label={t("nodeForm.authority")}
                    placeholder={t("nodeForm.authority")}
                    className="sketch-input text-xs font-mono"
                  />
                </div>
              )}

              {transportType === "mkcp" && (
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={form.mkcpSeed}
                    onChange={(e) => setField("mkcpSeed", e.target.value)}
                    aria-label={t("nodeForm.mkcpSeed")}
                    placeholder={t("nodeForm.mkcpSeed")}
                    className="sketch-input text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={form.mkcpHeader}
                    onChange={(e) => setField("mkcpHeader", e.target.value)}
                    aria-label={t("nodeForm.mkcpHeader")}
                    placeholder={t("nodeForm.mkcpHeader")}
                    className="sketch-input text-xs font-mono"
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
                    className="sketch-input text-xs font-mono"
                  >
                    <option value="">{t("nodeForm.utlsNone")}</option>
                    <option value="chrome">uTLS: chrome</option>
                    <option value="firefox">uTLS: firefox</option>
                    <option value="safari">uTLS: safari</option>
                    <option value="ios">uTLS: ios</option>
                    <option value="android">uTLS: android</option>
                    <option value="edge">uTLS: edge</option>
                    <option value="random">{t("nodeForm.utlsRandom")}</option>
                  </select>
                  <div className="flex flex-wrap items-center gap-3">
                    <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground cursor-pointer">
                      <input
                        type="checkbox"
                        checked={form.tlsInsecure}
                        onChange={(e) => setField("tlsInsecure", e.target.checked)}
                        className="w-4 h-4 accent-primary"
                      />
                      <span>{t("proxies.tlsInsecureLabel")}</span>
                    </label>
                    <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground cursor-pointer">
                      <input
                        type="checkbox"
                        checked={form.tlsFragment}
                        onChange={(e) => setField("tlsFragment", e.target.checked)}
                        className="w-4 h-4 accent-primary"
                      />
                      <span>{t("nodeForm.fragment")}</span>
                    </label>
                  </div>
                </div>
                {form.tlsInsecure && (
                  <div
                    role="note"
                    className="sketch-card-flat flex items-start gap-2 px-2.5 py-2 text-[11px] leading-snug border-[color:var(--sketch-amber)] bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)]"
                  >
                    <AlertTriangle
                      className="w-3.5 h-3.5 shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                    <span>{t("proxies.tlsInsecureWarning")}</span>
                  </div>
                )}
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={form.realityPubKey}
                    onChange={(e) => setField("realityPubKey", e.target.value)}
                    aria-label={t("nodeForm.realityPubKey")}
                    placeholder={t("nodeForm.realityPubKey")}
                    className="sketch-input text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={form.realityShortId}
                    onChange={(e) => setField("realityShortId", e.target.value)}
                    aria-label={t("nodeForm.realityShortId")}
                    placeholder={t("nodeForm.realityShortId")}
                    className="sketch-input text-xs font-mono"
                  />
                </div>
                {form.realityPubKey.trim() && (
                  <label className="flex items-center gap-2 text-[11px] text-muted-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={form.realitySupportPq}
                      onChange={(e) => setField("realitySupportPq", e.target.checked)}
                      className="w-4 h-4 accent-primary"
                    />
                    <span>{t("proxies.realitySupportPq")}</span>
                  </label>
                )}
              </div>
            )}

            {/* Multiplex */}
            <div className="space-y-2 pt-2 border-t border-border/60">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={form.muxEnabled}
                    onChange={(e) => setField("muxEnabled", e.target.checked)}
                    className="w-4 h-4 accent-primary"
                  />
                  <span>{t("proxies.multiplexEnabled")}</span>
                </label>
                {form.muxEnabled && (
                  <div className="flex items-center gap-2">
                    <select
                      value={form.muxProtocol}
                      onChange={(e) => setField("muxProtocol", e.target.value)}
                      className="sketch-input text-xs font-mono"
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
                        className="w-4 h-4 accent-primary"
                      />
                      <span>{t("nodeForm.padding")}</span>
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
                  className="w-4 h-4 accent-primary"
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
                aria-label={t("nodeForm.dialerProxy")}
                placeholder={t("nodeForm.dialerProxy")}
                className="sketch-input text-xs font-mono"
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
