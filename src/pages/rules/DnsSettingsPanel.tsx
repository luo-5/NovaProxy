import { Database } from "../../components/icons/SketchIcons";
import { type DnsStrategy } from "../../lib/ipc";
import { isImeComposing } from "../../lib/shortcuts";
import type { RulesState } from "./useRules";

export function DnsSettingsPanel({ state }: { state: RulesState }) {
  const {
    t, dnsSettings, prevNonIpv4StrategyRef, domesticDnsInput, setDomesticDnsInput,
    remoteDnsInput, setRemoteDnsInput, isDomesticDirty, isRemoteDirty, handleSaveDns,
    commitDnsField,
  } = state;
  return (
    /* DNS & Anti-Leak Tab */
    dnsSettings && (
      <div className="sketch-card p-4 md:p-6 space-y-4 md:space-y-6">
        <h3 className="font-semibold text-sm flex items-center gap-2">
          <Database className="w-4 h-4 text-primary" />
          <span>{t("rules.dnsTitle")}</span>
        </h3>

        {/* Auto Adapt DNS by Node Region Switch */}
        <div className="sketch-card-flat p-3.5 md:p-4 min-h-[48px] flex items-center justify-between gap-3">
          <div className="min-w-0">
            <span className="text-xs font-semibold block">
              {t("rules.autoAdaptNodeDns")}
            </span>
            <span className="text-[11px] text-muted-foreground">
              {t("rules.autoAdaptNodeDnsDesc")}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={dnsSettings.auto_adapt_node_dns}
            onClick={() =>
              void handleSaveDns({
                auto_adapt_node_dns: !dnsSettings.auto_adapt_node_dns,
              })
            }
            aria-label={t("rules.autoAdaptNodeDns")}
            className="min-h-[44px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
          >
            <span
              aria-hidden="true"
              className="sketch-toggle"
              data-state={dnsSettings.auto_adapt_node_dns ? "checked" : "unchecked"}
            />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5 md:gap-4">
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1.5 md:mb-1">
              {t("rules.dnsStrategy")}
            </label>
            <select
              value={dnsSettings.disable_ipv6 ? "ipv4_only" : dnsSettings.strategy}
              disabled={dnsSettings.disable_ipv6}
              onChange={(e) => {
                const nextStrategy = e.target.value as DnsStrategy;
                if (nextStrategy !== "ipv4_only") {
                  prevNonIpv4StrategyRef.current = nextStrategy;
                }
                void handleSaveDns({ strategy: nextStrategy });
              }}
              className="sketch-input w-full min-h-[44px] md:min-h-0 px-3 pr-7 py-2 text-xs whitespace-nowrap disabled:opacity-60 disabled:cursor-not-allowed"
            >
              <option value="prefer_ipv4">{t("rules.dnsStrategyPreferIpv4")}</option>
              <option value="ipv4_only">{t("rules.dnsStrategyIpv4Only")}</option>
              <option value="prefer_ipv6">{t("rules.dnsStrategyPreferIpv6")}</option>
              <option value="ipv6_only">{t("rules.dnsStrategyIpv6Only")}</option>
            </select>
          </div>

          <div>
            <div className="flex items-center justify-between gap-2 mb-1.5 md:mb-1">
              <label className="block text-xs font-medium text-muted-foreground">
                {t("rules.domesticDns")}
              </label>
              {isDomesticDirty && (
                <span className="text-[10px] text-[color:var(--sketch-amber-ink)] font-medium">
                  {t("rules.dnsDirtyHint")}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={domesticDnsInput}
                onChange={(e) => setDomesticDnsInput(e.target.value)}
                onBlur={() => commitDnsField("domestic_dns")}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  }
                }}
                placeholder="223.5.5.5, 119.29.29.29"
                className="sketch-input flex-1 min-w-0 min-h-[44px] md:min-h-0 px-3 py-2 text-xs font-mono"
              />
              {isDomesticDirty && (
                <button
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => commitDnsField("domestic_dns")}
                  className="sketch-btn sketch-btn-primary px-2.5 py-2 text-xs shrink-0"
                >
                  {t("rules.saveDns")}
                </button>
              )}
            </div>
          </div>

          <div className="md:col-span-2">
            <div className="flex items-center justify-between gap-2 mb-1.5 md:mb-1">
              <label className="block text-xs font-medium text-muted-foreground">
                {t("rules.remoteDns")}
              </label>
              {isRemoteDirty && (
                <span className="text-[10px] text-[color:var(--sketch-amber-ink)] font-medium">
                  {t("rules.dnsDirtyHint")}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={remoteDnsInput}
                onChange={(e) => setRemoteDnsInput(e.target.value)}
                onBlur={() => commitDnsField("remote_dns")}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  }
                }}
                placeholder="https://1.1.1.1/dns-query, https://dns.google/dns-query"
                className="sketch-input flex-1 min-w-0 min-h-[44px] md:min-h-0 px-3 py-2 text-xs font-mono"
              />
              {isRemoteDirty && (
                <button
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => commitDnsField("remote_dns")}
                  className="sketch-btn sketch-btn-primary px-2.5 py-2 text-xs shrink-0"
                >
                  {t("rules.saveDns")}
                </button>
              )}
            </div>
            {dnsSettings.auto_adapt_node_dns ? (
              <p className="mt-1.5 text-[11px] text-muted-foreground">
                {t("rules.remoteDnsAutoHint")}
              </p>
            ) : (
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <span className="text-[11px] text-muted-foreground">
                  {t("rules.remoteDnsCnHint")}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    void handleSaveDns({
                      remote_dns: [
                        "https://223.5.5.5/dns-query",
                        "https://1.12.12.12/dns-query",
                      ],
                    })
                  }
                  className="sketch-btn px-2.5 py-1 text-[11px]"
                >
                  {t("rules.remoteDnsPresetCn")}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    void handleSaveDns({
                      remote_dns: [
                        "https://8.8.8.8/dns-query",
                        "https://1.1.1.1/dns-query",
                      ],
                    })
                  }
                  className="sketch-btn px-2.5 py-1 text-[11px]"
                >
                  {t("rules.remoteDnsPresetGlobal")}
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Fake-IP Switch */}
        <div className="sketch-card-flat p-3.5 md:p-4 min-h-[48px] flex items-center justify-between gap-3">
          <div className="min-w-0">
            <span className="text-xs font-semibold block">{t("rules.fakeIp")}</span>
            <span className="text-[11px] text-muted-foreground">
              {t("rules.fakeIpRangeLabel", { range: dnsSettings.fake_ip_range })}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={dnsSettings.fake_ip}
            onClick={() => handleSaveDns({ fake_ip: !dnsSettings.fake_ip })}
            aria-label={t("rules.fakeIp")}
            className="min-h-[44px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
          >
            <span
              aria-hidden="true"
              className="sketch-toggle"
              data-state={dnsSettings.fake_ip ? "checked" : "unchecked"}
            />
          </button>
        </div>

        {/* IPv4-Only Egress Switch */}
        {(() => {
          const ipv4OnlyActive =
            dnsSettings.disable_ipv6 || dnsSettings.strategy === "ipv4_only";
          return (
            <div className="sketch-card-flat p-3.5 md:p-4 min-h-[48px] flex items-center justify-between gap-3">
              <div className="min-w-0">
                <span className="text-xs font-semibold block">
                  {t("rules.ipv4OnlyEgress")}
                </span>
                <span className="text-[11px] text-muted-foreground">
                  {t("rules.ipv4OnlyEgressDesc")}
                </span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={ipv4OnlyActive}
                onClick={() => {
                  const next = !ipv4OnlyActive;
                  if (next && dnsSettings.strategy !== "ipv4_only") {
                    prevNonIpv4StrategyRef.current = dnsSettings.strategy;
                  }
                  const restoredStrategy =
                    prevNonIpv4StrategyRef.current !== "ipv4_only"
                      ? prevNonIpv4StrategyRef.current
                      : "prefer_ipv4";
                  void handleSaveDns({
                    disable_ipv6: next,
                    strategy: next ? "ipv4_only" : restoredStrategy,
                  });
                }}
                aria-label={t("rules.ipv4OnlyEgress")}
                className="min-h-[44px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
              >
                <span
                  aria-hidden="true"
                  className="sketch-toggle"
                  data-state={ipv4OnlyActive ? "checked" : "unchecked"}
                />
              </button>
            </div>
          );
        })()}
      </div>
    )
  );
}
