import { Cpu } from "../../components/icons/SketchIcons";
import { isImeComposing } from "../../lib/shortcuts";
import { SkinCornerOrnaments, SkinDivider } from "../../components/SkinDecor";
import { type CoreType } from "../../lib/ipc";
import { LanAuthFields } from "./LanAuthFields";
import type { SettingsState } from "./useSettings";

export function NetworkSettings({ state }: { state: SettingsState }) {
  const {
    t, isConnected, preferredCore, setPreferredCore, mixedPortText, setMixedPortText,
    allowLan, lanSaving, autoPortFallback, setAutoPortFallback, clashApiPortText,
    setClashApiPortText, autoFailoverEnabled, setAutoFailoverEnabled, failoverThreshold,
    setFailoverThreshold, ipv6Enabled, setIpv6Enabled, isMixedPortDirty,
    isClashApiPortDirty, handleSaveSettings, handleToggleAllowLan, commitPortField,
    getCoreOptionLabel,
  } = state;
  return (
    <>
      {/* 1. Core & Network Configuration */}
      <div data-settings-section="core" className="sketch-card relative isolate p-6 space-y-5">
        <SkinCornerOrnaments variant="lace" positions="diagonal" />
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
          <Cpu className="w-4 h-4 text-primary" />
          <span>{t("settings.coreSettings")}</span>
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("settings.preferredCore")}
            </label>
            <select
              aria-label={t("settings.preferredCore")}
              value={preferredCore}
              onChange={(e) => {
                const raw = e.target.value;
                const core = raw === "" ? null : (raw as CoreType);
                setPreferredCore(raw === "" ? "" : (raw as CoreType));
                handleSaveSettings(
                  { preferred_core: core },
                  isConnected ? t("settings.restartNeededHint") : undefined
                );
              }}
              className="sketch-input w-full px-3 pr-7 py-2 text-xs whitespace-nowrap"
            >
              <option value="">{t("settings.preferredCoreAuto")}</option>
              <option value="sing-box">{getCoreOptionLabel("sing-box", "sing-box")}</option>
              <option value="mihomo">{getCoreOptionLabel("mihomo", "Mihomo (Clash.Meta)")}</option>
              <option value="xray">{getCoreOptionLabel("xray", "Xray-core")}</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("settings.mixedPort")}
            </label>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={1}
                max={65535}
                aria-label={t("settings.mixedPort")}
                value={mixedPortText}
                onChange={(e) => setMixedPortText(e.target.value)}
                onBlur={() => commitPortField("mixed_port")}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  }
                }}
                className="sketch-input flex-1 min-w-0 px-3 py-2 text-xs font-mono"
              />
              {isMixedPortDirty && (
                <button
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => commitPortField("mixed_port")}
                  className="sketch-btn sketch-btn-primary px-3 py-2 text-xs shrink-0"
                >
                  {t("settings.applyPort")}
                </button>
              )}
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("settings.clashApiPort")}
            </label>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={1}
                max={65535}
                aria-label={t("settings.clashApiPort")}
                value={clashApiPortText}
                onChange={(e) => setClashApiPortText(e.target.value)}
                onBlur={() => commitPortField("clash_api_port")}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.currentTarget.blur();
                  }
                }}
                className="sketch-input flex-1 min-w-0 px-3 py-2 text-xs font-mono"
              />
              {isClashApiPortDirty && (
                <button
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => commitPortField("clash_api_port")}
                  className="sketch-btn sketch-btn-primary px-3 py-2 text-xs shrink-0"
                >
                  {t("settings.applyPort")}
                </button>
              )}
            </div>
          </div>

          <div className="flex flex-col justify-end space-y-2">
            <div className="space-y-2">
              <label
                htmlFor="allow-lan-desktop"
                className="flex items-center gap-2.5 text-xs cursor-pointer select-none"
              >
                <input
                  id="allow-lan-desktop"
                  type="checkbox"
                  checked={allowLan}
                  disabled={lanSaving}
                  onChange={(e) => handleToggleAllowLan(e.target.checked)}
                  className="rounded-[1px] border-border text-primary focus:ring-0"
                />
                <span>{t("settings.allowLan")}</span>
              </label>
              {/* WP-03: keep LAN auth credentials editable inline while LAN sharing is ON */}
              {allowLan && (
                <div className="pl-6 pt-1"><LanAuthFields state={state} /></div>
              )}
            </div>

            <label className="flex items-center gap-2.5 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                checked={autoPortFallback}
                onChange={(e) => {
                  setAutoPortFallback(e.target.checked);
                  handleSaveSettings(
                    { auto_port_fallback: e.target.checked },
                    isConnected ? t("settings.restartNeededHint") : undefined
                  );
                }}
                className="rounded-[1px] border-border text-primary focus:ring-0"
              />
              <span>{t("settings.autoPortFallback")}</span>
            </label>

            <label className="flex items-start gap-2.5 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                checked={!ipv6Enabled}
                onChange={(e) => {
                  const nextIpv6 = !e.target.checked;
                  setIpv6Enabled(nextIpv6);
                  void handleSaveSettings({ ipv6: nextIpv6 }, t("settings.restartNeededHint"));
                }}
                className="mt-0.5 rounded-[1px] border-border text-primary focus:ring-0"
              />
              <div>
                <span className="block">{t("settings.ipv4OnlyEgress")}</span>
                <span className="text-[11px] text-muted-foreground block">
                  {t("settings.ipv4OnlyEgressDesc")}
                </span>
              </div>
            </label>

            <div className="space-y-2 pt-1">
              <label className="flex items-start gap-2.5 text-xs cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={autoFailoverEnabled}
                  onChange={(e) => {
                    const next = e.target.checked;
                    setAutoFailoverEnabled(next);
                    void handleSaveSettings({ auto_failover_enabled: next });
                  }}
                  className="mt-0.5 rounded-[1px] border-border text-primary focus:ring-0"
                />
                <div>
                  <span className="block">{t("settings.autoFailoverTitle")}</span>
                  <span className="text-[11px] text-muted-foreground block">
                    {t("settings.autoFailoverDesc")}
                  </span>
                </div>
              </label>
              {autoFailoverEnabled && (
                <div className="flex items-center gap-2 pl-6 text-xs">
                  <span className="text-[11px] text-muted-foreground">
                    {t("settings.failoverThresholdLabel")}
                  </span>
                  <select
                    value={failoverThreshold}
                    onChange={(e) => {
                      const val = Number(e.target.value);
                      setFailoverThreshold(val);
                      void handleSaveSettings({ failover_failure_threshold: val });
                    }}
                    className="sketch-input w-auto px-2.5 pr-7 py-1 text-xs font-mono whitespace-nowrap min-w-[64px]"
                  >
                    <option value={4}>4</option>
                    <option value={6}>6</option>
                    <option value={8}>8</option>
                  </select>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      <SkinDivider variant="diamond" className="h-5 md:-my-1" />
    </>
  );
}
