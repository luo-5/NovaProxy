import { Sliders, Check } from "../../components/icons/SketchIcons";
import { SceneRoutingPanel } from "../../components/SceneRoutingPanel";
import { RuleSimulatorPanel } from "../../components/RuleSimulatorPanel";
import { isImeComposing } from "../../lib/shortcuts";
import { SkinCornerOrnaments, SkinDivider } from "../../components/SkinDecor";
import type { RulesState } from "./useRules";

export function BuiltinRules({ state }: { state: RulesState }) {
  const {
    t, isConnected, ruleSimulatorEnabled, supportsClashApi, isMoonlit, routingSettings,
    setRoutingSettings, routingSettingsRef, rulesetMirrorInput, setRulesetMirrorInput,
    handleToggleBuiltin, handleSaveRulesetMirror,
  } = state;
  return (
    <>
      {/* Built-in Presets Card */}
      {routingSettings && (
        <div className="sketch-card relative isolate p-4 md:p-6 space-y-3 md:space-y-4">
          <SkinCornerOrnaments variant="lace" positions="diagonal" />
          <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider flex items-center gap-2">
            <Sliders className="w-4 h-4 text-primary" />
            <span>{t("rules.systemRules")}</span>
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 md:gap-4">
            {/* 1. Bypass Private IPs */}
            <button
              type="button"
              aria-pressed={routingSettings.private_direct}
              onClick={() => handleToggleBuiltin("private_direct")}
              className={`sketch-card-flat min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                routingSettings.private_direct
                  ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)]"
                  : "bg-secondary/45 border-[color:var(--control-line)]"
              }`}
            >
              <div className="min-w-0 space-y-0.5 md:space-y-1">
                <span className="text-xs font-semibold block text-foreground truncate md:whitespace-normal">
                  {t("rules.privateIpBypass")}
                </span>
                <span className="text-[11px] text-muted-foreground hidden md:block">
                  {t("rules.privateIpDesc")}
                </span>
              </div>
              <div
                className={`w-5 h-5 rounded-sketch-control border flex items-center justify-center shrink-0 md:mt-0.5 ${
                  routingSettings.private_direct
                    ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)]"
                    : "bg-secondary border-[color:var(--control-line)] text-transparent"
                }`}
              >
                {routingSettings.private_direct && <Check className="w-3.5 h-3.5" />}
              </div>
            </button>

            {/* 2. Direct Mainland */}
            <button
              type="button"
              aria-pressed={routingSettings.cn_direct}
              onClick={() => handleToggleBuiltin("cn_direct")}
              className={`sketch-card-flat min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                routingSettings.cn_direct
                  ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)]"
                  : "bg-secondary/45 border-[color:var(--control-line)]"
              }`}
            >
              <div className="min-w-0 space-y-0.5 md:space-y-1">
                <span className="text-xs font-semibold block text-foreground truncate md:whitespace-normal">
                  {t("rules.mainlandDirect")}
                </span>
                <span className="text-[11px] text-muted-foreground hidden md:block">
                  {t("rules.mainlandDirectDesc")}
                </span>
              </div>
              <div
                className={`w-5 h-5 rounded-sketch-control border flex items-center justify-center shrink-0 md:mt-0.5 ${
                  routingSettings.cn_direct
                    ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)]"
                    : "bg-secondary border-[color:var(--control-line)] text-transparent"
                }`}
              >
                {routingSettings.cn_direct && <Check className="w-3.5 h-3.5" />}
              </div>
            </button>

            {/* 3. Block Ads */}
            <button
              type="button"
              aria-pressed={routingSettings.ads_block}
              onClick={() => handleToggleBuiltin("ads_block")}
              className={`sketch-card-flat min-h-[48px] md:min-h-0 w-full text-left px-3.5 py-2.5 md:p-4 cursor-pointer select-none transition-all flex items-center md:items-start justify-between gap-3 ${
                routingSettings.ads_block
                  ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)]"
                  : "bg-secondary/45 border-[color:var(--control-line)]"
              }`}
            >
              <div className="min-w-0 space-y-0.5 md:space-y-1">
                <span className="text-xs font-semibold block text-foreground truncate md:whitespace-normal">
                  {t("rules.adBlock")}
                </span>
                <span className="text-[11px] text-muted-foreground hidden md:block">
                  {t("rules.adBlockDesc")}
                </span>
              </div>
              <div
                className={`w-5 h-5 rounded-sketch-control border flex items-center justify-center shrink-0 md:mt-0.5 ${
                  routingSettings.ads_block
                    ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)]"
                    : "bg-secondary border-[color:var(--control-line)] text-transparent"
                }`}
              >
                {routingSettings.ads_block && <Check className="w-3.5 h-3.5" />}
              </div>
            </button>
          </div>

          {routingSettings.cn_direct && (
            <div className="pt-3 border-t border-border/60 space-y-1.5">
              <label className="block text-xs font-medium text-foreground">
                {t("rules.rulesetMirrorLabel")}
              </label>
              <p className="text-[11px] text-muted-foreground">
                {t("rules.rulesetMirrorHint")}
              </p>
              <div className="flex items-center gap-2">
                <input
                  type="url"
                  value={rulesetMirrorInput}
                  onChange={(e) => setRulesetMirrorInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !isImeComposing(e)) {
                      e.preventDefault();
                      void handleSaveRulesetMirror();
                    }
                  }}
                  placeholder="https://example.com/hy2-panel/rulesets"
                  className="sketch-input flex-1 min-w-0 px-3 py-2 text-xs font-mono"
                />
                <button
                  type="button"
                  onClick={handleSaveRulesetMirror}
                  className="sketch-btn sketch-btn-primary px-3.5 py-2 text-xs shrink-0"
                >
                  {t("rules.saveMirror")}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Moonlit Sketch only: ribbon-bow divider between the two rule sections. */}
      {isMoonlit && <SkinDivider variant="bow" className="h-5 -my-1 md:-my-2" />}
      {routingSettings && (
        <SceneRoutingPanel
          routingSettings={routingSettings}
          onChange={(next) => {
            routingSettingsRef.current = next;
            setRoutingSettings(next);
          }}
          isConnected={isConnected}
          supportsClashApi={supportsClashApi}
        />
      )}
      {ruleSimulatorEnabled && <RuleSimulatorPanel routing={routingSettings} rules={state.rules} />}
    </>
  );
}
