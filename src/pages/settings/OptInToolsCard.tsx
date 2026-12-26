import { SkinCornerOrnaments } from "../../components/SkinDecor";
import type { SettingsState } from "./useSettings";

export function OptInToolsCard({ state, compact = false }: { state: SettingsState; compact?: boolean }) {
  const { t, exitCheckEnabled, ruleSimulatorEnabled, handleToggleOptInTool } = state;
  return (
    <div
      data-settings-section={compact ? undefined : "opt-in-tools"}
      className={compact ? "space-y-2.5 px-3.5 py-3" : "sketch-card relative isolate p-6 space-y-4"}
    >
      {!compact && <SkinCornerOrnaments variant="ribbon" positions="diagonal" />}
      <div>
        <h3 className="font-semibold text-xs text-foreground uppercase tracking-wider">
          {t("settings.optInToolsTitle")}
        </h3>
        <p className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
          {t("settings.optInToolsDesc")}
        </p>
      </div>
      <div className={compact ? "space-y-2" : "space-y-2.5"}>
        <div className={compact ? "flex items-center justify-between gap-3 py-1" : "sketch-card-flat p-4 flex items-center justify-between gap-3"}>
          <div className="min-w-0">
            <span className="text-xs font-semibold block text-foreground">
              {t("settings.exitCheckSwitchTitle")}
            </span>
            <span className="text-[11px] text-muted-foreground block">
              {t("settings.exitCheckSwitchDesc")}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={exitCheckEnabled}
            aria-label={t("settings.exitCheckSwitchTitle")}
            onClick={() => void handleToggleOptInTool("exit_check_enabled")}
            className="sketch-toggle shrink-0"
          />
        </div>
        <div className={compact ? "flex items-center justify-between gap-3 py-1" : "sketch-card-flat p-4 flex items-center justify-between gap-3"}>
          <div className="min-w-0">
            <span className="text-xs font-semibold block text-foreground">
              {t("settings.ruleSimulatorSwitchTitle")}
            </span>
            <span className="text-[11px] text-muted-foreground block">
              {t("settings.ruleSimulatorSwitchDesc")}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={ruleSimulatorEnabled}
            aria-label={t("settings.ruleSimulatorSwitchTitle")}
            onClick={() => void handleToggleOptInTool("rule_simulator_enabled")}
            className="sketch-toggle shrink-0"
          />
        </div>
      </div>
    </div>
  );
}
