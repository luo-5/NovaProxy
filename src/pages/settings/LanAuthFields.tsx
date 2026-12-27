import { useId } from "react";
import { RefreshCw } from "../../components/icons/SketchIcons";
import { LanAuthCredentialFields } from "../../components/LanAuthConfirmModal";
import { lanAuthErrorKey } from "../../lib/lanAuth";
import type { SettingsState } from "./useSettings";

export function LanAuthFields({ state }: { state: SettingsState }) {
  const {
    t, lanUsername, setLanUsername, lanPassword, setLanPassword, lanPasswordVisible,
    lanSaving, handleSaveLanCredentials, lanCredentialValidation, lanCredentialsDirty,
    toggleLanPasswordVisible,
  } = state;
  return (
    <div className="space-y-2.5">
      <p className="text-[11px] text-muted-foreground leading-relaxed">
        {t("settings.lanAuthActiveHint")}
      </p>
      <LanAuthCredentialFields
        idPrefix={useId()}
        disabled={lanSaving}
        username={lanUsername}
        password={lanPassword}
        passwordVisible={lanPasswordVisible}
        validationErrorKey={lanAuthErrorKey(lanCredentialValidation)}
        onUsernameChange={setLanUsername}
        onPasswordChange={setLanPassword}
        onTogglePasswordVisible={toggleLanPasswordVisible}
      />
      <button
        type="button"
        disabled={lanSaving || lanCredentialValidation !== "ok" || !lanCredentialsDirty}
        onClick={() => void handleSaveLanCredentials()}
        className="sketch-btn sketch-btn-primary gap-1.5 px-3 py-1.5 min-h-[36px] text-xs disabled:opacity-50"
      >
        {lanSaving && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
        <span>{t("settings.lanAuthSave")}</span>
      </button>
    </div>
  );
}
