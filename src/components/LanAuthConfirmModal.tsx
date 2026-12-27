import React from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Eye, Loader2, ShieldAlert } from "./icons/SketchIcons";
import {
  canEnableLanSharing,
  lanAuthErrorKey,
  validateLanAuthCredentials,
} from "../lib/lanAuth";
import { MobileSheet } from "./MobileSheet";

export interface LanAuthCredentialFieldsProps {
  idPrefix: string;
  disabled?: boolean;
  username: string;
  password: string;
  passwordVisible: boolean;
  validationErrorKey: string | null;
  onUsernameChange: (value: string) => void;
  onPasswordChange: (value: string) => void;
  onTogglePasswordVisible: () => void;
}

/** Username + password inputs (with show/hide) for the LAN inbound authentication. */
export const LanAuthCredentialFields: React.FC<LanAuthCredentialFieldsProps> = ({
  idPrefix,
  disabled,
  username,
  password,
  passwordVisible,
  validationErrorKey,
  onUsernameChange,
  onPasswordChange,
  onTogglePasswordVisible,
}) => {
  const { t } = useTranslation();
  const usernameId = `${idPrefix}-username`;
  const passwordId = `${idPrefix}-password`;

  return (
    <div className="space-y-2.5">
      <div className="space-y-1">
        <label
          htmlFor={usernameId}
          className="block text-[11px] font-medium text-muted-foreground"
        >
          {t("settings.lanAuthUsername")}
        </label>
        <input
          id={usernameId}
          disabled={disabled}
          type="text"
          value={username}
          onChange={(e) => onUsernameChange(e.target.value)}
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          className="sketch-input w-full px-3 py-2 text-xs font-mono"
        />
      </div>

      <div className="space-y-1">
        <label
          htmlFor={passwordId}
          className="block text-[11px] font-medium text-muted-foreground"
        >
          {t("settings.lanAuthPassword")}
        </label>
        <div className="flex items-center gap-2">
          <input
            id={passwordId}
            disabled={disabled}
            type={passwordVisible ? "text" : "password"}
            value={password}
            onChange={(e) => onPasswordChange(e.target.value)}
            autoComplete="new-password"
            spellCheck={false}
            className="sketch-input min-w-0 flex-1 px-3 py-2 text-xs font-mono"
          />
          <button
            type="button"
            onClick={onTogglePasswordVisible}
            aria-pressed={passwordVisible}
            aria-label={
              passwordVisible
                ? t("settings.lanAuthHidePassword")
                : t("settings.lanAuthShowPassword")
            }
            title={
              passwordVisible
                ? t("settings.lanAuthHidePassword")
                : t("settings.lanAuthShowPassword")
            }
            className="sketch-btn shrink-0 gap-1.5 px-2.5 py-2 text-xs"
          >
            <Eye className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {validationErrorKey && (
        <p role="alert" className="text-[11px] text-destructive leading-relaxed">
          {t(validationErrorKey)}
        </p>
      )}
    </div>
  );
};

export interface LanAuthConfirmModalProps {
  isOpen: boolean;
  saving: boolean;
  username: string;
  password: string;
  passwordVisible: boolean;
  onUsernameChange: (value: string) => void;
  onPasswordChange: (value: string) => void;
  onTogglePasswordVisible: () => void;
  /** Persists `allow_lan: true` together with the credentials; resolves `true` on success. */
  onConfirm: () => Promise<boolean>;
  onCancel: () => void;
}

/**
 * WP-03: risk confirmation shown before LAN sharing is turned on. The proxy would listen on
 * all network interfaces, so both credentials are mandatory and "Enable" stays disabled until
 * they are complete.
 */
export const LanAuthConfirmModal: React.FC<LanAuthConfirmModalProps> = ({
  isOpen,
  saving,
  username,
  password,
  passwordVisible,
  onUsernameChange,
  onPasswordChange,
  onTogglePasswordVisible,
  onConfirm,
  onCancel,
}) => {
  const { t } = useTranslation();
  const validation = validateLanAuthCredentials(username, password);
  const confirmDisabled = saving || !canEnableLanSharing(username, password);

  const handleClose = () => {
    if (saving) return false;
    onCancel();
    return true;
  };

  const handleConfirm = async () => {
    if (confirmDisabled) return;
    await onConfirm();
  };

  return (
    <MobileSheet
      isOpen={isOpen}
      dismissDisabled={saving}
      onClose={handleClose}
      title={t("settings.lanAuthConfirmTitle")}
      subtitle={t("settings.lanAuthConfirmSubtitle")}
      icon={<ShieldAlert className="w-4 h-4 text-destructive" aria-hidden="true" />}
      size="md"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            disabled={saving}
            onClick={handleClose}
            className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs text-muted-foreground"
          >
            {t("common.cancel")}
          </button>
          <button
            type="button"
            disabled={confirmDisabled}
            onClick={() => void handleConfirm()}
            className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs"
          >
            {saving && <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />}
            <span>{t("settings.lanAuthConfirmEnable")}</span>
          </button>
        </div>
      }
    >
      <div className="space-y-3.5">
        <div className="sketch-banner-danger p-3 text-xs" role="alert">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{t("settings.lanAuthRiskWarning")}</span>
        </div>

        <LanAuthCredentialFields
          idPrefix="lan-auth-confirm"
          disabled={saving}
          username={username}
          password={password}
          passwordVisible={passwordVisible}
          validationErrorKey={lanAuthErrorKey(validation)}
          onUsernameChange={onUsernameChange}
          onPasswordChange={onPasswordChange}
          onTogglePasswordVisible={onTogglePasswordVisible}
        />
      </div>
    </MobileSheet>
  );
};
