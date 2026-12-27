import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertCircle, AlertTriangle, Loader2, Rss, ShieldAlert } from "./icons/SketchIcons";
import type { PendingDeepLink } from "../lib/ipc";
import { canConfirmDeepLink } from "../lib/deepLinkConfirm";
import { MobileSheet } from "./MobileSheet";

export interface DeepLinkConfirmModalProps {
  pending: PendingDeepLink | null;
  onConfirm: (pending: PendingDeepLink, allowInsecureHttp: boolean) => Promise<void>;
  onCancel: () => void;
}

export const DeepLinkConfirmModal: React.FC<DeepLinkConfirmModalProps> = ({
  pending,
  onConfirm,
  onCancel,
}) => {
  const { t } = useTranslation();
  const [allowInsecureHttp, setAllowInsecureHttp] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setAllowInsecureHttp(false);
    setErrorMsg(null);
  }, [pending?.ticket_id, pending?.url]);

  if (!pending) return null;

  const isHttp = pending.is_http;
  // WP-02: plain-HTTP links stay blocked until the insecure-HTTP checkbox is ticked.
  const confirmDisabled =
    submitting || !canConfirmDeepLink(pending, allowInsecureHttp);

  const handleClose = () => {
    if (submitting) return false;
    onCancel();
    return true;
  };

  const handleConfirm = async () => {
    if (confirmDisabled) return;
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await onConfirm(pending, isHttp && allowInsecureHttp);
    } catch {
      setErrorMsg(t("deepLink.importFailed"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <MobileSheet
      isOpen={pending !== null}
      onClose={handleClose}
      dismissDisabled={submitting}
      title={t("deepLink.confirmTitle")}
      subtitle={t("deepLink.confirmSubtitle")}
      icon={
        isHttp ? (
          <ShieldAlert className="w-4 h-4 text-destructive" aria-hidden="true" />
        ) : (
          <Rss className="w-4 h-4 text-primary" aria-hidden="true" />
        )
      }
      size="md"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            disabled={submitting}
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
            {submitting && <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />}
            <span>{t("deepLink.confirmImport")}</span>
          </button>
        </div>
      }
    >
      <div className="space-y-3.5">
        {errorMsg && (
          <div className="sketch-banner-danger p-3 text-xs" role="alert">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}

        {pending.existing_subscription_name && (
          <div
            role="note"
            className="sketch-card-flat flex items-start gap-2.5 p-3 text-xs border-[color:var(--sketch-amber)] bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)]"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              {t("deepLink.willUpdateExisting", {
                name: pending.existing_subscription_name,
              })}
            </span>
          </div>
        )}

        {pending.name && (
          <div>
            <p className="text-[11px] font-medium text-muted-foreground mb-1">
              {t("deepLink.nameLabel")}
            </p>
            <p className="sketch-card-flat px-3 py-2 text-xs font-medium text-foreground break-words">
              {pending.name}
            </p>
          </div>
        )}

        <div>
          <p className="text-[11px] font-medium text-muted-foreground mb-1">
            {t("deepLink.urlLabel")}
          </p>
          <p className="sketch-card-flat px-3 py-2 text-[11px] font-mono text-foreground break-all select-all">
            {pending.display_url}
          </p>
          {(pending.display_url.endsWith("/***") || pending.display_url !== pending.url) && (
            <p className="text-[11px] text-muted-foreground mt-1">
              {t("deepLink.maskedHint")}
            </p>
          )}
        </div>

        {isHttp && (
          <div className="space-y-2.5">
            <div className="sketch-banner-danger p-3 text-xs" role="alert">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{t("subscriptions.insecureHttpWarning")}</span>
            </div>
            <label className="flex items-start gap-2.5 rounded-sketch-control border border-destructive/45 bg-secondary/30 px-3 py-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={allowInsecureHttp}
                onChange={(e) => setAllowInsecureHttp(e.target.checked)}
                className="h-4 w-4 mt-0.5 accent-destructive shrink-0"
              />
              <span className="text-xs text-foreground leading-snug">
                {t("subscriptions.allowInsecureHttp")}
              </span>
            </label>
          </div>
        )}
      </div>
    </MobileSheet>
  );
};
