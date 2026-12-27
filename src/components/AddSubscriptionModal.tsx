import React, { useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Rss, AlertCircle, AlertTriangle } from "./icons/SketchIcons";
import { upsertSubscription, type Subscription } from "../lib/ipc";
import { MobileSheet } from "./MobileSheet";

interface AddSubscriptionModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (sub: Subscription) => void;
  initialSub?: Subscription | null;
}

type RefreshMode = "manual" | "startup" | "interval";

const DEFAULT_PERIODIC_MINS = 1440;
const MIN_PERIODIC_MINS = 10;

function isHttpUrl(raw: string): boolean {
  return /^http:\/\//i.test(raw.trim());
}

function parseRefreshPolicy(raw: number | null | undefined): {
  mode: RefreshMode;
  intervalMins: number;
} {
  if (raw === 1) {
    return { mode: "startup", intervalMins: DEFAULT_PERIODIC_MINS };
  }
  if (typeof raw === "number" && raw >= MIN_PERIODIC_MINS) {
    return { mode: "interval", intervalMins: raw };
  }
  if (typeof raw === "number" && raw > 1) {
    return { mode: "interval", intervalMins: MIN_PERIODIC_MINS };
  }
  return { mode: "manual", intervalMins: DEFAULT_PERIODIC_MINS };
}

export const AddSubscriptionModal: React.FC<AddSubscriptionModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  initialSub = null,
}) => {
  const { t } = useTranslation();
  const formId = useId();
  const isEditing = initialSub !== null;
  const [name, setName] = useState<string>("");
  const [url, setUrl] = useState<string>("");
  const [userAgent, setUserAgent] = useState<string>("clash.meta");
  const [refreshMode, setRefreshMode] = useState<RefreshMode>("manual");
  const [updateIntervalMins, setUpdateIntervalMins] = useState<number>(DEFAULT_PERIODIC_MINS);
  const [useProxy, setUseProxy] = useState<boolean>(false);
  const [allowInsecureHttp, setAllowInsecureHttp] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const isInsecureHttp = isHttpUrl(url);

  useEffect(() => {
    if (!isOpen) return;
    if (initialSub) {
      setName(initialSub.name);
      setUrl(initialSub.url);
      setUserAgent(initialSub.user_agent ?? "clash.meta");
      const policy = parseRefreshPolicy(initialSub.update_interval_mins);
      setRefreshMode(policy.mode);
      setUpdateIntervalMins(policy.intervalMins);
      setUseProxy(Boolean(initialSub.use_proxy));
      setAllowInsecureHttp(
        isHttpUrl(initialSub.url) && Boolean(initialSub.allow_insecure_http)
      );
    } else {
      setName("");
      setUrl("");
      setUserAgent("clash.meta");
      setRefreshMode("manual");
      setUpdateIntervalMins(DEFAULT_PERIODIC_MINS);
      setUseProxy(false);
      setAllowInsecureHttp(false);
    }
    setErrorMsg(null);
  }, [isOpen, initialSub]);

  const handleUrlChange = (nextUrl: string) => {
    setUrl(nextUrl);
    if (url.trim() !== nextUrl.trim()) {
      setAllowInsecureHttp(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (loading) return;
    if (!url.trim()) {
      setErrorMsg(t("subscriptions.urlRequired"));
      return;
    }
    if (isInsecureHttp && !allowInsecureHttp) {
      setErrorMsg(t("subscriptions.insecureHttpRequired"));
      return;
    }

    const resolvedInterval =
      refreshMode === "manual"
        ? 0
        : refreshMode === "startup"
        ? 1
        : Math.max(
            MIN_PERIODIC_MINS,
            Number.isFinite(updateIntervalMins)
              ? Math.floor(updateIntervalMins)
              : DEFAULT_PERIODIC_MINS
          );

    setLoading(true);
    setErrorMsg(null);
    try {
      const sub: Subscription = initialSub
        ? {
            ...initialSub,
            name: name.trim() || initialSub.name,
            url: url.trim(),
            user_agent: userAgent.trim() ? userAgent.trim() : null,
            update_interval_mins: resolvedInterval,
            use_proxy: useProxy,
            allow_insecure_http: isInsecureHttp ? allowInsecureHttp : false,
          }
        : {
            id: `sub-${Date.now()}`,
            name: name.trim() || `${t("proxies.defaultSubscriptionName")} ${new Date().toLocaleDateString()}`,
            url: url.trim(),
            enabled: true,
            user_agent: userAgent.trim() ? userAgent.trim() : null,
            update_interval_mins: resolvedInterval,
            use_proxy: useProxy,
            updated_at: null,
            upload: null,
            download: null,
            total: null,
            expire: null,
            home_url: null,
            sort_order: 0,
            allow_insecure_http: isInsecureHttp ? allowInsecureHttp : false,
          };

      const saved = await upsertSubscription(sub);
      onSuccess(saved);
      onClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <MobileSheet
      isOpen={isOpen}
      dismissDisabled={loading}
      onClose={onClose}
      title={isEditing ? t("subscriptions.editSub") : t("subscriptions.addSub")}
      icon={<Rss className="w-4 h-4 text-primary" />}
      size="md"
      footer={
        <div className="flex justify-end gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={onClose}
            className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs text-muted-foreground"
          >
            {t("common.cancel")}
          </button>
          <button
            type="submit"
            form={formId}
            disabled={loading || (isInsecureHttp && !allowInsecureHttp)}
            className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs"
          >
            {loading ? t("common.loading") : isEditing ? t("common.save") : t("common.add")}
          </button>
        </div>
      }
    >
      <form id={formId} onSubmit={handleSubmit} className="space-y-4">
        {errorMsg && (
          <div className="sketch-banner-danger p-3 text-xs">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}

        <div>
          <label htmlFor={`${formId}-name`} className="block text-xs font-medium text-muted-foreground mb-1">
            {t("subscriptions.subName")}
          </label>
          <input
            type="text"
            id={`${formId}-name`}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t("nodeForm.subscriptionName")}
            className="sketch-input w-full min-h-[44px] md:min-h-[38px] text-xs"
          />
        </div>

        <div>
          <label htmlFor={`${formId}-url`} className="block text-xs font-medium text-muted-foreground mb-1">
            {t("subscriptions.subUrl")} *
          </label>
          <input
            type="url"
            required
            id={`${formId}-url`}
            value={url}
            onChange={(e) => handleUrlChange(e.target.value)}
            placeholder="https://example.com/api/v1/client/subscribe?token=..."
            className="sketch-input w-full min-h-[44px] md:min-h-[38px] text-xs font-mono"
          />
        </div>

        {isInsecureHttp && (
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

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor={`${formId}-userAgent`} className="block text-xs font-medium text-muted-foreground mb-1">
              {t("subscriptions.userAgent")}
            </label>
            <input
              type="text"
              id={`${formId}-userAgent`}
              value={userAgent}
              onChange={(e) => setUserAgent(e.target.value)}
              placeholder="clash.meta / sing-box"
              className="sketch-input w-full min-h-[44px] md:min-h-[38px] text-xs"
            />
          </div>
          <div>
            <label htmlFor={`${formId}-refreshMode`} className="block text-xs font-medium text-muted-foreground mb-1">
              {t("subscriptions.refreshMode")}
            </label>
            <select
              id={`${formId}-refreshMode`}
              value={refreshMode}
              onChange={(e) => setRefreshMode(e.target.value as RefreshMode)}
              className="sketch-input w-full min-h-[44px] md:min-h-[38px] text-xs"
            >
              <option value="manual">{t("subscriptions.refreshManual")}</option>
              <option value="startup">{t("subscriptions.refreshOnStartup")}</option>
              <option value="interval">{t("subscriptions.refreshPeriodic")}</option>
            </select>
          </div>
        </div>

        {refreshMode === "interval" && (
          <div>
            <label htmlFor={`${formId}-updateIntervalMins`} className="block text-xs font-medium text-muted-foreground mb-1">
              {t("subscriptions.updateInterval")}
            </label>
            <input
              type="number"
              min={MIN_PERIODIC_MINS}
              id={`${formId}-updateIntervalMins`}
              value={updateIntervalMins}
              onChange={(e) => setUpdateIntervalMins(Number(e.target.value))}
              className="sketch-input w-full min-h-[44px] md:min-h-[38px] text-xs"
            />
          </div>
        )}

        <label className="flex items-center justify-between gap-3 rounded-sketch-control border border-ink/30 bg-secondary/30 px-3 py-2.5 cursor-pointer">
          <span className="text-xs text-foreground">{t("subscriptions.useProxy")}</span>
          <input
            type="checkbox"
            checked={useProxy}
            onChange={(e) => setUseProxy(e.target.checked)}
            className="h-4 w-4 accent-primary"
          />
        </label>
      </form>
    </MobileSheet>
  );
};
