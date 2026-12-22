import React, { useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Rss, AlertCircle } from "lucide-react";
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
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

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
    } else {
      setName("");
      setUrl("");
      setUserAgent("clash.meta");
      setRefreshMode("manual");
      setUpdateIntervalMins(DEFAULT_PERIODIC_MINS);
      setUseProxy(false);
    }
    setErrorMsg(null);
  }, [isOpen, initialSub]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) {
      setErrorMsg(t("subscriptions.urlRequired"));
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
          }
        : {
            id: `sub-${Date.now()}`,
            name: name.trim() || `Sub-${new Date().toLocaleDateString()}`,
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
      onClose={onClose}
      title={isEditing ? t("subscriptions.editSub") : t("subscriptions.addSub")}
      icon={<Rss className="w-4 h-4 text-primary" />}
      size="md"
      footer={
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors"
          >
            {t("common.cancel")}
          </button>
          <button
            type="submit"
            form={formId}
            disabled={loading}
            className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50 transition-colors"
          >
            {loading ? t("common.loading") : isEditing ? t("common.save") : t("common.add")}
          </button>
        </div>
      }
    >
      <form id={formId} onSubmit={handleSubmit} className="space-y-4">
        {errorMsg && (
          <div className="p-3 rounded-xl bg-destructive/10 border border-destructive/20 text-destructive text-xs flex items-start gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}

        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {t("subscriptions.subName")}
          </label>
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. My Provider VIP"
            className="w-full min-h-[44px] md:min-h-[38px] rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-primary"
          />
        </div>

        <div>
          <label className="block text-xs font-medium text-muted-foreground mb-1">
            {t("subscriptions.subUrl")} *
          </label>
          <input
            type="url"
            required
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com/api/v1/client/subscribe?token=..."
            className="w-full min-h-[44px] md:min-h-[38px] rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-primary"
          />
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("subscriptions.userAgent")}
            </label>
            <input
              type="text"
              value={userAgent}
              onChange={(e) => setUserAgent(e.target.value)}
              placeholder="clash.meta / sing-box"
              className="w-full min-h-[44px] md:min-h-[38px] rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-primary"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("subscriptions.refreshMode")}
            </label>
            <select
              value={refreshMode}
              onChange={(e) => setRefreshMode(e.target.value as RefreshMode)}
              className="w-full min-h-[44px] md:min-h-[38px] rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
            >
              <option value="manual">{t("subscriptions.refreshManual")}</option>
              <option value="startup">{t("subscriptions.refreshOnStartup")}</option>
              <option value="interval">{t("subscriptions.refreshPeriodic")}</option>
            </select>
          </div>
        </div>

        {refreshMode === "interval" && (
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {t("subscriptions.updateInterval")}
            </label>
            <input
              type="number"
              min={MIN_PERIODIC_MINS}
              value={updateIntervalMins}
              onChange={(e) => setUpdateIntervalMins(Number(e.target.value))}
              className="w-full min-h-[44px] md:min-h-[38px] rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
            />
          </div>
        )}

        <label className="flex items-center justify-between gap-3 rounded-xl bg-secondary/30 border border-border/60 px-3 py-2.5 cursor-pointer">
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
