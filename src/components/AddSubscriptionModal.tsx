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
  const [updateIntervalMins, setUpdateIntervalMins] = useState<number>(1440);
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    if (initialSub) {
      setName(initialSub.name);
      setUrl(initialSub.url);
      setUserAgent(initialSub.user_agent ?? "clash.meta");
      setUpdateIntervalMins(initialSub.update_interval_mins ?? 1440);
    } else {
      setName("");
      setUrl("");
      setUserAgent("clash.meta");
      setUpdateIntervalMins(1440);
    }
    setErrorMsg(null);
  }, [isOpen, initialSub]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) {
      setErrorMsg(t("subscriptions.urlRequired"));
      return;
    }

    setLoading(true);
    setErrorMsg(null);
    try {
      const sub: Subscription = initialSub
        ? {
            ...initialSub,
            name: name.trim() || initialSub.name,
            url: url.trim(),
            user_agent: userAgent.trim() ? userAgent.trim() : null,
            update_interval_mins: updateIntervalMins > 0 ? updateIntervalMins : 1440,
          }
        : {
            id: `sub-${Date.now()}`,
            name: name.trim() || `Sub-${new Date().toLocaleDateString()}`,
            url: url.trim(),
            enabled: true,
            user_agent: userAgent.trim() ? userAgent.trim() : null,
            update_interval_mins: updateIntervalMins > 0 ? updateIntervalMins : 1440,
            use_proxy: false,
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
              {t("subscriptions.updateInterval")}
            </label>
            <input
              type="number"
              min={10}
              value={updateIntervalMins}
              onChange={(e) => setUpdateIntervalMins(Number(e.target.value))}
              className="w-full min-h-[44px] md:min-h-[38px] rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
            />
          </div>
        </div>
      </form>
    </MobileSheet>
  );
};
