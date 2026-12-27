import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  applySubscriptionRefresh, discardSubscriptionRefresh, previewSubscriptionRefresh,
  type SubscriptionRefreshPreview,
} from "../lib/ipc";
import { importSmartPayload } from "../lib/importPayload";

export interface SubscriptionReview {
  name: string;
  preview: SubscriptionRefreshPreview;
  decide: (approved: boolean) => void;
}

// Manual actions only. Imports of an existing URL can remove nodes just like
// the refresh button. Keep the server ticket out of React state and the DOM.
export function useSubscriptionRefresh() {
  const { t } = useTranslation();
  const [review, setReview] = useState<SubscriptionReview | null>(null);
  const active = useRef<SubscriptionReview | null>(null);
  const mounted = useRef(false);
  const tail = useRef<Promise<void>>();

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      active.current?.decide(false);
    };
  }, []);

  const confirm = (name: string, preview: SubscriptionRefreshPreview) =>
    new Promise<boolean>((resolve) => {
      const next: SubscriptionReview = {
        name, preview,
        decide(approved) {
          if (active.current !== next) return;
          active.current = null;
          if (mounted.current) setReview(null);
          resolve(approved);
        },
      };
      active.current = next;
      setReview(next);
    });

  const prepare = async (id: string, name: string) => {
    if (!mounted.current) return null;
    const { ticket, preview } = await previewSubscriptionRefresh(id);
    let consumed = false;
    try {
      if (!mounted.current) return null;
      // Never offer to wipe a subscription on an empty or unparseable response.
      if (!preview.added_count && !preview.updated_count && !preview.unchanged_count) {
        throw t("subscriptions.review.empty");
      }
      if (preview.high_impact && !await confirm(name, preview)) return null;
      if (!mounted.current) return null;
      consumed = true;
      return await applySubscriptionRefresh(ticket, preview.source_revision);
    } finally {
      if (!consumed) await discardSubscriptionRefresh(ticket).catch(() => {});
    }
  };

  // Serialize competing card actions so a second preview cannot replace the
  // visible decision or use a plan computed before the first one was applied.
  const refresh = (id: string, name: string) => {
    const run = () => prepare(id, name);
    const result = (tail.current ? tail.current.then(run) : run()).catch((error) => {
      if (!mounted.current) return null;
      if (error === "订阅或关联设置已更改，请重新预览") throw t("subscriptions.review.changed");
      if (error === "订阅预览已过期，请重新预览") throw t("subscriptions.review.expired");
      throw error;
    });
    tail.current = result.then(() => {}, () => {});
    return result;
  };

  return { review, refresh, importPayload: (text: string) => importSmartPayload(text, refresh) };
}
