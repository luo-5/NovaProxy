import React, { useEffect, useMemo, useRef, useState } from "react";
import { usePageVisibility } from "../../hooks/usePageVisibility";
import { useTranslation } from "react-i18next";
import { toast } from "../../lib/toastStore";
import { writeClipboardText } from "../../lib/clipboard";
import {
  getAppSettings, listNodes, listSubscriptions, deleteSubscription, refreshSubscription,
  importConfigContent, scanScreenQr, scanMobileQr, pickMobileQrImage, upsertSubscription,
  type Subscription,
} from "../../lib/ipc";
import { readClipboardText } from "../../lib/clipboard";
import { importSmartPayload } from "../../lib/importPayload";
import { useAppStore } from "../../stores/appStore";
import { resolveActiveNode } from "../../lib/listHelpers";
import { useDraftingKicker, useIsMoonlitSketch, useIsV10Clean } from "../../components/SkinDecor";

export function useSubscriptions() {
  const { t } = useTranslation();
  const isPageVisible = usePageVisibility();
  const { setActiveNode, setAppSettings, platformInfo } = useAppStore();
  const isMoonlit = useIsMoonlitSketch();
  const isV10Clean = useIsV10Clean();
  const pageKicker = useDraftingKicker("FIG. 03 / FEED REGISTRY", "PLATE — 03 · SUBSCRIPTIONS");

  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [updatingAll, setUpdatingAll] = useState<boolean>(false);
  const [updateAllProgress, setUpdateAllProgress] = useState<{
    done: number;
    total: number;
    failed: number;
  } | null>(null);
  const [updatingIds, setUpdatingIds] = useState<Set<string>>(new Set());
  const [isAddOpen, setIsAddOpen] = useState<boolean>(false);
  const [editingSub, setEditingSub] = useState<Subscription | null>(null);
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [loadError, setLoadError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const fetchSeqRef = useRef<number>(0);
  const mountedRef = useRef(false);

  const fetchSubs = async () => {
    if (!mountedRef.current) return;
    const seq = ++fetchSeqRef.current;
    try {
      setLoadError(null);
      const list = await listSubscriptions();
      if (mountedRef.current && fetchSeqRef.current === seq) {
        setSubscriptions(list);
      }
    } catch (err) {
      if (mountedRef.current && fetchSeqRef.current === seq) {
        setLoadError(String(err));
      }
    } finally {
      if (mountedRef.current && fetchSeqRef.current === seq) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    if (!isPageVisible) return;
    mountedRef.current = true;
    void fetchSubs();
    const onUpdated = () => {
      void fetchSubs();
    };
    window.addEventListener("novaproxy:subscriptions-updated", onUpdated);
    return () => {
      mountedRef.current = false;
      fetchSeqRef.current += 1;
      window.removeEventListener("novaproxy:subscriptions-updated", onUpdated);
    };
  }, [isPageVisible]);

  const showToast = (msg: string, tone: "info" | "success" | "warn" | "error" = "info") => {
    toast.show({ message: msg, tone });
  };

  const handleCopySubUrl = (url: string) => {
    void writeClipboardText(url)
      .then(() => showToast(t("subscriptions.urlCopied"), "success"))
      .catch(() => showToast(t("common.clipboardUnavailable"), "warn"));
  };

  const filteredSubscriptions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return subscriptions;
    return subscriptions.filter((sub) =>
      sub.name.toLowerCase().includes(q) || sub.url.toLowerCase().includes(q)
    );
  }, [subscriptions, searchQuery]);

  const syncActiveNodeFromDb = async () => {
    try {
      const previous = useAppStore.getState().appSettings;
      const [freshSettings, allNodes] = await Promise.all([
        getAppSettings().catch(() => null),
        listNodes().catch(() => null),
      ]);
      if (freshSettings && useAppStore.getState().appSettings === previous) {
        setAppSettings(freshSettings);
      }
      if (allNodes) {
        const { appSettings, coreStatus } = useAppStore.getState();
        setActiveNode(resolveActiveNode(allNodes, appSettings?.active_node_id, coreStatus));
      }
    } catch {
      // ignore transient store sync failure
    }
  };

  // Update single subscription
  const handleRefreshSub = async (id: string) => {
    if (updatingIds.has(id)) return;
    setUpdatingIds((prev) => new Set(prev).add(id));
    try {
      const report = await refreshSubscription(id);
      await Promise.all([fetchSubs(), syncActiveNodeFromDb()]);
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(t("subscriptions.subUpdatedCount", { count: report.nodes.length }));
    } catch (err) {
      showToast(t("subscriptions.subUpdateFailed", { err: String(err) }));
    } finally {
      setUpdatingIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  // Update all subscriptions
  const handleUpdateAll = async () => {
    if (updatingAll || subscriptions.length === 0) return;
    const targets = subscriptions.filter(
      (sub) => sub.enabled && !sub.url.toLowerCase().startsWith("local://")
    );
    if (targets.length === 0) {
      showToast(t("subscriptions.noUpdatableSubs"));
      return;
    }
    setUpdatingAll(true);
    setUpdateAllProgress({ done: 0, total: targets.length, failed: 0 });
    let totalImported = 0;
    let succeededCount = 0;
    let failedCount = 0;
    let doneCount = 0;
    try {
      for (const sub of targets) {
        try {
          const report = await refreshSubscription(sub.id);
          totalImported += report.nodes.length;
          succeededCount += 1;
        } catch {
          failedCount += 1;
        } finally {
          doneCount += 1;
          setUpdateAllProgress({
            done: doneCount,
            total: targets.length,
            failed: failedCount,
          });
        }
      }
      await Promise.all([fetchSubs(), syncActiveNodeFromDb()]);
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(
        t("subscriptions.allSubsUpdatedDetailed", {
          updated: succeededCount,
          total: targets.length,
          nodes: totalImported,
          failed: failedCount,
        })
      );
    } finally {
      setUpdatingAll(false);
      setUpdateAllProgress(null);
    }
  };

  // Delete subscription
  const handleConfirmDeleteSub = async () => {
    if (!pendingDeleteId) return;
    const id = pendingDeleteId;
    try {
      await deleteSubscription(id);
      setSubscriptions((prev) => prev.filter((s) => s.id !== id));
      await syncActiveNodeFromDb();
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(t("subscriptions.subDeleted"));
    } catch (err) {
      showToast(String(err), "error");
    } finally {
      setPendingDeleteId(null);
    }
  };

  // Import from clipboard
  const handleImportClipboard = async () => {
    try {
      const text = await readClipboardText();
      if (!text.trim()) {
        showToast(t("common.clipboardEmpty"));
        return;
      }
      const outcome = await importSmartPayload(text);
      if (outcome.kind === "pending_deep_link") {
        showToast(t("deepLink.pendingConfirmation"));
        return;
      }
      await syncActiveNodeFromDb();
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? t("proxies.defaultSubscriptionName"),
              count: outcome.count,
            })
          : t("subscriptions.importSuccess", { count: outcome.count })
      );
    } catch (err) {
      showToast(t("subscriptions.importFailed", { err: String(err) }));
    }
  };

  // Mobile camera QR scan
  const handleScanMobileQr = async () => {
    try {
      const res = await scanMobileQr();
      if (res.cancelled || !res.content.trim()) {
        return;
      }
      const outcome = await importSmartPayload(res.content);
      if (outcome.kind === "pending_deep_link") {
        showToast(t("deepLink.pendingConfirmation"));
        return;
      }
      await syncActiveNodeFromDb();
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? t("proxies.defaultSubscriptionName"),
              count: outcome.count,
            })
          : t("subscriptions.importSuccess", { count: outcome.count })
      );
    } catch (err) {
      showToast(t("subscriptions.scanFailed", { err: String(err) }));
    }
  };

  // Mobile gallery QR image decode
  const handlePickMobileQrImage = async () => {
    try {
      const res = await pickMobileQrImage();
      if (res.cancelled || !res.content.trim()) {
        return;
      }
      const outcome = await importSmartPayload(res.content);
      if (outcome.kind === "pending_deep_link") {
        showToast(t("deepLink.pendingConfirmation"));
        return;
      }
      await syncActiveNodeFromDb();
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? t("proxies.defaultSubscriptionName"),
              count: outcome.count,
            })
          : t("subscriptions.importSuccess", { count: outcome.count })
      );
    } catch (err) {
      showToast(t("subscriptions.scanFailed", { err: String(err) }));
    }
  };

  // Scan screen QR (desktop)
  const handleScanScreenQr = async () => {
    try {
      const found = await scanScreenQr();
      if (found.length === 0) {
        showToast(t("subscriptions.noQrDetected"));
        return;
      }
      let count = 0;
      let pendingCount = 0;
      for (const text of found) {
        const outcome = await importSmartPayload(text).catch(() => null);
        if (!outcome) continue;
        if (outcome.kind === "pending_deep_link") pendingCount += 1;
        else count += outcome.count;
      }
      if (count > 0) {
        await syncActiveNodeFromDb();
        window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      }
      if (count > 0 || pendingCount === 0) {
        showToast(t("subscriptions.scanComplete", { count }));
      } else {
        showToast(t("deepLink.pendingConfirmation"));
      }
    } catch (err) {
      showToast(t("subscriptions.scanFailed", { err: String(err) }));
    }
  };

  // Import from local file(s)
  const handleLocalFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (files.length === 0) return;
    let totalNodes = 0;
    let importedFiles = 0;
    let failedErr: unknown = null;
    try {
      for (const file of files) {
        const text = await file.text();
        const res = await importConfigContent(file.name, text);
        totalNodes += res.report.nodes.length;
        importedFiles += 1;
      }
    } catch (err) {
      failedErr = err;
    } finally {
      if (importedFiles > 0) {
        await Promise.all([fetchSubs(), syncActiveNodeFromDb()]);
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      }
    }
    if (failedErr) {
      showToast(t("subscriptions.importFailed", { err: String(failedErr) }), "error");
    } else if (importedFiles > 0) {
      showToast(t("subscriptions.importSuccess", { count: totalNodes }));
    }
  };

  // Toggle subscription enabled
  const handleToggleSubEnabled = async (sub: Subscription) => {
    try {
      const updated = { ...sub, enabled: !sub.enabled };
      await upsertSubscription(updated);
      setSubscriptions((prev) =>
        prev.map((s) => (s.id === sub.id ? updated : s))
      );
    } catch (err) {
      showToast(String(err));
    }
  };

  return {
    t, platformInfo, isMoonlit, isV10Clean, pageKicker, subscriptions, loading,
    updatingAll, updateAllProgress, updatingIds, isAddOpen, setIsAddOpen, editingSub,
    setEditingSub, pendingDeleteId, setPendingDeleteId, searchQuery, setSearchQuery,
    loadError, fileInputRef, fetchSubs, showToast, handleCopySubUrl, filteredSubscriptions,
    handleRefreshSub, handleUpdateAll, handleConfirmDeleteSub, handleImportClipboard,
    handleScanMobileQr, handlePickMobileQrImage, handleScanScreenQr, handleLocalFileChange,
    handleToggleSubEnabled,
  } as const;
}

export type SubscriptionsState = ReturnType<typeof useSubscriptions>;
