import React, { lazy, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Rss,
  Plus,
  RefreshCw,
  Clipboard,
  QrCode,
  Trash2,
  Calendar,
  HardDrive,
  FileUp,
  Image as ImageIcon,
  Pencil,
} from "lucide-react";
import {
  getAppSettings,
  listNodes,
  listSubscriptions,
  deleteSubscription,
  refreshSubscription,
  importConfigContent,
  scanScreenQr,
  scanMobileQr,
  pickMobileQrImage,
  upsertSubscription,
  type Subscription,
} from "../lib/ipc";
import { readClipboardText } from "../lib/clipboard";
import { importSmartPayload } from "../lib/importPayload";
import { useAppStore } from "../stores/appStore";
import { formatBytes, formatRelativeTime } from "../lib/utils";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { ConfirmSheet } from "../components/MobileSheet";
import { LazyModalBoundary } from "../components/LazyModalBoundary";

const AddSubscriptionModal = lazy(() =>
  import("../components/AddSubscriptionModal").then((m) => ({
    default: m.AddSubscriptionModal,
  }))
);

export const Subscriptions: React.FC = () => {
  const { t } = useTranslation();
  const { activeNode, setActiveNode, setAppSettings, platformInfo } = useAppStore();

  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [updatingAll, setUpdatingAll] = useState<boolean>(false);
  const [updatingIds, setUpdatingIds] = useState<Set<string>>(new Set());
  const [isAddOpen, setIsAddOpen] = useState<boolean>(false);
  const [editingSub, setEditingSub] = useState<Subscription | null>(null);
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const fetchSubs = async () => {
    try {
      setLoadError(null);
      const list = await listSubscriptions();
      setSubscriptions(list);
    } catch (err) {
      setLoadError(String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSubs();
    const onUpdated = () => {
      fetchSubs();
    };
    window.addEventListener("novaproxy:subscriptions-updated", onUpdated);
    return () => {
      window.removeEventListener("novaproxy:subscriptions-updated", onUpdated);
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const showToast = (msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg(null);
      toastTimerRef.current = null;
    }, 3000);
  };

  const syncActiveNodeFromDb = async () => {
    try {
      const [freshSettings, allNodes] = await Promise.all([
        getAppSettings().catch(() => null),
        listNodes().catch(() => null),
      ]);
      if (freshSettings) setAppSettings(freshSettings);
      if (allNodes) {
        const targetId = freshSettings?.active_node_id?.trim() || "";
        const matched = targetId
          ? allNodes.find((n) => n.id === targetId) ??
            allNodes.find((n) => n.name.trim() === targetId) ??
            null
          : allNodes[0] ?? null;
        setActiveNode(matched);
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
    setUpdatingAll(true);
    let totalImported = 0;
    let failedCount = 0;
    try {
      for (const sub of subscriptions) {
        if (!sub.enabled) continue;
        if (sub.url.toLowerCase().startsWith("local://")) continue;
        try {
          const report = await refreshSubscription(sub.id);
          totalImported += report.nodes.length;
        } catch {
          failedCount += 1;
        }
      }
      await Promise.all([fetchSubs(), syncActiveNodeFromDb()]);
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(
        t("subscriptions.allSubsUpdated", { count: totalImported, failed: failedCount })
      );
    } finally {
      setUpdatingAll(false);
    }
  };

  // Delete subscription
  const handleConfirmDeleteSub = async () => {
    if (!pendingDeleteId) return;
    const id = pendingDeleteId;
    try {
      await deleteSubscription(id);
      setSubscriptions((prev) => prev.filter((s) => s.id !== id));
      if (activeNode?.subscription_id === id) {
        const [freshSettings, remainingNodes] = await Promise.all([
          getAppSettings().catch(() => null),
          listNodes().catch(() => []),
        ]);
        if (freshSettings) setAppSettings(freshSettings);
        const replacement =
          freshSettings?.active_node_id
            ? remainingNodes.find((n) => n.id === freshSettings.active_node_id) ?? null
            : null;
        setActiveNode(replacement);
      }
      showToast(t("subscriptions.subDeleted"));
    } catch (err) {
      showToast(String(err));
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
      await fetchSubs();
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? "Subscription",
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
      await fetchSubs();
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? "Subscription",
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
      await fetchSubs();
      window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
      window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      showToast(
        outcome.kind === "subscription"
          ? t("subscriptions.subImportedCount", {
              name: outcome.subscriptionName ?? "Subscription",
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
      for (const text of found) {
        const outcome = await importSmartPayload(text).catch(() => null);
        if (outcome) count += outcome.count;
      }
      if (count > 0) {
        await fetchSubs();
        window.dispatchEvent(new CustomEvent("novaproxy:subscriptions-updated"));
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
      }
      showToast(t("subscriptions.scanComplete", { count }));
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
    try {
      for (const file of files) {
        const text = await file.text();
        const res = await importConfigContent(file.name, text);
        totalNodes += res.report.nodes.length;
        importedFiles += 1;
      }
      if (importedFiles > 0) {
        await Promise.all([fetchSubs(), syncActiveNodeFromDb()]);
        window.dispatchEvent(new CustomEvent("novaproxy:nodes-updated"));
        showToast(t("subscriptions.importSuccess", { count: totalNodes }));
      }
    } catch (err) {
      showToast(t("subscriptions.importFailed", { err: String(err) }));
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

  return (
    <div className="p-3.5 md:p-8 max-w-5xl mx-auto space-y-3.5 md:space-y-6">
      <MobileHeaderActions>
        <button
          type="button"
          disabled={updatingAll || subscriptions.length === 0}
          onClick={handleUpdateAll}
          aria-label={updatingAll ? t("subscriptions.updating") : t("subscriptions.updateAll")}
          className="icon-hit-expand flex items-center justify-center w-8 h-8 rounded-lg bg-secondary text-secondary-foreground hover:bg-secondary/80 transition-colors disabled:opacity-50"
        >
          <RefreshCw className={`w-4 h-4 text-primary ${updatingAll ? "animate-spin" : ""}`} />
        </button>
        <button
          type="button"
          onClick={() => setIsAddOpen(true)}
          aria-label={t("subscriptions.addSub")}
          className="icon-hit-expand flex items-center justify-center gap-1 px-2.5 h-8 rounded-lg bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium transition-colors shadow-sm"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>{t("common.add")}</span>
        </button>
      </MobileHeaderActions>

      <input
        ref={fileInputRef}
        type="file"
        accept=".yaml,.yml,.json,.conf,.txt"
        multiple
        onChange={handleLocalFileChange}
        className="hidden"
      />

      {/* Toast Notification */}
      {toastMsg && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-16 md:bottom-6 right-4 md:right-6 z-50 px-4 py-2.5 rounded-xl bg-card border border-border text-foreground shadow-2xl text-xs font-medium animate-in fade-in slide-in-from-bottom-2"
        >
          {toastMsg}
        </div>
      )}

      {loadError && (
        <div
          role="alert"
          className="p-3 rounded-xl bg-destructive/10 border border-destructive/25 text-destructive text-xs flex items-center justify-between gap-3"
        >
          <span>{t("common.loadFailed", { err: loadError })}</span>
          <button
            type="button"
            onClick={() => void fetchSubs()}
            className="px-2.5 py-1 rounded-lg bg-destructive/15 hover:bg-destructive/25 font-medium shrink-0"
          >
            {t("common.retry")}
          </button>
        </div>
      )}

      {/* Mobile Quick Import Bar (2x2) */}
      <div className="grid grid-cols-2 gap-2.5 md:hidden">
        <button
          type="button"
          onClick={handleImportClipboard}
          className="min-h-[44px] flex items-center justify-center gap-2 px-3 py-2 bg-card border border-border text-foreground text-xs font-medium rounded-xl hover:bg-secondary/60 active:scale-[0.99] transition-all shadow-sm"
        >
          <Clipboard className="w-4 h-4 text-primary shrink-0" />
          <span className="truncate">{t("subscriptions.importClipboard")}</span>
        </button>
        <button
          type="button"
          onClick={handleScanMobileQr}
          className="min-h-[44px] flex items-center justify-center gap-2 px-3 py-2 bg-card border border-border text-foreground text-xs font-medium rounded-xl hover:bg-secondary/60 active:scale-[0.99] transition-all shadow-sm"
        >
          <QrCode className="w-4 h-4 text-sky-500 shrink-0" />
          <span className="truncate">{t("subscriptions.scanQrCamera")}</span>
        </button>
        <button
          type="button"
          onClick={handlePickMobileQrImage}
          className="min-h-[44px] flex items-center justify-center gap-2 px-3 py-2 bg-card border border-border text-foreground text-xs font-medium rounded-xl hover:bg-secondary/60 active:scale-[0.99] transition-all shadow-sm"
        >
          <ImageIcon className="w-4 h-4 text-violet-500 shrink-0" />
          <span className="truncate">{t("subscriptions.pickQrImage")}</span>
        </button>
        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="min-h-[44px] flex items-center justify-center gap-2 px-3 py-2 bg-card border border-border text-foreground text-xs font-medium rounded-xl hover:bg-secondary/60 active:scale-[0.99] transition-all shadow-sm"
        >
          <FileUp className="w-4 h-4 text-amber-500 shrink-0" />
          <span className="truncate">{t("subscriptions.importLocalFile")}</span>
        </button>
      </div>

      {/* Header */}
      <div className="hidden md:flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold">{t("subscriptions.title")}</h2>
          <p className="text-xs text-muted-foreground">{t("subscriptions.subtitle")}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-secondary text-secondary-foreground text-xs font-medium rounded-xl hover:bg-secondary/80 transition-colors"
          >
            <FileUp className="w-3.5 h-3.5" />
            <span>{t("subscriptions.importLocalFile")}</span>
          </button>

          <button
            onClick={handleImportClipboard}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-secondary text-secondary-foreground text-xs font-medium rounded-xl hover:bg-secondary/80 transition-colors"
          >
            <Clipboard className="w-3.5 h-3.5" />
            <span>{t("subscriptions.importClipboard")}</span>
          </button>

          {(platformInfo?.supports_screen_qr ?? true) && (
            <button
              type="button"
              onClick={handleScanScreenQr}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-secondary text-secondary-foreground text-xs font-medium rounded-xl hover:bg-secondary/80 transition-colors"
            >
              <QrCode className="w-3.5 h-3.5" />
              <span>{t("subscriptions.scanQr")}</span>
            </button>
          )}

          {platformInfo?.is_mobile && (
            <>
              <button
                type="button"
                onClick={handleScanMobileQr}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-secondary text-secondary-foreground text-xs font-medium rounded-xl hover:bg-secondary/80 transition-colors"
              >
                <QrCode className="w-3.5 h-3.5 text-sky-500" />
                <span>{t("subscriptions.scanQrCamera")}</span>
              </button>
              <button
                type="button"
                onClick={handlePickMobileQrImage}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-secondary text-secondary-foreground text-xs font-medium rounded-xl hover:bg-secondary/80 transition-colors"
              >
                <ImageIcon className="w-3.5 h-3.5 text-violet-500" />
                <span>{t("subscriptions.pickQrImage")}</span>
              </button>
            </>
          )}

          <button
            disabled={updatingAll || subscriptions.length === 0}
            onClick={handleUpdateAll}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-secondary text-secondary-foreground text-xs font-medium rounded-xl hover:bg-secondary/80 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-primary ${updatingAll ? "animate-spin" : ""}`} />
            <span>{updatingAll ? t("subscriptions.updating") : t("subscriptions.updateAll")}</span>
          </button>

          <button
            onClick={() => setIsAddOpen(true)}
            className="flex items-center gap-1.5 px-3.5 py-1.5 bg-primary text-primary-foreground text-xs font-medium rounded-xl hover:bg-primary/90 transition-colors shadow-sm"
          >
            <Plus className="w-4 h-4" />
            <span>{t("subscriptions.addSub")}</span>
          </button>
        </div>
      </div>

      {/* Subscription Cards */}
      {loading ? (
        <div className="p-12 text-center text-xs text-muted-foreground">
          {t("common.loading")}
        </div>
      ) : subscriptions.length === 0 ? (
        <div className="bg-card border border-border rounded-2xl p-12 text-center text-muted-foreground flex flex-col items-center justify-center">
          <Rss className="w-12 h-12 stroke-[1.5] mb-3 text-muted-foreground/60" />
          <p className="text-sm font-medium">{t("subscriptions.noSubs")}</p>
          <p className="text-xs text-muted-foreground/80 mt-1 max-w-sm">
            {t("subscriptions.noSubsHint")}
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 md:gap-4">
          {subscriptions.map((sub) => {
            const isUpdating = updatingIds.has(sub.id);
            const upload = sub.upload ?? 0;
            const download = sub.download ?? 0;
            const total = sub.total ?? 0;
            const used = upload + download;
            const percent = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;

            const expireDate = sub.expire
              ? new Date(sub.expire * 1000).toLocaleDateString()
              : null;
            const isLocalFile = sub.url.startsWith("local://");
            const displayUrl = isLocalFile ? sub.url.replace(/^local:\/\//, "") : sub.url;

            return (
              <div
                key={sub.id}
                className="bg-card border border-border rounded-2xl p-3.5 md:p-5 shadow-sm space-y-2.5 md:space-y-4 hover:border-primary/40 transition-all"
              >
                <div className="flex items-start justify-between gap-2.5 md:gap-3">
                  <div className="flex items-center gap-2.5 md:gap-3 min-w-0 flex-1">
                    <div className="w-9 h-9 md:w-10 md:h-10 rounded-xl bg-primary/10 text-primary flex items-center justify-center shrink-0">
                      <Rss className="w-4 h-4 md:w-5 md:h-5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 min-w-0">
                        <h4 className="font-semibold text-sm truncate" title={sub.name}>
                          {sub.name}
                        </h4>
                        {isLocalFile && (
                          <span className="text-[10px] px-2 py-0.5 rounded-full bg-sky-500/10 text-sky-400 border border-sky-500/20 font-medium shrink-0">
                            {t("subscriptions.localFileBadge")}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-muted-foreground font-mono truncate md:max-w-[220px]">
                        {displayUrl}
                      </p>
                    </div>
                  </div>

                  {/* Toggle enable switch */}
                  <button
                    type="button"
                    role="switch"
                    aria-checked={sub.enabled}
                    onClick={() => handleToggleSubEnabled(sub)}
                    aria-label={sub.enabled ? t("common.enabled") : t("common.disabled")}
                    className="min-h-[40px] min-w-[44px] md:min-h-0 md:min-w-0 flex items-center justify-end shrink-0"
                  >
                    <span
                      className={`w-10 h-5 rounded-full transition-colors relative flex items-center p-0.5 ${
                        sub.enabled ? "bg-primary" : "bg-secondary"
                      }`}
                    >
                      <span
                        className={`w-4 h-4 rounded-full bg-white transition-transform ${
                          sub.enabled ? "translate-x-5" : "translate-x-0"
                        }`}
                      />
                    </span>
                  </button>
                </div>

                {/* Traffic Usage Progress Bar */}
                {total > 0 && (
                  <div className="space-y-1.5 bg-secondary/30 rounded-xl p-2.5 md:p-3 border border-border/40">
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="text-muted-foreground flex items-center gap-1.5 shrink-0">
                        <HardDrive className="w-3.5 h-3.5" />
                        <span>{t("subscriptions.trafficUsage")}</span>
                      </span>
                      <span className="font-mono font-medium truncate">
                        {formatBytes(used)} / {formatBytes(total)} ({percent}%)
                      </span>
                    </div>

                    <div className="w-full h-1.5 md:h-2 bg-secondary rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-500 ${
                          percent > 90
                            ? "bg-rose-500"
                            : percent > 75
                            ? "bg-amber-500"
                            : "bg-emerald-500"
                        }`}
                        style={{ width: `${percent}%` }}
                      />
                    </div>
                  </div>
                )}

                {/* Sub Metadata Strip */}
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground pt-1 border-t border-border/40">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <span>
                      {t("subscriptions.lastUpdated")}:{" "}
                      <strong className="text-foreground font-normal">
                        {formatRelativeTime(sub.updated_at)}
                      </strong>
                    </span>
                    {!isLocalFile && (
                      <span className="px-1.5 py-0.5 rounded bg-secondary/60 text-[10px] text-muted-foreground">
                        {(() => {
                          const mins = sub.update_interval_mins ?? 0;
                          if (mins === 0) return t("subscriptions.refreshManual");
                          if (mins === 1) return t("subscriptions.refreshOnStartup");
                          if (mins >= 60 && mins % 60 === 0) {
                            return t("subscriptions.refreshEveryHours", { hours: mins / 60 });
                          }
                          return t("subscriptions.refreshEveryMins", { mins });
                        })()}
                      </span>
                    )}
                    {expireDate && (
                      <span className="flex items-center gap-1">
                        <Calendar className="w-3 h-3 text-muted-foreground/70" />
                        <span>{expireDate}</span>
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5 md:gap-1">
                    <button
                      type="button"
                      disabled={isUpdating}
                      onClick={() => {
                        if (isLocalFile) {
                          fileInputRef.current?.click();
                        } else {
                          void handleRefreshSub(sub.id);
                        }
                      }}
                      title={isLocalFile ? t("subscriptions.importLocalFile") : t("common.update")}
                      aria-label={isLocalFile ? t("subscriptions.importLocalFile") : t("common.update")}
                      className="touch-target min-h-[40px] min-w-[40px] md:min-h-0 md:min-w-0 flex items-center justify-center p-1.5 rounded-lg bg-secondary/60 hover:bg-secondary text-muted-foreground hover:text-foreground transition-colors disabled:opacity-50"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${isUpdating ? "animate-spin text-primary" : ""}`} />
                    </button>

                    {!isLocalFile && (
                      <button
                        type="button"
                        onClick={() => {
                          setEditingSub(sub);
                          setIsAddOpen(true);
                        }}
                        title={t("common.edit")}
                        aria-label={t("common.edit")}
                        className="touch-target min-h-[40px] min-w-[40px] md:min-h-0 md:min-w-0 flex items-center justify-center p-1.5 rounded-lg bg-secondary/60 hover:bg-secondary text-muted-foreground hover:text-foreground transition-colors"
                      >
                        <Pencil className="w-3.5 h-3.5" />
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => setPendingDeleteId(sub.id)}
                      title={t("common.delete")}
                      aria-label={t("common.delete")}
                      className="touch-target min-h-[40px] min-w-[40px] md:min-h-0 md:min-w-0 flex items-center justify-center p-1.5 rounded-lg bg-destructive/10 hover:bg-destructive/20 text-destructive transition-colors"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Add / Edit Subscription Modal (lazy-loaded on first open) */}
      {isAddOpen && (
        <LazyModalBoundary
          onClose={() => {
            setIsAddOpen(false);
            setEditingSub(null);
          }}
        >
          <AddSubscriptionModal
            isOpen={isAddOpen}
            initialSub={editingSub}
            onClose={() => {
              setIsAddOpen(false);
              setEditingSub(null);
            }}
            onSuccess={(saved) => {
              const wasEdit = editingSub !== null;
              setEditingSub(null);
              void fetchSubs();
              showToast(wasEdit ? t("subscriptions.subUpdated") : t("subscriptions.subAdded"));
              if (!wasEdit && !saved.url.toLowerCase().startsWith("local://")) {
                void handleRefreshSub(saved.id);
              }
            }}
          />
        </LazyModalBoundary>
      )}

      {/* Delete Subscription Confirmation Sheet */}
      <ConfirmSheet
        isOpen={pendingDeleteId !== null}
        title={t("subscriptions.deleteSubTitle")}
        description={t("subscriptions.deleteSubConfirm")}
        confirmLabel={t("common.delete")}
        destructive
        onConfirm={handleConfirmDeleteSub}
        onCancel={() => setPendingDeleteId(null)}
      />
    </div>
  );
};
