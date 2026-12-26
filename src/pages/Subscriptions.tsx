import React, { lazy, useEffect, useMemo, useRef, useState } from "react";
import { usePageVisibility } from "../hooks/usePageVisibility";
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
  Copy,
  Search,
  X,
} from "../components/icons/SketchIcons";
import { toast } from "../lib/toastStore";
import { writeClipboardText } from "../lib/clipboard";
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
import { resolveActiveNode } from "../lib/listHelpers";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { ConfirmSheet } from "../components/MobileSheet";
import { LazyModalBoundary } from "../components/LazyModalBoundary";
import {
  SkinCornerOrnaments,
  SkinDivider,
  SkinEmptyIllustration,
  SkinIcon,
  SkinPageBanner,
  useDraftingKicker,
  useIsMoonlitSketch,
  useIsV10Clean,
} from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";

const AddSubscriptionModal = lazy(() =>
  import("../components/AddSubscriptionModal").then((m) => ({
    default: m.AddSubscriptionModal,
  }))
);

export const Subscriptions: React.FC = () => {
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
  const mountedRef = useRef<boolean>(true);

  const fetchSubs = async () => {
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
      const [freshSettings, allNodes] = await Promise.all([
        getAppSettings().catch(() => null),
        listNodes().catch(() => null),
      ]);
      if (freshSettings) setAppSettings(freshSettings);
      if (allNodes) {
        setActiveNode(resolveActiveNode(allNodes, freshSettings?.active_node_id));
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

  return (
    <div className="p-3.5 md:p-8 max-w-5xl mx-auto space-y-3.5 md:space-y-6">
      <MobileHeaderActions>
        <button
          type="button"
          disabled={updatingAll || subscriptions.length === 0}
          onClick={handleUpdateAll}
          title={
            updatingAll && updateAllProgress
              ? t("subscriptions.updatingProgress", {
                  done: updateAllProgress.done,
                  total: updateAllProgress.total,
                })
              : updatingAll
              ? t("subscriptions.updating")
              : t("subscriptions.updateAll")
          }
          aria-label={
            updatingAll && updateAllProgress
              ? t("subscriptions.updatingProgress", {
                  done: updateAllProgress.done,
                  total: updateAllProgress.total,
                })
              : updatingAll
              ? t("subscriptions.updating")
              : t("subscriptions.updateAll")
          }
          className="sketch-btn icon-hit-expand w-9 px-0"
        >
          <SkinIcon
            asset={MOONLIT_ASSETS.utils.cloudUpdate}
            fallback={<RefreshCw className={`w-4 h-4 text-primary ${updatingAll ? "animate-spin" : ""}`} />}
            className="h-4 w-4"
            imgClassName={updatingAll ? "moonlit-spin-slow" : ""}
          />
        </button>
        <button
          type="button"
          onClick={() => setIsAddOpen(true)}
          aria-label={t("subscriptions.addSub")}
          className="sketch-btn sketch-btn-primary icon-hit-expand text-xs"
        >
          <SkinIcon
            asset={MOONLIT_ASSETS.actions.add}
            fallback={<Plus className="w-3.5 h-3.5" />}
            className="h-3.5 w-3.5"
            imgClassName={"moonlit-ink-on-accent"}
          />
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

      {loadError && (
        <div
          role="alert"
          className="sketch-banner-danger p-3 text-xs items-center justify-between gap-3"
        >
          <span>{t("common.loadFailed", { err: loadError })}</span>
          <button
            type="button"
            onClick={() => void fetchSubs()}
            className="sketch-btn sketch-btn-danger shrink-0"
          >
            {t("common.retry")}
          </button>
        </div>
      )}

      {/* Mobile Update Progress Pill */}
      {updatingAll && updateAllProgress && (
        <div
          role="status"
          aria-live="polite"
          className="md:hidden sketch-card-flat px-3 py-2 text-xs font-mono tabular-nums flex items-center gap-2 text-primary"
        >
          <RefreshCw className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
          <span>
            {t("subscriptions.updatingProgress", {
              done: updateAllProgress.done,
              total: updateAllProgress.total,
            })}
          </span>
        </div>
      )}

      {/* Mobile Quick Import Bar (2x2) */}
      <div className="grid grid-cols-2 gap-2.5 md:hidden">
        <button
          type="button"
          onClick={handleImportClipboard}
          className="sketch-btn min-h-[44px] text-xs"
        >
          <SkinIcon
            asset={MOONLIT_ASSETS.actions.clipboardImport}
            fallback={<Clipboard className="w-4 h-4 text-primary shrink-0" />}
            className="h-4 w-4"
          />
          <span className="truncate">{t("subscriptions.importClipboard")}</span>
        </button>
        <button
          type="button"
          onClick={handleScanMobileQr}
          className="sketch-btn min-h-[44px] text-xs"
        >
          <SkinIcon
            asset={MOONLIT_ASSETS.actions.scanQr}
            fallback={<QrCode className="w-4 h-4 text-sketch-blue shrink-0" />}
            className="h-4 w-4"
          />
          <span className="truncate">{t("subscriptions.scanQrCamera")}</span>
        </button>
        <button
          type="button"
          onClick={handlePickMobileQrImage}
          className="sketch-btn min-h-[44px] text-xs"
        >
          <ImageIcon className="w-4 h-4 text-sketch-blue shrink-0" />
          <span className="truncate">{t("subscriptions.pickQrImage")}</span>
        </button>
        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="sketch-btn min-h-[44px] text-xs"
        >
          <FileUp className="w-4 h-4 text-sketch-amber shrink-0" />
          <span className="truncate">{t("subscriptions.importLocalFile")}</span>
        </button>
      </div>

      {/* Header */}
      <div className={`hidden md:flex flex-wrap items-end justify-between gap-4 ${isMoonlit ? "relative min-h-[120px] overflow-x-clip" : ""}`}>
        {/* Moonlit Sketch only: ribboned letter banner floats above the toolbar, fading into the page. */}
        <SkinPageBanner src={MOONLIT_ASSETS.misc.headerSubs} className="bottom-8" />
        <div className="relative z-10 min-w-0">
          <p className="sketch-section-kicker mb-1.5">{pageKicker}</p>
          <h2 className="text-2xl">{t("subscriptions.title")}</h2>
          <p className="text-xs text-muted-foreground font-mono mt-1">
            {t("subscriptions.subtitle")}
            <span className="ml-2 tabular-nums">{subscriptions.length}</span>
          </p>
        </div>

        <div className="relative z-10 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="sketch-btn text-xs"
          >
            <FileUp className="w-3.5 h-3.5" />
            <span>{t("subscriptions.importLocalFile")}</span>
          </button>

          <button
            onClick={handleImportClipboard}
            className="sketch-btn text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.actions.clipboardImport}
              fallback={<Clipboard className="w-3.5 h-3.5" />}
              className="h-3.5 w-3.5"
            />
            <span>{t("subscriptions.importClipboard")}</span>
          </button>

          {(platformInfo?.supports_screen_qr ?? true) && (
            <button
              type="button"
              onClick={handleScanScreenQr}
              className="sketch-btn text-xs"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.scanQr}
                fallback={<QrCode className="w-3.5 h-3.5" />}
                className="h-3.5 w-3.5"
              />
              <span>{t("subscriptions.scanQr")}</span>
            </button>
          )}

          {platformInfo?.is_mobile && (
            <>
              <button
                type="button"
                onClick={handleScanMobileQr}
                className="sketch-btn text-xs"
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.actions.scanQr}
                  fallback={<QrCode className="w-3.5 h-3.5 text-sketch-blue" />}
                  className="h-3.5 w-3.5"
                />
                <span>{t("subscriptions.scanQrCamera")}</span>
              </button>
              <button
                type="button"
                onClick={handlePickMobileQrImage}
                className="sketch-btn text-xs"
              >
                <ImageIcon className="w-3.5 h-3.5 text-sketch-blue" />
                <span>{t("subscriptions.pickQrImage")}</span>
              </button>
            </>
          )}

          <button
            disabled={updatingAll || subscriptions.length === 0}
            onClick={handleUpdateAll}
            className="sketch-btn text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.utils.cloudUpdate}
              fallback={<RefreshCw className={`w-3.5 h-3.5 text-primary ${updatingAll ? "animate-spin" : ""}`} />}
              className="h-3.5 w-3.5"
              imgClassName={updatingAll ? "moonlit-spin-slow" : ""}
            />
            <span>
              {updatingAll
                ? updateAllProgress
                  ? t("subscriptions.updatingProgress", {
                      done: updateAllProgress.done,
                      total: updateAllProgress.total,
                    })
                  : t("subscriptions.updating")
                : t("subscriptions.updateAll")}
            </span>
          </button>

          <button
            onClick={() => setIsAddOpen(true)}
            className="sketch-btn sketch-btn-primary text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.actions.add}
              fallback={<Plus className="w-4 h-4" />}
              className="h-4 w-4"
              imgClassName={"moonlit-ink-on-accent"}
            />
            <span>{t("subscriptions.addSub")}</span>
          </button>
        </div>
      </div>

      <SkinDivider variant="bow" className="h-5 md:-my-1" />

      {subscriptions.length > 3 && (
        <div className="relative">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none" aria-hidden="true" />
          <input
            type="text"
            data-page-search="true"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                if (searchQuery) {
                  e.preventDefault();
                  setSearchQuery("");
                } else {
                  e.currentTarget.blur();
                }
              }
            }}
            placeholder={t("subscriptions.searchPlaceholder")}
            className="sketch-input w-full pl-9 pr-8 py-2 text-xs"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              aria-label={t("common.clearSearch")}
              className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-muted-foreground hover:text-foreground transition-colors"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      )}

      {/* Subscription Cards */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 md:gap-4" aria-busy="true">
          <div className="sketch-skeleton h-36" />
          <div className="sketch-skeleton h-36" />
        </div>
      ) : loadError && subscriptions.length === 0 ? null : subscriptions.length === 0 ? (
        <div className="sketch-card sketch-hatch-soft p-12 text-center text-muted-foreground flex flex-col items-center justify-center gap-3">
          {isMoonlit ? (
            <SkinEmptyIllustration src={MOONLIT_ASSETS.heroes.empty} className="mb-1 max-w-[260px]" />
          ) : (
            <Rss className="w-12 h-12 stroke-[1.5] text-muted-foreground" />
          )}
          <div className="space-y-1">
            <p className="text-sm font-medium text-foreground">{t("subscriptions.noSubs")}</p>
            <p className="text-xs text-muted-foreground max-w-sm">
              {t("subscriptions.noSubsHint")}
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => setIsAddOpen(true)}
              className="sketch-btn sketch-btn-primary text-xs"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("subscriptions.addSub")}</span>
            </button>
            <button
              type="button"
              onClick={handleImportClipboard}
              className="sketch-btn text-xs"
            >
              <Clipboard className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("subscriptions.importClipboard")}</span>
            </button>
          </div>
        </div>
      ) : filteredSubscriptions.length === 0 ? (
        <div className="sketch-card sketch-hatch-soft p-10 text-center text-muted-foreground flex flex-col items-center justify-center gap-3">
          <Search className="w-9 h-9 text-muted-foreground" aria-hidden="true" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-foreground">{t("subscriptions.noMatchingSubs")}</p>
            <p className="text-xs text-muted-foreground">{t("subscriptions.noMatchingSubsHint")}</p>
          </div>
          <button
            type="button"
            onClick={() => setSearchQuery("")}
            className="sketch-btn sketch-btn-primary text-xs"
          >
            {t("common.clearSearch")}
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 md:gap-4">
          {filteredSubscriptions.map((sub, index) => {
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
                className={`sketch-card relative isolate p-3.5 md:p-5 space-y-2.5 md:space-y-4 hover:border-primary/40 ${
                  !sub.enabled ? "opacity-70 border-dashed" : ""
                }`}
              >
                <SkinCornerOrnaments
                  variant={index % 2 === 0 ? "leaf" : "ribbon"}
                  positions="diagonal"
                />
                <div className="flex items-start justify-between gap-2.5 md:gap-3">
                  <div className="flex items-center gap-2.5 md:gap-3 min-w-0 flex-1">
                    <div className="w-9 h-9 md:w-10 md:h-10 shrink-0 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] flex items-center justify-center">
                      <Rss className="w-4 h-4 md:w-5 md:h-5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 min-w-0">
                        <h4 className="font-serif text-[15px] leading-tight truncate" title={sub.name}>
                          {sub.name}
                        </h4>
                        {isLocalFile && (
                          <span className="sketch-pill text-[10px] font-medium shrink-0 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]">
                            {t("subscriptions.localFileBadge")}
                          </span>
                        )}
                        {!sub.enabled && (
                          <span className="sketch-badge text-[10px] text-muted-foreground shrink-0">
                            {t("subscriptions.disabledBadge")}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-muted-foreground font-mono tabular-nums truncate" title={sub.url}>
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
                      aria-hidden="true"
                      className="sketch-toggle"
                      data-state={sub.enabled ? "checked" : "unchecked"}
                    />
                  </button>
                </div>

                {/* Traffic Usage Progress Bar */}
                {total > 0 && (
                  <div className="sketch-card-flat space-y-1.5 p-2.5 md:p-3">
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="text-muted-foreground flex items-center gap-1.5 shrink-0">
                        <HardDrive className="w-3.5 h-3.5" />
                        <span>{t("subscriptions.trafficUsage")}</span>
                      </span>
                      <span className="font-mono tabular-nums font-medium truncate">
                        {formatBytes(used)} / {formatBytes(total)}
                        {isV10Clean
                          ? ` · ${percent}% · ${t("subscriptions.monthlyQuota")}`
                          : ` (${percent}%)`}
                      </span>
                    </div>

                    <div
                      className={
                        isV10Clean
                          ? "np-quota-track"
                          : "w-full h-1.5 md:h-2 border border-ink/25 bg-secondary/70 overflow-hidden"
                      }
                      role="progressbar"
                      aria-valuenow={percent}
                      aria-valuemin={0}
                      aria-valuemax={100}
                    >
                      <div
                        className={
                          isV10Clean
                            ? `np-quota-fill ${
                                percent > 90
                                  ? "np-quota-fill--danger"
                                  : percent > 75
                                  ? "np-quota-fill--warn"
                                  : ""
                              }`
                            : `h-full transition-[width] duration-500 ${
                                percent > 90
                                  ? "bg-sketch-red"
                                  : percent > 75
                                  ? "bg-sketch-amber"
                                  : isMoonlit
                                  ? "moonlit-traffic-progress"
                                  : "bg-sketch-green"
                              }`
                        }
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
                      <span className="sketch-badge text-[10px] text-muted-foreground">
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
                        <Calendar className="w-3 h-3 text-muted-foreground" />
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
                      className="sketch-btn touch-target min-h-[40px] min-w-[40px] md:min-h-0 md:min-w-0 p-1.5 text-muted-foreground hover:text-foreground"
                    >
                      <SkinIcon
                        asset={MOONLIT_ASSETS.utils.cloudUpdate}
                        fallback={<RefreshCw className={`w-3.5 h-3.5 ${isUpdating ? "animate-spin text-primary" : ""}`} />}
                        className="h-3.5 w-3.5"
                        imgClassName={isUpdating ? "moonlit-spin-slow" : ""}
                      />
                    </button>

                    {!isLocalFile && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleCopySubUrl(sub.url)}
                          title={t("subscriptions.copyUrl")}
                          aria-label={t("subscriptions.copyUrl")}
                          className="sketch-btn touch-target min-h-[40px] min-w-[40px] md:min-h-0 md:min-w-0 p-1.5 text-muted-foreground hover:text-foreground"
                        >
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingSub(sub);
                            setIsAddOpen(true);
                          }}
                          title={t("common.edit")}
                          aria-label={t("common.edit")}
                          className="sketch-btn touch-target min-h-[40px] min-w-[40px] md:min-h-0 md:min-w-0 p-1.5 text-muted-foreground hover:text-foreground"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </button>
                      </>
                    )}

                    <button
                      type="button"
                      onClick={() => setPendingDeleteId(sub.id)}
                      title={t("common.delete")}
                      aria-label={t("common.delete")}
                      className="sketch-btn touch-target min-h-[40px] min-w-[40px] md:min-h-0 md:min-w-0 p-1.5 text-destructive"
                    >
                      <SkinIcon
                        asset={MOONLIT_ASSETS.actions.delete}
                        fallback={<Trash2 className="w-3.5 h-3.5" />}
                        className="h-3.5 w-3.5"
                      />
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
