import { SubscriptionRefreshSheet } from "../components/SubscriptionRefreshSheet";
import { isImeComposing } from "../lib/shortcuts";
import React, { lazy } from "react";
import {
  Plus, RefreshCw, Clipboard, QrCode, FileUp, Image as ImageIcon, Search, X,
} from "../components/icons/SketchIcons";
import { MobileHeaderActions } from "../components/MobileHeaderActions";
import { ConfirmSheet } from "../components/MobileSheet";
import { LazyModalBoundary } from "../components/LazyModalBoundary";
import { SkinDivider, SkinIcon, SkinPageBanner } from "../components/SkinDecor";
import { MOONLIT_ASSETS } from "../lib/skinAssets";
import { SubscriptionCards } from "./subscriptions/SubscriptionCards";
import { useSubscriptions } from "./subscriptions/useSubscriptions";

const AddSubscriptionModal = lazy(() =>
  import("../components/AddSubscriptionModal").then((m) => ({
    default: m.AddSubscriptionModal,
  }))
);

export const Subscriptions: React.FC = () => {
  const state = useSubscriptions();
  const {
    t, platformInfo, isMoonlit, pageKicker, subscriptions, updatingIds, updatingAll, updateAllProgress,
    isAddOpen, setIsAddOpen, editingSub, setEditingSub, pendingDeleteId,
    setPendingDeleteId, searchQuery, setSearchQuery, loadError, fileInputRef, fetchSubs,
    showToast, handleRefreshSub, handleUpdateAll, handleConfirmDeleteSub,
    handleImportClipboard, handleScanMobileQr, handlePickMobileQrImage, handleScanScreenQr,
    handleLocalFileChange,
  } = state;

  return (
    <div className="p-3.5 md:p-8 max-w-5xl mx-auto space-y-3.5 md:space-y-6">
      <MobileHeaderActions>
        <button
          type="button"
          disabled={updatingIds.size > 0 || subscriptions.length === 0}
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
      <div className={`subscription-heading hidden md:flex flex-wrap items-end justify-between gap-4 ${isMoonlit ? "relative min-h-[120px] overflow-x-clip" : "relative skin-illustrated-header"}`}>
        <SkinPageBanner kind="headerSubs" className="bottom-8" />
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
            disabled={updatingIds.size > 0 || subscriptions.length === 0}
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

      {(subscriptions.length > 3 || searchQuery) && (
        <div className="relative">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none" aria-hidden="true" />
          <input
            type="text"
            data-page-search="true"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape" && !isImeComposing(e)) {
                if (searchQuery) {
                  e.preventDefault();
                  setSearchQuery("");
                } else {
                  e.currentTarget.blur();
                }
              }
            }}
            aria-label={t("subscriptions.searchPlaceholder")}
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

      <SubscriptionCards state={state} />
      {state.review && <SubscriptionRefreshSheet review={state.review} />}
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
