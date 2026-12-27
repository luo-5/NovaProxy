import {
  Rss, Plus, RefreshCw, Clipboard, Trash2, Calendar, HardDrive, Pencil, Copy, Search,
} from "../../components/icons/SketchIcons";
import { formatBytes, formatRelativeTime } from "../../lib/utils";
import { SkinCornerOrnaments, SkinEmptyIllustration, SkinIcon } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { SubscriptionsState } from "./useSubscriptions";

// Share links may carry secrets in userinfo, the path or the query. Keep
// the original available only to explicit copy and edit actions.
function displaySource(url: string): string {
  if (/^local:\/\//i.test(url)) return url.slice("local://".length);
  try {
    const source = new URL(url);
    if (source.protocol === "https:" || source.protocol === "http:") return source.origin;
  } catch {
    // Older imports can contain a malformed address.
  }
  return "—";
}

export function SubscriptionCards({ state }: { state: SubscriptionsState }) {
  const {
    t, isMoonlit, isV10Clean, subscriptions, loading, updatingIds, setIsAddOpen,
    setEditingSub, setPendingDeleteId, setSearchQuery, loadError, fileInputRef,
    handleCopySubUrl, filteredSubscriptions, handleRefreshSub, handleImportClipboard,
    handleToggleSubEnabled,
  } = state;
  return (
    <>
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
            const isLocalFile = sub.url.toLowerCase().startsWith("local://");
            const displayUrl = displaySource(sub.url);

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
                      <p className="text-[11px] text-muted-foreground font-mono tabular-nums truncate" title={displayUrl}>
                        {displayUrl}
                      </p>
                    </div>
                  </div>

                  {/* Toggle enable switch */}
                  <button
                    type="button"
                    role="switch"
                    disabled={isUpdating}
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
                        {formatRelativeTime(sub.updated_at, t)}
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
                          disabled={isUpdating}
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
                      disabled={isUpdating}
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
    </>
  );
}
