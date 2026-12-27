import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { usePageVisibility, visibleInterval } from "../hooks/usePageVisibility";
import { useTranslation } from "react-i18next";
import { Trash2, RefreshCw, ChevronDown, ChevronUp, Activity } from "./icons/SketchIcons";
import {
  clearTrafficStats,
  getTrafficStats,
  getSubscriptionQuota,
  type SubscriptionQuota,
  type TrafficStatsSummary,
} from "../lib/ipc";
import { formatBytes } from "../lib/utils";
import { toast } from "../lib/toastStore";
import { ConfirmSheet } from "./MobileSheet";

interface TrafficStatsCardProps {
  isConnected: boolean;
  supportsClashApi: boolean;
  activeSubscriptionId?: string | null;
}

export function useTrafficStats({
  isConnected,
  supportsClashApi,
  activeSubscriptionId,
}: TrafficStatsCardProps) {
  const { t } = useTranslation();
  const isPageVisible = usePageVisibility();
  const [expanded, setExpanded] = useState<boolean>(false);
  const [windowDays, setWindowDays] = useState<7 | 30>(7);
  const [snapshot, setSnapshot] = useState<{ days: 7 | 30; data: TrafficStatsSummary } | null>(null);
  const [revision, setRevision] = useState(0);
  const summary = snapshot?.data;
  const chart = snapshot?.days === windowDays ? snapshot.data : null;
  const [subscription, setSubscription] = useState<{ id: string; quota: SubscriptionQuota | null } | null>(null);
  const activeSub = subscription?.id === activeSubscriptionId ? subscription?.quota : null;
  const [loading, setLoading] = useState<boolean>(false);
  const [clearing, setClearing] = useState<boolean>(false);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState<boolean>(false);
  const quotaSeqRef = useRef(0);
  const reqSeqRef = useRef<number>(0);
  const mountedRef = useRef<boolean>(true);
  const pollErrorNotifiedRef = useRef<boolean>(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      reqSeqRef.current += 1;
    };
  }, []);

  const refreshActiveSubscription = useCallback(async (subId: string | null | undefined) => {
    const seq = ++quotaSeqRef.current;
    if (!subId) {
      setSubscription(null);
      return;
    }
    try {
      const quota = await getSubscriptionQuota(subId);
      if (mountedRef.current && seq === quotaSeqRef.current) {
        setSubscription({ id: subId, quota });
      }
    } catch {
      // Ignore silent quota refresh failure
    }
  }, []);

  const loadStats = useCallback(async (days: 7 | 30, fromPoll = false) => {
    const seq = ++reqSeqRef.current;
    if (!fromPoll) {
      setLoading(true);
    }
    try {
      const data = await getTrafficStats(days);
      if (mountedRef.current && reqSeqRef.current === seq) {
        setSnapshot({ days, data });
        pollErrorNotifiedRef.current = false;
      }
    } catch (err) {
      if (mountedRef.current && reqSeqRef.current === seq) {
        if (!fromPoll || !pollErrorNotifiedRef.current) {
          toast.error(String(err));
          if (fromPoll) {
            pollErrorNotifiedRef.current = true;
          }
        }
      }
    } finally {
      if (mountedRef.current && reqSeqRef.current === seq && !fromPoll) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!isPageVisible || clearing) return;
    setHoverIdx(null);
    pollErrorNotifiedRef.current = false;
    void loadStats(windowDays, false);
    return () => {
      reqSeqRef.current += 1;
    };
  }, [isPageVisible, loadStats, windowDays, clearing, revision]);

  useEffect(() => {
    if (!isPageVisible || !expanded || !isConnected || !supportsClashApi || loading || clearing) return;
    let pending = false;
    return visibleInterval(() => {
      if (pending) return;
      pending = true;
      void loadStats(windowDays, true).finally(() => { pending = false; });
    }, 10000);
  }, [isPageVisible, expanded, isConnected, supportsClashApi, loading, clearing, windowDays, loadStats]);

  // Quota data changes on subscription updates, independently of bandwidth samples.
  useEffect(() => {
    if (!isPageVisible) return;
    const refresh = (event?: Event) => {
      const changedId = (event as CustomEvent<string> | undefined)?.detail;
      if (!changedId || changedId === activeSubscriptionId) {
        void refreshActiveSubscription(activeSubscriptionId);
      }
    };
    refresh();
    window.addEventListener("novaproxy:subscriptions-updated", refresh);
    return () => {
      quotaSeqRef.current += 1;
      window.removeEventListener("novaproxy:subscriptions-updated", refresh);
    };
  }, [isPageVisible, activeSubscriptionId, refreshActiveSubscription]);

  const handleClear = async () => {
    if (clearing) return;
    setConfirmClearOpen(false);
    setClearing(true);
    try {
      await clearTrafficStats();
      if (!mountedRef.current) return;
      setHoverIdx(null);
      toast.success(t("trafficStats.clearedToast"));
      reqSeqRef.current += 1;
      setSnapshot(null);
      // Re-read the current window, even if it changed during the clear IPC.
      setRevision((value) => value + 1);
    } catch (err) {
      if (mountedRef.current) {
        toast.error(String(err));
      }
    } finally {
      if (mountedRef.current) {
        setClearing(false);
      }
    }
  };

  return {
    t, expanded, setExpanded, windowDays, setWindowDays, summary, chart, activeSub,
    loading, clearing, hoverIdx, setHoverIdx, confirmClearOpen, setConfirmClearOpen,
    loadStats, handleClear,
  };
}

export const TrafficStatsCard: React.FC<TrafficStatsCardProps> = (props) => {
  const { isConnected, supportsClashApi } = props;
  const {
    t, expanded, setExpanded, windowDays, setWindowDays, summary, chart, activeSub,
    loading, clearing, hoverIdx, setHoverIdx, confirmClearOpen, setConfirmClearOpen,
    loadStats, handleClear,
  } = useTrafficStats(props);

  const monthProxy = (summary?.month_totals.proxy_up ?? 0) + (summary?.month_totals.proxy_down ?? 0);
  const monthDirect =
    (summary?.month_totals.direct_up ?? 0) + (summary?.month_totals.direct_down ?? 0);
  const allTotal =
    (summary?.all_time_totals.proxy_up ?? 0) +
    (summary?.all_time_totals.proxy_down ?? 0) +
    (summary?.all_time_totals.direct_up ?? 0) +
    (summary?.all_time_totals.direct_down ?? 0);

  const maxDayTotal = useMemo(() => {
    if (!chart) return 1;
    let maxVal = 0;
    for (const d of chart.days) {
      const total = d.proxy_up + d.proxy_down + d.direct_up + d.direct_down;
      if (total > maxVal) maxVal = total;
    }
    return Math.max(maxVal, 1);
  }, [chart]);

  const subUsed =
    activeSub && activeSub.total != null && activeSub.total > 0
      ? (activeSub.upload ?? 0) + (activeSub.download ?? 0)
      : null;

  const hasAnyWindowTraffic = useMemo(() => {
    if (!chart) return false;
    return chart.days.some(
      (d) => d.proxy_up + d.proxy_down + d.direct_up + d.direct_down > 0
    );
  }, [chart]);

  const focusedDay =
    hoverIdx !== null && chart && chart.days[hoverIdx] ? chart.days[hoverIdx] : null;

  return (
    <section className="sketch-card p-3 md:p-4 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="flex items-center gap-2 text-left min-w-0 flex-1"
          aria-expanded={expanded}
        >
          <span className="w-7 h-7 rounded-sketch-control border border-[color:var(--line)] bg-[color:var(--paper-muted)] flex items-center justify-center shrink-0">
            <Activity className="w-3.5 h-3.5 text-foreground" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="text-xs font-semibold text-foreground">
                {t("trafficStats.title")}
              </h3>
              <span className="sketch-badge text-[10px] font-mono tabular-nums">
                {t("trafficStats.monthProxyShort", { value: formatBytes(monthProxy) })}
              </span>
            </div>
            <p className="text-[11px] text-muted-foreground truncate">
              {t("trafficStats.summaryLine", {
                month: summary?.month_key ?? "--",
                direct: formatBytes(monthDirect),
                total: formatBytes(allTotal),
              })}
            </p>
          </div>
          {expanded ? (
            <ChevronUp className="w-4 h-4 text-muted-foreground shrink-0 ml-auto" />
          ) : (
            <ChevronDown className="w-4 h-4 text-muted-foreground shrink-0 ml-auto" />
          )}
        </button>
      </div>

      {expanded && (
        <div className="space-y-3 pt-2 border-t border-dashed border-[color:var(--line)]">
          {isConnected && !supportsClashApi && (
            <div className="sketch-banner-info p-2.5 text-[11px]">
              {t("trafficStats.xrayUnsupportedHint")}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              {([7, 30] as const).map((days) => (
                <button
                  key={days}
                  type="button"
                  aria-pressed={windowDays === days}
                  onClick={() => setWindowDays(days)}
                  className={`sketch-btn px-2.5 py-1 text-[11px] ${
                    windowDays === days ? "sketch-btn-primary" : ""
                  }`}
                >
                  {days === 7 ? t("trafficStats.last7Days") : t("trafficStats.last30Days")}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={loading || clearing}
                onClick={() => void loadStats(windowDays)}
                className="sketch-btn px-2 py-1 text-[11px] gap-1"
                title={t("common.refresh")}
              >
                <RefreshCw className={`w-3 h-3 ${loading ? "animate-spin" : ""}`} />
              </button>
              <button
                type="button"
                disabled={clearing}
                onClick={() => setConfirmClearOpen(true)}
                className="sketch-btn px-2 py-1 text-[11px] gap-1 text-muted-foreground hover:text-destructive disabled:opacity-50"
              >
                <Trash2 className="w-3 h-3" />
                <span>{t("trafficStats.clearBtn")}</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2">
            <div className="sketch-card-flat p-2.5">
              <div className="text-[10px] text-muted-foreground">{t("trafficStats.monthProxy")}</div>
              <div className="text-sm font-semibold font-mono tabular-nums text-foreground mt-0.5">
                {formatBytes(monthProxy)}
              </div>
            </div>
            <div className="sketch-card-flat p-2.5">
              <div className="text-[10px] text-muted-foreground">{t("trafficStats.monthDirect")}</div>
              <div className="text-sm font-semibold font-mono tabular-nums text-foreground mt-0.5">
                {formatBytes(monthDirect)}
              </div>
            </div>
            <div className="sketch-card-flat p-2.5">
              <div className="text-[10px] text-muted-foreground">{t("trafficStats.allTime")}</div>
              <div className="text-sm font-semibold font-mono tabular-nums text-foreground mt-0.5">
                {formatBytes(allTotal)}
              </div>
            </div>
          </div>

          {activeSub && subUsed !== null && activeSub.total && activeSub.total > 0 && (
            <div className="sketch-card-flat p-2.5 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] gap-2">
                <span className="text-muted-foreground truncate">
                  {t("trafficStats.quotaCompare", { name: activeSub.name })}
                </span>
                <span className="font-mono tabular-nums text-foreground shrink-0">
                  {formatBytes(subUsed)} / {formatBytes(activeSub.total)}
                </span>
              </div>
              <div className="h-1.5 rounded-full bg-[color:var(--paper-muted)] overflow-hidden border border-[color:var(--line)]">
                <div
                  className="h-full bg-[color:var(--accent-blue)] transition-all"
                  style={{
                    width: `${Math.min(100, Math.max(0, (subUsed / activeSub.total) * 100))}%`,
                  }}
                />
              </div>
            </div>
          )}

          {chart && chart.days.length > 0 && (
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-muted-foreground">
                <div className="flex items-center gap-3 shrink-0">
                  <span className="flex items-center gap-1">
                    <span className="inline-block w-2 h-2 rounded-sm bg-[color:var(--accent-blue)]" />
                    {t("trafficStats.legendProxy")}
                  </span>
                  <span className="flex items-center gap-1">
                    <span
                      className="inline-block w-2 h-2 rounded-sm"
                      style={{ backgroundColor: "var(--ink-hb)", opacity: 0.48 }}
                    />
                    {t("trafficStats.legendDirect")}
                  </span>
                </div>
                <span className="font-mono tabular-nums">
                  {focusedDay
                    ? `${focusedDay.date.slice(5)} · ${t("trafficStats.legendProxy")} ${formatBytes(
                        focusedDay.proxy_up + focusedDay.proxy_down
                      )} · ${t("trafficStats.legendDirect")} ${formatBytes(
                        focusedDay.direct_up + focusedDay.direct_down
                      )}`
                    : t("trafficStats.hoverHint")}
                </span>
              </div>

              <div className="relative w-full h-32 rounded-sketch-control border border-[color:var(--line)] bg-[color:var(--paper-muted)]/60 p-2">
                {!hasAnyWindowTraffic && (
                  <div className="absolute inset-0 flex items-center justify-center pointer-events-none px-3">
                    <span className="text-[11px] text-muted-foreground bg-[color:var(--paper)]/90 border border-dashed border-[color:var(--line)] rounded-sketch-control px-2.5 py-1">
                      {t("trafficStats.emptyChartHint")}
                    </span>
                  </div>
                )}
                <svg
                  viewBox="0 0 320 96"
                  preserveAspectRatio="none"
                  className="w-full h-full overflow-visible"
                  role="img"
                  aria-label={t("trafficStats.title")}
                >
                  <line
                    x1="0"
                    y1="8"
                    x2="320"
                    y2="8"
                    stroke="var(--line-soft)"
                    strokeWidth="0.7"
                    strokeDasharray="3 3"
                  />
                  <line
                    x1="0"
                    y1="45"
                    x2="320"
                    y2="45"
                    stroke="var(--line-soft)"
                    strokeWidth="0.7"
                    strokeDasharray="3 3"
                  />
                  <line
                    x1="0"
                    y1="82"
                    x2="320"
                    y2="82"
                    stroke="var(--line)"
                    strokeWidth="0.9"
                  />
                  {chart.days.map((d, idx) => {
                    const count = chart.days.length;
                    const slot = 320 / count;
                    const barW = Math.max(4, Math.min(26, slot * 0.64));
                    const x = idx * slot + (slot - barW) / 2;
                    const proxyTotal = d.proxy_up + d.proxy_down;
                    const directTotal = d.direct_up + d.direct_down;
                    const maxH = 74;
                    const proxyH = (proxyTotal / maxDayTotal) * maxH;
                    const directH = (directTotal / maxDayTotal) * maxH;
                    const directY = 82 - directH;
                    const proxyY = directY - proxyH;
                    const showLabel =
                      count <= 7 || idx === 0 || idx === count - 1 || idx % 6 === 0;
                    const dayLabel = `${d.date} · ${t("trafficStats.legendProxy")} ${formatBytes(
                      proxyTotal
                    )} · ${t("trafficStats.legendDirect")} ${formatBytes(directTotal)}`;
                    return (
                      <g
                        key={d.date}
                        role="button"
                        tabIndex={0}
                        aria-label={dayLabel}
                        onMouseEnter={() => setHoverIdx(idx)}
                        onMouseLeave={() => setHoverIdx(null)}
                        onFocus={() => setHoverIdx(idx)}
                        onBlur={() => setHoverIdx(null)}
                        onClick={() => setHoverIdx((cur) => (cur === idx ? null : idx))}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setHoverIdx((cur) => (cur === idx ? null : idx));
                          }
                        }}
                        className="cursor-pointer focus:outline-none"
                      >
                        <rect x={idx * slot} y="0" width={slot} height="84" fill="transparent" />
                        {directH > 0.4 && (
                          <rect
                            x={x}
                            y={directY}
                            width={barW}
                            height={directH}
                            rx="1.5"
                            fill="var(--ink-hb)"
                            fillOpacity={hoverIdx === idx ? 0.72 : 0.42}
                          />
                        )}
                        {proxyH > 0.4 && (
                          <rect
                            x={x}
                            y={proxyY}
                            width={barW}
                            height={proxyH}
                            rx="1.5"
                            fill="var(--accent-blue)"
                            fillOpacity={hoverIdx === idx ? 1 : 0.86}
                          />
                        )}
                        {showLabel && (
                          <text
                            x={x + barW / 2}
                            y="94"
                            textAnchor="middle"
                            fontSize="8"
                            fontFamily="var(--mono)"
                            fill="var(--ink-hb)"
                          >
                            {d.date.slice(5)}
                          </text>
                        )}
                      </g>
                    );
                  })}
                </svg>
              </div>
            </div>
          )}
        </div>
      )}

      <ConfirmSheet
        isOpen={confirmClearOpen}
        onCancel={() => setConfirmClearOpen(false)}
        onConfirm={() => void handleClear()}
        title={t("trafficStats.clearConfirmTitle")}
        description={t("trafficStats.clearConfirmDesc")}
        confirmLabel={t("trafficStats.clearBtn")}
        destructive
      />
    </section>
  );
};
