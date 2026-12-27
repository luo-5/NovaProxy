import { Terminal, ArrowDownCircle } from "../../components/icons/SketchIcons";
import { SkinEmptyIllustration } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { LogsState } from "./useLogs";

export function LogConsole({ state }: { state: LogsState }) {
  const {
    t, logs, verboseDiagnostics, viewMode, autoScroll, setAutoScroll, telemetry,
    diskFileContent, setShowAllLogs, logContainerRef, filteredLogs, handleCopySingleLog,
    MOBILE_LOG_CAP, isLogsCapped, displayedLogs, isMoonlit, levelBadgeClass, hasLogFilters,
    resetLogFilters, levelLabels,
  } = state;
  return (
    <>
      {/* Console Display */}
      {viewMode === "live" ? (
        <div className="relative">
          <div
            ref={logContainerRef}
            onScroll={(e) => {
              const el = e.currentTarget;
              const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
              if (distanceFromBottom > 48 && autoScroll) {
                setAutoScroll(false);
              } else if (distanceFromBottom <= 16 && !autoScroll) {
                setAutoScroll(true);
              }
            }}
            className="sketch-card np-log-stream p-3 md:p-5 font-mono tabular-nums text-xs h-[58dvh] md:h-96 overflow-y-auto space-y-2 md:space-y-1.5 select-text bg-[color:var(--paper)]"
          >
            <div className="flex items-center justify-between text-primary font-sans font-medium pb-2 mb-2 border-b border-border/60 bg-[color:var(--paper-muted)] px-2 -mx-1">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 shrink-0" />
                <span className="truncate">
                  {t("logs.consoleTitle", { count: filteredLogs.length })}
                </span>
              </div>
              {telemetry?.log_dir && (
                <span className="hidden md:inline text-[10px] font-mono text-muted-foreground truncate max-w-xs">
                  {telemetry.log_dir}
                </span>
              )}
            </div>

            {isLogsCapped && (
              <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 sketch-card-flat font-sans text-[11px] text-muted-foreground bg-[color:var(--paper-muted)]">
                <span>
                  {t("logs.showingRecentLogs", {
                    shown: MOBILE_LOG_CAP,
                    total: filteredLogs.length,
                  })}
                </span>
                <button
                  type="button"
                  onClick={() => setShowAllLogs(true)}
                  className="text-primary font-medium hover:underline min-h-[32px] px-1.5"
                >
                  {t("logs.showAllLogs", { count: filteredLogs.length })}
                </button>
              </div>
            )}

            {filteredLogs.length === 0 ? (
              logs.length > 0 && hasLogFilters ? (
                <div className="flex min-h-[180px] flex-col items-center justify-center gap-2.5 py-4 font-sans text-center">
                  <p className="text-xs text-muted-foreground">
                    {t("logs.noMatchingLogs")}
                  </p>
                  <button
                    type="button"
                    onClick={resetLogFilters}
                    className="sketch-btn text-xs"
                  >
                    {t("common.resetFilters")}
                  </button>
                </div>
              ) : isMoonlit ? (
                <div className="flex min-h-[220px] flex-col items-center justify-center gap-3 py-4 font-sans">
                  <SkinEmptyIllustration src={MOONLIT_ASSETS.misc.emptyLogs} className="max-w-[240px]" />
                  <p className="max-w-sm text-center text-[11px] leading-relaxed text-muted-foreground">
                    {t("logs.consoleReady")}
                  </p>
                </div>
              ) : (
                <p className="text-muted-foreground">
                  {t("logs.consoleReady")}
                </p>
              )
            ) : (
              displayedLogs.map((entry) => {
                const sourceTag = entry.source ?? entry.core ?? entry.stream;
                const lv = entry.level.toLowerCase();
                const rowToneClass =
                  lv === "error"
                    ? "log-row-error"
                    : lv === "warn"
                    ? "log-row-warn"
                    : "";
                return (
                  <div
                    key={entry.seq}
                    onClick={() => handleCopySingleLog(entry)}
                    className={`flex flex-col md:flex-row md:items-baseline gap-0.5 md:gap-2 leading-relaxed cursor-pointer hover:bg-secondary/40 active:bg-secondary/50 rounded-[1px] px-1.5 py-0.5 -mx-1 transition-colors ${rowToneClass}`}
                  >
                    <div className="flex items-center flex-wrap gap-1.5 md:contents">
                      <span className="text-muted-foreground shrink-0 font-mono tabular-nums text-[10px] md:text-[11px]">
                        {new Date(entry.timestamp).toLocaleTimeString()}
                      </span>
                      <span className={levelBadgeClass(entry.level)}>
                        {levelLabels.get(lv) ?? entry.level}
                      </span>
                      <span className="sketch-badge text-[10px] font-mono text-muted-foreground shrink-0">
                        {sourceTag}
                      </span>
                      {verboseDiagnostics && (
                        <span className="text-[10px] text-muted-foreground/80 shrink-0 font-mono tabular-nums">
                          #{entry.seq}
                        </span>
                      )}
                      {entry.duration_ms != null && (
                        <span className="text-[10px] text-[color:var(--sketch-blue-ink)] shrink-0 font-mono tabular-nums">
                          {entry.duration_ms}ms
                        </span>
                      )}
                    </div>
                    <span className="text-foreground/90 font-mono text-[11px] md:text-xs leading-snug md:leading-relaxed [overflow-wrap:anywhere] break-words">
                      {entry.message}
                    </span>
                  </div>
                );
              })
            )}
          </div>

          {!autoScroll && filteredLogs.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setAutoScroll(true);
                if (logContainerRef.current) {
                  logContainerRef.current.scrollTo({
                    top: logContainerRef.current.scrollHeight,
                    behavior: "smooth",
                  });
                }
              }}
              className="sketch-btn sketch-btn-primary absolute bottom-3 right-3 z-10 min-h-[34px] px-3 py-1 text-xs shadow-md"
            >
              <ArrowDownCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("logs.jumpToLatest")}</span>
            </button>
          )}
        </div>
      ) : (
        <div className="sketch-card np-log-stream p-3 md:p-5 font-mono tabular-nums text-xs h-[58dvh] md:h-96 overflow-y-auto select-text bg-[color:var(--paper)]">
          <pre className="whitespace-pre-wrap [overflow-wrap:anywhere] break-words text-foreground/90 leading-relaxed">
            {diskFileContent || t("logs.emptyFile")}
          </pre>
        </div>
      )}
    </>
  );
}
