import { isImeComposing } from "../../lib/shortcuts";
import {
  Copy, Check, Search, Pause, ArrowDownCircle, AlertTriangle, FileText, X,
} from "../../components/icons/SketchIcons";
import { formatBytes } from "../../lib/utils";
import { SkinDivider } from "../../components/SkinDecor";
import type { LogsState } from "./useLogs";

export function LogFilters({ state }: { state: LogsState }) {
  const {
    t, viewMode, setViewMode, searchQuery, setSearchQuery, levelFilter, setLevelFilter,
    sourceFilter, setSourceFilter, autoScroll, setAutoScroll, copied, reportCopied,
    logFiles, selectedLogFile, setSelectedLogFile, refreshLogFile, handleCopyBugReport,
    handleCopyLogs, warnErrorCount, levelLabels, mobileLevelChips, mobileSourceChips,
  } = state;
  return (
    <>
      {/* Filter and Stream Toolbar */}
      <div className="sketch-card p-3 flex flex-col md:flex-row md:flex-wrap md:items-center md:justify-between gap-2.5 md:gap-3 text-xs">
        <div className="flex flex-col md:flex-row md:flex-wrap md:items-center gap-2 flex-1 md:min-w-[240px]">
          {/* Mode Switch: Live vs Saved Files */}
          <div className="sketch-segment grid grid-cols-2 md:flex">
            <button
              type="button"
              onClick={() => setViewMode("live")}
              className={`sketch-segment-item min-w-0 min-h-[36px] md:min-h-0 px-2 md:px-2.5 py-1 ${
                viewMode === "live" ? "sketch-segment-active" : ""
              }`}
            >
              <span className="truncate">{t("logs.viewLiveStream")}</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode("files")}
              className={`sketch-segment-item min-w-0 min-h-[36px] md:min-h-0 px-2 md:px-2.5 py-1 ${
                viewMode === "files" ? "sketch-segment-active" : ""
              }`}
            >
              <span className="truncate">{t("logs.viewSavedFiles")} ({logFiles.length})</span>
            </button>
          </div>

          {viewMode === "live" ? (
            <>
              <div className="relative w-full md:flex-1 md:min-w-[160px]">
                <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none" />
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
                  aria-label={t("logs.searchPlaceholder")}
                  placeholder={t("logs.searchPlaceholder")}
                  className="sketch-input w-full pl-8 pr-8 min-h-[38px] md:min-h-0 py-1.5 text-xs"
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

              {/* Mobile quick level chips */}
              <div className="flex md:hidden items-center gap-1 overflow-x-auto pb-0.5">
                {mobileLevelChips.map((chip) => (
                  <button
                    key={chip.value}
                    type="button"
                    aria-pressed={levelFilter === chip.value}
                    onClick={() => setLevelFilter(chip.value)}
                    className={`shrink-0 sketch-badge min-h-[34px] px-2.5 py-1 text-[11px] font-mono ${
                      levelFilter === chip.value ? "sketch-badge-blue" : "text-muted-foreground"
                    }`}
                  >
                    {chip.label}
                  </button>
                ))}
              </div>

              {/* Mobile quick source chips */}
              <div className="flex md:hidden items-center gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden pb-0.5">
                {mobileSourceChips.map((chip) => (
                  <button
                    key={chip.value}
                    type="button"
                    aria-pressed={sourceFilter === chip.value}
                    onClick={() => setSourceFilter(chip.value)}
                    className={`shrink-0 sketch-pill min-h-[30px] px-2.5 py-0.5 text-[10px] ${
                      sourceFilter === chip.value
                        ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)] font-semibold"
                        : "text-muted-foreground"
                    }`}
                  >
                    {chip.label}
                  </button>
                ))}
              </div>

              <select
                aria-label={t("logs.allSources")}
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
                className="hidden md:inline-block sketch-input !w-auto text-xs px-2.5 !pr-8 py-1.5 whitespace-nowrap shrink-0 min-w-[138px]"
              >
                <option value="all">{t("logs.allSources")}</option>
                <option value="cores">{t("logs.allCores")}</option>
                <option value="sing-box">sing-box</option>
                <option value="mihomo">mihomo</option>
                <option value="xray">xray</option>
                <option value="app">{t("logs.sourceRust")}</option>
                <option value="system">{t("logs.sourceSystem")}</option>
                <option value="frontend">{t("logs.sourceFrontend")}</option>
              </select>

              <button
                type="button"
                aria-pressed={levelFilter === "warn_error"}
                onClick={() =>
                  setLevelFilter((prev) =>
                    prev === "warn_error" ? "all" : "warn_error"
                  )
                }
                className={`hidden md:inline-flex sketch-btn shrink-0 text-xs min-h-[38px] md:min-h-0 whitespace-nowrap ${
                  levelFilter === "warn_error"
                    ? "bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] border-[color:var(--sketch-amber)]"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>{t("logs.warnErrorOnly")}</span>
                {warnErrorCount > 0 && (
                  <span className="ml-0.5 rounded-[1px] bg-[color:var(--sketch-amber-soft)] px-1 py-0 font-mono text-[10px] tabular-nums text-[color:var(--sketch-amber-ink)] border border-[color:var(--sketch-amber)]/60">
                    {warnErrorCount}
                  </span>
                )}
              </button>

              <select
                aria-label={t("logs.level")}
                value={levelFilter}
                onChange={(e) => setLevelFilter(e.target.value)}
                className="hidden md:inline-block sketch-input !w-auto text-xs px-2.5 !pr-8 py-1.5 whitespace-nowrap shrink-0 min-w-[116px]"
              >
                <option value="all">{t("logs.allLevels")}</option>
                <option value="warn_error">{t("logs.warnErrorOnly")}</option>
                {Array.from(levelLabels, ([value, label]) => (
                  <option key={value} value={value}>{label}</option>
                ))}
              </select>
            </>
          ) : (
            <div className="flex flex-wrap items-center gap-2 flex-1">
              <FileText className="w-3.5 h-3.5 text-primary shrink-0" />
              <select
                aria-label={t("logs.selectLogFile")}
                value={selectedLogFile}
                onChange={(e) => setSelectedLogFile(e.target.value)}
                className="sketch-input w-auto flex-1 md:flex-initial min-w-0 text-xs font-mono px-2.5 pr-7 py-1.5 min-h-[38px] md:min-h-0 whitespace-nowrap"
              >
                {logFiles.length === 0 ? (
                  <option value="">{t("logs.emptyFile")}</option>
                ) : (
                  logFiles.map((f) => (
                    <option key={f.name} value={f.name}>
                      {f.name} ({formatBytes(f.size_bytes)})
                    </option>
                  ))
                )}
              </select>
              <button
                type="button"
                onClick={refreshLogFile}
                className="sketch-btn text-xs min-h-[38px] md:min-h-0"
              >
                {t("common.refresh")}
              </button>
            </div>
          )}
        </div>

        <div
          className={
            viewMode === "live"
              ? "grid grid-cols-3 gap-1.5 md:flex md:flex-wrap md:items-center md:gap-2"
              : "grid grid-cols-2 gap-1.5 md:flex md:flex-wrap md:items-center md:gap-2"
          }
        >
          {viewMode === "live" && (
            <button
              type="button"
              onClick={() => setAutoScroll(!autoScroll)}
              className={`sketch-btn min-w-0 justify-center px-2 md:px-3 text-[11px] md:text-xs min-h-[40px] md:min-h-0 ${
                autoScroll
                  ? "bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] border-[color:var(--sketch-blue)]"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {autoScroll ? (
                <ArrowDownCircle className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <Pause className="w-3.5 h-3.5 shrink-0" />
              )}
              <span className="truncate">{autoScroll ? t("logs.autoScroll") : t("logs.pause")}</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleCopyBugReport}
            className="sketch-btn min-w-0 justify-center px-2 md:px-3 text-[11px] md:text-xs min-h-[40px] md:min-h-0 text-muted-foreground hover:text-foreground"
          >
            {reportCopied ? (
              <Check className="w-3.5 h-3.5 shrink-0 text-sketch-green" />
            ) : (
              <FileText className="w-3.5 h-3.5 shrink-0" />
            )}
            <span className="truncate">{reportCopied ? t("common.copied") : t("logs.copyBugReport")}</span>
          </button>

          <button
            type="button"
            onClick={handleCopyLogs}
            className="sketch-btn min-w-0 justify-center px-2 md:px-3 text-[11px] md:text-xs min-h-[40px] md:min-h-0 text-muted-foreground hover:text-foreground"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5 shrink-0 text-sketch-green" />
            ) : (
              <Copy className="w-3.5 h-3.5 shrink-0" />
            )}
            <span className="truncate">{copied ? t("common.copied") : t("logs.copyAll")}</span>
          </button>
        </div>
      </div>

      <SkinDivider variant="bow" className="h-5 md:-my-1" />
    </>
  );
}
