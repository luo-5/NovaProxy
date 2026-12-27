import {
  Plus, Zap, QrCode, Layers, FileUp, AlertTriangle, Crosshair,
} from "../../components/icons/SketchIcons";
import { MobileHeaderActions } from "../../components/MobileHeaderActions";
import { SkinIcon, SkinOrnament } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { ProxiesState } from "./useProxies";

export function ProxyToolbar({ state }: { state: ProxiesState }) {
  const {
    t, activeNode, platformInfo, isNoClashApi, isMoonlit, pageKicker, nodes,
    setManagingGroups, loadError, testing, testingAll, testMode, setTestMode, setSelectedIds,
    mobileBatchMode, setMobileBatchMode, setIsAddOpen, setIsQuickImportOpen, fileInputRef,
    fetchAll, switchingNodeId, handleLocalFileChange, handleTestAll, filteredNodes,
    handlePickFastest, handleJumpToActiveNode,
  } = state;
  return (
    <>
      {/* Hidden local config file input shared by desktop & mobile quick import */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".yaml,.yml,.json,.conf,.txt"
        multiple
        onChange={handleLocalFileChange}
        className="hidden"
      />

      {/* Mobile Top App Bar Context Actions */}
      <MobileHeaderActions>
        {mobileBatchMode ? (
          <button
            type="button"
            onClick={() => {
              setMobileBatchMode(false);
              setSelectedIds(new Set());
            }}
            className="sketch-btn icon-hit-expand px-2.5 h-8 min-h-0 text-xs"
          >
            {t("proxies.exitBatchManage")}
          </button>
        ) : (
          <>
            <button
              type="button"
              disabled={testing || nodes.length === 0}
            onClick={handleTestAll}
            aria-label={t("proxies.testAll")}
            title={t("proxies.testAll")}
            className="icon-hit-expand inline-flex items-center justify-center w-8 h-8 rounded-sketch-control text-sketch-amber hover:bg-secondary/80 disabled:opacity-40 transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.speedTest}
                fallback={<Zap className={`w-4 h-4 ${testingAll ? "animate-spin" : ""}`} />}
                className="h-4 w-4"
              />
            </button>
            <button
              type="button"
            onClick={() => setIsQuickImportOpen(true)}
            aria-label={t("proxies.addNode")}
            title={t("proxies.addNode")}
            className="sketch-btn sketch-btn-primary icon-hit-expand w-8 h-8 min-h-0 p-0"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.add}
                fallback={<Plus className="w-4 h-4" />}
                className="h-4 w-4"
                imgClassName="moonlit-ink-on-accent"
              />
            </button>
          </>
        )}
      </MobileHeaderActions>

      {loadError && (
        <div
          role="alert"
          className="sketch-banner-danger p-3 text-xs items-center justify-between gap-3"
        >
          <span>{t("common.loadFailed", { err: loadError })}</span>
          <button
            type="button"
            onClick={() => void fetchAll()}
            className="sketch-btn sketch-btn-danger px-2.5 py-1 text-xs shrink-0"
          >
            {t("common.retry")}
          </button>
        </div>
      )}

      {isNoClashApi && (
        <div
          role="status"
          className="sketch-banner-warn p-3 text-xs flex items-start gap-2.5"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0 space-y-0.5">
            <span className="font-semibold block">{t("proxies.xrayRestartBannerTitle")}</span>
            <span className="text-[11px] block">{t("proxies.xrayRestartBannerDesc")}</span>
          </div>
        </div>
      )}

      {/* Desktop Header (hidden on mobile; title lives in Top App Bar) */}
      <div className={`hidden md:flex flex-wrap items-end justify-between gap-4 ${isMoonlit ? "relative isolate overflow-x-clip" : ""}`}>
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.swirlBreezeWide}
          className="absolute -bottom-3 left-[43%] h-12 w-16 opacity-[0.2]"
        />
        <SkinOrnament
          src={MOONLIT_ASSETS.ornaments.sparkleClusterRight}
          className="absolute right-1 top-0 h-10 w-10 opacity-[0.24]"
        />
        <div className="min-w-0 relative z-10">
          <p className="sketch-section-kicker mb-1.5">{pageKicker}</p>
          <h2 className="text-2xl">{t("proxies.title")}</h2>
          <p className="text-xs text-muted-foreground font-mono mt-1">
            {t("proxies.subtitle")}
            <span className="ml-2 tabular-nums">
              {filteredNodes.length}/{nodes.length}
            </span>
          </p>
        </div>

        <div className="relative z-10 flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => setManagingGroups(true)} className="sketch-btn text-xs gap-1.5">
            <Layers className="w-3.5 h-3.5" aria-hidden="true" />
            {t("policy.title")}
          </button>
          {/* Moonlit Sketch only: the stopwatch companion peeks above the toolbar while a batch test runs. */}
          {isMoonlit && testingAll && (
            <div
              className="pointer-events-none absolute bottom-[calc(100%+4px)] left-0 flex items-end gap-0.5"
              aria-hidden="true"
            >
              <img
                src={MOONLIT_ASSETS.heroes.testing}
                alt=""
                aria-hidden="true"
                decoding="async"
                draggable={false}
                className="moonlit-ink-asset moonlit-float h-14 w-14 object-contain"
              />
              <img
                src={MOONLIT_ASSETS.ornaments.swirlBreezeSmall}
                alt=""
                aria-hidden="true"
                decoding="async"
                draggable={false}
                className="moonlit-ink-asset mb-2 h-5 w-7 object-contain opacity-[0.38]"
              />
            </div>
          )}
          {/* Latency Test Mode Toggle: TCP Ping vs Real Proxy URL Delay */}
          <div className="sketch-segment">
            <button
              type="button"
              disabled={testing}
              onClick={() => setTestMode("tcp")}
              title={t("proxies.testModeTcpHint")}
              className={`sketch-segment-item px-2.5 py-1 text-[11px] ${
                testMode === "tcp" ? "sketch-segment-active" : ""
              }`}
            >
              {t("proxies.testModeTcpLabel")}
            </button>
            <button
              type="button"
              disabled={testing}
              onClick={() => setTestMode("url")}
              title={t("proxies.testModeUrlHint")}
              className={`sketch-segment-item px-2.5 py-1 text-[11px] ${
                testMode === "url" ? "sketch-segment-active" : ""
              }`}
            >
              {t("proxies.testModeUrlLabel")}
            </button>
          </div>

          <button
            type="button"
            disabled={testing || nodes.length === 0}
            onClick={handleTestAll}
            className="sketch-btn px-3 py-1.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.actions.speedTest}
              fallback={<Zap className={`w-3.5 h-3.5 text-sketch-amber ${testingAll ? "animate-spin" : ""}`} />}
              className="h-3.5 w-3.5"
            />
            <span>{testingAll ? t("proxies.testing") : t("proxies.testAll")}</span>
          </button>

          <button
            type="button"
            disabled={testing || filteredNodes.length === 0 || Boolean(switchingNodeId)}
            onClick={handlePickFastest}
            className="sketch-btn px-3 py-1.5 text-xs"
          >
            <Zap className="w-3.5 h-3.5 text-[color:var(--sketch-green-ink)]" aria-hidden="true" />
            <span>{t("proxies.pickFastest")}</span>
          </button>

          {activeNode && nodes.length > 0 && (
            <button
              type="button"
              onClick={handleJumpToActiveNode}
              title={t("proxies.jumpToActive")}
              className="sketch-btn px-3 py-1.5 text-xs"
            >
              <Crosshair className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
              <span>{t("proxies.jumpToActive")}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="sketch-btn px-3 py-1.5 text-xs"
          >
            <FileUp className="w-3.5 h-3.5" />
            <span>{t("subscriptions.importLocalFile")}</span>
          </button>

          {platformInfo?.is_mobile && (
            <button
              type="button"
              onClick={() => setIsQuickImportOpen(true)}
              className="sketch-btn px-3 py-1.5 text-xs"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.scanQr}
                fallback={<QrCode className="w-3.5 h-3.5 text-sketch-blue" />}
                className="h-3.5 w-3.5"
              />
              <span>{t("proxies.scanQrImport")}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setIsAddOpen(true)}
            className="sketch-btn sketch-btn-primary px-3.5 py-1.5 text-xs"
          >
            <SkinIcon
              asset={MOONLIT_ASSETS.actions.add}
              fallback={<Plus className="w-4 h-4" />}
              className="h-4 w-4"
              imgClassName="moonlit-ink-on-accent"
            />
            <span>{t("proxies.addNode")}</span>
          </button>
        </div>
      </div>
    </>
  );
}
