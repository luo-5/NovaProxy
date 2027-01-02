import { ArrowLeftRight, Power, Server, Sparkles, RefreshCw } from "../../components/icons/SketchIcons";
import { SkinCornerOrnaments, SkinIcon, SkinPowerArtwork, useIsTranslucentMist, useStageIllustration } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { DashboardState } from "./useDashboard";

export function ActiveNodeCard({ state }: { state: DashboardState }) {
  const illustration = useStageIllustration();
  const isMist = useIsTranslucentMist();
  const {
    t, isMoonlit, isConnected, activeNode, setCurrentTab, busy, androidVpnStatus, allNodes,
    setNodeSheetOpen, testingNodeIds, testingAllNodes, isAndroid, isAndroidRootTun, handleToggleConnect,
    handleQuickTestLatency, protocolBadge, latencyBadge, isTransitioning, connectionLabel,
    protocolFrame,
  } = state;
  return (
    <>
      {/* Mobile floating Power + Active Node fusion capsule */}
      {!isMoonlit && !isMist && (
        <section
          aria-label={t("dashboard.currentProxy")}
          className="editorial-fusion-card relative z-10 -mt-12 flex items-center gap-3 px-3.5 py-3 lg:hidden"
        >
          <button
            type="button"
            disabled={busy}
            onClick={handleToggleConnect}
            aria-pressed={isConnected}
            aria-label={
              isConnected
                ? t("dashboard.clickToDisconnect")
                : t("dashboard.clickToConnect")
            }
            className="editorial-power-ring h-14 w-14 shrink-0"
          >
            <SkinPowerArtwork connected={isConnected} busy={isTransitioning} />
            <Power className="h-5 w-5" aria-hidden="true" />
          </button>

          <div className="min-w-0 shrink-0">
            <div
              className={`text-[13px] font-semibold leading-tight ${
                isConnected ? "text-[color:var(--status)]" : "text-foreground"
              }`}
            >
              {isTransitioning
                ? connectionLabel
                : isConnected
                ? t("dashboard.clickToDisconnect")
                : t("dashboard.clickToConnect")}
            </div>
            {!isTransitioning && (
              <span className="mt-0.5 block text-[10px] text-muted-foreground">
                {connectionLabel}
              </span>
            )}
          </div>

          <span
            className="h-9 w-px shrink-0 bg-[color:var(--line-soft,var(--line))]"
            aria-hidden="true"
          />

          <button
            type="button"
            onClick={() => setNodeSheetOpen(true)}
            className="flex min-w-0 flex-1 flex-col items-start justify-center rounded-lg text-left transition-opacity active:opacity-70"
            aria-label={t("dashboard.selectProxy")}
          >
            <span className="w-full truncate font-serif text-[13.5px] font-semibold leading-tight text-foreground">
              {activeNode?.name ?? t("dashboard.noProxySelected")}
            </span>
            <span className="mt-1 flex w-full min-w-0 items-center gap-1.5 text-[10px] font-medium text-[color:var(--accent-blue)]">
              <span className="whitespace-nowrap">{t("dashboard.switchNode")} →</span>
              {latencyBadge && (
                <span className="truncate font-mono text-[9.5px] tabular-nums text-muted-foreground">
                  {latencyBadge.text}
                </span>
              )}
            </span>
          </button>
        </section>
      )}

      {/* Active node card (desktop for all themes; mobile fusion card for Moonlit Sketch; ultra-minimal mobile node pill for Translucent Mist) */}
      <section
        aria-label={t("dashboard.currentProxy")}
        className={`relative z-10 min-w-0 ${
          isMoonlit
            ? "moonlit-fusion-card -mt-10 p-3 lg:mt-0 lg:p-4"
            : isMist
            ? "draft-card dashboard-fg-card isolate px-3 py-2"
            : "draft-card isolate hidden p-3 lg:block lg:p-4"
        }`}
      >
        {!isMoonlit && <SkinCornerOrnaments />}
        {isMist ? (
          <div className="flex min-w-0 items-center gap-2">
            <button
              type="button"
              onClick={() => setNodeSheetOpen(true)}
              className="flex min-w-0 flex-1 flex-col items-start rounded-lg text-left"
              aria-label={t("dashboard.selectProxy")}
            >
              <span className="flex w-full min-w-0 items-center gap-1.5">
                <span className="truncate text-[13.5px] font-semibold leading-tight text-foreground">
                  {activeNode?.name ?? t("dashboard.noProxySelected")}
                </span>
                {protocolBadge && (
                  <span
                    className={`shrink-0 whitespace-nowrap rounded-[6px] px-1.5 py-0.5 text-[9px] font-medium ${protocolBadge.bg} ${protocolBadge.text}`}
                  >
                    {protocolBadge.label}
                  </span>
                )}
              </span>
            </button>

            <div className="flex shrink-0 items-center gap-1.5">
              {activeNode && latencyBadge && (
                <button
                  type="button"
                  onClick={() => void handleQuickTestLatency(activeNode.id)}
                  disabled={testingAllNodes || testingNodeIds.has(activeNode.id)}
                  aria-label={t("proxies.testNodeLatency", { name: activeNode.name, value: latencyBadge.text })}
                  title={latencyBadge.text}
                  className={`icon-hit-expand inline-flex min-h-8 items-center justify-center gap-1 rounded-lg border px-2 font-mono text-[10px] tabular-nums transition-opacity hover:opacity-80 disabled:opacity-60 ${latencyBadge.badgeClass}`}
                >
                  <RefreshCw
                    className={`h-3 w-3 ${testingNodeIds.has(activeNode.id) ? "animate-spin" : ""}`}
                    aria-hidden="true"
                  />
                  <span>{latencyBadge.text}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => setNodeSheetOpen(true)}
                className="icon-hit-expand inline-flex min-h-8 min-w-8 items-center justify-center gap-1 whitespace-nowrap rounded-lg border border-[color:var(--control-line)] bg-secondary/70 px-2 text-[11px] font-medium transition-colors hover:bg-secondary"
                aria-label={t("dashboard.switchNode")}
              >
                <ArrowLeftRight className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                <span className="hidden sm:inline">{t("dashboard.switchNode")}</span>
              </button>
            </div>
          </div>
        ) : (
        <div className="flex min-w-0 items-center gap-2.5 lg:gap-3">
          {isMoonlit && (
            <button
              type="button"
              disabled={busy}
              onClick={handleToggleConnect}
              aria-pressed={isConnected}
              aria-label={
                isConnected
                  ? t("dashboard.clickToDisconnect")
                  : t("dashboard.clickToConnect")
              }
              className="moonlit-power-button h-14 w-14 lg:hidden"
            >
              <SkinPowerArtwork
                connected={isConnected}
                busy={isTransitioning}
                className="h-14 w-14"
              />
            </button>
          )}

          <button
            type="button"
            onClick={() => setNodeSheetOpen(true)}
            className="flex min-w-0 flex-1 items-center gap-2.5 rounded-lg text-left lg:gap-3"
            aria-label={t("dashboard.selectProxy")}
          >
            <span
              className={`${
                isMoonlit ? "hidden lg:flex" : "flex"
              } h-9 w-9 shrink-0 items-center justify-center rounded-sketch-control border border-ink/30 bg-secondary/60 text-foreground lg:h-10 lg:w-10`}
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.nav.proxies}
                fallback={<Server className="h-4 w-4 lg:h-5 lg:w-5" aria-hidden="true" />}
                className="h-7 w-7"
              />
            </span>
            <span className="min-w-0 flex-1">
              <span className="mb-1 hidden items-center justify-between gap-2 lg:flex">
                <span className="sketch-section-kicker inline-flex items-center gap-1">
                  {activeNode && illustration?.seal && (
                    <img src={illustration.seal} alt="" aria-hidden="true" className="size-3" />
                  )}
                  {t("art.activeRoute")}
                </span>
                <span
                  className={`text-[10px] font-medium ${
                    isConnected ? "text-[color:var(--status)]" : "text-muted-foreground"
                  }`}
                >
                  {connectionLabel}
                </span>
              </span>
              <span className="mb-0.5 block truncate text-[10px] font-medium text-muted-foreground lg:hidden">
                {connectionLabel}
              </span>
              <span className="block truncate font-serif text-[14px] font-semibold leading-tight text-foreground lg:text-[15px]">
                {activeNode?.name ?? t("dashboard.noProxySelected")}
              </span>
              <span className="mt-1 flex min-w-0 items-center gap-1.5">
                {protocolBadge && (
                  <span
                    data-frame={protocolFrame}
                    className={`shrink-0 whitespace-nowrap px-1.5 py-0.5 text-[9px] ${
                      isMoonlit
                        ? "moonlit-protocol-badge"
                        : `${isMist ? "rounded-[6px]" : "rounded-[1px]"} font-medium ${protocolBadge.bg} ${protocolBadge.text}`
                    }`}
                  >
                    {protocolBadge.label}
                  </span>
                )}
                <span className="hidden truncate font-mono text-[11px] tabular-nums text-muted-foreground lg:block">
                  {activeNode
                    ? `${activeNode.server}:${activeNode.port}`
                    : t("dashboard.tapToSelectNode")}
                </span>
                <span className="truncate font-mono text-[9px] tabular-nums text-muted-foreground lg:hidden">
                  {latencyBadge?.text ?? t("dashboard.tapToSelectNode")}
                </span>
              </span>
              {isAndroid && (isAndroidRootTun || androidVpnStatus) && (
                <span className="mt-1 block truncate text-[8px] text-muted-foreground lg:hidden">
                  {isAndroidRootTun
                    ? t("dashboard.androidRootShort")
                    : androidVpnStatus?.prepared
                    ? t("dashboard.androidVpnShort")
                    : t("dashboard.grantVpnConsent")}
                </span>
              )}
            </span>
          </button>

          <div className="flex shrink-0 items-center gap-1.5">
            {activeNode && latencyBadge && (
              <button
                type="button"
                onClick={() => void handleQuickTestLatency(activeNode.id)}
                disabled={testingAllNodes || testingNodeIds.has(activeNode.id)}
                aria-label={t("proxies.testNodeLatency", { name: activeNode.name, value: latencyBadge.text })}
                title={latencyBadge.text}
                className={`inline-flex min-h-10 min-w-10 items-center justify-center gap-1 rounded-lg border px-1.5 font-mono text-[10px] tabular-nums transition-opacity hover:opacity-80 disabled:opacity-60 lg:px-2 ${latencyBadge.badgeClass}`}
              >
                <SkinIcon
                  asset={MOONLIT_ASSETS.buttons.latencyTest}
                  fallback={
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${
                        testingNodeIds.has(activeNode.id) ? "animate-spin" : ""
                      }`}
                      aria-hidden="true"
                    />
                  }
                  className="h-8 w-8"
                  imgClassName={
                    testingNodeIds.has(activeNode.id) ? "moonlit-spin-slow" : ""
                  }
                />
                <span className="hidden xl:inline">{latencyBadge.text}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setNodeSheetOpen(true)}
              className="inline-flex min-h-10 min-w-10 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg border border-[color:var(--control-line)] bg-secondary/70 px-1.5 text-xs font-medium transition-colors hover:bg-secondary lg:px-2.5"
              aria-label={t("dashboard.switchNode")}
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.buttons.switchNode}
                fallback={
                  <ArrowLeftRight className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                }
                className="h-8 w-8"
              />
              <span className="hidden xl:inline">{t("dashboard.switchNode")}</span>
            </button>
          </div>
        </div>
        )}
      </section>

      {/* First-run / zero-node onboarding banner */}
      {allNodes.length === 0 && (
        <div className="sketch-banner-info dashboard-fg-card relative z-10 flex-wrap items-center justify-between gap-2.5 p-3 md:p-3.5 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <Sparkles className="h-4 w-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="font-semibold block">
                {t("dashboard.setupHintTitle")}
              </span>
              <span className="text-[11px] opacity-90 block">
                {t("dashboard.setupHintDesc")}
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setCurrentTab("subscriptions")}
              className="sketch-btn sketch-btn-primary px-3 py-1.5 text-xs"
            >
              {t("dashboard.goToSubscriptions")}
            </button>
            <button
              type="button"
              onClick={() => setCurrentTab("proxies")}
              className="sketch-btn px-3 py-1.5 text-xs"
            >
              {t("dashboard.goToProxies")}
            </button>
          </div>
        </div>
      )}
    </>
  );
}
