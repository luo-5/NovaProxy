import { Power, Copy, Check } from "../../components/icons/SketchIcons";
import { MistWaveBackdrop } from "../../components/MistWaveBackdrop";
import { StructuralStudyArt } from "../../components/StructuralStudyArt";
import { SkinCornerOrnaments, SkinDivider, SkinPowerArtwork, useArtwork } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { DashboardState } from "./useDashboard";

export function ConnectionStage({ state }: { state: DashboardState }) {
  const stage = useArtwork()?.stage;
  const isMoonlit = stage?.kind === "portrait";
  const mist = stage?.kind === "mist" ? stage : null;
  const illustration = stage?.kind === "plate" ? stage : null;
  const architectural = stage?.kind === "study";
  const {
    t, isConnected, theme, busy, androidVpnStatus, errorMsg, portCopied,
    isAndroid, isAndroidRootTun, handleToggleConnect, activePort, copyProxyPort, proxyUrl,
    handleCopyProxyUrl, isTransitioning, connectionLabel, isTesting,
  } = state;
  const mistPalette = mist ? (theme === "dark" ? mist.dark : mist.light) : null;
  return (
    <>
      <section
        aria-label={t("dashboard.coreInfo")}
        className={
          isMoonlit
            ? "moonlit-stage sticky top-0 z-0 pointer-events-none -mx-3.5 h-[clamp(350px,54vh,460px)] w-[calc(100%+1.75rem)] overflow-hidden sm:h-[min(460px,64vh)] md:-mx-8 md:w-[calc(100%+4rem)] lg:sticky lg:top-5 lg:pointer-events-auto lg:m-0 lg:flex lg:h-auto lg:min-h-[min(480px,calc(100dvh-3.5rem))] lg:max-h-[calc(100dvh-3.5rem)] lg:w-auto lg:flex-col lg:justify-between lg:rounded-[10px] lg:border lg:border-[color:var(--key-line)]"
            : mist
            ? "hero-stage mist-stage relative z-0 -mx-3.5 flex min-h-[300px] w-[calc(100%+1.75rem)] flex-1 flex-col items-center justify-center overflow-hidden px-4 py-6 sm:min-h-[340px] md:-mx-8 md:w-[calc(100%+4rem)]"
            : "hero-stage sticky top-0 z-0 pointer-events-none overflow-hidden -mx-1 px-1 pt-3 pb-8 lg:sticky lg:top-5 lg:pointer-events-auto lg:draft-card lg:m-0 lg:flex lg:min-h-[min(480px,calc(100dvh-3.5rem))] lg:max-h-[calc(100dvh-3.5rem)] lg:flex-col lg:justify-between lg:p-0"
        }
      >
        {mist && mistPalette ? (
          <>
            <div className="pointer-events-none absolute inset-0 overflow-hidden" aria-hidden="true">
              <img
                src={mistPalette.mobileHero}
                alt=""
                aria-hidden="true"
                decoding="async"
                draggable={false}
                className="mist-backdrop-layer"
              />
              <MistWaveBackdrop connected={isConnected} busy={isTransitioning} />
              <div className="mist-stage-vignette" />
            </div>

            <div
              className="editorial-mobile-fade pointer-events-none absolute inset-x-0 bottom-0 h-16"
              aria-hidden="true"
            />

            <div className="relative z-20 flex flex-col items-center justify-center text-center">
              <button
                type="button"
                disabled={busy}
                onClick={handleToggleConnect}
                aria-pressed={isConnected}
                data-busy={isTransitioning ? "true" : "false"}
                aria-label={
                  isConnected
                    ? t("dashboard.clickToDisconnect")
                    : t("dashboard.clickToConnect")
                }
                className="mist-power-orb pointer-events-auto h-[156px] w-[156px] sm:h-[168px] sm:w-[168px]"
              >
                <SkinPowerArtwork connected={isConnected} busy={isTransitioning} />
                <Power className="h-9 w-9" aria-hidden="true" />
              </button>

              <div className="mt-3.5 flex flex-col items-center gap-1">
                <div
                  className={`text-[17px] font-semibold tracking-tight leading-tight ${
                    isConnected ? "text-[color:var(--status)]" : "text-foreground"
                  }`}
                >
                  {connectionLabel}
                </div>
                {!isTransitioning && (
                  <span className="text-[11px] font-medium text-muted-foreground">
                    {isConnected
                      ? t("dashboard.clickToDisconnect")
                      : t("dashboard.clickToConnect")}
                  </span>
                )}
                {isAndroid && (isAndroidRootTun || androidVpnStatus) && (
                  <span
                    className={`sketch-badge mt-1 text-[10px] ${
                      isAndroidRootTun || androidVpnStatus?.prepared
                        ? "sketch-badge-green"
                        : "sketch-badge-amber"
                    }`}
                  >
                    {isAndroidRootTun
                      ? t("dashboard.androidRootShort")
                      : androidVpnStatus?.prepared
                      ? t("dashboard.androidVpnShort")
                      : t("dashboard.grantVpnConsent")}
                  </span>
                )}
              </div>
            </div>
          </>
        ) : isMoonlit ? (
          <>
            <div className="absolute inset-0" aria-hidden="true">
              {theme === "dark" ? (
                <img
                  src={stage.dark}
                  alt=""
                  aria-hidden="true"
                  decoding="async"
                  draggable={false}
                  className="moonlit-dark-hero absolute inset-0 h-full w-full object-cover object-right lg:object-[76%_28%]"
                />
              ) : (
                <picture aria-hidden="true">
                  <source
                    media="(max-width: 1023px)"
                    srcSet={stage.heroes.mobilePortrait}
                  />
                  <img
                    src={
                      isConnected
                        ? stage.heroes.desktopConnected
                        : stage.heroes.desktopIdle
                    }
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="absolute inset-0 h-full w-full object-cover object-[50%_92%] sm:object-bottom sm:object-contain lg:object-cover lg:object-[78%_center]"
                  />
                </picture>
              )}
            </div>

            <div
              className="pointer-events-none absolute inset-x-0 top-0 hidden h-20 bg-gradient-to-b from-[color:var(--canvas)] to-transparent lg:block"
              aria-hidden="true"
            />
            <div
              className="moonlit-mobile-fade pointer-events-none absolute inset-x-0 bottom-0 h-[32%] lg:hidden"
              aria-hidden="true"
            />
            <div
              className="moonlit-stage-fade pointer-events-none absolute inset-x-0 bottom-0 hidden h-32 lg:block"
              aria-hidden="true"
            />

            <SkinCornerOrnaments
              variant="lace"
              layer="front"
              className="moonlit-corners-lace hidden lg:block"
            />
            <SkinCornerOrnaments
              variant="ribbon"
              layer="front"
              className="moonlit-corners-ribbon hidden lg:block opacity-50"
            />

            <div className="relative z-20 hidden w-full items-start justify-end p-5 lg:flex">
              <span
                className={`mt-1 h-2 w-2 shrink-0 rounded-full ${
                  isConnected ? "bg-[color:var(--status)]" : "bg-[color:var(--down)]"
                }`}
                aria-hidden="true"
              />
            </div>

            {(errorMsg || isTesting) && (
              <div className="absolute left-4 top-5 z-20 hidden max-w-[154px] flex-col gap-2 lg:flex">
                {errorMsg && (
                  <div className="moonlit-stage-badge flex items-center gap-2 rounded-lg border border-[color:var(--key-line)] p-2 shadow-sm backdrop-blur-md">
                    <img
                      src={stage.heroes.error}
                      alt=""
                      aria-hidden="true"
                      decoding="async"
                      draggable={false}
                      className="moonlit-ink-asset h-12 w-12 shrink-0 object-contain"
                    />
                    <span className="text-[10px] font-medium leading-tight text-muted-foreground">
                      {t("dashboard.errorBadge")}
                    </span>
                  </div>
                )}
                {isTesting && (
                  <div className="moonlit-stage-badge flex items-center gap-2 rounded-lg border border-[color:var(--key-line)] p-2 shadow-sm backdrop-blur-md">
                    <img
                      src={stage.heroes.testing}
                      alt=""
                      aria-hidden="true"
                      decoding="async"
                      draggable={false}
                      className="moonlit-ink-asset h-12 w-12 shrink-0 object-contain"
                    />
                    <span className="text-[10px] font-medium leading-tight text-muted-foreground">
                      {t("dashboard.testingBadge")}
                    </span>
                  </div>
                )}
              </div>
            )}

            {isConnected && (
              <>
                <div className="pointer-events-none absolute inset-0 hidden lg:block" aria-hidden="true">
                  <img
                    src={MOONLIT_ASSETS.ornaments.sparkleClusterLeft}
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="moonlit-ink-asset moonlit-float absolute left-[5%] top-[18%] h-20 w-20 object-contain opacity-[0.45]"
                  />
                  <img
                    src={MOONLIT_ASSETS.ornaments.sparkleClusterRight}
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="moonlit-ink-asset moonlit-float absolute right-[4%] top-[16%] h-20 w-20 object-contain opacity-[0.45]"
                  />
                  <img
                    src={MOONLIT_ASSETS.ornaments.featherLeft}
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="moonlit-ink-asset absolute bottom-[25%] left-[8%] h-24 w-16 object-contain opacity-30"
                  />
                  <img
                    src={MOONLIT_ASSETS.ornaments.featherRight}
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="moonlit-ink-asset absolute bottom-[27%] right-[6%] h-24 w-16 -scale-x-100 object-contain opacity-30"
                  />
                  <img
                    src={MOONLIT_ASSETS.ornaments.swirlBreezeWide}
                    alt=""
                    aria-hidden="true"
                    decoding="async"
                    draggable={false}
                    className="moonlit-ink-asset absolute bottom-[19%] left-[8%] w-[84%] object-contain opacity-25"
                  />
                </div>
                <img
                  src={MOONLIT_ASSETS.ornaments.sparkleClusterLeft}
                  alt=""
                  aria-hidden="true"
                  decoding="async"
                  draggable={false}
                  className="moonlit-ink-asset moonlit-float pointer-events-none absolute left-4 top-14 z-10 h-14 w-14 object-contain opacity-[0.45] lg:hidden"
                />
                <img
                  src={MOONLIT_ASSETS.ornaments.sparkleClusterRight}
                  alt=""
                  aria-hidden="true"
                  decoding="async"
                  draggable={false}
                  className="moonlit-ink-asset moonlit-float pointer-events-none absolute right-4 top-20 z-10 h-14 w-14 object-contain opacity-[0.45] lg:hidden"
                />
              </>
            )}

            <div className="moonlit-dock absolute bottom-5 left-1/2 z-20 hidden w-[calc(100%-2rem)] max-w-[380px] -translate-x-1/2 items-center gap-3 rounded-xl p-3 lg:flex">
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
                className="moonlit-power-button h-16 w-16"
              >
                <SkinPowerArtwork
                  connected={isConnected}
                  busy={isTransitioning}
                  className="h-16 w-16"
                />
              </button>
              <div className="min-w-0 flex-1">
                <div
                  className={`font-serif text-[17px] font-semibold leading-tight ${
                    isConnected ? "text-[color:var(--status)]" : "text-foreground"
                  }`}
                >
                  {connectionLabel}
                </div>
                <p className="mt-1 truncate font-mono text-[9px] tabular-nums text-muted-foreground">
                  {isConnected
                    ? t("dashboard.listeningOnPort", { port: activePort })
                    : t("dashboard.readyToConnect")}
                </p>
                {isAndroid && (isAndroidRootTun || androidVpnStatus) && (
                  <span
                    className={`sketch-badge mt-1.5 text-[8px] ${
                      isAndroidRootTun || androidVpnStatus?.prepared
                        ? "sketch-badge-green"
                        : "sketch-badge-amber"
                    }`}
                  >
                    {isAndroidRootTun
                      ? t("dashboard.androidRootShort")
                      : androidVpnStatus?.prepared
                      ? t("dashboard.androidVpnShort")
                      : t("dashboard.grantVpnConsent")}
                  </span>
                )}
              </div>
            </div>
          </>
        ) : (
          <>
            {architectural && (
              <img src={stage.backdrop} alt="" aria-hidden="true" decoding="async"
                className="study-elevation pointer-events-none absolute select-none" />
            )}
            {architectural || illustration ? (
              <SkinCornerOrnaments layer="front" positions={illustration?.corners ?? "all"} className="hidden lg:block" />
            ) : (
              <div className="draft-registration hidden lg:block" aria-hidden="true">
                <i className="tl" />
                <i className="tr" />
                <i className="br" />
                <i className="bl" />
              </div>
            )}

            <div className="stage-study relative z-0 flex min-h-0 flex-1 items-center justify-center pt-1 -mb-3 lg:my-0 lg:px-4 lg:pt-6">
              {illustration ? (
                <picture className={illustration.picture} aria-hidden="true">
                  <source media="(max-width: 1023px)" srcSet={illustration.heroes.mobileHero} />
                  <img
                    alt="" draggable={false} decoding="async"
                    src={isConnected ? illustration.heroes.desktopConnected : illustration.heroes.desktopIdle}
                  />
                </picture>
              ) : (
                <StructuralStudyArt
                  connected={isConnected}
                  className="h-[225px] w-auto max-w-full sm:h-[260px] lg:h-auto lg:max-h-[calc(100dvh-13rem)] lg:w-full lg:max-w-[390px]"
                />
              )}
            </div>
            {(illustration || architectural) && <SkinDivider className="mb-3 hidden lg:flex" />}

            {/* Mobile bottom gradient fade into canvas */}
            <div
              className="editorial-mobile-fade pointer-events-none absolute inset-x-0 bottom-0 h-16 lg:hidden"
              aria-hidden="true"
            />

            {/* Desktop bottom floating power dock (Scheme 4) */}
            <div className="editorial-dock relative z-20 mx-auto mb-5 hidden w-[calc(100%-2.5rem)] max-w-[380px] items-center justify-between gap-3 px-3.5 py-2.5 lg:flex">
              <div className="flex min-w-0 items-center gap-3">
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
                  className="editorial-power-ring h-12 w-12"
                >
                  <SkinPowerArtwork connected={isConnected} busy={isTransitioning} />
                  <Power className="h-4 w-4" aria-hidden="true" />
                </button>
                <div className="min-w-0">
                  <div
                    className={`truncate text-[13px] font-semibold leading-tight ${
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
                    <span className="mt-0.5 block truncate text-[10px] text-muted-foreground">
                      {connectionLabel}
                    </span>
                  )}
                </div>
              </div>

              <div className="shrink-0 text-right font-mono text-[9px] leading-snug tabular-nums text-muted-foreground">
                <span className="block tracking-[0.8px]">
                  {isConnected ? t("dashboard.listeningShort") : t("dashboard.standbyShort")}
                </span>
                <button
                  type="button"
                  onClick={handleCopyProxyUrl}
                  title={
                    portCopied
                      ? t("dashboard.proxyUrlCopied", { url: proxyUrl })
                      : t("dashboard.copyProxyUrl", { url: proxyUrl })
                  }
                  aria-label={
                    portCopied
                      ? t("dashboard.proxyUrlCopied", { url: proxyUrl })
                      : t("dashboard.copyProxyUrl", { url: proxyUrl })
                  }
                  className="inline-flex items-center gap-1 rounded-[1px] px-1 py-0.5 text-[10px] text-foreground/80 hover:bg-secondary/70 hover:text-foreground transition-colors cursor-pointer"
                >
                  <span>127.0.0.1:{copyProxyPort}</span>
                  {portCopied ? (
                    <Check className="h-3 w-3 text-[color:var(--sketch-green-ink)]" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3 w-3 opacity-55" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>
          </>
        )}
      </section>
    </>
  );
}
