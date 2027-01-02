/**
 * Strongly typed manifest for the 71 Moonlit Sketch WebP assets.
 * Paths are application-root URLs and exactly mirror public/themes/moonlit-sketch.
 */
export const MOONLIT_ASSETS = {
  heroes: {
    desktopIdle: "/themes/moonlit-sketch/heroes/A01.webp",
    desktopConnected: "/themes/moonlit-sketch/heroes/A02.webp",
    mobilePortrait: "/themes/moonlit-sketch/heroes/A03.webp",
    sidebarPeek: "/themes/moonlit-sketch/heroes/A04.webp",
    testing: "/themes/moonlit-sketch/heroes/A05.webp",
    error: "/themes/moonlit-sketch/heroes/A06.webp",
    empty: "/themes/moonlit-sketch/heroes/A07.webp",
    cover: "/themes/moonlit-sketch/heroes/A08.webp",
  },
  buttons: {
    powerIdle: "/themes/moonlit-sketch/buttons/B01.webp",
    powerConnecting: "/themes/moonlit-sketch/buttons/B02.webp",
    powerConnected: "/themes/moonlit-sketch/buttons/B03.webp",
    switchNode: "/themes/moonlit-sketch/buttons/B04.webp",
    latencyTest: "/themes/moonlit-sketch/buttons/B05.webp",
    modeGlobal: "/themes/moonlit-sketch/buttons/B06.webp",
    modeRule: "/themes/moonlit-sketch/buttons/B07.webp",
    modeDirect: "/themes/moonlit-sketch/buttons/B08.webp",
    takeoverSysproxy: "/themes/moonlit-sketch/buttons/B09.webp",
    takeoverTun: "/themes/moonlit-sketch/buttons/B10.webp",
  },
  nav: {
    dashboard: "/themes/moonlit-sketch/sprites/C01/nav_dashboard.webp",
    proxies: "/themes/moonlit-sketch/sprites/C01/nav_proxies.webp",
    subscriptions: "/themes/moonlit-sketch/sprites/C01/nav_subscriptions.webp",
    connections: "/themes/moonlit-sketch/sprites/C01/nav_connections.webp",
    rules: "/themes/moonlit-sketch/sprites/C01/nav_rules.webp",
    logs: "/themes/moonlit-sketch/sprites/C01/nav_logs.webp",
    settings: "/themes/moonlit-sketch/sprites/C01/nav_settings.webp",
  },
  actions: {
    add: "/themes/moonlit-sketch/sprites/C02/action_add.webp",
    clipboardImport: "/themes/moonlit-sketch/sprites/C02/action_clipboard_import.webp",
    copy: "/themes/moonlit-sketch/sprites/C02/action_copy.webp",
    delete: "/themes/moonlit-sketch/sprites/C02/action_delete.webp",
    edit: "/themes/moonlit-sketch/sprites/C02/action_edit.webp",
    favorite: "/themes/moonlit-sketch/sprites/C02/action_favorite.webp",
    scanQr: "/themes/moonlit-sketch/sprites/C02/action_scan_qr.webp",
    showQr: "/themes/moonlit-sketch/sprites/C02/action_show_qr.webp",
    speedTest: "/themes/moonlit-sketch/sprites/C02/action_speed_test.webp",
  },
  utils: {
    backup: "/themes/moonlit-sketch/sprites/C03/util_backup.webp",
    cloudUpdate: "/themes/moonlit-sketch/sprites/C03/util_cloud_update.webp",
    diagnostics: "/themes/moonlit-sketch/sprites/C03/util_diagnostics.webp",
    language: "/themes/moonlit-sketch/sprites/C03/util_language.webp",
    themeDark: "/themes/moonlit-sketch/sprites/C03/util_theme_dark.webp",
    themeLight: "/themes/moonlit-sketch/sprites/C03/util_theme_light.webp",
  },
  frames: {
    ovalBow: "/themes/moonlit-sketch/sprites/C04/frame_oval_bow.webp",
    ribbonTag: "/themes/moonlit-sketch/sprites/C04/frame_ribbon_tag.webp",
    stamp: "/themes/moonlit-sketch/sprites/C04/frame_stamp.webp",
    ticket: "/themes/moonlit-sketch/sprites/C04/frame_ticket.webp",
  },
  capsules: {
    active: "/themes/moonlit-sketch/sprites/C05/capsule_active.webp",
    default: "/themes/moonlit-sketch/sprites/C05/capsule_default.webp",
    hover: "/themes/moonlit-sketch/sprites/C05/capsule_hover.webp",
    warning: "/themes/moonlit-sketch/sprites/C05/capsule_warning.webp",
  },
  ornaments: {
    cornerDottedSwirl: "/themes/moonlit-sketch/sprites/C06/corner_dotted_swirl.webp",
    cornerLaceSwirl: "/themes/moonlit-sketch/sprites/C06/corner_lace_swirl.webp",
    cornerLeafSprig: "/themes/moonlit-sketch/sprites/C06/corner_leaf_sprig.webp",
    cornerRibbonBow: "/themes/moonlit-sketch/sprites/C06/corner_ribbon_bow.webp",
    dividerDiamondKnot: "/themes/moonlit-sketch/sprites/C06/divider_diamond_knot.webp",
    dividerRibbonBow: "/themes/moonlit-sketch/sprites/C06/divider_ribbon_bow.webp",
    featherLeft: "/themes/moonlit-sketch/sprites/C06/feather_left.webp",
    featherRight: "/themes/moonlit-sketch/sprites/C06/feather_right.webp",
    ornamentRibbonBow: "/themes/moonlit-sketch/sprites/C06/ornament_ribbon_bow.webp",
    sparkleClusterLeft: "/themes/moonlit-sketch/sprites/C06/sparkle_cluster_left.webp",
    sparkleClusterRight: "/themes/moonlit-sketch/sprites/C06/sparkle_cluster_right.webp",
    sparkleSingle: "/themes/moonlit-sketch/sprites/C06/sparkle_single.webp",
    swirlBreezeSmall: "/themes/moonlit-sketch/sprites/C06/swirl_breeze_small.webp",
    swirlBreezeVertical: "/themes/moonlit-sketch/sprites/C06/swirl_breeze_vertical.webp",
    swirlBreezeWide: "/themes/moonlit-sketch/sprites/C06/swirl_breeze_wide.webp",
  },
  misc: {
    emptyConnections: "/themes/moonlit-sketch/misc/D01.webp",
    emptyLogs: "/themes/moonlit-sketch/misc/D02.webp",
    headerRules: "/themes/moonlit-sketch/misc/D03.webp",
    headerSubs: "/themes/moonlit-sketch/misc/D04.webp",
    updateGift: "/themes/moonlit-sketch/misc/D05.webp",
    paperTile: "/themes/moonlit-sketch/misc/D06.webp",
    darkHero: "/themes/moonlit-sketch/misc/D07.webp",
    brandLogo: "/themes/moonlit-sketch/misc/D08.webp",
  },
} as const;

type AssetValues<T> = T extends string
  ? T
  : { [K in keyof T]: AssetValues<T[K]> }[keyof T];

export type MoonlitAssetPath = AssetValues<typeof MOONLIT_ASSETS>;
export type MoonlitIconPath = Exclude<MoonlitAssetPath, typeof MOONLIT_ASSETS.misc.brandLogo>;
export type MoonlitAssetGroup = keyof typeof MOONLIT_ASSETS;

/** Artwork available only in Celestial Atlas, apart from the picker cover. */
export const CELESTIAL_ASSETS = {
  heroes: {
    cover: "/themes/celestial-atlas/heroes/cover.webp",
    desktopIdle: "/themes/celestial-atlas/heroes/desktop-idle.webp",
    desktopConnected: "/themes/celestial-atlas/heroes/desktop-connected.webp",
    mobileHero: "/themes/celestial-atlas/heroes/mobile-hero.webp",
    sidebarEmblem: "/themes/celestial-atlas/heroes/sidebar-emblem.webp",
  },
  buttons: {
    powerRingIdle: "/themes/celestial-atlas/buttons/power-ring-idle.webp",
    powerRingBusy: "/themes/celestial-atlas/buttons/power-ring-busy.webp",
    powerRingConnected: "/themes/celestial-atlas/buttons/power-ring-connected.webp",
  },
  ornaments: {
    cornerAstrolabe: "/themes/celestial-atlas/ornaments/corner-astrolabe.webp",
    cornerCompass: "/themes/celestial-atlas/ornaments/corner-compass.webp",
    dividerStars: "/themes/celestial-atlas/ornaments/divider-stars.webp",
    activeWing: "/themes/celestial-atlas/ornaments/active-wing.webp",
  },
  misc: {
    emptyConnections: "/themes/celestial-atlas/misc/empty-connections.webp",
    emptyLogs: "/themes/celestial-atlas/misc/empty-logs.webp",
    headerRules: "/themes/celestial-atlas/misc/header-rules.webp",
    headerSubs: "/themes/celestial-atlas/misc/header-subs.webp",
    brandLogo: "/themes/celestial-atlas/misc/brand-logo.webp",
    paperTile: "/themes/celestial-atlas/misc/paper-tile.webp",
  },
} as const;

export const JADE_ASSETS = {
  heroes: {
    cover: "/themes/jade-landscape/heroes/cover.webp",
    desktopIdle: "/themes/jade-landscape/heroes/desktop-idle.webp",
    desktopConnected: "/themes/jade-landscape/heroes/desktop-connected.webp",
    mobileHero: "/themes/jade-landscape/heroes/mobile-hero.webp",
    sidebarEmblem: "/themes/jade-landscape/heroes/sidebar-emblem.webp",
  },
  buttons: {
    powerRingIdle: "/themes/jade-landscape/buttons/power-ring-idle.webp",
    powerRingBusy: "/themes/jade-landscape/buttons/power-ring-busy.webp",
    powerRingConnected: "/themes/jade-landscape/buttons/power-ring-connected.webp",
  },
  ornaments: {
    cornerCloud: "/themes/jade-landscape/ornaments/corner-cloud.webp",
    cornerPine: "/themes/jade-landscape/ornaments/corner-pine.webp",
    dividerScroll: "/themes/jade-landscape/ornaments/divider-scroll.webp",
    activeSeal: "/themes/jade-landscape/ornaments/active-seal.webp",
  },
  misc: {
    emptyConnections: "/themes/jade-landscape/misc/empty-connections.webp",
    emptyLogs: "/themes/jade-landscape/misc/empty-logs.webp",
    headerRules: "/themes/jade-landscape/misc/header-rules.webp",
    headerSubs: "/themes/jade-landscape/misc/header-subs.webp",
    brandLogo: "/themes/jade-landscape/misc/brand-logo.webp",
    paperTile: "/themes/jade-landscape/misc/paper-tile.webp",
  },
} as const;

export const TRANSLUCENT_MIST_ASSETS = {
  heroes: {
    cover: "/themes/translucent-mist/heroes/cover.webp",
    mobileHero: "/themes/translucent-mist/heroes/mobile-hero.webp",
    mobileHeroDark: "/themes/translucent-mist/heroes/mobile-hero-dark.webp",
  },
  buttons: {
    powerRingIdle: "/themes/translucent-mist/buttons/power-ring-idle.webp",
    powerRingBusy: "/themes/translucent-mist/buttons/power-ring-busy.webp",
    powerRingConnected: "/themes/translucent-mist/buttons/power-ring-connected.webp",
  },
  misc: {
    emptyConnections: "/themes/translucent-mist/misc/empty-connections.webp",
    emptyLogs: "/themes/translucent-mist/misc/empty-logs.webp",
  },
  nav: {
    dashboard: "/themes/translucent-mist/nav/dashboard.webp",
    proxies: "/themes/translucent-mist/nav/proxies.webp",
    subscriptions: "/themes/translucent-mist/nav/subscriptions.webp",
    rules: "/themes/translucent-mist/nav/rules.webp",
    connections: "/themes/translucent-mist/nav/connections.webp",
    logs: "/themes/translucent-mist/nav/logs.webp",
    settings: "/themes/translucent-mist/nav/settings.webp",
    more: "/themes/translucent-mist/nav/more.webp",
  },
  navActive: {
    dashboard: "/themes/translucent-mist/nav/dashboard-active.webp",
    proxies: "/themes/translucent-mist/nav/proxies-active.webp",
    subscriptions: "/themes/translucent-mist/nav/subscriptions-active.webp",
    rules: "/themes/translucent-mist/nav/rules-active.webp",
    connections: "/themes/translucent-mist/nav/connections-active.webp",
    logs: "/themes/translucent-mist/nav/logs-active.webp",
    settings: "/themes/translucent-mist/nav/settings-active.webp",
    more: "/themes/translucent-mist/nav/more-active.webp",
  },
} as const;

export const ARCHITECTURAL_ASSETS = {
  backdropElevation: "/themes/architectural-sketch/backdrop-elevation.webp",
  cornerDrafting: "/themes/architectural-sketch/corner-drafting.webp",
  dividerScale: "/themes/architectural-sketch/divider-scale.webp",
  activeBlueprintStamp: "/themes/architectural-sketch/active-blueprint-stamp.webp",
  emptyConnections: "/themes/architectural-sketch/empty-connections.webp",
  emptyLogs: "/themes/architectural-sketch/empty-logs.webp",
  headerStudio: "/themes/architectural-sketch/header-studio.webp",
  cover: "/themes/architectural-sketch/cover.webp",
} as const;

export type CelestialAssetPath = AssetValues<typeof CELESTIAL_ASSETS>;
export type JadeAssetPath = AssetValues<typeof JADE_ASSETS>;
export type TranslucentMistAssetPath = AssetValues<typeof TRANSLUCENT_MIST_ASSETS>;
export type ArchitecturalAssetPath = AssetValues<typeof ARCHITECTURAL_ASSETS>;

type SkinImage = `/themes/${string}/${string}.webp`;
interface AssetTree {
  readonly [key: string]: SkinImage | AssetTree;
}
export type CornerVariant = "lace" | "ribbon" | "leaf" | "dotted";

interface IllustratedStage {
  kind: "plate";
  heroes: Record<"desktopIdle" | "desktopConnected" | "mobileHero" | "sidebarEmblem", SkinImage>;
  prefix: string;
  picture: string;
  seal?: SkinImage;
  corners?: "all" | "start";
}

interface MistStage {
  kind: "mist";
  light: { mobileHero: SkinImage };
  dark: { mobileHero: SkinImage };
}

export type MistNavIconKey =
  | "dashboard"
  | "proxies"
  | "subscriptions"
  | "rules"
  | "connections"
  | "logs"
  | "settings"
  | "more";

export interface SkinArtwork {
  /** Full source inventory, including CSS tiles and theme-specific sprites. */
  assets: AssetTree;
  ink?: boolean;
  cover?: SkinImage;
  brand?: SkinImage;
  stage?:
    | MistStage
    | { kind: "study"; backdrop: SkinImage }
    | { kind: "portrait"; heroes: typeof MOONLIT_ASSETS.heroes; dark: SkinImage }
    | IllustratedStage;
  power?: Record<"idle" | "busy" | "connected", SkinImage>;
  nav?: Record<MistNavIconKey, SkinImage>;
  navActive?: Record<MistNavIconKey, SkinImage>;
  ornaments?: {
    corner: SkinImage | Record<CornerVariant, SkinImage>;
    front?: SkinImage;
    divider: SkinImage | Record<"bow" | "diamond", SkinImage>;
    active: SkinImage;
    sparkle?: SkinImage;
  };
  empty?: { empty?: SkinImage; emptyConnections: SkinImage; emptyLogs: SkinImage };
  headers?: { headerRules: SkinImage; headerSubs: SkinImage };
}

function illustratedPlate(
  assets: typeof CELESTIAL_ASSETS | typeof JADE_ASSETS,
  stage: Omit<IllustratedStage, "kind" | "heroes">,
  ornaments: NonNullable<SkinArtwork["ornaments"]>,
): SkinArtwork {
  const { heroes, buttons, misc } = assets;
  return {
    assets,
    cover: heroes.cover,
    brand: misc.brandLogo,
    stage: { kind: "plate", heroes, ...stage },
    power: { idle: buttons.powerRingIdle, busy: buttons.powerRingBusy, connected: buttons.powerRingConnected },
    ornaments,
    empty: { emptyConnections: misc.emptyConnections, emptyLogs: misc.emptyLogs },
    headers: { headerRules: misc.headerRules, headerSubs: misc.headerSubs },
  };
}

/** A null entry intentionally uses the standard controls and CSS-only picker thumbnail. */
export const SKIN_ARTWORK = {
  "translucent-mist": {
    assets: TRANSLUCENT_MIST_ASSETS,
    cover: TRANSLUCENT_MIST_ASSETS.heroes.cover,
    stage: {
      kind: "mist",
      light: {
        mobileHero: TRANSLUCENT_MIST_ASSETS.heroes.mobileHero,
      },
      dark: {
        mobileHero: TRANSLUCENT_MIST_ASSETS.heroes.mobileHeroDark,
      },
    },
    power: {
      idle: TRANSLUCENT_MIST_ASSETS.buttons.powerRingIdle,
      busy: TRANSLUCENT_MIST_ASSETS.buttons.powerRingBusy,
      connected: TRANSLUCENT_MIST_ASSETS.buttons.powerRingConnected,
    },
    empty: {
      emptyConnections: TRANSLUCENT_MIST_ASSETS.misc.emptyConnections,
      emptyLogs: TRANSLUCENT_MIST_ASSETS.misc.emptyLogs,
    },
    nav: TRANSLUCENT_MIST_ASSETS.nav,
    navActive: TRANSLUCENT_MIST_ASSETS.navActive,
  },
  "architectural-sketch": {
    assets: ARCHITECTURAL_ASSETS,
    cover: ARCHITECTURAL_ASSETS.cover,
    stage: { kind: "study", backdrop: ARCHITECTURAL_ASSETS.backdropElevation },
    ornaments: {
      corner: ARCHITECTURAL_ASSETS.cornerDrafting,
      divider: ARCHITECTURAL_ASSETS.dividerScale,
      active: ARCHITECTURAL_ASSETS.activeBlueprintStamp,
    },
    empty: {
      emptyConnections: ARCHITECTURAL_ASSETS.emptyConnections,
      emptyLogs: ARCHITECTURAL_ASSETS.emptyLogs,
    },
    headers: { headerRules: ARCHITECTURAL_ASSETS.headerStudio, headerSubs: ARCHITECTURAL_ASSETS.headerStudio },
  },
  "soft-sketch": null,
  "classic-modern": null,
  "moonlit-sketch": {
    assets: MOONLIT_ASSETS,
    ink: true,
    brand: MOONLIT_ASSETS.misc.brandLogo,
    cover: MOONLIT_ASSETS.heroes.cover,
    stage: { kind: "portrait", heroes: MOONLIT_ASSETS.heroes, dark: MOONLIT_ASSETS.misc.darkHero },
    power: {
      idle: MOONLIT_ASSETS.buttons.powerIdle,
      busy: MOONLIT_ASSETS.buttons.powerConnecting,
      connected: MOONLIT_ASSETS.buttons.powerConnected,
    },
    ornaments: {
      corner: {
        lace: MOONLIT_ASSETS.ornaments.cornerLaceSwirl,
        ribbon: MOONLIT_ASSETS.ornaments.cornerRibbonBow,
        leaf: MOONLIT_ASSETS.ornaments.cornerLeafSprig,
        dotted: MOONLIT_ASSETS.ornaments.cornerDottedSwirl,
      },
      divider: {
        bow: MOONLIT_ASSETS.ornaments.dividerRibbonBow,
        diamond: MOONLIT_ASSETS.ornaments.dividerDiamondKnot,
      },
      active: MOONLIT_ASSETS.ornaments.ornamentRibbonBow,
      sparkle: MOONLIT_ASSETS.ornaments.sparkleSingle,
    },
    empty: {
      empty: MOONLIT_ASSETS.heroes.empty,
      emptyConnections: MOONLIT_ASSETS.misc.emptyConnections,
      emptyLogs: MOONLIT_ASSETS.misc.emptyLogs,
    },
    headers: { headerRules: MOONLIT_ASSETS.misc.headerRules, headerSubs: MOONLIT_ASSETS.misc.headerSubs },
  },
  "v10-clean": null,
  "celestial-atlas": illustratedPlate(CELESTIAL_ASSETS, {
    prefix: "atlas",
    picture: "atlas-voyage",
  }, {
    corner: CELESTIAL_ASSETS.ornaments.cornerAstrolabe,
    front: CELESTIAL_ASSETS.ornaments.cornerCompass,
    divider: CELESTIAL_ASSETS.ornaments.dividerStars,
    active: CELESTIAL_ASSETS.ornaments.activeWing,
  }),
  "jade-landscape": illustratedPlate(JADE_ASSETS, {
    prefix: "jade",
    picture: "jade-scroll",
    seal: JADE_ASSETS.ornaments.activeSeal,
    corners: "start",
  }, {
    corner: JADE_ASSETS.ornaments.cornerCloud,
    front: JADE_ASSETS.ornaments.cornerPine,
    divider: JADE_ASSETS.ornaments.dividerScroll,
    active: JADE_ASSETS.ornaments.activeSeal,
  }),
} as const satisfies Record<string, SkinArtwork | null>;
