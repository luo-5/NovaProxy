# NovaProxy 0.2.31 阶段六 · 星穹海图与建筑彩铅素描

本轮从 `4a31e59` 开始，工作分支为 `feat/skins-art-polish`。现有用户保留原皮肤，新安装仍默认使用「建筑彩铅素描」。从桌面侧栏或移动端导航的「界面主题风格」选择第六套皮肤「星穹海图」（Celestial Atlas）。明暗模式独立保存，切肤无需重启内核。

## 设计与交互

- **星穹海图**以羊皮纸、群青、古金和松绿绘制日间海图。夜间使用午夜蓝、银白与极光绿。桌面待机时是静止星盘，连接后出现帆船与金色航线。窄屏用横向星弧给启停区让出空间。黄铜圆环分待机、过渡和已连接三态，过渡优先，只在系统允许动画时每 8 秒转一圈。
- **建筑彩铅素描**保留首页方案 4、居中的 `StructuralStudyArt` 和直角线框。拱廊立面在固定的舞台背景内淡出，绘图十字、标高三角、比例尺与节点印章沿边缘排布。两种皮肤都有连接和日志空态、规则和订阅页眉、弹层分隔饰条。
- **选肤器**在任意皮肤下展示建筑、月光、星穹三张封面。其余三张缩略图按各自色板绘制。页面装饰只挂载当前皮肤的图片。图像不参加键盘导航，操作按钮仍有独立的文本名称。三项可选功能 `scene_routing_enabled`、`exit_check_enabled`、`rule_simulator_enabled` 默认均关闭。

启动白名单位于 `public/theme-init.js`，类型与资源清单位于 `src/lib/themes.ts`、`src/lib/skinAssets.ts`。组件从 `src/components/SkinDecor.tsx` 按皮肤选择素材。样式见 `src/styles/themes/celestial-atlas.css` 与 `src/index.css`。后端沿用已有字符串存储，Rust 改动仅涉及测试。新增数据库和 CLI 往返检查，并补齐离线状态契约测试漏列的 `config_dirty` 和 `scene_routing_enabled` 字段。

## 原画与体积

| 皮肤 | WebP | 内容 | 总字节 | 预算上限（字节） |
| --- | ---: | --- | ---: | ---: |
| 星穹海图 | 18 | 5 张主视觉与徽记、3 个启停圆环、4 个装饰、6 张空态与页眉等素材 | 1,314,666 | 2,500,000 |
| 建筑彩铅素描 | 8 | 立面、角标、比例尺、定位印章、2 张空态、页眉、封面 | 530,998 | 900,000 |
| 合计 | 26 | 两套新增资源 | 1,845,664 | 3,400,000 |

原画由内置图像生成工具独立创作。使用 Pillow 和 NumPy 裁切、清理透明边缘、缩放并编码 WebP，项目无需新增运行依赖。两张封面均为 640×360。其余 24 张有 Alpha 通道，其中 23 张独立插画最外圈的 Alpha 值逐像素为零，3 个圆环中央 40×40 像素也完全透明。320×320 纸纹的左右及上下边缘 Alpha 分别相等。

## Chromium 审片

在 Linux Chromium 136.0.7103.25、中文字体、生产构建和模拟 Tauri IPC 下，保留 68 张 PNG 于 `/tmp/novaproxy-stage6-previews/`。桌面为 1440×900，移动为 390×844。桌面文件名中的 `dashboard` 表示已连接，移动端表示待机，另一状态分别带 `-idle` 和 `-connected`。星穹另含 `-busy`。截图仅供本次审片，不提交仓库。

逐张审看指定的 12 张图片，并补看其他状态、页眉及空态。浅色背景未见白底贴片，深色未见矩形亮边。星盘及建筑立面未遮挡启停按钮、标题或数据。审片中做了以下调整。

- 星穹节点卡的圆角选中框移除原直角制图标记，用一圈松绿线和双翼星徽标出当前节点。
- 月光透明铅笔封面在深色下改用灰蓝画纸，保留原画明暗。复查了两套皮肤、两种明暗及两种宽度的 8 张选肤器截图。月光浅色状态文字从 `#9E7682` 调整到 `#916975`，通过正文对比度检查。
- 五个断点分别连续切换六套皮肤，浅深合计 60 次。检查本地持久化和选肤器外图片的归属。另测滚动与减少动态效果，360 和 390 像素下滚动 130 像素时建筑背景位移均为零。星穹忙碌环随系统减少动态效果设置停转或恢复。

使用外部可解析的 `playwright-core`、安装了中文字体的 Chromium 和环境变量 `CHROMIUM`（浏览器可执行文件路径），从仓库根目录复跑。

```sh
pnpm build
node scripts/test-browser.cjs
node scripts/test-browser.cjs previews /tmp/novaproxy-stage6-previews
```

## 验收结果

| 检查 | 实测 |
| --- | --- |
| TypeScript、ESLint、Vite | `pnpm exec tsc --noEmit`、`pnpm lint`、`pnpm build` 通过，零告警 |
| `pnpm vitest run` | 40 个文件，310/310 通过 |
| 全仓已跟踪非测试文本 | 四个裸 HSL 令牌误用 0 处 |
| 中英 i18n | 各 1,082 个叶键，差集为空 |
| Chromium | 240/240 组，1,680 次页面检查、1,080 次弹窗、96 次抽屉、240 次 Toast。控制台错误、告警、页面异常、横向溢出及 Toast 错位均为 0 |
| Rust 格式 | `cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check` 通过 |
| Clippy | Linux x86_64 3/3、Windows GNU x86_64 交叉检查 3/3，零告警 |
| Rust 库测试 | 默认 437/437，CLI 446/446 |
| `contracts_test` | 默认 3/3，CLI 4/4 |

浏览器矩阵使用六套皮肤、浅深两种模式、360×800 / 390×844 / 768×1024 / 1280×800 / 1440×900 五个视口，以及空数据、高负载（512 个节点和 1,024 条连接）、超长文本、读取失败四种状态。每组覆盖七页。检查控制台、未捕获异常、横向溢出、可访问名称、焦点进出、移动端顶栏下方的 Toast 和图片归属。八组前景与纯色背景令牌的最低对比度为 4.6122∶1，门槛为 4.5∶1。插画叠层另行肉眼复核。只统计最后一次完整运行。

Clippy 在 `src-tauri/Cargo.toml` 上使用 `--locked --all-targets -- -D warnings`，分别检查默认、`--no-default-features --features cli`、`--all-features`。Windows 目标为 `x86_64-pc-windows-gnu`。Windows 原生 WebView2、macOS WKWebView、Linux WebKitGTK、Android WebView 的字体、色彩和触控效果仍需真机复核。

从 `4a31e59` 起逐提交检查，六项受保护文件均为零改动。范围包括 `src-tauri/src/storage/secrets.rs`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`package.json`、`pnpm-lock.yaml`、`src-tauri/tauri.conf.json`。版本保持 0.2.31，未打标签或推送。

<details>
<summary>逐图尺寸、文件大小与原生生图提示词</summary>

每张图独立生成。每条英文提示词由本组开头、表内的画面描述依次拼接，段间留一个空格。除两张封面与纸纹外，其余 23 张启用透明背景并追加以下结尾。

> The entire isolated illustration visible with 6 percent clear space to edges, free-floating on TRANSPARENT alpha background. No ground shadows, no border, no paper rectangle, no backdrop.

### 星穹海图

保存于 `public/themes/celestial-atlas/`。

> Luxurious Renaissance maritime celestial atlas. Authentic copperplate crosshatching in deep indigo, delicate luminous antique gold leaf gilt, exquisite translucent ultramarine and peacock teal watercolor, antique instrument maker's precision. Singular clear silhouette and intentional negative space, finest book illustrator, no writing or numbers, no modern objects, no letters, no typography, no symbol labels.

| 相对路径 | 像素 | 字节 | 画面描述 |
| --- | ---: | ---: | --- |
| `heroes/desktop-connected.webp` | 882×908 | 376,894 | Square-shaped hand painted vignette. A majestic full-rigged clipper seen from behind three quarters with billowing cream sails, gold flags and indigo hull, sailing into the stars on dynamic finely etched teal waves. Behind the sails looms a huge intricate openwork, circular brass astrolabe, tilted ecliptic and astronomical map finely graduated, two golden glowing star routes winding upward to a bright North star above the mast, tiny constellation nodes bursting from it. Intense lapis watercolor night sky held INSIDE the brass circle. Waves dissolve into sketch lines on both sides. Glorious, sophisticated engraved storybook plate. |
| `heroes/desktop-idle.webp` | 763×868 | 259,092 | Square-shaped detailed vignette. A magnificent antique large gilded astronomical astrolabe seen head-on, its delicate filigree rete and long sun pointer cast over a muted indigo and blue celestial map, faint dotted orbital routes, scattered gold stars, fine measurement ticks, crescent moon. Below is a tiny still sailboat on calm etching waves in pale lapis, just a touch of teal. Airy and serene, gold and blue. |
| `heroes/mobile-hero.webp` | 954×455 | 163,518 | Wide 16:9 landscape vignette. At center a lovely small antique sailing ship with flowing ivory sails and gilt flag on delicate teal waves framed by sweeping semicircular arc of an enormous intricate brass celestial quadrant with measuring ticks, watery ultramarine starry sky painted within, one gold north star orbit and crescent moon. Wispy trails of gilt crosshatched clouds and waves trail off to the far left and right. Strong panoramic shape. |
| `heroes/cover.webp` | 640×360 | 112,684 | Landscape 16:9 edge-to-edge illustrated book cover art. Fill frame with gorgeous deep ultramarine starry night, glowing brass armillary sphere and great north star on left behind dramatic sailing ship with luminous white billowing sails and rippling gold flags mid-right, journeying on ornate, engraved Prussian blue and teal curling ocean waves, slim crescent, gilded constellations and ornate celestial navigation arcs sweep from top right to bottom, no framing. Opulent, ethereal, memorable. |
| `buttons/power-ring-idle.webp` | 186×186 | 13,582 | Single top view round narrow annular instrument scale ring, like a finely engraved compass bezel with tiny precise engraved ticks and four small decorative diamond cardinal points. Brushed antique brass and midnight indigo enamel. Subtle thin filigree rim. Perfectly centered, geometrically circular, NO perspective. The entire central 78% diameter is an EMPTY CLEAR TRANSPARENT HOLE for a button. No hands, no needle, no star inside center. No scenery. Square format. |
| `buttons/power-ring-busy.webp` | 186×186 | 13,342 | Single top view round narrow annular instrument scale ring, like a finely engraved compass bezel with tiny precise engraved ticks and four small decorative diamond cardinal points. Brass, peacock teal and one luminous gold comet traveling clockwise on orbit. Asymmetric thin filigree rim. Perfectly centered, geometrically circular, NO perspective. The entire central 78% diameter is an EMPTY CLEAR TRANSPARENT HOLE for a button. No hands, no needle, no star inside center. No scenery. Square format. |
| `buttons/power-ring-connected.webp` | 186×186 | 13,624 | Single top view round narrow annular instrument scale ring, like a finely engraved compass bezel with tiny precise engraved ticks and four small decorative diamond cardinal points. Shining gilt brass with turquoise lapis inlay and sparkles of golden starlight. Luminous thin filigree rim. Perfectly centered, geometrically circular, NO perspective. The entire central 78% diameter is an EMPTY CLEAR TRANSPARENT HOLE for a button. No hands, no needle, no star inside center. No scenery. Square format. |
| `heroes/sidebar-emblem.webp` | 351×364 | 60,614 | A single delicate starfinder celestial brass compass with blue starry face, tilted brass armillary ellipses, small gold planets and a shooting star circling it, light and elegant. Square vignette. |
| `misc/brand-logo.webp` | 152×156 | 14,230 | A single iconic and very legible heraldic eight pointed compass star, each ray split with one half deep lapis and one half bright gold, framed by a thin circular brass ring, tiny teal gem center. Simple bold silhouette. No microdetails, legible at 32 px, square, symmetrical. |
| `ornaments/corner-astrolabe.webp` | 182×182 | 10,232 | Tiny single upper left corner decoration for illuminated manuscripts. L-shaped with two very delicate gold lines, gold pin stars, curved fine quadrant of an astrolabe with measuring ticks and one small navy diamond. Open space bottom right. Square. |
| `ornaments/corner-compass.webp` | 176×182 | 12,764 | One L-shaped antique ornate corner motif, eight pointed gilt compass star held in nested curved fine lines with tiny gold star details and elegant tapered tails pointing rightwards and downwards. For upper left corner of a fine maritime chart. Empty lower right. Square. |
| `ornaments/active-wing.webp` | 239×83 | 12,162 | Small elegant symmetrical horizontal badge, golden winged nautical eight pointed north star with a blue sapphire center, two small upturned swallows wings on the left and right. Clean and legible, 3:1 ratio. |
| `ornaments/divider-stars.webp` | 444×89 | 12,384 | Extremely long thin horizontally symmetrical illuminated manuscript divider line with central 8 point glinting antique gold star, three tiny diamond stars in gold and fine double hairlines with miniature compass points trailing horizontally either side. Width greater than 8x height. |
| `misc/empty-connections.webp` | 548×338 | 63,752 | Horizontal 3:2 isolated storybook vignette of a single beautiful little folded origami paper boat made from a star map, floating on a few soft ultramarine sea ripples, trailing a tiny golden compass rose suspended in air, a crescent and a few golden stars, dreamy. |
| `misc/empty-logs.webp` | 504×329 | 74,248 | Horizontal 3:2 isolated still life vignette. A partly unrolled ivory antique maritime star chart scroll with fine blue star line drawings, a magnificent sweeping cobalt blue feather quill, and a small brass inkwell. Few stars like ink drops. |
| `misc/header-rules.webp` | 434×133 | 28,184 | Tiny engraved cartography vignette, a small eight-point brass compass rose on left with a dotted forking route winding between three tiny islands, endpoints marked by gold stars. Wide, spare, 3:1. |
| `misc/header-subs.webp` | 424×214 | 44,288 | A small brass and lapis antique telescope on a short tripod pointing up to a star and a small stack of envelopes sealed in gold wax, simple charming scene, wide 2:1 layout. |
| `misc/paper-tile.webp` | 320×320 | 29,072 | Perfect seamless tile of very very light ivory parchment with very fine fibers, subtle softly mottled pale hand-made book paper texture. No illustration, no edges, no stains, no objects, even lighting, extremely subtle. |

### 建筑彩铅素描

保存于 `public/themes/architectural-sketch/`。

> A virtuoso architectural field sketch, quiet Italian architect's fine-nib India ink and colored pencil, cobalt blue technical pen lines with vanishing guides and tiny registration ticks, very restrained pale blue watercolor, terracotta ochre and sage wash accents. Draftsmanship with practical precision, contemporary European design journal. No words, letters, numbers or titles.

| 相对路径 | 像素 | 字节 | 画面描述 |
| --- | ---: | ---: | --- |
| `cover.webp` | 640×360 | 85,864 | Wide landscape 16:9 art book cover. A handsome Venetian domed basilica and long colonnaded loggia by the water, distant campanile, a sailboat, colorful warm terracotta roofs and beautiful reflections, precise axonometric construction lines intersect and continue onto margins. Crosshatching, remarkable perspective. Ivory paper fills frame. |
| `backdrop-elevation.webp` | 1156×581 | 205,498 | Wide panorama 2:1 view of a monumental European Renaissance palace arcade with many arches receding from the tall right foreground towards the far left, a vaulted dome just above the right edge of the roof, articulate cornice and stone details. Extremely fine blue ink architectural tracing, open airy and light, white spaces largely transparent, no sky. |
| `corner-drafting.webp` | 120×98 | 3,620 | One tiny L-shaped upper left corner drafting ornament for a presentation board. Slim cobalt crosshair of two short ruler lines, a small triangular elevation mark, a single ochre dot, a few tiny ticks. Entirely flat orthographic technical drawing. Spare, elegant and simple, open bottom right, no other objects. |
| `divider-scale.webp` | 584×79 | 17,712 | Graphic, horizontal, extremely thin and long architectural drawing scale ruler divider made of fine strokes with alternating navy and empty division bars, sectional ticks, and small datum triangles on both ends. Width 10x height. No numerals. |
| `active-blueprint-stamp.webp` | 194×191 | 17,056 | An elegant small round architect's blueprint location stamp. A tiny blue isometric depiction of a domed pavilion, enclosing circle with fine crosshair through it. An orange triangular north indicator. Square format. |
| `empty-connections.webp` | 619×323 | 85,640 | Landscape vignette of a quiet, sunlit Italian arched stone bridge on a river, with a single cypress tree and a distant tower. Fine reflections in still water hinted beneath the arches. Golden late afternoon light fading out to loose construction lines. |
| `empty-logs.webp` | 548×373 | 67,182 | An isolated desk still life of an architect's partly unrolled blueprints with finely sketched plans, rolled paper edges and two sharpened yellow pencils, small triangular rule. Landscape format. |
| `header-studio.webp` | 439×272 | 48,426 | A brass and blue architect's drafting compass resting obliquely on a pale transparent triangle and a slim mechanical pencil, faint circular technical construction lines. Simple wide vignette. |

</details>
