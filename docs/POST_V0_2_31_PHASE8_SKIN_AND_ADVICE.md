# NovaProxy 0.2.31 阶段八 · 青绿岚卷与下一步取舍

2026-12-27 UTC，`feat/skin-7-art` 从 `2becab4` 起步。本轮交付第七套皮肤、七套皮肤的文字可读性修正与浏览器回归。后半篇为代码评审意见，所提新功能均未在本轮实现。下文 Rust 路径默认相对 `src-tauri/src/`。

## 一、青绿岚卷 · Jade Ink Scroll

**设计选择。** 晴岚宣纸用暖纸、石绿、石青，松烟夜岚以松烟墨衬亮玉色。赭金用于细线，朱砂留给印章与告警。桌面待机时松树伸向雾中，连通后出现鹤群、云流与灯火。移动端单独构图，把山亭放在右侧，标题留在纸面。静候、云动、云开分别有文字与笔环，连接中仅在允许动态效果时缓转。保留首页方案 4、顶栏入口、默认建筑彩铅素描和三个默认关闭的增强选项。

**实现。** `public/theme-init.js` 在首绘前恢复主题，`src/lib/themes.ts` 登记 `jade-landscape` 和 `jade` 预览，`src/lib/skinAssets.ts` 导出 `JADE_ASSETS` 与 `JadeAssetPath`。后端 `model/settings.rs` 的 `ui_theme` 为字符串，无需迁移。星穹海图与青绿岚卷共用 `SkinDecor.tsx` 的舞台插画配置，规则页与日志页沿用已有页眉和空态组件。选肤器最后一项在双列下横跨两列，手机保持单列。文案为中英双语。

### 原创 WebP 清单

|目录|数量|字节|内容|
|---|---:|---:|---|
|heroes|5|1,348,874|736×414 封面，两幅 1680×622 桌面画，760×1520 竖卷，侧栏松峰|
|buttons|3|51,966|待机、连接中、已连接三个 224×224 笔环|
|ornaments|4|48,402|云角、松枝、山脊分隔、当前节点朱印|
|misc|6|175,968|孤舟、空卷与笔架、山隘、飞鹤送卷、品牌印、纸纹|
|合计|18|1,625,210|预算 1,800,000 字节，余量 174,790 字节|

内置生图生成原画，孤舟、空卷、印章与品牌徽标重绘后入选。Pillow 裁切、去纸底、整理边缘透明度并压缩。除有意铺满缩略图的封面外，17 张含真实 Alpha，三个圆环中心透明且可见边界一致。纸纹使用 280×280 镜像平铺，Alpha 为 0–18。最终提示词在文末。

### 现场发现与复测

|复现点|处理|Chromium 复测|
|---|---|---|
|青绿岚卷浅色桌面连接时长叠加透明度，4.13∶1|沿用次要正文色，去掉二次淡化|6.635∶1|
|经典现代浅色 390 宽节点筛选，4.19∶1|加深蓝色文字，调整暗色的亮度，同步选肤器色样|4.909∶1|
|月光素描浅色 390 宽连接页分段项，3.76∶1|校准蓝灰与玫瑰色，保留原有底图与轮廓|5.061∶1|
|星穹海图浅色 390 宽顶栏连接状态，4.25∶1|让浅色徽章用更深的文字色|5.310∶1|
|v10 墨稿的规则页加载失败，悬停“重试”后两种模式均约 1.16∶1|悬停底色与文字一起变更，测试强制触发悬停|360 宽浅色 12.263∶1，深色 11.276∶1|
|七套皮肤中部分禁用按钮和侧栏序号过淡|禁用态用中性表面、边线和光标区分，序号继承导航文字色|统一纳入 HTML 文字检测|
|青绿岚卷在手机初次切入仍请求隐藏的侧栏图|延迟加载，加入资源请求检查|320、390 宽由一次 73,594 字节变为零请求，768、1440 宽仍展示|

### 最终验证

|门禁|结果|
|---|---|
|`pnpm exec tsc --noEmit`、`pnpm lint`、`pnpm build`|通过，ESLint 零错误、零警告|
|`pnpm test -- --run`|40 个文件，316/316|
|静态扫描|中英各 1,089 个叶键，差集 0。`src/` 非测试文本裸 HSL 字面量及四个基础三元组误用 0|
|Chromium 136.0.7103.25，生产构建|常规 280/280，极窄长文本 28/28，共 308 组。2,156 个页面、1,400 次弹层、140 次抽屉、308 次 Toast。控制台错误和警告、页面异常、横向溢出、坏图均为 0|
|文字对比度|七套皮肤 294,926 次 HTML 文字采样，计入基础色对后全局最低 4.53379∶1。青绿岚卷其中 42,178 次文字采样，最低 4.68707∶1。阈值 4.5∶1|
|补充抽查，未计入 308 组|建筑→青绿→星穹实际切肤、存储、Escape、主画选择与减少动态效果共 8/8。青绿英文长文本 4 宽度 × 2 模式 × 7 页共 56 页，最低 4.73750∶1。320 和 768 宽另查连接中、已连接、选肤器共 12 张|
|Rust 快检|以 `--manifest-path src-tauri/Cargo.toml` 执行 `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test --test contracts_test`，通过，契约 3/3|
|版本与保护文件|package、Cargo、Tauri 均为 0.2.31。相对本地 `origin/master`（`e2d5b75`），`src-tauri/src/storage/secrets.rs`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`package.json`、`pnpm-lock.yaml`、`src-tauri/tauri.conf.json` 差异 0。本轮未改 Rust|

**如何复现。** 准备 Chromium、中文字体及外置 `playwright-core`，按 `scripts/test-browser.cjs` 文件头配置 `CHROMIUM` 与 `NODE_PATH`。生产构建后运行下列命令。

```sh
node scripts/test-browser.cjs
node scripts/test-browser.cjs previews /tmp/novaproxy-stage8-previews '^jade-'
```

常规矩阵为 7 套皮肤 × 2 明暗 × 5 视口（360×800、390×844、768×1024、1280×800、1440×900）× 4 数据状态（空、512 节点与 1,024 连接、长名称、读取失败）。另用更长中文线路名在 320×700 与 360×800 做 28 组。中途被终止的运行不计数。最终一轮无筛选、退出码 0。

**审片。** `/tmp/novaproxy-stage8-previews/` 保留 36 张 PNG。浅深各两种尺寸，1440×900 和 390×844，各有待机、已连接、连接中、节点、订阅、连接空态、规则、日志空态和选肤器。对原画与最终截图使用 `view_image` 审看，重点检查夜色雾边、鹤翼、浅色纸卷、章印和按钮环。未见矩形贴底、明显白边或压住操作文字。极窄屏选肤器需要纵向滚动，当前项可达。

**证据边界。** 浏览器运行真实前端，Tauri IPC 和业务数据由脚本模拟。对比度计算使用八组基础色对与 HTML 文字、控件、占位符在逐层背景色及透明度上的合成值。次数包含多状态下的同一控件。插画、渐变、SVG 图画与字体抗锯齿需另行审片。此结果不等同于整机 WCAG 认证。未在 Windows WebView2、macOS WKWebView、Android WebView 或真实代理流量下复测。

## 二、对项目整体的判断

**下一周期我会暂停增加皮肤和协议，把精力投到一件事上，让用户知道当前连接到底按什么配置运行。** 一条规则可以已经保存在数据库，已通过内核配置检查，甚至已经补齐本地文件，仍未在当前进程生效。用户看到“已连接”时很难意识到这些区别。把这几种状态说清楚，比在首页再摆一排指标更能建立信任。

### 最有竞争力的部分

- **一套配置，三个使用场景。** 桌面 GUI 负责导入、编辑和解释，Linux CLI 与守护进程适合常驻和自动化，Android VPN 与 Root 负责随身接入。共同维护配置语义、诊断结果和恢复行为，各端可以保留适合自己的交互密度。Linux 用户尤其看重闭网可启动、脚本退出码稳定、升级后仍能恢复。
- **能验证真实路径。** `core/capabilities/mod.rs` 区分首选内核不支持和主选内核不可用。`core/process/mod.rs` 调用三核自己的校验器。`scripts/test-multicore.py` 在双跳回环中同时验证 HTTP 204 与携带唯一内容的 200 响应，还检查出口命中次数。这比仅凭进程存活判断连通可靠得多。
- **有值得保留的产品克制。** 场景分流、真实出口体检、规则模拟默认关闭。继续让首页只回答能否连接、当前线路和流量，只有发生降级、失联、待生效时才打断用户。七套皮肤已经足以提供辨识度。

### 维护成本开始集中在哪里

1. **“支持”需要落到安装包。** [协议支持表](PROTOCOL_SUPPORT.md) 已讲清楚 23 种协议与 8 类传输的约束。标准 Android 包默认不带 Mihomo，F-Droid Lite 仅有裁剪版 sing-box，桌面 Tor 另需程序，Naive 的实际出站为 HTTP CONNECT + TLS。用户导入 VLESS + XHTTP 时最想知道的是手里的包能否使用、将选哪一核、是否会降级。应复用 `SelectionReason` 和可用内核清单，只在不兼容或回退时解释原因。维护一份机器可验证的能力表，同时派生文档和提示。
2. **保存的配置、计划、运行实例各有时间点。** `core/manager/switching.rs` 已有实例和配置代次，`service/runtime/switching.rs` 在切换前抓取快照，订阅另有修订号。建议在现有运行快照加入已应用的配置代次、缺失规则类别、选核原因与采样时间。GUI、CLI 和诊断读取同一事实。异步回调发布前比对实例和相应修订号，旧任务只能收尾。避免增加第二套状态机。
3. **测试最容易在接口交界处给人错觉。** 前端模拟一次失败并看到正确提示，仍可能漏掉后端已经把失败折算成空数据的路径。代价最低的补洞方式是让真实 Rust 命令跑本地固定响应，再让前端消费同一份脱敏契约样本。保留快速模拟矩阵，少量端到端用例负责证明两段能够接上。

**建议节奏。** 每两周评估一次候选构建，每月按质量决定稳定发布，紧急回归独立处理。锁定版三核负责可复现发布，最新上游在独立任务里提前预警。应用、内核和规则数据分开记录兼容结论。发版说明优先回答老配置能否继续运行、哪些能力必须重启、失败如何恢复。此处仅为建议，本轮没有发布操作。

## 三、还值得增加哪些功能

|优先级与功能|用户价值与代码落点|成本、风险与克制边界|
|---|---|---|
|P0 · 当前分流完整度|断网首启后，明确显示“基础分流”“正在补齐”“已校验，重启生效”“已完整加载”。从 `core/rulesets/startup.rs`、`core/manager/supervisor.rs` 输出本次实际采用的替代项与暂缺项。CLI 继续兼容 `ruleset_warning`，GUI 在 `RuntimeHealth.tsx` 仅异常时显示一行。|中。缓存变化与生效配置分开，用户确认才重启。禁止补拉成功立即宣称已生效，不额外开定时探测。|
|P0 · 连接数据的新鲜度|区分停服、健康空列表、控制接口不可用和上次成功时间。打通 `monitor/connections.rs`、`commands/core.rs`、`useConnectionFeed.ts` 与 CLI 状态。失联时保留同实例的最后一帧并标旧。|低至中。旧 CLI 数值字段兼容，另加可用性字段。旧行禁止执行关闭，切核清空，不将目的地址写盘。|
|P1 · 核心更新前试运行配置与恢复|升级前先让已校验候选程序离线检查当前主核和中继配置。复用 `commands/update.rs` 的先下载机制、`core/updater/core_update.rs` 的暂存及原子替换、`core/process/mod.rs` 的校验器。|高。配置代次变化需重算，Windows 文件句柄和双核退出顺序要实测。仅保留一个已验证的可恢复版本，限制已撤回版本。Android 仍由 APK 更新。|
|P1 · 订阅刷新影响预览|刷新会移除当前节点、前置中继或策略组关键成员时，先说明受影响的组、场景和替代线路。复用 `service/subscription.rs` 的源快照和 `storage/db/subscriptions.rs` 的匹配与提交逻辑。|中。预览和提交用同一计划，确认时比对订阅修订号与运行实例。等待确认期间释放锁。定时任务仅提示高影响变化，不弹窗拦住正常刷新，不留含密钥的历史副本。|
|P2 · 本地路由预期检查|进阶用户自选少量“目标、协议、预期出口”，更新规则前后报告符合、偏离或无法判断。可复用 `rule test`、`service/diagnose.rs` 与 `simulate_for_core`。|中。依赖 P0 对当前生效状态的表达。默认关闭，不读取访问历史，不主动访问目标，不把模拟命中当成真实转发证明。|

**第一项的验收场景。** `core/rulesets/startup.rs:166,205` 在缺缓存时可使用 `.cn` 与内置国内地址段，有些缺项会被移除。`core/manager/supervisor.rs:24` 已明确补齐后需重启，`cli/commands/lifecycle.rs:183` 与 `cli/commands/system.rs:185` 可见该提示。`service/diagnose.rs:158–205` 结合保存的路由和运行中模式、DNS 做推演，不能凭磁盘缓存断定当前实例已加载所有规则。用一个离线启动、补拉完成、未重启、确认重启的连续用例，要求 GUI、CLI 和诊断在每一步都一致。补拉中切换实例时，上一轮结果不得更新新实例的提示。

**第二项的验收场景。** `monitor/connections.rs:32,52` 的底层读取能返回缺失，上层会构造零计数空列表。`commands/core.rs:531` 将其包装成成功。`src/pages/useConnectionFeed.ts:56–72` 只在异常分支保留旧值。浏览器的失败夹具直接抛出 IPC 错误，绕过了这个差异。建议以本地服务依次返回有连接、503、真实空列表，再切核并延迟送达前一实例的响应。同时核对 GUI、CLI 和流量累计值。这是源码推导出的待修问题，本轮未修改后端。

**升级恢复最容易遗漏的一步。** 当前更新流程在停止服务前下载候选文件，安装时能校验摘要、执行版本命令并原子替换。若安装成功但恢复运行失败，`commands/update.rs:566–629` 会回报错误并处理系统代理，不能由此保证旧内核也已恢复。应在测试里分别验证候选校验失败、替换失败、替换成功后启动失败、用户主动停止这四条路径，最后一条必须尊重用户意图。

## 四、下一步最值得投入的优化

### 先测量真实开销

- **合并重复读取。** `monitor/traffic_stats.rs:190,252` 统计循环的采样间隔为 3 秒，`src/pages/useConnectionFeed.ts:72` 在可见时每 2.5 秒刷新，两者都可能读取完整的 `/connections`。先统计一次读取的字节、解析耗时及并发重叠率，只合并同实例、同端点、同时进行的读取。切核和清空统计使旧结果失效，后台暂停列表刷新时仍须保证记账。以 0、80、1,024 条连接比较前台、隐藏、停服时的 CPU、唤醒、RSS、落盘和累计字节。另在 ARM64 和 Android 熄屏场景量电量，避免用桌面耗时推断续航。
- **区分热点和常规路径。** [阶段四实测](POST_V0_2_31_PHASE4.md) 在共享 Linux x86_64 的测试构建中，5,000 节点、2,000 条规则下，Mihomo 按名前置从 31,237.60 降至 350.44 毫秒，25 次模拟从 593.60 降至 64.11 毫秒。但普通 Mihomo 生成从 155.81 上升到 467.72 毫秒，峰值 RSS 中位数只从 41,248 变到 41,000 KiB。下一笔性能预算应投给独占机器上的发布构建，分段测解密、合并、生成与预检，并保留普通小订阅作为对照。
- **启动建议先分因。** [阶段七实测](POST_V0_2_31_PHASE7.md) 的回环闭网环境中，8 次 CLI 启动为 1.152–1.785 秒。另一个接受请求后挂起的场景里，两核规则重写分别用了 2.010、2.049 秒。两者的测试条件不同。规则集网络预算为 2 秒，整次启动还包含其他步骤。`core/manager/lifecycle.rs:77` 在准备前开始计时，`monitor/telemetry.rs:414,463` 的平均耗时阈值也恰为 2 秒。建议分开显示等待缓存、预检、派生、就绪的本地 P50/P95，先给具体的重试或缓存检查建议。移除仅凭耗时就建议放宽 Defender 扫描或电池限制的文案。上述历史数据本轮未重测。

### 三核与平台验收

三核共享同一组意图样本，逐层验证能导入、能选核、能生成、能过内核预检、实际命中预期出口。重点选择 DNS 与 IPv4 偏好、场景优先级、双跳、规则缺失和热切换。只对承诺等价的组合断言出口一致，降级和明确拒绝也要有用例。锁定版失败拦截合入，上游新版本失败记录到具体字段与最小配置。

|平台|优先验收的完整操作|
|---|---|
|Windows|原生 MSVC 与 NSIS 安装，UAC 取消，Helper 断开，Wintun 启停及进程异常退出后恢复用户原有代理，再验证升级文件句柄释放|
|Linux CLI|ARM64 空目录闭网启动，daemon 异常退出和 systemd 重启后处理残留 PID、socket，复核退出码、JSON 旧字段与 GLIBC ≤ 2.35|
|Android|VPN 与 Root 分别跑启动中点停止、重复点击、系统撤销、熄屏、通知与磁贴冷唤醒。两服务都有 3.5 秒通知停止兜底及修订号判断，先共享事件序列测试，保留各自文件描述符和规则清理。覆盖 Android 10–15 真机与 Root 设备|
|macOS|签名包内 Helper 路径、授权取消、睡眠唤醒、Wi-Fi 与有线切换。逐网络服务恢复既有代理，检查 utun 收尾|

### 隐私、皮肤与持续集成

- **把脱敏做成输出契约。** 在合成数据中放入可识别的假口令、UUID、订阅参数和嵌套 URL，一次执行后检查日志、CLI 文本与 JSON、故障摘要、解压后的诊断包。分别验证 `node export --reveal` 与 `--qr` 的显式导出，跟踪 `env`、`run` 使用本地认证时的输出边界。报告默认仅带版本、阶段、计数与原因码，允许本地预览，不默认上报。
- **先统一皮肤登记，再考虑第八套。** 目前 `src/lib/themes.ts`、`public/theme-init.js`、`src/lib/skinAssets.ts`、`src/components/SkinDecor.tsx` 和浏览器脚本分别持有一部分信息。尤其 `SkinIcon` 还依赖与月光品牌图路径比较来判断用途。逐步改为按品牌、舞台、印章、空态声明可选资源，从同一份类型化清单生成启动白名单和测试列表。保留独立 CSS 和缺省图标，不引入主题运行时。跟踪隐藏资源请求数和解码尺寸。竖卷压缩后 350,314 字节，按每像素四字节换算单帧为 4,620,800 字节，这只是像素估算，不是实测常驻内存。
- **补上 CI 缺的三段。** `.github/workflows/ci.yml` 已运行前端、Rust、CLI、TUI 与多核脚本，尚未显式执行这一套浏览器矩阵、`NOVAPROXY_TEST_OFFLINE=1` 闭网分支和插件 `:tauri-plugin-android-vpn:testDebugUnitTest`。建议 PR 跑受影响皮肤加默认皮肤、关键契约和轻量 JVM 测试。夜间固定 Chromium 与字体跑完整 308 组、隔离回环和双版本三核。候选构建再做原生安装、签名、ABI、16 KB 对齐和上述真机恢复演练。失败保留脱敏截图与最小夹具，不用重试成功掩盖首次失败。

**如果只够做一个迭代**，先交付两个 P0 的状态契约和本地故障回归，再用下一次上游内核更新检验候选预检与恢复流程。最有说服力的演示是从无缓存断网启动，看到缺项，恢复网络，确认加载，最后用本地出口证明规则已经生效。

<details>
<summary>附录 · 原生生图的最终英文提示词与素材对应表</summary>

素材位置为 `public/themes/jade-landscape/`，以下文件名均省略 `.webp`。使用内置图像生成工具，按用途单独生成。四张标有「独立」的重绘图使用各自的提示词，其余图共用以下开头。

> Museum-quality original contemporary Chinese Song dynasty blue-green mineral landscape scroll painting, refined gongbi contours, intricate ink filigree pines, confident hand-painted textures, delicate graded ink-wash mist, malachite jade turquoise, azurite-blue rocks, sparse warm ochre edges. Serene elegant silk album painting. Absolutely no text, no characters, no calligraphy, no markings, no watermark, no signatures, no borders, no mockup, no modern features, no 3D renders.

透明小品以透明背景生成，除四张主画与纸纹外，使用以下透明要求。独立重绘的四张已直接在提示词中指定透明背景。

> Transparent background, a fully isolated vignette, all brushstrokes fade to true alpha around the perimeter. No rectangular ground, shadows, mats or white outline.

- `desktop-idle` Ultra-wide horizontal 2.7:1 landscape banner for a scroll. Dramatically layered and quite detailed tall jade crags with winding pine tree and tiny elegant traditional Chinese pavilion with vermilion posts on a cliff on the FAR RIGHT at 80 percent. Earthy jade and cobalt slopes fall away into uniform pure WHITE mist in center. A much smaller cluster of pale faraway blue jade cliffs at far left. Clear white sky. Almost empty white misty lake in entire middle half. Faded edges. No sun.
- `desktop-connected` Ultrawide panoramic horizontal scroll 2.7:1 banner. A brilliant sunlit jade mountain towering at the RIGHT, tiny amber lantern lit tiered Chinese pavilion over waterfall at right 80%, sweeping luminous golden-edged vapor, three white red-crowned cranes with black wing tips gliding near these jade peaks and a small flat warm apricot sun. At FAR LEFT smaller pine cliffs. Entire middle is nearly blank pure white luminous lake mist with an elegant tiny boat. Brief touches of metallic gold on turquoise crags, fine linework. White sky and bottom mist.
- `cover` Stunning horizontal landscape scroll, cinematic 16:9 full bleed. Jewel-like malachite peaks rising over sea of creamy clouds, dramatic ancient pine tree and tiny ochre pagoda on right cliff. One beautiful white red-crowned crane flying through center-left against teal mountain. Delicate flat circular vermilion sun. Intense azurite ridges fading to mist. Blank warm ivory sky.
- `mobile-hero` Vertical portrait scroll. Dark jade pine-covered crags rise on the far right crowned by tiny traditional Chinese pavilion, few smaller cliffs emerge along far left, staggered high peaks. Sailboat far below in still lake. Leave the whole vertical center, top and bottom of the painting as empty pure white mist. Render jewel-like layers of jade malachite, pine details, ultramarine and gold mineral peaks.
- `sidebar-emblem` Small square motif: a windswept pine rising above layered malachite-green mountains and drifting cloud. Tiny vermilion sun. Airy triangular composition. Feathered edges, graceful. Entire illustration within frame.
- `power-ring-idle` Square artwork. Absolutely circular, evenly centered thin ink brush enso ring, two nearly concentric lines of dark malachite jade and a hairline ochre gold. Hand-painted simplicity. Completely empty transparent inside with 80% diameter. Outer ring fits fully within frame. No scenery, glyph, characters or flowers.
- `power-ring-busy` Square graphic. Two dynamic sweeping opposing fine arcs, jade-green ink and antique gold ink brush, creating a perfect circular ring with two gaps, absolutely centered. Extremely clean minimal abstract simple design, crisp edges, tapered ends. Interior 80 percent diameter totally blank, no landscapes. Fits within frame.
- `power-ring-connected` Square artwork. Centered single precisely circular jade green and luminous golden yellow ink ring, with tiny circular cinnabar red accent bead at 4 o'clock. Minimal lively verdant brushstrokes, a golden hairline glint. Fully empty transparent interior 80 percent diameter. No other graphics. Entire ring in frame.
- `corner-cloud` A single isolated small sinuous ruyi cloud curl with tail in the shape of a top-left corner embellishment. Spare fine ochre-gold contour lines and celadon green ink on transparent. Simple shape readable at tiny size. No scenery. No background.
- `corner-pine` A single isolated graceful sparse pine sprig. Growing from the TOP LEFT corner, fanning to the right and down. Bold, fine-brushed, jade colored pine foliage, gold-edged dark brown branch. No ground or scenery.
- `divider-scroll` Very very wide and thin horizontal decorative divider. One uninterrupted thin ochre-gold horizontal hairline that rises to form three tiny delicate silhouetted blue-green misty mountain ridges in the exact center before going flat again on both sides of the mountains. Symmetrical balance, no more decoration, very shallow, lots of blank space top and bottom.
- `active-seal` （独立）A completely isolated tiny square cinnabar vermilion red Chinese seal stamp with an abstract mountain motif cut in negative space, two simple triangular outlines, red ink relief print with slightly rough handmade edges. Single square. No words or characters or calligraphy or scenery. Flat red ink only on transparent. Clear strong compact icon.
- `empty-connections` （独立）Isolated poetic minimalist small Chinese wooden boat with a lone tiny fisherman wearing conical straw hat; a few distant birds in flight above it. Elegant quiet jade water ripples, faint specks of antique gold. Art style: refined classical Chinese Song ink painting with fine brushwork and blue-green mineral accents. ABSOLUTE MINIMALISM. Lots of negative space. Transparent, almost all of the canvas is alpha around the boat and water ripples. No mountains, no landscape, no sky, no background, no writing.
- `empty-logs` （独立）One isolated SMALL STILL LIFE only, transparent PNG. An antique ivory paper scroll partially unrolled, square wooden ends on two jade green rollers, a small black tipped traditional Chinese calligraphy brush across its bottom edge on a malachite green porcelain brush rest. The ivory paper must be totally BLANK, nothing painted on it. Art style: exquisite Song dynasty gongbi brush and ink illustration, muted mineral pigments, delicate antique gold lines. No scenery, no landscape, NO text, no characters, no mountains. Horizontal composition, entire objects with transparent margin.
- `header-rules` Very wide isolated small vignette of a narrow mountain pass between two layered teal-green crags with a little arched stone bridge and tiny pine. Quiet horizontal strokes, no background.
- `header-subs` Isolated wide vignette: one graceful white red-crowned crane in profile flying to the left with beautiful spread wings, black feathers, legs trailing, carrying a small rolled ivory scroll tied with red string hanging from its beak. Three thin gold cloud ribbons. No scenery, generous transparent space.
- `brand-logo` （独立）One simple flat app icon. A square malachite jade-green stamp with minimally rounded corners, its negative space cut out in shape of an elegant ivory crane with long neck in flight soaring above two simple geometric mountain peaks. Bold vector-like flat colors. Essential strong silhouette easily read at tiny size. Only that centered square symbol, no art outside of it, no lettering, no characters, no border. Transparent background.
- `paper-tile` Texture only, no artwork or objects. Uniform repeating seamless xuan rice paper texture, macro fine natural silky fibres, very subtle diffuse low contrast warm flecks and tiny grain all over a flat ivory paper. No landscape, no drawing, no details other than paper fibres. Even exposure edge to edge.

</details>
