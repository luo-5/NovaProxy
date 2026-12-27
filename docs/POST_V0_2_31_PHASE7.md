# NovaProxy 0.2.31 阶段七 · 离线启动与跨平台测试

基线 `151c999`，分支 `feat/skins-art-polish`。本轮保持版本和六套皮肤不变。默认皮肤仍为建筑彩铅素描。未改动三项可选功能的默认值。

## 一、启动时只等待必要数据

### 实机问题的独立复现

在 Linux x86_64 上用 `unshare -n` 创建只启用回环接口的网络命名空间。使用空数据目录和本地 SOCKS 测试节点。旧版 Mihomo 即使使用全局或直连，仍先尝试下载 `mihomo-geoip-dat`。规则模式下，Mihomo 和 sing-box 分别在 `clash-reject-txt` 和 `sing-geosite-ads` 失败。闭网时网络栈直接拒绝请求。另用本地收完请求后不回复的 HTTP 服务复现长等待，两种故障分开计时。香橙派上 30–90 秒的观察来自用户反馈。

锁定版 Mihomo 的 21 组最小配置对照中，12 组不引用原生 GeoIP/GeoSite 的配置预检通过（12–17 毫秒）。加入原生 GEOIP 或 GEOSITE 的 6 组即使禁用自动更新仍尝试获取数据库。另 3 组只有 DNS 引用却缺少 cn-domain 提供器，均未通过预检。这解释了为什么需要同时处理路由、DNS 和数据来源。

### 改动及证据

| 位置 | 原因与处理 | 回归 |
| --- | --- | --- |
| `src-tauri/src/generator/mihomo/mod.rs:232` | 生成器无条件写入 geox-url，预检因此准备 3 份无用数据库。现有生成器使用规则提供器，无需原生 GeoX。移除声明并明确关闭自动更新。全局和直连均无远端提供器。 | 三模式生成器测试，LAN 测试逐个核对 3 个实际提供器的锁定 URL，真实核心回环 |
| `src-tauri/src/core/manager/preflight.rs:118`、`core/rulesets/startup.rs:6` | 启动与手动更新原先共用长超时。启动时连接上限 650 毫秒，每个缺失来源最多 1 秒，主核和中继合计最多 2 秒网络等待。DNS、重定向和响应体都在单次预算内。仍对每个缓存独立校验，预算耗尽也保留命中项。 | `offline_start_uses_one_budget_for_both_cores_and_no_network_outside_rule_mode` |
| `core/rulesets/startup.rs:166`、`generator/cn_ip.rs:67` | 国内直连开启时用内联 .cn 和内置 IPv4、IPv6 网段分别替代缺失的国内域名与 IP 数据。保留原标签、DNS 引用、目标和排序。没有离线替代的列表连同依赖它的匹配项一起移除，避免空条件命中所有流量。 | 区间逐段精确覆盖测试，真实 sing-box check 和 mihomo -t，私网直连与其他目的地走代理 |
| `core/rulesets/mod.rs:50`、`lock.rs`、`staging.rs` | 启动检查和诊断保留损坏文件。锁定内容校验大小及 SHA-256，自定义标签沿用固定来源和摘要旁文件。校验未通过的下载不写入有效路径。成功修复时将旧坏文件隔离为 `.corrupt-<UUID>`。 | 同长度损坏、503、有效与损坏混合缓存、隔离原字节、代理补齐后下一次纯缓存命中 |
| `core/manager/supervisor.rs:6`、`core/rulesets/fetch.rs:171` | 核心就绪后仅对缺项执行一轮补拉，使用当前实际监听端口和认证信息。后台每项最多 25 秒，整轮最多 90 秒。仅完全匹配内置锁定 URL 的首跳可让代理解析域名。自定义镜像和重定向仍做本地地址检查。补拉与子进程在同一个监控任务中，停服、主核或中继退出都会取消。 | 本机认证代理 CONNECT 挂起后停服，确认连接关闭、任务退出、未写缓存。闭网时上游记录到补拉请求。 |
| `cli/commands/lifecycle.rs:183`、`cli/commands/system.rs:185` | 基础分流期间在日志、status 及 doctor 输出简体中文提示，JSON 增加可选的 `ruleset_warning` 和 `rulesets.ruleset_warning`。完整配置与停服时不输出。 | 空缓存、坏缓存、热切与停服检查 |
| `cli/commands/lifecycle.rs:189`、`core/manager/mod.rs:469` | 闭网回环发现 Mihomo 从规则切到全局后 GLOBAL 仍选 DIRECT。另一次实测发现异常重启复用了旧规则配置。现在先让 GLOBAL 跟随 PROXY 并读回确认，再切换模式，保存对应全局恢复方案。 | 先选 beta，再同 PID 热切全局，验证 beta 出口。终止本测试守护进程的子核，自动恢复后仍命中 beta 且无提供器，再切换 alpha。 |

上表 Rust 短路径以 `src-tauri/src/` 为根。2 秒仅指规则集网络等待，不包含磁盘、配置生成、内核预检、进程就绪、节点解析或安装缺失的内核。

**使用注意**　基础分流期间，缺失的广告列表或自定义地理规则暂不生效，后续规则和默认出口仍然有效。依赖这些规则阻断或指定出口的用户应检查提示。补齐后运行 `novaproxy-cli restart`，避免后台悄悄改变正在使用的路由。手动 `ruleset update` 保留原有超时和严格校验。详见 [CLI 指南](CLI_GUIDE.md#缓存与自更新)。


### 计时与复测方式

使用仓库锁定的 Linux amd64 版本 sing-box 1.14.10、Mihomo 1.19.35 和 Xray 26.11.9。三个下载件均经官方 SHA-256 校验。设置 `NOVAPROXY_REQUIRE_CORES=1`，用 `NOVAPROXY_TEST_CORES_DIR` 指向校验后的目录。

- Rust 单测通过 `tests/support/http_request.rs` 完整接收请求，再挂起至客户端主动断开并关闭写端。全局和直连的请求数、待补拉数均为 0。规则模式下，两核在本次测试中各发出 2 次请求，后续来源和同一次启动的另一个内核没有再获得独立等待时间。含生成离线替代项的重写阶段，sing-box 用时 2.010 秒，Mihomo 用时 2.049 秒，随后分别通过真实 `check` 和 `-t`。另用本地 503 和代理成功响应验证修复路径。
- 在只有回环接口的 Linux 网络命名空间运行 Release CLI。默认 `scripts/test-cli.py` 用时 16 秒，覆盖 83 条 JSON 帮助路径与 70 个末级命令。`--tui-only` 用时 9 秒。额外将 `HTTP_PROXY`、`HTTPS_PROXY` 和 `ALL_PROXY` 设为不可达的 `127.0.0.1:1` 并豁免回环，默认测试再跑通过，用时 16 秒。
- 闭网环境额外设置 `NOVAPROXY_TEST_OFFLINE=1` 后运行 `scripts/test-multicore.py`。整条命令 47 秒，含构建，测试本身 42.98 秒。下表为 8 次 `up` 单次墙钟时间，含守护进程通信、预检及就绪等待。断网即时拒绝与连接后挂起是两种独立测试。

| 内核 | 空缓存全局 | 空缓存直连 | 空缓存规则 | 同长度坏缓存规则 |
| --- | ---: | ---: | ---: | ---: |
| sing-box | 1.242 秒 | 1.539 秒 | 1.698 秒 | 1.785 秒 |
| Mihomo | 1.167 秒 | 1.152 秒 | 1.201 秒 | 1.423 秒 |

每次启动均检查生效配置及实际流量目的地。闭网下记录了补拉连接尝试，成功写入缓存由独立的本地代理用例验证。三核均实测局域网认证转发、订阅刷新和更新代理复用。双跳从 sing-box 经 Xray 到 XHTTP 落地，实收 HTTP 204 和另一条带唯一正文的 HTTP 200。sing-box 连续三次恢复、第四次熔断及手动重启后恢复转发均通过。

## 二、Android 测试发现与跨平台脚本

- 原来的 5 个 `*Test.kt` 只有文件级入口。真实 JUnitCore 对 5 个 `*TestKt` 均报告 `No runnable methods`。现有断言改为公开、无参数、返回 Unit 的 `@Test` 方法。保留原 81 处 `check` 与 200 轮启动竞态循环。额外检查两条命令序列。
- 依赖复核发现 `151c999` 的插件 `android/build.gradle.kts` 缺少任务书提到的声明。在测试配置中显式声明指定的 `testImplementation("junit:junit:4.13.2")`。本机验证复用 Gradle 发行包内的同版 JUnit。没有引入其他框架或运行时依赖。
- `scripts/test-android-starts.sh` 仅在临时目录编译同名测试注解和反射入口。脚本逐类检查发现结果、方法签名和断言，逐方法新建实例，空套件会失败。Gradle 源集只使用真实 JUnit。
- `scripts/test-release-contracts.py` 优先查找 `pwsh`，Windows 可回退到 `powershell.exe`。仅 Windows 缺 Bash 时明确跳过 macOS 目录用例。保留 macOS 和 Linux 的工具缺失失败检查。Windows 跳过仅限 Unix 的权限位变更断言，使用非空、位置及可执行脚本夹具继续验证目录契约。
- Windows 平台分支模拟使用独立 PATH 和 PowerShell 7.4.19 的 `powershell.exe` 别名。缺 Bash 时 4 项通过、1 项明确跳过，两种解释器都在时 5 项通过。模拟 Linux 和 macOS 缺少解释器时对应测试显式失败。

## 三、验收记录

| 范围 | 实测结果 |
| --- | --- |
| 前端 | `pnpm exec tsc --noEmit`、`pnpm lint`、`pnpm build` 均通过，零告警。Vitest 40 个文件，310/310。四类 HSL 令牌误用 0，中文和英文叶键各 1,082，差集 0。 |
| 极窄屏 | Chromium 136 生产构建，6 套皮肤 × 浅深色 × 长文本。360×800 通过 12/12，在临时脚本副本中加测 320×700 通过 12/12。共 168 次页面检查、120 个弹层、24 个抽屉及 24 次 Toast。最低抽测对比度 4.61∶1，未发现横向溢出或控制台错误。未修改前端，未重跑 240 组全矩阵。 |
| Rust | `cargo fmt --all -- --check` 通过。Linux x86_64 与 Windows GNU x86_64 各运行默认、仅 CLI、全部特性三组 `clippy --locked --all-targets -- -D warnings`，6/6 通过。Linux 默认库 442/442，CLI 库 451/451，两者有重叠。 |
| Android | 插件宿主 Rust Check、Clippy、单测 3/3，另通过 `aarch64-linux-android` Check、Clippy。Kotlin/JVM 2.0.20 独立脚本 `-Werror`、真实 JUnitCore 4.13.2、离线 Gradle 8.11.1 普通 JVM 工程无过滤发现同一组 17/17。Routes、Actions、Apps、Starts、Traffic 分别 2、2、2、8、3，零跳过。 |
| 脚本 | Linux 上 Bash 和 PowerShell 各 12 项内核获取契约。发布契约 5/5。Android 配置脚本的标准版、F-Droid、Lite、调试签名及变体切换通过。 |
| Release CLI | 使用 Ubuntu 22.04 x86_64 sysroot 链接，Jammy 加载器实际执行版本查询和 83 条 JSON 帮助路径。`readelf -d/-V` 最高 GLIBC 2.34，仅依赖 libgcc_s、libm、libc，零 GUI 库。 |

九个集成目标的常规用例共 71/71。依次为 chaos 6、contracts 3、e2e 1、generator 14、parser 21、protocol 8、scale 3、stability 7、system 8。系统代理测试的子进程结果不重复计数。默认忽略的 GitHub 在线更新测试在闭网测试之外单独运行，1/1 通过，仅下载并验证 Linux 包，未安装。无桌面会话的首次集成运行因缺少 Secret Service 停在数据库备份用例。按仓库 CI 配置只给调试集成测试设置 `NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1` 后重跑九个目标。Release CLI 未使用该开关。

## 四、交付边界

- 从 `151c999` 起逐提交和最终树复核，`src-tauri/src/storage/secrets.rs`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`package.json`、`pnpm-lock.yaml`、`src-tauri/tauri.conf.json` 六项均零改动。未提交会话文件或临时内核，未打标签或推送。工作区本地 `master` 指向 `f3adeec`，`polish/post-v0.2.31` 指向 `4a31e59`，两者均未移动。
- 本机未提供 Android SDK 36 与 AGP 9 的完整工程环境。仍需在原生工程运行 `gradlew :tauri-plugin-android-vpn:testDebugUnitTest` 并查看 5 类 17 项结果。独立 JVM 发现测试未覆盖 Android 变体和插件装配。
- Windows GNU 仅做交叉编译检查。仍需 Windows 11 原生 PowerShell 5.1 无 Bash 环境验证解释器回退，并在 macOS 实测打包检查。Ubuntu 22.04 验证范围为 sysroot 和动态加载器。
- 香橙派 3B ARM64 的真实大陆链路仍需现场复核。建议分别记录首次连接、补拉结果与重启后缓存命中。上述时间来自 Linux x86_64 的单次受控测试，不代表其他机器或网络的时延上限。
