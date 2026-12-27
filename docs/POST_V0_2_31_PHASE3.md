# NovaProxy 0.2.31 阶段三复核

本轮从 `polish/post-v0.2.31` 的 `16821b1` 开始，沿用版本 0.2.31。以下结果来自本轮工作区，阶段二 Windows 原生复核不计入本轮。表中 Rust 文件未写目录时相对 `src-tauri/src/`，`tests/` 相对 `src-tauri/`。提交号可用于复核修复前后的实现。回归栏给出新增、扩充或复用的测试位置。

## A　配置、解析与选择器

|提交与代码定位|原行为与修复|回归证据|
|---|---|---|
|7d56fcb · `generator/mihomo/yaml.rs:71`|控制字符和 Unicode 行分隔符会导致 YAML 标量解析失败或换行折叠。节点和规则使用相同的双引号标量转义，延续原有删除 NUL 的约定。|`generator/mihomo/tests.rs:570`、`generator/routing/tests.rs:599`、`tests/generator_check_test.rs:2207`|
|ca2c1c5 · `generator/dns/xray.rs:10,60`、`generator/dns/mihomo.rs:25`、`generator/dns/singbox.rs:10`|提取主机名会丢失 TCP、本地解析模式或 UDP 自定义端口。Xray 对单独的 IP 加端口字符串预检退出 23，改用地址及端口对象后通过。保留有传输语义的 URI，sing-box 保留引导服务器的端口，对齐独立生成器的地址族策略。主配置原已处理仅 IPv4 的部分路径。|`generator/dns/tests.rs:181,225`、`tests/generator_check_test.rs:2207`|
|489eedd · `parser/wireguard.rs:11,360`、`parser/singbox_json/outbound.rs:274`、`parser/xray_json.rs:417`|旧解析会过滤坏字节、截断过长 reserved 或混合多个 Peer 的字段。校验三个字节，单节点导入明确拒绝多 Peer，恢复 keepalive 和 workers。|`parser/wireguard.rs:548,571,578`|
|bf0a10a · `parser/hysteria.rs:162,300,580`、`parser/singbox_json/outbound.rs:157`、`generator/singbox/outbound.rs:187`|端口跳跃范围可以只取合法片段，Hysteria v1 的两个接收窗口和显式 MTU 发现选项往返时丢失。整段检查范围并保留 v1 字段。锁定 sing-box 的 v2 不接收这组三个同名字段。|`parser/hysteria.rs:655,683`、`tests/generator_check_test.rs:339`|
|57947a4 · `generator/routing/mod.rs:115,123`|剥前缀后才转小写，混合大小写的 GeoSite、GeoIP 会生成错误标签及路径。先规范大小写，再识别前缀。|`generator/routing/tests.rs:640`，另跑既有下载后重写与仅缓存重写测试 `core/rulesets/tests.rs:268,628`|
|f9468e0 · `generator/mod.rs:34`、`generator/singbox/transport.rs:185,250`、`generator/mihomo/transport.rs:191,242`、`generator/xray/stream.rs:110`、`parser/xray_json.rs:87`|WS 和 HTTPUpgrade 合并请求头时大小写不同的 Host 可重复，Xray HTTPUpgrade 还丢失自定义头。单独归并 Host，导入导出均保留其他头。|`generator/mod.rs:555` 三核两种传输、`tests/generator_check_test.rs:339`。此项有原代码差异及修复后测试，未独立保存修复前失败记录。|
|1791e2e · `core/hot_reload.rs:44,101,296,318,381`|PUT 成功后选择器可能未变，或 GET 已失败。只接受读回与预期一致的选择，场景修复预算覆盖读写全过程。拒绝重定向，不转述响应正文或节点名。Mihomo 规则模式只动 PROXY，全局模式以 GLOBAL 为准，附带同步失败会记日志。|`core/hot_reload.rs:685,702,723,758`、`tests/stability_test.rs:461`。热切相关定向测试修复前 6 项失败，扩充后 10/10 通过。|
|fd49f13 · `core/manager/planning.rs:387`、`core/manager/switching.rs:27`、`service/routing.rs:124,236`|同名或名为 AUTO 的节点可误选其他组，场景写入还会和节点切换交错。手动切换和健康故障转移只用规划生成的标签。场景操作复用同一把锁，在请求前后复核实例与代次。|`core/manager/tests/mod.rs:439`、`service/routing.rs:366`|

启动时主选择器校正失败沿用停核清理路径。在线切换无法确认时走既有重启路径。已保存的场景目标若无法热切，受影响的运行配置会标记为需要重启。Clash API 的多次请求没有跨组事务保证，未承诺远端超时后所有组都能同时回滚。

## B　桌面、进程、日志与存储

|提交与代码定位|原行为与修复|回归证据|
|---|---|---|
|2540d50 · `core/manager/planning.rs:206,325`、`generator/mod.rs:281,368`|启动参数覆盖的混合端口没有进入最终设置。中继还可能先抢占主核尚未绑定的监听端口。使用同一份生效设置和预留端口清单。|`core/manager/tests/planning.rs:342`|
|695dd89 · `core/process/ports.rs:22,427`|只看 IPv4 会漏掉 IPv6 回环或通配监听冲突，端口回退会误改同名前缀的其他代理。按监听地址检查，仅改写匹配的本机 SOCKS 中继。|`core/process/tests.rs:238,266`|
|5b8961e · `core/manager/runtime_io.rs:140`、`monitor/logs/mod.rs:24`、`monitor/logs/ring.rs:240,483`、`monitor/logs/sanitize/mod.rs:10`|无效 UTF-8 会中止后续管道读取，超长行可持续增长，清空后折叠记录会重新出现，短字段和来源也会漏脱敏。排空异常行，超过 16 KiB 的单条日志整条省略，清理折叠状态，入队前处理来源与正文。|`core/manager/runtime_io.rs:257`、`monitor/logs/tests.rs:745,767,792`|
|26c47eb · `monitor/telemetry.rs:171`|恢复旧遥测快照时遗漏当前保留上限和脱敏规则。加载时重新执行两项约束。|`monitor/telemetry.rs:628`|
|c347da0 · `monitor/traffic.rs:163`|有限 HTTP 响应到达 EOF 时清空最后一帧，等待方实际读到的上传和下载从 1、2 变为 0、0。每代用独立 watch 通道保留末帧，换代后拒绝旧数据。|`monitor/traffic.rs:224`|
|6f0e865 · `gui/mod.rs:99`|退出时体检和更新还可能继续，日志队尾可能丢失。先取消任务，等待停核最多 4 秒，即使报错或超时也尝试恢复系统代理并刷新日志。|`gui/tests.rs:130` 离线退出，未改动宿主的系统代理|
|e4c6f6d · `storage/atomic.rs:102`|合法长文件名附加暂存后缀后超出文件系统限制。缩短暂存名，保留原子替换。|`storage/atomic.rs:478` 检查失败时原文件完整和暂存清理|
|a1f23ec · `storage/db/migrations.rs:40,61`、`storage/migrations/004_group_filters.sql:1`|部分升级的旧库会重复添加列，最后建索引失败时版本记录可能已提交。提前取得写事务，逐列补齐，索引、HTTP 选项及版本记录同步提交或回滚。|`storage/db/migrations.rs:131,148`|
|9da66f0 · `storage/db/mod.rs:56,514`|只匹配文件名前缀会删除相邻备份及另一个进程正在生成的快照。只清理名称和 UUID 匹配、已满 24 小时的普通暂存文件，长名称使用短暂存名。|`storage/db/tests/mod.rs:497`|

## C　桌面 Helper 与服务状态

|提交与代码定位|原行为与修复|回归证据|
|---|---|---|
|5541cbd · `system/service.rs:21,64,148`|Windows 把无关字段中的 1060 当成服务缺失，把 40 读成运行中。现精确解析状态值，识别简繁体状态标题和全角冒号。macOS 只取任务本层状态，明确停止优先于旧 PID 和残留 socket。|`system/service.rs:245,267` 含嵌套记录、空白变体、错误状态码|
|149c506 · `system/helper_protocol/mod.rs:45`|SID 只检查字符形状会接受超过字段容量的数字。限制标识符颁发机构为 48 位，子标识符至多 15 个且各为 32 位，构造 SDDL 前去除首尾空格。|`system/helper_protocol/tests.rs:4`|
|c43bcae · `system/helper_client/transport.rs:6,26,42`、`system/helper_client/windows.rs:308,498`、`system/helper_client/macos.rs:103,273`|Windows 可把意外事件当成成功，macOS 忽略停止回包。转义后的请求还可能超过服务端帧上限，超时丢弃任务句柄会让读取继续。按序列化后含换行的长度检查 8 MiB 限制，写入有超时，独立停止请求仅接受完整 Stopped 事件，限时等待后取消并回收读取任务。|`system/helper_client/transport.rs:55,78,98` 覆盖 EOF、残帧、意外事件、错误回包、写前拒绝与超时关闭|

系统定向测试共 23 项。既有 `system/helper_protocol/tests.rs:184,294,345,414,471,494` 还覆盖应用包路径、参数转义、正常 TUN 配置、YAML 合并、外部路径、协议兼容、目录和大小限制。保留 macOS 创建 socket 时的 umask 保护及发信号前的 PID 范围检查。未安装服务，未执行提权、真实会话抢占或系统路由操作。

本轮修改的 HTTP 服务夹具共用 `tests/support/http_request.rs:5`，读取到空行后按 Content-Length 读完正文，响应后调用 shutdown。库内测试只挂载一次该模块，修复了 Windows GNU 预检发现的重复模块告警，见 c091c97。Helper 的帧测试使用内存管道。

## D　Android 原生插件

下表以 `src-tauri/plugins/tauri-plugin-android-vpn/` 为根。Kotlin 文件位于 `android/src/main/java/com/novaproxy/androidvpn/`，测试用相同包名的 test 目录。

|提交与代码定位|原行为与修复|回归证据|
|---|---|---|
|e4cd7c2 · `src/lib.rs:34,100,104,235`|无效的端口、DNS、MTU 或分应用模式可能在停止旧隧道后才报错。先校验再交接，统一默认值和反序列化，速率上限与 Kotlin Long 相符。|`src/lib.rs:678,703,727`|
|cfcdca6 · `TunnelApps.kt:10,33`、`NovaProxyVpnService.kt:456`、`RootProxyManager.kt:132`|仅按包名排除自身会纳入共享 UID 的应用。两种隧道都排除本应用 UID，VPN 无法完成自身豁免时停止建立。|`TunnelAppsTest.kt` 覆盖全部、白名单、绕过、应用缺失和未知模式|
|d1d9c10 · `TunnelStarts.kt:39,46,62`、`NovaProxyVpnService.kt:710,739`、`NovaProxyRootService.kt:568`|旧的延迟停止在重启后仍会生效，销毁旧服务还会取消尚未交给它的请求。复核代次并区分已投递请求。|`TunnelStartsTest.kt:47,57`|
|621b8e6 · `TunnelStarts.kt:73,80`、`AndroidVpnPlugin.kt:410`、`NovaProxyRootService.kt:132`|预先取消启动和异步停服之间可插入新启动。停止与清理携带代次，Root 清理和启动进入同一队列。|`TunnelStartsTest.kt:69,76,90`，另含 200 轮完成与超时竞争|
|e0019c3 · `TunnelActions.kt:11,39`、`NovaProxyTileService.kt:173,219`、`NovaProxyWidgetProvider.kt:221,249,286`|重复点击会重复提交，冷启动失败会遗留动作。750 毫秒内抑制同向点击，保留反向操作，按序号回滚失败动作。|`TunnelActionsTest.kt`|
|4dd0e60 · `TunnelTraffic.kt:7,27,32`、`AndroidVpnPlugin.kt:969`|无 Clash API 时只推一次能力变化，旧限频会吞掉通知。能力或名称变化触发刷新，停止后丢弃迟到速率，使用一致的快照和完整字符标签。|`TunnelTrafficTest.kt`|
|1563577 · `RootProxyManager.kt:473`、`AndroidVpnPlugin.kt:342`、`TunnelFailure.kt:5`|原错误可带 1,200 字符的 shell 输出或平台异常。桥接只返回明确的中文说明和适用的退出码。|`TunnelStartsTest.kt:14` 中的 TunnelFailure 用例|

保留已有任务移除策略。未把划掉界面解释为关闭持续运行的前台隧道。沿用 `RootTunnelRoutes` 的 IPv4、IPv6 路由清理测试。

## E　发布与文档契约

|代码定位|原行为与修复|回归证据|
|---|---|---|
|2fe2d2e · `.github/workflows/release.yml:50`、`scripts/sign-windows.ps1:9`|NSIS 已打包后才签程序，安装包内仍是先前的副本。分为构建、检查并按需签名、打包、检查并按需签安装包。无签名材料也要校验程序、Helper、sing-box、Wintun 以及唯一的非空安装包。|`scripts/test-release-contracts.py` 检查有签名步骤的顺序，实际执行无签名、强制签名缺材料和缺件分支|
|2fe2d2e · `.github/workflows/release.yml:129`|macOS 可在未签名或缺 Helper 时跳过包内检查。现在先检查唯一非空 DMG 以及 `Contents/Resources/resources/cores/` 下两个可执行文件，启用签名时强制签包内 Helper。|同一脚本在临时应用包中复现错误路径与缺少执行权限|
|2fe2d2e · `.github/workflows/release.yml:728`、`scripts/check-apk-parity.py:7`|原先仅比较 Rust 库。改为逐 ABI 流式计算全部原生库摘要，检查空文件、重复、缺件和差异。标准 64 位包必须有 Xray，32 位允许上游缺件，F-Droid Lite 仍走独立检查。|同一脚本用合成 ZIP 覆盖三种 ABI、Xray 有无及 sing-box 内容不一致，与 `docs/CORE_SOURCE_OFFER.md:61` 对照|
|2fe2d2e · `scripts/build.ps1:27,35`、`.github/workflows/ci.yml:85,117`|PowerShell 原生子命令失败后仍可显示构建完成。现传播两处退出码。CI 扩至 CLI 全目标，Linux 显式拉取完整锁定内核，缺件直接失败，加入 TUI、校验下载和发布夹具。|模拟 pnpm 两阶段失败和成功，另跑工作流语法与本地门禁|
|d085d69 · `docs/CLI_DESIGN_SPEC.md:324,333,351,374`、`docs/CLI_GUIDE.md:147`|定时订阅下限原写为 60 分钟，实际为 10 分钟。修正单次体检、导出凭据、场景开关与目标、更新代理优先级。|`scripts/test-cli.py:280,315,341` 及在线守护进程断言，涵盖 9 与 10 分钟边界、三个默认开关、组绑定、运行时重启提示和 JSON 帮助树|

## 门禁记录

### 前端与静态检查

|门禁|结果|
|---|---|
|`pnpm exec tsc --noEmit`、`pnpm lint`、`pnpm build`|全部退出 0，ESLint 使用 `--max-warnings 0`，构建无警告|
|`pnpm vitest run`|39/39 个测试文件，285/285 项|
|非测试文件颜色令牌|扫描 Git 跟踪文本，排除测试、夹具和二进制。四个指定令牌共 9 处变量引用，未包在 HSL 颜色函数内的引用为 0|
|语言包|zh-CN 与 en-US 各 1,074 个递归叶键，双向差集均为 0|

相对基线，`src/` 和前端样式文件没有变化，保留五套皮肤、首页、顶栏与移动端 Toast。按本阶段触发条件没有重跑 Chromium，未沿用旧矩阵作为本阶段浏览器实测。三个默认开关的定义见 `model/routing.rs:323` 和 `model/settings.rs:186,187`。

### Rust、真实内核与 Android

使用原有 `src-tauri/target`，Rust 1.101.0。执行 `cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check`，Cargo 构建、Clippy 和测试使用锁文件。Clippy 为 `--all-targets -- -D warnings`，三种特性分别为默认、`--no-default-features --features cli` 与 `--all-features`。

|门禁|结果|
|---|---|
|格式与 Clippy|fmt 通过，Linux x86_64 3/3，Windows GNU x86_64 交叉检查 3/3|
|库测试|默认 416/416，CLI 426/426。两个特性集共享用例，不相加为独立测试数|
|Android 插件|宿主 check 和 Clippy 通过，Rust 3/3。Kotlin 2.0.20、JVM 1.8、`-Werror` 通过 6/6 组，含 200 轮竞争。全量插件 Kotlin 源码使用 Android API 36、AndroidX、ZXing、hev 及临时 Tauri 和资源类桩编译通过|
|macOS 客户端补充验证|5aa95b5 · `system/helper_client/macos.rs:516`。在 Linux 直接引用 macOS 客户端和共享传输源码，用 clippy-driver 拒绝警告，4/4 通过。其中 3 项是共享帧测试，另 1 项在临时 Unix 套接字上验证正常、意外、断开与超时四条路径。没有连接系统服务|

集成测试以 `NOVAPROXY_REQUIRE_CORES=1` 和 `NOVAPROXY_TEST_CORES_DIR` 指向经过摘要校验的 Linux amd64 内核。常规运行 64 项通过，1 项默认忽略的在线测试用 `--ignored --exact` 另跑通过。合计 **65/65**，不重复统计 system_test 内部派生的子进程。

|目标|通过数|
|---|---:|
|chaos_resilience_test|5|
|contracts_test|3|
|e2e_workflow_test|1|
|generator_check_test|14|
|parser_fixtures_test|20|
|protocol_matrix_fuzz_test|6|
|scale_perf_test|1|
|stability_test|6|
|system_test|8 + 1|

在线用例下载并校验了 `NovaProxy_0.2.31_amd64.deb`，大小 35,091,474 字节，SHA-256 为 `bb49d1ca6aa785d8d35762476c4316070a2676e26dca6f8bbeda7235686e3715`。没有安装该文件。

`tests/protocol_matrix_fuzz_test.rs:26` 覆盖 23 种协议、8 类传输和 3 个内核的 552 项规划判断。`tests/protocol_matrix/cores.rs:111` 另用每种协议的代表节点执行 45 组受支持配置预检。两者口径不同，配置预检不能证明远端握手成功。

|锁定版|生成并实检|下载压缩包 SHA-256|
|---|---:|---|
|sing-box 1.14.10|16/16|`735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef`|
|mihomo 1.19.35 compatible|21/21|`798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f`|
|Xray 26.11.9|8/8|`b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`|

另用锁定 Xray 对 DoT 地址、DoT 主机名、IPv6 TCP 端口、DoH 本地解析和 IPv6 UDP 端口对象做了 5 次独立预检，均返回 Configuration OK。未发起外部 DNS 查询。

另行构造的旧 Trojan 无 Flow 加 HTTPUpgrade 自定义头样本，锁定 Xray 的 `run -test` 返回 Configuration OK，同时提示旧用法弃用。保留原握手配置以兼容既有服务器。这是上游单独探针的告警，不能据此宣称所有上游协议都没有弃用提示。

### Release CLI、脚本与真实回环

宿主为 Debian 13 x86_64。使用 Ubuntu 22.04 Jammy 的 libc6、libc6-dev 2.35 和 libgcc-s1，从 Ubuntu 软件包索引复核摘要后解到临时目录。初次链接时，解包后的加载器绝对链接指向宿主，导致 GLIBC_PRIVATE 符号不匹配。将临时目录内的链接改为指向同一套 Jammy 库后重新构建，未关闭链接错误检查。

`cargo rustc --locked --manifest-path src-tauri/Cargo.toml --no-default-features --features cli --release --bin novaproxy-cli` 使用 Jammy sysroot 和对应的两个 x86_64 库搜索目录。用该目录的加载器及 `--library-path` 运行 `--list`，确认下表三项全部从 Jammy 目录加载。此处验证 Ubuntu 22.04 的链接和运行库兼容性，未启动完整 Ubuntu 操作系统。

|门禁|实测结果|
|---|---|
|`scripts/check-cli.sh`、`readelf -d`、`readelf -V`、`ldd`|直接依赖仅 libgcc_s.so.1、libm.so.6、libc.so.6。GUI 依赖 0，最高 GLIBC 2.34，低于上限 2.35|
|版本和帮助树|输出 `novaproxy-cli 0.2.31 linux-x86_64 headless`。宿主与 Jammy 加载器各通过 83/83 个 `--json --help` 路径，含根命令，29 个一级命令、70 个叶命令。两种运行方式没有重复计入路径总数|
|`scripts/test-cli.py`|默认 10/10 组，含帮助树、默认开关、场景启停不隐式重启、守护进程并发、迁移、退出和信号处理。`--tui-only` 另 1/1 组，覆盖缩放、脱敏、策略组、场景、重启与终端恢复|
|`scripts/test-multicore.py`|10/10 组。三核分别验证三个更新命令复用在线代理、实际转发、切换和遥测。另测 Xray 规则诊断、先通后阻断的本地端口、Xray 上游与 sing-box 主核联动及清理|
|`scripts/test-fetch-cores.py`|Bash 12/12、PowerShell 12/12，共 24 个校验场景|
|`scripts/test-release-contracts.py`|5/5 组离线夹具通过。`node scripts/test-configure-android.mjs` 通过标准、F-Droid、Lite、调试签名和变体切换断言|
|静态语法|actionlint 1.7.12 检查 3 个工作流，0 诊断。Bash 语法 6/6、PowerShell 7.7.1 解析 4/4、Python AST 6/6|

## 变更边界与后续验证

逐提交和最终差异均核对过 `src-tauri/src/storage/secrets.rs`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`package.json`、`pnpm-lock.yaml`、`src-tauri/tauri.conf.json`，六项均无修改。`.codex_session_id`、预编译 JNI 库和签名材料均未提交。没有改版本、创建标签、推送分支、下载容器镜像或增加依赖。仅复用现有 Cargo 目标目录。

|环境|仍须验证的行为|
|---|---|
|Windows 原生|MSVC x64 和 ARM64 的真实签名、NSIS 安装后内部签名、Wintun、UAC、服务 SID、命名管道重连、Job 回收、系统代理恢复和 Winsock 关闭时序。GNU 交叉检查没有执行 Windows 二进制。|
|macOS 原生|Apple SDK 构建与全目标 Clippy、Developer ID、公证、DMG 安装、launchd 权限和 socket 所有权、实际进程组回收及托盘退出。Linux 套接字测试只验证客户端通信。|
|Android 10–15|真实 Gradle 签名、各 ABI 和 Universal APK、16 KiB 页设备、JNI、撤权、移除任务、后台冷唤起、Doze、通知、小组件和磁贴联动。还需在 Root 设备实测双栈 DNS 和分应用路由残留。|
|桌面与发布环境|本轮未运行真实提权 Helper、系统 TUN、桌面托盘或真实系统代理切换。工作流用离线样本验证，未触发托管 CI、签名或发布。未运行 Docker 构建，也没有对 23 种协议逐一连接远程服务器。|
