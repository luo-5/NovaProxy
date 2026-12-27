# NovaProxy 0.2.31 阶段四验证记录

本轮从 `polish/post-v0.2.31` 的 `4cc6f8a` 开始。运行日期为 2026-12-27 UTC。路径中省略的 Rust 源码前缀为 `src-tauri/src/`。所有性能数据来自共享的 Linux x86_64 主机，均为本地合成负载。

## 规模与耗电观察

`2556ca8` 提供可独立执行的基准。使用相同的 test profile、相同夹具与前后两份测试二进制交替运行。用例内用 Instant 计墙钟，外层 wait4 统计单个测试进程的用户态加内核态 CPU 和最大驻留集。以下均为各列中位数。未清系统页缓存，未锁定频率，并发构建会影响墙钟。没有为普通配置生成、SQLite 或连接解析宣称提速。

### 5,000 节点与 2,000 条规则

`src-tauri/tests/scale_perf_test.rs:198` 的 `large_profile` 使用 2,500 个 Trojan、1,250 个 SOCKS5 和 1,250 个 HTTP 节点。解析 Base64 订阅，在磁盘加密库写入后修改 500 个端口，刷新并逐个断言 ID，重开核对解密结果。三核使用 10 个策略组、默认场景和 2,000 条规则，其中 100 条正则。模拟查询命中最后一条。另测 4,999 个重名和 4,999 个指向同一末尾节点的按名前置。三轮次序为旧新、新旧、旧新。

|阶段|修改前 ms|修改后 ms|
|---|---:|---:|
|解析|303.93|409.42|
|新建 SQLite|9.02|6.02|
|加密写入|2966.24|2767.48|
|订阅刷新|2120.99|2245.56|
|重开|12.95|17.03|
|解密列出|1844.24|1698.90|
|sing-box 普通生成|343.26|563.92|
|Mihomo 普通生成|155.81|467.72|
|Xray 普通生成|143.03|346.85|
|规则模拟 25 次|593.60|64.11|
|Mihomo 重名分配|7987.87|29.20|
|Mihomo 命名前置生成|31237.60|350.44|

进程 CPU 从 41.34 秒降至 5.66 秒，峰值 RSS 中位数从 41,248 变为 41,000 KiB。旧实现第一轮命名前置耗时 78,698.92 ms，输出计时后超过 60 秒断言。表中保留该次观测，旧版其余两轮及新版三轮通过。普通生成实测后值更大，需在独占机器复测，不能将热点收益推及所有配置。

- `bcf0148` · `generator/mihomo/mod.rs:29,73,318,360,459` 与 `generator/mod.rs:139,177`。重名分配每次从 2 重试，前置名称逐节点遍历。重复名称还导致校验取末条、实际出站取首条，环未被发现。复用名称索引和后缀游标，校验使用实际出站解析结果。`generator/mihomo/tests.rs:602,638` 覆盖同名成环与保留名，规模用例断言全部 4,999 个前置。
- `abca8dc` · `generator/rule_simulator/matching.rs:276,320`。8 项缓存顺序扫描第 9 项后持续淘汰。改为 128 项哈希索引，锁外编译，常驻限制包括 4 KiB 源、64 KiB NFA 与 128 KiB 延迟 DFA。超限按原兼容路径编译但不缓存。测试覆盖复用、淘汰、非法与大表达式。

### 轮转、遥测与连接

`commands/logs/archive.rs:68` 写入 10,000 条日志，每行填充 400 字节，混合口令、Bearer、SOCKS URL 与查询令牌。环保留 2,000 条，每千条刷新。4 个文件经导出路径的 copy_tail 再次脱敏、Deflate 压缩，解压验证文本与 JSONL 各 10,000 条且无测试标记。连接用例在 `src-tauri/tests/scale_perf_test.rs:352`，每次从回环读取 1,024 条，随后记录 10,000 次遥测，含 1,000 次带敏感信息的失败。两组各独立交替 5 轮，20 个进程全部通过。

|项目|前|后|
|---|---:|---:|
|日志入环、写盘和轮转 ms|1281.50|792.88|
|二次脱敏与 ZIP ms|2493.38|1564.37|
|日志进程 CPU 秒|4.53|3.04|
|日志峰值 RSS KiB|30252|30836|
|10 次 HTTP 连接快照与 JSON 解析合计 ms|178.14|141.42|
|遥测 ms|12.86|12.49|
|连接与遥测峰值 RSS KiB|20844|20972|

`2e38785` · `monitor/logs/sanitize/mod.rs:383,485`。原先对每行执行三次忽略大小写的滑窗扫描。改用 PEM 固定标记和预编译的认证方案筛选，保留后续脱敏处理。回归见 `monitor/logs/tests.rs:806` 的混合大小写与制表符。同长任务混排的另一组三轮中写入为 1469.58 → 1750.69 ms，导出为 2924.98 → 3943.52 ms，CPU 为 5.14 → 4.14 秒。负载下墙钟有所反转。

复测命令如下。测峰值时先加 `--no-run` 获取可执行文件，然后直接执行测试二进制并按相同名称筛选，避免算入编译器。

```sh
cargo test --locked --manifest-path src-tauri/Cargo.toml --test scale_perf_test -- --exact large_profile --nocapture
cargo test --locked --manifest-path src-tauri/Cargo.toml --test scale_perf_test -- --exact high_connection_snapshot_and_telemetry --nocapture
cargo test --locked --manifest-path src-tauri/Cargo.toml --lib -- rotating_logs_export_all_sanitized_records --nocapture
```

## 桌面与移动交互

- `bcf8d88` · `src/components/node-modal/buildProtocol.ts:49`。表单把用户输入的账号和密码与结构化标识一起裁掉首尾空格。改为保留非空白字面值，标识仍规范化。HTTP、SOCKS5、SSH、Mieru、Naive、TrustTunnel 六组用例修改前全部失败，见 `formRoundTrip.test.ts:204`。同文件第 20 行起覆盖 23 种协议表单。
- `64ab450` · `src/pages/useConnectionFeed.ts:13,57` 与 `Connections.tsx:278,364,434`。桌面和移动各挂载一份列表，360px 下筛选只分到 34–45px，内容需 52–57px。改为随断点只挂载一份并调整移动空间。刷新失败时保留健康行并显示本地化提示，恢复即清除。见 `useConnectionFeed.test.ts:79,96`，另有 10 组 390 → 768 → 390 实测，每次仅挂载 80 行。
- `b121f07` · `src/components/MobileSheet.tsx:33,56`。弹窗移出 DOM 后才关闭，浏览器无法归还焦点。布局清理阶段在元素仍连接时关闭。基线 18/18 次焦点归还失败，复测包含 Escape 与 Enter 激活关闭控件。
- `9ca3aeb` · `src/styles/themes/v10-clean.css:624`。主题覆盖响应式隐藏规则，移动设置重复，768px 开机启动控件越界。限制覆盖范围并允许内容收缩。基线浅色 360、768 各两态共 4/4 组失败。`scripts/test-browser.cjs` 同时回归这些缺陷。

Chromium 137.0.7151.0 与外部 playwright-core 1.52.0 执行 `node scripts/test-browser.cjs`，未向项目添加依赖。生产构建副本与复跑产物哈希一致。5 套皮肤 × 2 明暗 × 360×800、390×844、768×1024、1280×800、1440×900 × 空、负载、长文本、失败四态共 200/200 组。覆盖 Dashboard、Proxies、Subscriptions、Rules、Connections、Logs、Settings 共 1,400 页次，900 次弹窗、80 次抽屉、200 次 Toast。负载含 512 节点、1,024 连接、512 日志。长文本含中英文、IPv6、URL。失败态拒绝选定 IPC。检查打开焦点、Tab 限制、焦点可见、700 次 Escape 和 200 次键盘关闭后归位，80 次移动 Toast 均在顶栏下方。控制台错误、警告、pageerror、文档及主要内容与弹窗横向溢出、可见无名按钮均为 0。主题前景与背景、前景与卡片、弱化文字与卡片的对比度抽样最低分别为 11.55、12.03、5.74，未做逐像素或屏幕阅读器认证。

`node scripts/test-browser.cjs bench` 对两个生产构建各预热一次，浅色 architectural-sketch，9 次取中位。计时从 IPC 夹具开始返回到 MutationObserver 观察到首屏 80 行提交，不含网络与绘制。

|视口|主区元素数|断开按钮|耗时 ms|
|---|---|---|---|
|390×844|2480 → 1108|160 → 80|27.0 → 21.4|
|1440×900|2480 → 1439|160 → 80|35.7 → 20.1|

## 协议与双版本内核

两组均使用用户指定的版本。以官方 Release 归档的 SHA-256 校验 Linux amd64 二进制，版本覆盖文件只放在临时目录。下表为下载脚本输出的归档摘要，并非解压后可执行文件的摘要。

|内核|版本|SHA-256|
|---|---|---|
|sing-box|1.14.10|`735C69EFE07748AF75F29AB5CB6C75B233980CC8591CB8439B037E2D1D1D00EF`|
|Mihomo compatible|1.19.35|`798912CBD19709AF3851CFA774870C60750F6475D78DBF3379B56C68CD81ED6F`|
|Xray|26.11.9|`B651F7E1D9966EE2C1B1EE1BF8B52C72771824D3065DCE96BBC8BCC19ED95F82`|
|sing-box|1.14.11|`4EE312005BECC6CDB9315508F42238D2908EAC62CDE895D2000AA278EC7FEEEC`|
|Mihomo compatible|1.19.36|`FD5DFFB1D8B3A9428FC63B42DC31C7620165CB46A76E0FE313EB1D41EF4D0F69`|
|Xray|26.12.22|`70D9C5EAEE8950B117C1A00EE118AE1E65D3BFD4217C7447A4B37B0CB9D7D34E`|

- `044ecef` · `parser/tuic.rs:46`。原来把只有令牌的旧式链接当成 UUID。拒绝显式 v4 与不具备 v5 身份信息的令牌样例。Juicity 和 AnyPortal 不在仓库的 23 个协议枚举中，只测未知方案拒绝。未实现这两个协议或 TUIC v4。
- 同一提交 · `generator/xray/outbound.rs:10` 与 `core/capabilities/mod.rs:154`。两版 Xray 均拒绝样本 14 的 Reality + HTTPUpgrade，原始错误为 `REALITY only supports RAW, XHTTP and gRPC for now.`。能力选择、出站与诊断共用支持判断，限制启用 Reality 时的传输，允许普通 TLS + HTTPUpgrade。强制仅有 Xray 时拒绝，不固定内核时可回退。SS-2022 + SIP003 也验证 Xray 明确拒绝。
- `src-tauri/tests/protocol_matrix/cores.rs:181` 接收 IPv6、中文、首尾空格及 `@ : % # ?` 等字符，验证解析、加密 SQLite、分享再解析、选核与生成。17 组包含 SOCKS5、HTTP、SSH、Naive、Mieru、AnyTLS、TUIC v5、Trojan 多路复用与 Brutal、VMess alterId 0/64、SS-2022 插件、ShadowTLS v2/v3、VLESS Reality 的 gRPC、HTTPUpgrade、XHTTP 和普通 TLS 对照。拒绝不支持的搭配后每套 39 次预检。前端编辑保真由独立表单测试覆盖。
- `protocol_matrix_fuzz_test.rs:101` 对 23 × 8 × 3 做 552 项规划表比较。分享测试覆盖 19 个原生字段族 × 48，以及 4 种协议 × 8 种传输 × 48。二进制按有实际含义的组合执行，包含 SSR、Tailscale、Tor 等各协议的主选出站 45 次（16、21、8）、VMess/VLESS/Trojan 支持传输 54 次及上面的 39 次。每套 138 次，合计 276 次。静态通过不能证明外部服务握手或 Tor 运行环境可用。

额外重放同一矩阵，逐次保留内核原始输出。两版 sing-box 各 49 次、Mihomo 各 55 次均未观察到告警。两版 Xray 各 34 次全部接受，锁定版有 21 份、新版有 30 份输出含警告。这是单轮观测，同一份可含多条。涉及 VMess、Trojan、Shadowsocks、WebSocket、gRPC、HTTPUpgrade 与 WireGuard 内核 TUN 提示。另用单一出站配置复核，26.12.22 额外警告 `blackhole` 弃用，26.11.9 无此提示。两版均继续验证实际阻断。依据[阶段一阻断对照](POST_V0_2_31_PHASE1.md)中旧版接受新字段却放行的结果，保留旧版兼容写法。若将第三方运行警告也列入零告警条件，此条件尚未满足。

## 存储与交叉状态

|提交与位置|复现、修复与回归|
|---|---|
|`8cbec7c` · `storage/db/latency.rs:11,21`、`nodes.rs:91`|旧库的文本、浮点、负值等缓存会遮蔽合法节点或被当成极快延迟。仅接受非负整数，带错误的写入归为空，保留合法 0。见 `storage/db/tests/mod.rs:523,550` 的单写、批写与历史断言。|
|`f531a02` · `storage/db/migrations.rs:63`|缺列的精简库与无效外键分别触发迁移或后续写入失败。迁移 004 在事务内先确保列存在，再按既有删除语义清空孤儿引用。初次回归曾报缺列，补列后重跑。见 `storage/db/tests/mod.rs:423` 与 `src-tauri/tests/chaos/database.rs:453`。仅在升级到 004 时整理旧数据。|
|`f531a02` · `model/routing.rs:38`、`storage/db/routing.rs:72,96`|旧 CLI 把未来类型当后缀、未来动作当代理，空目标也会启用。现在保留原行，运行时跳过，严格快照拒绝缺项备份。4 条输入的 CLI 对照从全部启用变成仅保留 suffix/reject 别名。见 `storage/db/tests/mod.rs:568` 及半升级库两次重开，3 条节点原行可读 2 条，5 条规则原行可读 2 条，未知协议也没有删除。|
|`9e7edab` · `storage/db/settings.rs:312`、`nodes.rs:65`、`commands/core.rs:125,133`、`monitor/health/failover.rs:284`|无关订阅删除使旧名称选择从 test 变空。复用启动时事务内 ID 和名称解析，复测保持 test。已知运行 ID 的通知、磁贴与健康提示只查 ID，避免旧 ID 恰好是另一节点名称。见 `storage/db/tests/transactions.rs:290` 与 `commands/core.rs:150` 的改名、删除与冲突断言。|
|`c80635f` · `monitor/latency/mod.rs:52,74`、`commands/node.rs:173`、`cli/commands/node.rs:301`|设置改变时原测速快照仍有效，体检还可能返回旧线路结果。把设置变更纳入节点、订阅与状态监听，失效后发取消并等待清理。见 `monitor/latency/tests/mod.rs:521,540` 的 LAN 变更、进行中编辑、启动前删除与清理完成断言。监听按数据库实例接收变更，不能据此推断任意外部 SQL 都会实时通知。|
|`83f991b` · `core/manager/mod.rs:714`、`planning.rs:270,357,412`、`service/runtime/mod.rs:101,113`|在线改口令后，旧监听配新密码导致两次 HTTP 407。字面百分号也会被二次解释。将地址、入口类型和凭据从同一次运行快照读取，对原始百分号只编码一次。订阅、更新、健康、体检和 CLI 跟随监听状态。回归见 `core/manager/tests/mod.rs:462` 的序列化检查和双版本实跑。|
|`a0bffe6`、`862d80f` · `core/rulesets/rewrite.rs:84,106,295,317`、`lock.rs:122,135`、`staging.rs:74,85`|手工构造 3 份坏缓存，旧版 doctor → config preview → doctor 把损坏数从 3 变为 0，文件被预览清除。分离预览只读和启动维护，复测 3 → 3。见 `core/rulesets/tests.rs:708` 的两核同长损坏及侧车、`scripts/test-cli.py:176` 的清单和文件复查。|

`storage/db/tests/transactions.rs:31,223,320,515,531,559` 分别覆盖迟到刷新、场景与分组、成员清理、跨连接提交、同秒修订和恢复使旧刷新失效。唯一旧名前置在 `service/nodes.rs:109–146` 固定到 ID，缺失的活跃链在 `generator/mod.rs:139–185` 拒绝。被场景或规则引用的用户组删除受 `storage/db/groups.rs:293–322` 限制。诊断中 `requires_runtime_ruleset` 表示需要内核判定，doctor 盘点整个锁表，两者含义不同。预览缺失或损坏时保留远端条目，启动路径检查已验证缓存，无法取得必需规则时返回失败。Xray 不走该重写流程。

`0cd28ca` · `scripts/test-cli.py:347,365,385`。公开帮助树驱动覆盖统计。空库错误逐项断言 JSON 和退出码，拒绝类路径也计为执行。每种恢复方式对截断、空对象、非法 JSON 各做一次拒绝与原库存活验证。另用本轮修改前的同版本 Release CLI 导出包含节点、策略组和规则的加密备份，新版合并保留新旧节点，覆盖仅留旧节点，两者均通过完整性检查。该归档来自同一产品版本。历史 schema v1、v2、v3 使用仓库迁移 SQL 独立构造，另测半截升级、坏库、失败快照保护和 20 个并发工作线程后的重开。

## 实际回环与 CLI

`7dba981` · `scripts/test-multicore.py:39,121,236,278,323,338` 和 `src-tauri/tests/stability_test.rs:526`。两套内核分别在独立数据目录中使用同一份 Release CLI，均输出 18 组 OK。新增 HTTP 夹具和连接压测均调用 `tests/support/http_request.rs`，完整读取后写响应并执行 shutdown。未安装服务或打开宿主 TUN。

1. 双核中继走 sing-box 主核、Xray 上游、回环 Xray VLESS/XHTTP 落地及受限 SOCKS 计数器，到 Rust 目标。核对运行 PID、诊断规划、HTTP 204 和指定出口增量。按 HTTP 语义 204 无正文，另发随机挑战，断言 HTTP 200 正文完全相同，出口再次加一。
2. 单核启动后从 alpha 切到 beta。sing-box 和 Mihomo 保持 PID，Xray 重启。Mihomo 另配 3 组、场景和自定义阻断，按指定节点、阻断、指定节点、直连和自动组切换，核对双出口计数、拒绝结果与 PID。Xray 复查诊断与模拟一致，再确认此前可达的本地端口被阻断。
3. 只终止隔离守护进程所属并核实身份的 sing-box。前三次换 PID 后均恢复流量，第四次记录暂停，等待 4.25 秒仍停止，手动启动新会话后转发恢复。没有等待整分钟冷却自然到期。
4. 三核开启 LAN，测试客户端只走回环。sing-box 和 Xray 无凭据时均被拒。Mihomo 保留回环免认证，另以认证控制 API 调 25 ms 夹具，锁定版 27 ms、新版 29 ms。三核 TCP 测试成功，故意拒绝的 HTTPS 测试返回空延迟。按 CLI 限制，正向 HTTP 测速用 API 直接调用。
5. 订阅添加、改密但暂未重启后的转发与刷新命中预期出口，包含字面百分号。self-update、core update、ruleset update 仅验证默认选择守护进程、预期域名到达本地受控上游、拒绝时退出码与提示，未对外更新。Mihomo 的回环免认证不证明独立 LAN 客户端鉴权。
6. Release 空守护进程使用新目录，预初始化后从创建进程到 daemon.json 与套接字均出现，以 5 ms 间隔采样并用 status 确认无核心。基线 13.4 ms，本轮 6.11 ms，单次观测且未清页缓存。静置 2 秒后采样 15 秒，进程用户态加内核态 CPU 两版增量均 0 tick，100 Hz 下小于采样分辨率。RSS 分别为 10,080 → 10,208 KiB 和 10,112 → 10,240 KiB，SIGTERM 退出码均为 0。未测整机功耗。

## 最终门禁

|项目|实测结果|
|---|---|
|前端|依次执行 `pnpm exec tsc --noEmit`、`pnpm lint`、`pnpm vitest run`、`pnpm build`，39 文件、293/293 测试，类型和 lint 零错误、零警告。非测试文本中四个指定 HSL 令牌 9 次引用，0 裸用。中英各 1,075 叶键，差集 0。浏览器计数见上。|
|Rust 1.101.0|使用原有 `src-tauri/target`。fmt 全工作区检查通过，Linux x86_64 3/3、Windows GNU x86_64 3/3。均为 `clippy --locked --all-targets -- -D warnings`，分别使用默认、`--no-default-features --features cli`、`--all-features`。默认库 428/428，CLI 库 437/437。|
|Android 插件|宿主 check、Clippy 拒绝警告、Rust 3/3 和 aarch64-linux-android check 通过。Kotlin 2.2.21、JRE 21、`scripts/test-android-starts.sh` 使用 `-Werror`，6/6 组，包括 200 轮完成与超时竞争。|
|CLI|Release `scripts/test-cli.py` 默认 12 组 OK，70/70 个叶命令实际执行，含预期失败和服务状态替身。另跑 `--tui-only` 1/1 组。没有执行真实服务安装或提权。两套 `scripts/test-multicore.py` 合计 36 组 OK。|
|脚本|`scripts/test-fetch-cores.py` Bash 和 PowerShell 各 12/12，`scripts/test-release-contracts.py` 5/5，`node scripts/test-configure-android.mjs` 标准、F-Droid、Lite、调试签名及切换通过。另检查全部 Bash 与 3 个 PowerShell 脚本语法。|
|发布 CLI|Debian 13 宿主用 Ubuntu 22.04 Jammy sysroot 链接 `cargo rustc --release --locked --no-default-features --features cli --bin novaproxy-cli`，以该发行版的动态加载器和库执行版本及帮助。宿主与 Jammy 各 83 条 JSON 帮助，29 个一级命令、70 叶。版本 0.2.31。经 `scripts/check-cli.sh`、readelf -d/-V、ldd 与加载器 --list 核对，直接依赖只有 libgcc_s、libm、libc，GUI 库 0，最高 GLIBC 2.34。未启动完整 Ubuntu 系统。|

集成测试通过 `NOVAPROXY_REQUIRE_CORES=1` 加 `NOVAPROXY_TEST_CORES_DIR` 切换已验证目录。下表按测试目标的顶层结果计数。Linux 代理测试派生子进程的单条结果没有重复计算。

|测试目标|锁定版|指定新版|
|---|---:|---:|
|chaos_resilience_test|6|6|
|contracts_test|3|3|
|e2e_workflow_test|1|1|
|generator_check_test|14|14|
|parser_fixtures_test|20|20|
|protocol_matrix_fuzz_test|8|8|
|scale_perf_test|3|3|
|stability_test|7|7|
|system_test 常规|8|8|
|常规合计|70|70|

默认忽略的 `test_live_github_app_update_download_verify_and_nsis_args` 另以 `--ignored --exact` 运行 1/1，校验 0.2.31 的 Linux 安装包，未执行安装。常规两轮 140 次通过，加该项 1 次。项目构建、Clippy、前端和浏览器门禁没有警告，外部 Xray 输出见协议章节。

## 复核与边界

按 `4cc6f8a..HEAD` 逐提交查询并对比文件差异，`src-tauri/src/storage/secrets.rs`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`package.json`、`pnpm-lock.yaml`、`src-tauri/tauri.conf.json` 六项均零变更。未提交会话文件、临时二进制或依赖，未发布、打标签或推送。保留五套主题、首页布局、皮肤入口和三个默认关闭的工具。

后续优先在原生 Windows 复核套接字关闭与 IPC，macOS 复核托盘、WebView 和 Helper，在 Android 10–15 真机复核通知、磁贴、Widget、后台节流和 VPN/Root 切换。Chromium 使用生产前端配模拟 Tauri IPC，未覆盖系统级辅助技术和所有异步排列。未实际断开宿主网络、执行提权服务或使用真实远端订阅。建议在独占硬件复测普通生成与冷启动，并在调整锁定 Xray 版本前重复实际阻断对照。
