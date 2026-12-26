# NovaProxy 深度重构与验证报告

2026-12-26 · Debian 13 x86_64 · 版本 0.1.31 · 比较基线 `f3adeec` · 代码验证点 `6357b59`

[架构与生命周期](ARCHITECTURE.md) · [协议与平台](PROTOCOL_SUPPORT.md) · [安全边界](SECURITY.md) · [操作手册](CLI_GUIDE.md)

## 结论与适用范围

- Linux 无头守护进程在一次 60 秒空闲窗口内，11 个线程均无调度切换，CPU 计数没有增长。GUI、Android 和 ARM 板没有进行能耗测量。
- 规模测试中，1,000 次本地规则模拟的中位耗时从 379.33 ms 降到 6.46 ms。备份加密导出中位耗时增加 8.2%。详见下方原始口径与波动范围。
- 三个 Linux 内核都完成本地转发、切换与退出。另验证了 sing-box 主核和 Xray 上游同时运行。传输参数、服务端互通和设备支持属于不同层次，不能从一次配置检查推断全部组合可用。
- 本轮完成防御性实现检查、正常输入属性测试、故障恢复与功能回归。范围不含主动漏洞发现、面向漏洞发现的畸形输入变异、恶意 IPC 压测或密码分析。没有证据支持“全库不存在泄密、死锁或资源耗尽”的绝对结论。

## 1. 空闲时哪些工作会停

| 路径 | 原先成本或触发条件 | 现在的唤醒条件与保留工作 |
| --- | --- | --- |
| [流量采集](../src-tauri/src/monitor/traffic_stats.rs) | 即使停止也会每 3 秒进入循环 | 先订阅核心状态。运行且支持 Clash API 时采样，间隔 3 秒，刷盘间隔 30 秒。退出或切换时处理待写入量。 |
| [健康检查](../src-tauri/src/monitor/health/mod.rs) | 默认定期检查活动节点 | 停止和直连时等待信号。启用自动切换后默认每 30 秒确认。关闭时 CLI 休眠，GUI 仅响应内核标准输出或错误流中的警告和错误，触发后仍独立确认。30 秒内合并提示，探测期间不订阅自身输出。静默故障可能更晚被发现。 |
| [订阅调度](../src-tauri/src/service/subscription.rs) | 两个入口分别定时读取全量订阅 | 共用调度器，只读取启用计划的 ID、间隔与更新时间。无计划时等待通知，启动集合只取一次。启动缓冲 15 秒，周期任务按到期时间错开，周期请求失败后等待 300 秒再试。数据库读取失败也有重试。 |
| [订阅跨进程通知](../src-tauri/src/storage/db/subscription_peer.rs) | 进程内 watch 看不到其他连接的提交 | Linux、macOS 在私有目录通过空数据报通知另一个调度器重读。Linux 长路径可通过父目录句柄缩短。绑定失败或其他平台只保留进程内通知，外部写入可能延至下次本地变更、到期或重启才可见。通知不承担跨进程任务互斥。 |
| [Android 通知](../src-tauri/src/commands/core.rs) | 每 2 秒通过 `list_nodes` 解密全表取名字 | 缓存活动 ID 和名称，节点变化或编辑事件使缓存失效，按 ID 单查。流量刷新本身仍服务于活动会话。 |
| 进程、网络、日志 | 停止标记、日志是否新增、接口状态等重复查询 | 等待进程退出、服务信号或日志通知。网络采样受活动状态约束。Windows 原生网络回调配合路由基线失效处理。端口就绪、服务状态和失败重试仍有超时或退避。 |
| Android 服务 | 启停、撤销与旧任务可能交错 | 停止时先中断 watchdog，再排队执行原生清理。核查 VPN、Root、快捷开关与小组件的取消和错误路径。没有真机锁持有时长或系统回收记录。 |
| 前端 | 页面隐藏后仍可能继续轮询 | 订阅页面可见性和托盘状态，挂起周期刷新，恢复时更新。关闭的节点选择面板跳过列表构建。后台到期订阅与必要的进程监管不依赖页面是否可见。 |

**空闲测量方法**　在全新的临时目录用文件密钥初始化 CLI，直接启动 `daemon`，未启动内核、未增加订阅，也没有客户端。等待 15 秒后，读取两次 `/proc/<pid>/task/<tid>/{stat,status}`，间隔 60.00 秒。前后线程集合相同，用户与系统 CPU 合计增量 0 tick（USER_HZ 100），主动和被动切换各 0，结束时 VmRSS 10,284 KiB。该观测不包含内核中断、设备功率、GUI WebView 或正在运行的代理进程。

**读取边界**　日常计数、配额、当前节点名称和单节点测速使用轻量 SQL 或点查。订阅合并、生成完整配置、策略组求值与显式链路诊断仍需要一致的节点集合。全量解密不能直接用 SQL 计数代替。事务中的选择校验调用当前连接上的辅助函数，避免在同一把锁内再次调用公共数据库方法。

## 2. 性能和内存

[规模测试](../src-tauri/tests/scale_perf_test.rs) 先在阶段 1 后的代码上扩充并固定样例，再使用阶段 2 优化后的代码测量。两组程序均为未优化的 Cargo test 配置，关闭调试信息。各运行三次，按阶段取中位数。下表单位为毫秒，变化率为优化后除以优化前再减一。负数表示耗时下降。共享构建机负载变化较大，单次耗时和小幅变化不宜外推到发行包。

- Clash YAML 与 Base64 各包含 2,000 个节点，Trojan 和 SOCKS5 交替。SQLite 使用内存库。增量场景修改一条端口，同时验证已有用户命名、延迟和排序。
- 匹配 10 组正则，生成两份完整配置。模拟使用同一条正则和目标，主要体现缓存命中。CN IP 样本为确定性 IPv4 序列。
- 日志包含 10% 合成敏感字段，环形缓冲保留 2,000 条，不包含持久化写盘。备份包含 2,000 节点、10 个组，校验预检和覆盖导入后的数量。

| 测试输出名 | 优化前 ms | 优化后 ms | 耗时变化 |
| --- | ---: | ---: | ---: |
| clash | 139.95 | 139.64 | -0.2% |
| base64 | 62.87 | 47.73 | -24.1% |
| insert | 461.53 | 381.69 | -17.3% |
| refresh | 385.26 | 326.71 | -15.2% |
| decrypt | 364.97 | 220.55 | -39.6% |
| match | 25.16 | 17.94 | -28.7% |
| sing-box | 111.27 | 54.93 | -50.6% |
| mihomo | 82.80 | 34.12 | -58.8% |
| single | 0.43 | 0.38 | -11.6% |
| simulate-1000 | 379.33 | 6.46 | -98.3% |
| cn-ip-100000 | 25.01 | 8.77 | -64.9% |
| logs-10000 | 239.68 | 55.82 | -76.7% |
| export | 4977.23 | 5385.24 | +8.2% |
| inspect | 4519.91 | 4150.56 | -8.2% |
| replace | 4445.59 | 4023.46 | -9.5% |

`insert`、`refresh`、`decrypt`、`single` 分别为首次入库、二次刷新、全量解密、按 ID 读取。`export`、`inspect`、`replace` 分别为加密导出、预检和覆盖导入。

- 日志先判断是否需要脱敏，拥有所有权的普通字符串可原样返回。返回新字符串的借用 API 与环形缓冲本身仍可能分配。处理速率从约 4.17 万条/秒升至 17.91 万条/秒。
- 固定模式复用编译结果，用户正则缓存有上限，SQLite 热查询使用缓存语句。IPv4 查找先按首字节缩小范围，保留前一段以覆盖跨桶区间。静态 IP 范围内容未改，测试比较每个端点及相邻地址。
- **加密导出回退**　原始三次为 5,807.40、4,977.23、3,972.94 ms，优化后三次为 5,530.39、5,385.24、3,876.80 ms。波动区间重叠，无法据此归因。没有下调口令派生强度。
- **峰值常驻内存**　另用相同的两份测试程序，每次启动新进程，通过 Linux `wait4` 收集全过程 `ru_maxrss`。基线为 28,116、29,588、30,592 KiB，优化后为 28,856、28,964、29,368 KiB。中位数下降 624 KiB，约 2.1%。这组数不等于 GUI 或内核常驻内存，范围重叠。
- **前端代价**　Settings 分块的 Vite gzip 报告由 14.88 kB 变为 17.27 kB。模块拆分与功能增加改变了分块构成，没有据此推断首屏下载或启动时间变快。

## 3. 文件职责与规模

按 `git show f3adeec:<路径>` 和 `6357b59` 文件内容计物理行，含注释、空行、内联测试。Rust 入口一般移至同名目录的 `mod.rs`。Helper 保留二进制入口，前端保留原入口。子文件按对应目录递归计数，含测试，排除入口。入口缩短反映职责迁移，不能当作删除的总代码量。

| 基线路径 | 原行数 | 新入口行数 | 子文件数 | 最大子文件行数 |
| --- | ---: | ---: | ---: | ---: |
| `src-tauri/src/core/capabilities.rs` | 1035 | 301 | 2 | 449 |
| `src-tauri/src/core/manager.rs` | 3790 | 781 | 10 | 721 |
| `src-tauri/src/core/process.rs` | 1216 | 291 | 4 | 483 |
| `src-tauri/src/core/rulesets.rs` | 1957 | 78 | 5 | 666 |
| `src-tauri/src/core/updater/tests.rs` | 1244 | 559 | 2 | 388 |
| `src-tauri/src/generator/dns.rs` | 1006 | 463 | 4 | 178 |
| `src-tauri/src/generator/mihomo.rs` | 2237 | 636 | 4 | 645 |
| `src-tauri/src/generator/routing.rs` | 1973 | 156 | 4 | 596 |
| `src-tauri/src/generator/rule_simulator.rs` | 1008 | 55 | 3 | 445 |
| `src-tauri/src/generator/singbox.rs` | 2074 | 638 | 3 | 697 |
| `src-tauri/src/generator/xray.rs` | 1244 | 324 | 3 | 401 |
| `src-tauri/src/gui.rs` | 1014 | 661 | 3 | 127 |
| `src-tauri/src/model/node.rs` | 1040 | 281 | 2 | 466 |
| `src-tauri/src/monitor/exit_check.rs` | 946 | 481 | 3 | 193 |
| `src-tauri/src/monitor/health.rs` | 1412 | 373 | 3 | 688 |
| `src-tauri/src/monitor/latency.rs` | 2463 | 393 | 5 | 530 |
| `src-tauri/src/monitor/logs/sanitize.rs` | 1131 | 510 | 3 | 272 |
| `src-tauri/src/parser/clash_yaml.rs` | 1209 | 400 | 3 | 589 |
| `src-tauri/src/parser/extra_uris.rs` | 1106 | 453 | 3 | 380 |
| `src-tauri/src/parser/singbox_json.rs` | 1050 | 253 | 3 | 421 |
| `src-tauri/src/parser/subscription.rs` | 1787 | 352 | 4 | 570 |
| `src-tauri/src/parser/uri_common.rs` | 895 | 345 | 2 | 504 |
| `src-tauri/src/service/runtime.rs` | 865 | 609 | 2 | 129 |
| `src-tauri/src/storage/db/tests.rs` | 1170 | 497 | 2 | 439 |
| `src-tauri/src/system/deeplink.rs` | 1204 | 221 | 3 | 420 |
| `src-tauri/src/system/helper_client.rs` | 1615 | 101 | 3 | 738 |
| `src-tauri/src/system/helper_protocol.rs` | 1387 | 486 | 2 | 453 |
| `src-tauri/src/system/helper_server.rs` | 1294 | 13 | 2 | 688 |
| `src-tauri/src/system/sysproxy.rs` | 1489 | 347 | 5 | 416 |
| `src-tauri/src/bin/novaproxy-helper.rs` | 1049 | 48 | 2 | 721 |
| `src/pages/Dashboard.tsx` | 2115 | 39 | 8 | 483 |
| `src/pages/Logs.tsx` | 1705 | 210 | 7 | 675 |
| `src/pages/Proxies.tsx` | 2215 | 88 | 7 | 473 |
| `src/pages/Rules.tsx` | 1167 | 180 | 4 | 327 |
| `src/pages/Settings.tsx` | 2586 | 116 | 12 | 642 |
| `src/pages/Subscriptions.tsx` | 1002 | 358 | 2 | 371 |
| `src/lib/ipc.ts` | 974 | 9 | 10 | 193 |

`src-tauri/src` 的两个例外为 `generator/cn_ip.rs`（静态数据与索引，6,422 行）和 `storage/secrets.rs`（1,095 行，与基线字节一致）。其余 Rust 源文件最大 781 行。模块保留原导入路径和公开重导出。前端的六个页面分别抽离查询、筛选、事件处理或子区块，`src/lib/ipc.ts` 继续重导出调用接口。公开名称比对、编译与契约测试能覆盖仓库内的调用，未对所有第三方调用方做兼容性证明。

## 4. 防御性实现检查

### unsafe 计数口径

按 `src-tauri/src/**/*.rs` 代码行中的声明形式归类，排除行注释，包含各平台条件分支。基线实际有 118 个 `unsafe {` 代码块，另有 7 个 extern 声明、2 个 impl、1 个函数。按这四类合计为 128 处。把约 119 个代码块和所有声明混计会产生误差。当前 89 个代码块、4 个 extern 声明、1 个函数，共 94 处。所有保留位置在本行或之前 7 行内可找到 `SAFETY:` 说明。注释覆盖率不能证明原生调用在每个操作系统上都正确。

| 模块 | 基线 | 当前 | 复核重点 |
| --- | ---: | ---: | --- |
| system | 64 | 45 | 注册表类型与长度、UTF-16 终止、SID 与回调存活期、窗口及平台句柄 |
| bin | 32 | 25 | 服务控制、停止信号、平台资源的关闭顺序 |
| storage | 13 | 13 | 文件权限与原生存储接口，保留密钥模块原策略 |
| core | 12 | 8 | 子进程、Windows Job 句柄所有权、Unix PID 可表示范围 |
| cli | 6 | 2 | 本地 IPC、凭据文件和平台操作 |
| parser | 1 | 1 | Windows GDI 截图尺寸上限、每像素字节数和对象生命周期 |

| 防线 | 本轮核对或改动 | 证据与限制 |
| --- | --- | --- |
| 数据库、密钥、备份 | 缩短节点 JSON、截图等中间数据寿命，敏感缓冲按用途清零。检查文件密钥权限和链接限制。 | GUI 生产策略及 CI 断言未改。CLI 文件密钥是显式独立选项。不能保证所有系统 API、库内部副本或前端字符串清零。 |
| Helper 与 Daemon | 检查工作目录、命令与配置校验路径，收紧平台资源所有权。分离普通用户控制面与特权服务。 | 生成配置校验、IPC 契约与本机生命周期测试。无真实 Windows 服务、macOS 提权或 Android Root 会话。 |
| 文件、更新与规则集 | 检查分阶段写入、长度上限和替换顺序，区分应用签名与锁定资源摘要。 | 在线安装包校验用例执行成功，没有运行安装器。具体信任链见[安全说明](SECURITY.md)。 |
| HTTP、解析与联机检查 | 区分订阅重定向与地址策略、更新来源、本机控制端口及用户主动触发的检查。在线诊断只接受符合条件的公网结果。 | 使用离线解析、地址策略和本地服务测试。未使用外部公共目标做诊断连通性实测，也未验证所有网络环境。 |
| 日志与诊断 | 结构化值与文本分别脱敏。失败时省略内容，归档不接受部分写入。去掉故障转移日志的原始名称和 ID。 | 合成凭据回归、CLI 输出与日志检查。自定义名称、路径、目标地址和第三方输出仍需人工复查。 |
| Android | 核对 VPN、Root、Tile、小组件、脚本参数与停止清理。 | 变体脚本、独立 Kotlin 编译和启动竞态测试。未执行完整的手机系统授权流程。 |

## 5. 复现过的问题与修正

| 可观察现象 | 处理方式 | 主要回归位置 |
| --- | --- | --- |
| 停止与崩溃恢复、手动选点或健康切换并发，旧操作可能覆盖新会话 | 对照实例与修订号，在生命周期锁下重新检查，取消过时探测与重启。上游就绪有截止时间。 | `core/manager/tests`、`tests/chaos/process.rs` |
| 刷新订阅替换了首选 ID，或热切换成功但首选项写入失败 | 分开记录运行节点与持久偏好，删除与导入时校验当前选择，避免过期回滚覆盖新状态。 | `storage/db/tests`、`src/lib/listHelpers.test.ts` |
| 网络变更恰好发生在停止态，旧路由基线影响恢复 | 停止态跳过采样时使旧基线失效，恢复后重建，网络变化使在途探测失效。 | `system/network.rs`、`monitor/health` |
| 只读 SQLite 检查在特定 WAL 样例中漏报 CHECK 约束失败 | 使用可写打开加 `query_only` 的检查连接，验证 `VACUUM INTO` 产生的临时快照后再替换。 | `tests/chaos/database.rs` 的损坏、截断、保留旧副本测试 |
| UTF-8 日志尾部与诊断包写入中断 | 按字符边界截取，限制读取长度，写入失败时终止归档，完成后再替换。 | 日志、诊断和存储测试 |
| 指定规则指向 B，但诊断仍显示活动节点 A 的协议 | 按实际规则标签解析节点和前置链。Xray 模拟共用配置生成器的域名、IP 网段及出站标签。 | `service/diagnose.rs`、`scripts/test-multicore.py` |
| 空的订阅计划无法获知另一进程的新提交 | 在读快照前注册通知，提交后唤醒对端。测试覆盖不同数据库连接、离线写入、失效套接字和 Linux 长目录。 | `storage/db/subscription_peer.rs` |
| Android 当前节点改名但 ID 未变，通知可能继续显示旧名 | 监听节点编辑及订阅快照提交。避免按流量采样周期读取所有节点。 | `commands/core.rs`、`storage/db/tests`，通知显示仍需真机验证 |

**两轮交叉复核**　第一轮按核心、平台和前端分别审阅从 `origin/master` 到阶段 8 的差异，重点核对拆分后的导出、停止与切换时序、列表状态以及隐藏页面。第二轮由独立审阅者核对修正后的代码和运行语义，补齐首选节点恢复、跨进程调度、运行时 DNS 与 Xray 路由一致性。按最终代码复跑编译、测试和三核脚本。代码比较共涉及 315 个文件，含大量模块搬迁。以下计数排除测试程序内重复执行的子进程。

## 6. 协议、恢复和门禁证据

### 协议样例

- [协议矩阵](../src-tauri/tests/protocol_matrix_fuzz_test.rs) 使用确定性样例。23 种协议、8 个传输枚举、3 个内核共 552 个规划器断言，包含明确的不支持项。2,506 条 URI 往返覆盖 58 个固定样例、19 类原生协议各 48 条、4 类可表达传输参数的协议各 8 × 48 条。部分字段无法由 URI 保真表达，断言以各格式实际支持的字段为准。
- 512 组端点分别生成三种结构化配置，共 1,536 份，另检查路由模拟、日志和配置脱敏、Helper 的支持范围。文件名保留 `fuzz`，实际执行的是合法输入与边界值的确定性属性检查。
- 三核对 45 份代表配置和 54 份传输配置执行静态校验。两组有重叠。45 份分别为 sing-box 16、mihomo 21、Xray 8，含 HTTP 兼容输出。另 24 个协议与内核组合未生成可用代表配置。详细限定见[协议矩阵](PROTOCOL_SUPPORT.md)。

| Linux amd64 测试文件 | 版本 | 本地文件 SHA-256 |
| --- | --- | --- |
| sing-box | 1.14.10 | `ad30edb02d7341fdadc7ec9d84e4a31206a001c6a6f99347bac3c3d1a18de39a` |
| mihomo | v1.19.35 | `ca4825ba317d5c3bdc0822e64216c0f103fa58e4d80e1b2ee38f4e6f073526d4` |
| Xray | 26.11.9 | `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d` |

### 恢复与一致性

- [混沌测试](../src-tauri/tests/chaos_resilience_test.rs) 在隔离目录中由真实管理器监管本地模拟子进程。60 秒内触发四次 SIGKILL，前三次依次退避 1、2、4 秒，第四次进入熔断。真实内核的退出、恢复与清理由 CLI 脚本另测。
- 20 个并发任务各执行 32 轮，共 640 轮混合工作，涵盖设置补丁、停核选点、本地订阅及流量记录，重开数据库核对结果。分别从带数据的 001、002、003 库升级到 004，检查明文旧记录与已加密记录。IPC 覆盖 20 路本地连接、分段 UTF-8 与客户端取消。
- 前端比较使用 Chromium 156 无头浏览器，固定时间与动画，空数据首页在 1,280 × 840 和 390 × 844、五套皮肤与浅深色下，20/20 组 PNG 字节相同。其他六页连续切换时有 2 组因先前 IPC 错误 Toast 消失时间不同而不一致。每次从首页独立进入后，60/60 组文字和截图相同。另用固定 Linux IPC 数据、八个节点和一条订阅比较七页，70/70 组相同。覆盖默认状态，未覆盖所有交互、系统字体、实体手机或原生 WebView。

### 自动验证结果

| 检查 | 结果 |
| --- | --- |
| Rust 格式与本机 Clippy | `cargo fmt --check`、CLI 二进制、CLI 全目标、默认全目标、全特性全目标均通过，告警视为错误 |
| 交叉检查 | Windows GNU x86_64 的 CLI 全目标和全特性全目标、NDK r27c 的 Android ARM64 库 Clippy 通过。三平台 metadata 解析通过。macOS ARM64 仅解析依赖，未用 Apple SDK 编译 |
| 库与契约 | CLI 库 320 项、默认 GUI 库 323 项、CLI 契约 4 项通过。两组库测试有共同代码，不相加为独立覆盖数 |
| 默认集成 | 混沌 5、契约 3、工作流 1、生成器 12、解析样例 20、协议矩阵 6、规模 1、稳定性 6、系统 8，共 62 项。唯一默认跳过的在线 GitHub 更新包校验另行运行通过 |
| 无头与生产构建 | 移出 `dist/` 编译发行版 CLI，`readelf -d` 和 `ldd` 仅显示系统加载器、vDSO、libgcc_s、libm 和 libc。GUI Release cfg 不含 `debug_assertions`。未改 CI 的 Keyring 断言 |
| 前端 | lint、TypeScript、生产构建通过，26 个 Vitest 文件共 202 项通过，含中英文对称测试。指定四个裸 HSL 令牌在 SVG 属性和边框表达式中命中 0 处 |
| 脚本与依赖 | Android 变体切换、6 个 Shell 脚本语法、8 份 YAML、Kotlin 启动测试含 200 次竞态均通过。Cargo 全特性元数据两侧 569 项，按名称、版本、来源和许可证比较差异为 0。Rust 与 npm 清单和锁文件未改 |
| Linux E2E | CLI 增删改查、IPC、TUI、热切换、崩溃恢复、模板幂等与诊断通过。三核分别向本地回环服务转发，验证 Xray 规则与诊断一致性、双核运行与退出清理 |

### 复跑核心测试

先按仓库的内核获取流程准备并核对本机平台的三套测试文件。交付树中不带这些二进制。测试目录使用独立数据，命令中的文件密钥开关只作用于对应的调试测试进程。

```bash
cd src-tauri
cargo test --no-default-features --features cli --lib -- --test-threads=4
cargo test --no-default-features --features cli --test contracts_test
NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1 cargo test --lib -- --test-threads=4
NOVAPROXY_REQUIRE_CORES=1 NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1 cargo test --tests -- --test-threads=4
NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1 cargo test --test scale_perf_test -- --nocapture
cargo test --test system_test test_live_github_app_update_download_verify_and_nsis_args -- --ignored
```

最后一条需要访问外部发布服务。若要重做阶段 2 对比，在隔离检出中分别使用 `c8aaba2` 与 `2cc9399`，两边都使用 `2cc9399` 的规模测试文件，设置 `CARGO_PROFILE_TEST_DEBUG=0`，分别重复三次。复跑时应报告硬件、编译器和并发负载，保留不利样本。
