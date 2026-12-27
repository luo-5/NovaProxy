# NovaProxy 0.2.31 阶段二复核

本轮在 Linux x86_64 的 `polish/post-v0.2.31` 分支完成。起点为 `92ec71d`，沿用阶段一验证过的三份内核版本。以下 Rust 路径相对 `src-tauri/src/`，前端路径相对 `src/`，测试路径沿用各自源码根目录。行号用于在本轮最终源码中定位，表内测试是回归入口，不能与末尾的全量统计重复相加。

## A　解析、编辑与订阅

| 位置 | 原因及用户影响 | 修复 | 回归入口 |
|---|---|---|---|
| `parser/subscription/mod.rs:145,235,268`、`parser/singbox_json/subscription.rs:231,275` | 坏行或首条 JSON 记录可影响整批格式判定，告警还可能带上原始链接 | 逐条识别，保留有效项，失败只报位置与原因 | `parser/subscription/tests.rs:618,647,667`，混合行、JSON 数组与 Base64 |
| `parser/singbox_json/outbound.rs:48,86`、`parser/clash_yaml/outbound.rs:32`、`parser/xray_json.rs:568`、`parser/uri_common/mod.rs:26,327` | 显式无效端口被当成缺省值，IPv6 回退名缺括号，协议和参数大小写变体识别不一致 | 区分缺省与非法端口，规范 IPv6 显示并保留参数值大小写 | `parser/subscription/tests.rs:618,667,684,696`，含 Hysteria2、SS、SSR、VMess、VLESS |
| `parser/uri_common/transport.rs:395` | Reality 导出分支漏写共用 TLS 参数 | 同步输出 ALPN、ECH 和证书校验选项 | `parser/uri_common/tests.rs:54`，分享后重新解析 |
| `lib/importPayload.ts:41,109`、`parser/subscription/mod.rs:145` | QR 中的 HTTP 代理和默认端口代理被当成订阅，读取失败后仍可能重复创建 | 先核对已有来源，按本机导出特征区分网页和节点，列表读取失败即停止 | `lib/importPayload.test.ts:126,136,149` 及混合订阅测试 |
| `components/AddNodeModal.tsx:153`、`components/node-modal/submitNode.ts:12,51,66,88,102`、`hydrateForm.ts:286` | 无改动保存写入默认值，旧表单覆盖刷新字段，清空传输或 Host 后又恢复旧值 | 对比打开时的草稿，将用户实际改动合入最新节点。保留嵌套协议字段、前置链、归属和排序。节点消失或协议改变时拒绝旧提交 | `components/node-modal/formRoundTrip.test.ts:20,109,120,127,137,151`，覆盖 23 种协议，含 Reality、WS、HTTPUpgrade、显式 TCP 等 |
| `parser/subscription/merge.rs:86,173` | 同端点新账号抢占原账号的 ID，导致备注、延迟和中继串号 | 全局预留精确指纹和同名端点，再按较弱条件一对一匹配 | `parser/subscription/tests.rs:573`，调换顺序及新增账号 |
| `service/subscription.rs:95,165,437`、`storage/db/subscriptions.rs:168,195,213,222,300`、`storage/db/backup.rs:42` | 空报告可清空本地缓存。同一秒内的并发刷新、删除重建或覆盖恢复后，旧请求仍可能命中相同来源和时间 | 拒绝空报告。首读在事务中取得来源与内部刷新标识，提交前复核，写入成功时更新标识。删除和覆盖恢复同步清除标识。沿用原表及秒级展示时间 | `storage/db/tests/transactions.rs:481,510,526,554`，另覆盖回滚时不通知观察者 |
| `service/subscription.rs:95,382,437` | 排队的调度任务沿用已失效的启用状态，清理退避记录时可能漏掉新通知 | 获取刷新锁后重读资格，仅确认清理前已收到的通知 | `service/subscription.rs` 的排队禁用与通知测试，Linux 两连接及长路径唤醒 |
| `service/subscription.rs:119`、`parser/subscription/network.rs:286,326,412` | 只用 HTTP 端口导致 LAN 认证和 Xray 订阅请求失败 | 使用实际运行代理地址，每次跳转沿用认证和协议 | `parser/subscription/tests.rs:715`，本机 HTTP Basic、SOCKS5h 回环 |

## B　测速、出口、连接和健康状态

| 位置 | 原因及用户影响 | 修复 | 回归入口 |
|---|---|---|---|
| `monitor/latency/probe.rs:110,238,252`、`batch.rs:7` | 非正延迟被记作 1 ms，预热后的失败会回退到旧结果，丢弃批处理后子任务仍运行 | 无效值和失败响应报错。用 JoinSet 管理分档并发和取消 | `monitor/latency/tests/integration.rs:533,564,605`，错误延迟、HTTP 503 和取消 |
| `monitor/latency/mod.rs:51,83`、`batch.rs:123,215`、`service/runtime/latency.rs:10`、`storage/db/latency.rs:71` | 切核或同 ID 节点更换后旧结果仍能入库，批次外前置链和多核标签选错 | 订阅运行状态及库存变化，事务内复核探测快照，以完整库存解析中继 | `monitor/latency/tests/mod.rs:426` 起，同 ID 替换、删除、晚到旧结果及多核标签 |
| `monitor/health/probe.rs:6`、`failover.rs:47,192,226` | 健康探测未使用实际认证方式，停服或手动切换后仍可能执行排队切换，无控制器时直接假定 UDP 节点可用 | 读取实际监听协议及认证信息，切换前复核状态，独立验证 UDP 和中继候选。候选耗尽时清零并冷却告警 | `monitor/health/{probe,failover,tests}.rs`，含断链、无可用内核、切换锁和订阅变化 |
| `monitor/exit_check/mod.rs:188,228,342`、`components/useNodeExitCheck.ts:8` | HTTP 200 正文中断仍可显示成功，线路或弹窗切换后旧取消可能影响新任务 | 给响应正文设置读取时限，拒绝截断，监听复用线路变化。弹窗串行取消，切节点重置报告和测速选项 | `monitor/exit_check/tests.rs` 及 `components/useNodeExitCheck.test.ts` 三项 |
| `pages/useConnectionFeed.ts:11,56,87`、`styles/themes/v10-clean.css:297` | 暂停或切换会话后仍写回轮询和关闭结果。长列表旋转边框在 390 px 下溢出 | 以会话隔离回调，按 80 条分批渲染，修正 IPv6 和长卡片边框 | `pages/useConnectionFeed.test.ts` 四项及 Chromium 512 连接场景 |
| `monitor/connections.rs:62`、`commands/core.rs:531` | 空 ID 与全部关闭语义混淆，API 不可用时可能误报完成 | 单条关闭要求非空 ID，明确区分全部关闭和 API 不可用 | 连接控制器本地 HTTP 回环 |
| `monitor/traffic_stats.rs:78,114` | 单方向计数回退丢失另一方向增量，重复连接 ID 干扰归类 | 每方向独立计算，去重，同一会话内保留另一方向增量，换会话重新建立基线 | 同文件约 373、397 行，单向归零、跨月待写和落盘一致性 |

## C　备份、深链和更新

| 位置 | 原因及用户影响 | 修复 | 回归入口 |
|---|---|---|---|
| `storage/db/backup.rs:133,167,216,236` | 合并时仅按组名去重，可能把规则指向其他订阅。已有排序号达到上限时仍可能提交 | 区分用户组与来源组，先映射来源 ID，再映射组与规则的原始 ID 和生成标签。排序溢出返回错误并回滚整个事务 | 同文件 541、590 行，跨订阅同名组及溢出回滚 |
| `components/BackupTransfer.tsx:84,118,148,180`、`hooks/useBackupOperation.ts:5`、`lib/backupTransfer.ts` | React 下一帧禁用前可以重复提交，忙时返回键会移除栈项，文本读取会默默替换无效字节 | 同步锁保护读取及提交，处理中保留返回栈，严格按 UTF-8 解码 | `hooks/useBackupOperation.test.ts`、`lib/backupTransfer.test.ts`、`components/BackupTransfer.test.tsx` |
| `commands/subscription.rs:110,161,181`、`storage/db/subscriptions.rs:36`、`service/tickets.rs:27,69` | 一次确认可被重复执行，大小写敏感的路径或令牌被误合并，预览载荷可能含原始 URL | 票据内保存来源。仅向确认界面提供来源与掩码，比较时保留路径及参数大小写。确认和取消串行，落库失败可重试 | `service/tickets.rs:107` 八个并发确认，以及命令层过期、取消、明文授权和重复确认测试 |
| `gui/deep_links.rs:54,85`、`App.tsx:552`、`lib/deepLinkConfirm.ts:60,91` | 应用启动时监听尚未就绪，重复事件可能取消仍在使用的票据 | 桌面先入队再唤醒，前端先监听再串行取队列，按票据防重。队列上限 64，超限淘汰最早一项 | `gui/deep_links.rs:100`、`lib/deepLinkConfirm.test.ts` |
| `core/rulesets/staging.rs:5,224` | Mihomo 工作文件与已验证缓存共用硬链接，重写工作文件会损坏缓存 | 校验待写内容后原子写入独立工作文件 | `staged_geox_mutations_do_not_corrupt_the_verified_cache` |
| `core/updater/download.rs:294,317,379,439,596,662` | 校验阶段取消仍可能发布安装包，替换前先删旧文件会留下空档 | 校验后、缓存复用和发布前复核取消，重试等待支持中止，采用已有原子替换函数 | `core/updater/tests/download.rs:496` 及下载中止、校验回退测试 |
| `stores/appStore.ts:251`、`lib/appUpdater.ts:148`、`components/AppUpdatePanel.tsx:55,246` | 结束事件早于 IPC 回包，允许再次提交。迟到进度重启下载状态，中文取消被当成失败 | 命令回包统一释放锁，完成后忽略进度，使用本地化安装、取消和失败提示 | `lib/appUpdater.test.ts:224`，延迟回包和重复提交 |
| `pages/settings/useSettings.ts:19,32,60,88` | 单核检查、批量检查和安装在同一渲染帧可交叠，关闭页面后继续发起下一项 | 共享同步锁，卸载后停止排队请求，避免回显原始下载异常 | `pages/settings/useCoreUpdates.test.tsx` 两项 |

覆盖恢复沿用已定义的备份字段及清洗规则，写入节点、订阅、组、规则、场景、DNS 和应用设置。合并继续保留本地设置和场景，只追加去重后的实体及规则。CLI 与 GUI 使用同一恢复服务。`service/backup.rs:549` 起的测试在已有数据库上比对拒绝前后的完整快照，覆盖错误口令、截断、畸形输入及超过 16 MiB 的内容。未更改加密格式、口令策略或应排除的设备本地字段。

## D　桌面和移动端交互

| 位置 | 原因及用户影响 | 修复 | 回归入口 |
|---|---|---|---|
| `pages/settings/useSettingsForm.ts:55,452,498,529`、`LanAuthFields.tsx:19` | 无关设置回包覆盖正在编辑的端口和 LAN 凭据，同一操作重复提交，取消后残留密码，双布局输入标签重名 | 独立跟踪草稿，同步锁控制保存，取消清空敏感输入并为控件分配独立标签 | `useSettingsForm.test.tsx` 六项及两次 LAN 引导 |
| `pages/subscriptions/useSubscriptions.ts:46,111,135,202,368`、`pages/Subscriptions.tsx:284` | 批量、单项更新与删除交叠，旧列表能复活已删订阅，条目变少后无法清空筛选 | 按 ID 保留操作目标，列表请求仅接受最新响应，保留清空入口 | `useSubscriptions.test.tsx` 四项及浏览器筛选 |
| `pages/subscriptions/SubscriptionCards.tsx:15,215`、`lib/utils.ts:152`、`components/AddSubscriptionModal.tsx:88` | 列表可能暴露 URL 路径和参数，未更新时显示英文，更改 URL 后仍沿用 HTTP 授权 | 仅显示来源，按语言格式化时间，授权绑定当前 URL | `lib/utils.test.ts` 及浏览器更换 HTTP 地址 |
| `pages/proxies/useProxyActions.ts:97,296,379`、`useProxies.ts:278` | 无效订阅筛选和过期列表隐藏节点，筛选外定位顺序错误，重复点击发起多次热切 | 清理过期筛选，按可见排序定位，隔离删除与回读，锁住热切操作 | `useProxies.test.tsx` |
| `pages/dashboard/useDashboard.ts:336,405,415`、`useDashboardSync.ts:273` | Xray 监听类型及端口显示不准，核心操作可能重入，无控制器仍轮询，卸载后剪贴板定时器继续 | 按实际监听展示，串行切换与启停，不支持 Clash API 时停止采样，拦截过期回写 | `useDashboard.test.tsx` |
| `hooks/useNodeLatency.ts:14,32` | 两页单测与批测可重复发起，导航或库存变化后旧响应写回，取消混同超时 | 共享测速入口并按请求生命周期管理回调，区分取消与超时 | 两页 hook 测试共 12 项，含三项测速竞态 |
| `components/SceneRoutingPanel.tsx:125,142,238,273` | 预设读取失败后仍可能把空分组写为启用，同一草稿能连续保存 | 失败保留原开关，提交期间锁住草稿并补输入标签 | `SceneRoutingPanel.test.tsx` 两项，均先在旧实现复现 |

未更改首页方案、皮肤切换入口和三项功能的默认开关。场景分流、出口体检和规则模拟器默认均为关闭。皮肤仍为默认 `architectural-sketch` 及 `soft-sketch`、`classic-modern`、`moonlit-sketch`、`v10-clean`。

## E　CLI、守护进程与 Helper

| 位置 | 原因及用户影响 | 修复 | 回归入口 |
|---|---|---|---|
| `cli/args.rs:37,77,178,386,420`、`cli/ipc.rs:360,403` | 跟踪日志与清空可同时执行，端口 0 和缺失目标在启动后才被发现，IPC 反序列化不经过 Clap | 命令行和守护进程核对冲突、目标及端口，参数错误返回 2 | `cli/args.rs:525` 完整 Clap 命令树和非法组合，IPC 日志冲突测试，`scripts/test-cli.py` |
| `cli/ipc.rs:321` | 响应编号不对应、缺少结果字段或异常退出码截断为 0 时可误判成功 | 检查编号、结果字段及非零退出码范围，协议异常返回 1 | `cli/ipc.rs:738` 四组模拟响应 |
| `cli/daemon.rs:22`、`cli/ipc.rs:294,517,529` | 停止决策与发送回包之间释放锁，已接入的下一客户端仍可重启。流式写无超时 | 锁内标记关闭，排队命令返回 5，统一限制单次写入为 5 秒 | `cli/ipc.rs:774` 两个已连接客户端，旧实现第二次返回成功，另有残留端点、并发帧及脚本重启测试 |
| `cli/args.rs:335`、`cli/commands/node.rs:89,189,263` | 未显式选择输出方式就直接打印节点凭据，IPv6 地址和端口难以区分，批测结果逐行查找全部节点 | 明文导出要求 `--reveal`，保留显式 `--qr`。IPv6 加方括号，批量结果按 ID 查表 | `cli/commands/node.rs:483`、`scripts/test-cli.py` 的普通及 JSON 输出检查 |
| `cli/commands/routing.rs:60,109,138` | 规则备注、匹配值和推演详情可带入原始订阅地址 | 保存原值，对返回副本脱敏 | 同文件 386 行，验证新增、列表及库中原值 |
| `cli/output.rs:68,78,126` | 诊断、缓存与布尔值直接显示内部枚举，空统计期显示 100% 直连 | 人类可读状态使用中文，区分统计期与今日，零流量时两类占比均为 0。保留协议名、用户命名和 JSON 字段 | `cli::output::tests` 六项，含名称与动作同名、零流量和缓存状态 |

`system/helper_protocol/tests.rs:234,460,483` 新增协议版本偏差、缺少运行信息的旧状态、带 PID 的状态、异常退出、配置大小和工作目录边界断言。验证依赖已有的配置字段限制及真实 TUN 配置测试。没有在宿主安装或调用提权服务。

**兼容性说明**　脚本若需要可导入的明文链接，须改用 `node export 1 --reveal`，未选方式返回 2。显式 `node show --reveal`、分享链接和二维码包含连接所需信息，认证环境下的 `env` 和 `run` 也可能需要代理凭据。请只在可信终端或受控管道使用这些命令。常规详情和列表保持脱敏。详见 [CLI 使用指南](CLI_GUIDE.md)。

## 验证记录

### 前端及 Chromium

| 实测项 | 结果 |
|---|---|
| `pnpm exec tsc --noEmit`、`pnpm lint`、`pnpm build` | 三项均通过，无编译、ESLint 或 Vite 告警 |
| `pnpm vitest run` | 39/39 个测试文件，285/285 项通过 |
| 全仓已跟踪非测试文本 | 对四个指定 CSS 变量逐处检查 `var(...)` 所在上下文，裸 HSL 用法 0 处 |
| 两份语言包递归叶键 | 简体中文 1,074，英文 1,074，差集 0。键名对齐不等同于逐句人工翻译验收 |
| Chromium 137.0.7151.0 | 5 套皮肤 × 2 种明暗 × 390×844 和 1440×900，共 20/20 组。首页、节点、订阅、规则、连接、日志和设置各 20 次，共 140/140 页 |
| 页面断言 | 控制台警告和错误、页面异常、根元素及主区域横向溢出均为 0 |
| 弹窗和键盘 | 120/120 次焦点、宽度和 Escape 关闭检查。覆盖五选项换肤、节点快选、策略组搜索、订阅明文授权、LAN 引导取消和重开。桌面批选空格与回车 10/10 |
| 移动提示 | 10/10 组确认 Toast 固定且位于顶栏下方 |

浏览器运行 Vite 生产构建，Tauri IPC 使用模拟数据。每组提供 512 个节点、512 条连接、6 个订阅。检查快捷键、搜索、测速不会误热切、订阅来源显示、连接暂停恢复与筛选、设置无重复皮肤入口、关闭增强项时没有出口、模拟、诊断或场景预设调用。溢出统计针对页面根元素和主区域，另测上述弹窗宽度。未执行所有屏幕尺寸的逐像素比对。

### 锁定的真实内核

使用 `scripts/fetch-cores.sh` 获取并校验锁定版 Linux amd64 资产。下表摘要按解压可执行文件计算，用于标识本次测试样本，与压缩包摘要用途不同。

| 核心 | 实际版本 | 可执行文件 SHA-256 |
|---|---|---|
| sing-box | 1.14.10 | `ad30edb02d7341fdadc7ec9d84e4a31206a001c6a6f99347bac3c3d1a18de39a` |
| Mihomo | 1.19.35 | `ca4825ba317d5c3bdc0822e64216c0f103fa58e4d80e1b2ee38f4e6f073526d4` |
| Xray | 26.11.9 | `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d` |

本轮复用锁定的兼容性基线。阶段一的上游双版本对照没有计入本轮测试。集成测试设置 `NOVAPROXY_TEST_CORES_DIR` 和 `NOVAPROXY_REQUIRE_CORES=1`，防止找不到内核时静默跳过。

### Rust

下列 Cargo 命令均指定 `--manifest-path src-tauri/Cargo.toml`。检查、测试与编译使用 `--locked`，格式检查使用 `cargo fmt --all -- --check`。测试设为四线程。CLI 组合为 `--no-default-features --features cli`，全功能组合为 `--all-features`。

| 门禁 | 结果 |
|---|---|
| 格式检查 | 通过 |
| Linux x86_64 的 `cargo clippy --all-targets -- -D warnings` | 默认、CLI、全功能 3/3 |
| Windows GNU 交叉 Clippy，目标 `x86_64-pc-windows-gnu` | 默认、CLI、全功能 3/3，均含测试目标。首次主机缺少 MinGW，使用临时目录内经发布摘要校验的 LLVM-MinGW 后复跑。处理了测试服务器未检查读取长度的 Clippy 报告 |
| 默认 `cargo test --lib` | 380/380，忽略 0 |
| CLI `cargo test --lib` | 391/391，忽略 0。两组包含共享测试，不作唯一用例数相加 |

| 集成目标 | 通过 | 说明 |
|---|---:|---|
| `generator_check_test` | 13 | 三核生成、分流、中继及真实二进制校验 |
| `protocol_matrix_fuzz_test` | 6 | 23×8×3 共 552 次能力判定。实核协议配置 sing-box 16/16、Mihomo 21/21、Xray 8/8，另测 54 组传输配置 |
| `chaos_resilience_test` | 5 | 异常恢复 |
| `contracts_test` | 3 | 前后端契约 |
| `stability_test` | 6 | 稳定性 |
| `system_test` | 8 + 1 | 常规 8 项。额外执行默认忽略的在线更新测试 1 项。Linux 代理测试的子进程回显不重复计数 |
| `e2e_workflow_test` | 1 | 端到端流程 |
| `parser_fixtures_test` | 20 | 协议样例 |
| `scale_perf_test` | 1 | 2,000 项混合订阅、匹配、日志及备份 |
| **9 个目标** | **64/64** | 常规 63 项，加单独运行的 1 项，失败 0 |

在线用例通过 `--test system_test test_live_github_app_update_download_verify_and_nsis_args -- --ignored --exact --nocapture` 执行。查询同版本 v0.2.31 时没有预取预期摘要，返回 `can_auto_install=false`。显式下载则经 `core/updater/download.rs:568` 和 `release.rs:173,195` 取得经 Minisign 验证的清单摘要，检查下载值及文件格式。本次 Linux amd64 安装包为 35,091,474 字节，SHA-256 为 `BB49D1CA6AA785D8D35762476C4316070A2676E26DCA6F8BBEDA7235686E3715`，未安装。

### Release CLI 和回环回归

构建使用 `cargo rustc --locked --manifest-path src-tauri/Cargo.toml --no-default-features --features cli --release --bin novaproxy-cli`，最终链接指定临时 Ubuntu 22.04 glibc 2.35 sysroot 及其中两个 x86_64 库目录。未替换主机系统库。该结论仅适用于本次生成的 `src-tauri/target/release/novaproxy-cli`，其他构建环境应重新检查链接结果。

| 实测 | 结果 |
|---|---|
| `scripts/check-cli.sh`、`readelf -d`、`readelf -V` | 仅依赖 libgcc_s.so.1、libm.so.6、libc.so.6。GUI 动态库 0，最高 GLIBC 2.34。通过临时 glibc 2.35 加载器运行 `--version` 得到 0.2.31 |
| 递归遍历公开的 `--json --help` 命令树 | 83/83 个入口均以 0 退出并可解析，包括根命令、29 个一级命令，树中共 70 个叶命令。此项只检查帮助契约 |
| `scripts/test-cli.py` | 默认流程 9/9 组通过。含参数错误、脱敏、加密迁移、并发启动、IPC、热切、诊断、崩溃清理和信号退出 |
| `scripts/test-cli.py --tui-only` | 1/1 组通过。伪终端缩放、策略组、场景、重连、SIGINT、SIGTERM、SIGHUP 和终端还原 |
| `scripts/test-multicore.py` | 10/10 组输出通过。三核各自真实转发、切换和遥测，三种更新命令复用在线代理，独立 Xray 规则及诊断一致、已能访问的回环端口被阻断，Xray 上游与 sing-box 主核双进程启动并清理 |
| `scripts/test-fetch-cores.py` | Bash 12/12、PowerShell 7.7.1 12/12，合计 24/24。使用本地发布夹具覆盖独立文件、API 摘要、缺失、非法格式、冲突和错误文件 |

上表中 CLI 和多核脚本按各脚本实际输出的通过组计数。多核脚本中的双核用例核对进程和诊断，未声称完成外部中继服务器的端到端传输。更新代理复用用例由本地上游记录并拒绝 HTTPS 请求，实际在线安装包验证另列。

## 变更边界与后续复核

- 阶段二代码及测试截至 `8c5496b`，相对 `92ec71d` 共 43 个主题提交，另有本报告提交。使用 Git 路径差异复核 `src-tauri/src/storage/secrets.rs`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`package.json`、`pnpm-lock.yaml`、`src-tauri/tauri.conf.json` 六个受保护文件及 `.codex_session_id`，差异均为 0。没有版本变更、打标签、推送、容器拉取或新增项目依赖。没有提交内核或构建产物。
- Rust 条件编译审阅覆盖新测试辅助函数、GUI 专用字段和订阅保存入口。Linux 与 Windows GNU 检查均覆盖开启和关闭 GUI 的构建。未运行 Windows 原生二进制、具名管道、提权 Helper、安装器或 Windows 文件占用下的替换流程。PowerShell 脚本在 Linux 上执行。
- 当前没有 macOS Rust 目标，未编译 macOS。仍需 macOS 实机复核 LaunchDaemon、套接字、深链冷启动与系统代理还原。Android 未运行完整 SDK/NDK 构建或实体设备验证，需复核 VPN、系统返回键、安装权限、摄像头扫码及生命周期恢复。桌面和移动浏览器矩阵不能替代原生 WebView。
- 认证代理、订阅跳转、异常出口和测速主要使用本地受控服务。未测试真实运营商网络、跨设备局域网认证或公网流媒体可用性。未执行所有历史版本的备份迁移，旧格式覆盖以仓库现有兼容样例为限。CLI 的检查不涵盖所有命令参数排列，翻译键相同也无法保证所有外部异常文本均有本地化译文。
- 临时内核、资源软链接、工具链、浏览器环境和测试数据均在验证后清理，保留默认 `src-tauri/target` 供复用。
