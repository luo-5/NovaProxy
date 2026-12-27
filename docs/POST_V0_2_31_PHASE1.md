# NovaProxy v0.2.31 阶段一修复与验证记录

2026-12-27，Linux x86_64。以本地基线 `95fa347` 为起点，代码截至 `bdadc17`。分支为 `polish/post-v0.2.31`。本轮未改版本、依赖、内核锁定清单或 `src-tauri/src/storage/secrets.rs`，未打标签、推送或拉取容器镜像。

## 结论与适用范围

指定的前端、Rust、Release CLI 门禁均通过。编译、静态检查与测试工具没有告警。两个版本的 sing-box、mihomo 校验没有告警。**Xray 仍有上游兼容性告警**，其中新版建议替换的阻断配置在锁定版会放行连接。若把上游内核告警也纳入零告警条件，该条件尚未满足。

以下 Rust 源文件路径相对 `src-tauri/src/`，以 `tests/` 开头的集成测试路径相对 `src-tauri/`。前端和脚本路径相对仓库根目录。行号对应上述代码提交。

## 一、三内核与下载校验

| 位置 | 可观察的问题与根因 | 改动 | 回归证据 |
| --- | --- | --- | --- |
| `scripts/fetch-cores.sh:179`、`scripts/fetch-cores.ps1:134`、`core/updater/asset.rs:75` | 原有 API 回退对格式的接受范围不一致，两个脚本未同时核对有效的独立摘要与 API 摘要 | 严格接受小写算法名前缀 `sha256:` 和 64 个大小写均可的 ASCII 十六进制字符。存在独立校验文件时必须正确匹配目标资产。两份有效摘要不一致、没有有效校验依据、实际文件不符均停止 | `scripts/test-fetch-cores.py` 每种脚本 12 例，`core/updater/tests/download.rs:123,401`。两个脚本的三份锁定版产物均与独立下载结果逐字节相同 |
| `tests/support/core_binary.rs:5` | 集成测试的内核查找路径分散，缺失时可能跳过真实验证 | 三组校验测试共用定位函数。显式传入 `NOVAPROXY_TEST_CORES_DIR` 或设置 `NOVAPROXY_REQUIRE_CORES` 后缺失即失败，移除外部项目路径 | 双版本各 129 次可观测的二进制校验 |
| `generator/xray/stream.rs:103` | WebSocket 的 Host 混入普通请求头，两版均告警 | 使用 `wsSettings.host`，兼容旧请求头大小写，保留其它请求头 | `generator/xray/tests.rs:69`、`tests/protocol_matrix/transport_validation.rs:36`。双版本复测该告警为零 |
| `generator/xray/mod.rs:299` | 新版弃用 blackhole，旧版接受新字段却不执行阻断 | 保留 blackhole，记录跨版本约束，增加实际连通性断言 | `generator/xray/tests.rs:65`、`scripts/test-multicore.py:190`，两版同一回环端口先成功再阻断 |
| `generator/mod.rs:345,432,450,457` | 中继改名后用户筛选会丢成员，场景和自定义规则仍引用原节点，纯上游还会重复参与场景路由 | 在原节点集合上解析策略，再统一映射主核成员、场景和规则。上游关闭场景分流 | `tests/generator_check_test.rs:2111`，双版本主核和上游真实校验 |
| `core/manager/planning.rs:6`、`service/routing.rs:122,231` | 热切换预期的标签与中继实际标签、Mihomo 同名消歧结果不一致，计划生成期间运行实例可能变化 | 对齐标签及组 ID，提交热切换前复核运行状态，过期计划不热应用 | `core/manager/tests/planning.rs:109` 核对实际生成的选择器和候选标签。回环脚本另测 Mihomo 场景热切及双核启动 |

### 真实二进制验证

按官方发布资产的 SHA-256 验证六份 Linux amd64 压缩包，Xray 另核对独立的 .dgst。Bash 和 PowerShell 还分别下载了三份锁定版，sing-box 与 mihomo 使用 GitHub API 摘要回退。版本来自下载文件的实际版本输出。

| 内核 | 锁定版 | 本次查得最新版 | 锁定版 / 最新版校验调用 | 结果 |
| --- | --- | --- | --- | --- |
| sing-box | [v1.14.10](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10) | [v1.14.11](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) | 51 / 51 | 全通过，零告警 |
| mihomo | [v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) | [v1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) | 48 / 48 | 全通过，零告警 |
| Xray-core | [v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) | [v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) | 30 / 30 | 全通过，兼容性告警见下文 |

分别用锁定版、最新版重跑生成器、协议矩阵和系统三组测试，每组版本 13 + 6 + 8 项。记录实际执行命令和标准输出、错误输出，包括成功返回的调用。每组版本含 45 个协议与内核组合、54 个传输与内核组合。另有 23 × 8 × 3 = 552 项规划器能力比较。258 是二进制校验调用总数，包含复用配置，不计作额外 Rust 用例。

| Xray 阻断实验 | 26.11.9 本地目标 | 26.12.22 本地目标 |
| --- | --- | --- |
| blackhole | 未收到连接 | 未收到连接，有弃用告警 |
| freedom + firewall 阻断 | **收到请求** | 未收到连接 |
| freedom + finalRules 阻断 | 未收到连接 | 未收到连接，有弃用告警 |
| freedom 无规则，正对照 | 收到请求 | 收到请求 |

8 次配置预检全部成功。实验以应用生成的 Xray 配置为基础，用临时回环端口分别作为 HTTP 入口和目标，仅改变被测试的出站及指向它的路由。阻断条目使用 block、零延迟、关闭日志。另用完整 CLI 流程复验当前出站，先通过目标获得 HTTP 204，再添加端口阻断规则、重启内核并重试。

[旧版 freedom 配置](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/freedom.go)与[新版 blackhole 转换实现](https://github.com/XTLS/Xray-core/blob/v26.12.22/infra/conf/blackhole.go)说明了预检为何不足。旧版对新字段的忽略会改变实际行为。finalRules 在[新版 freedom](https://github.com/XTLS/Xray-core/blob/v26.12.22/infra/conf/freedom.go)中也已弃用，单次 IPv4 TCP 成功不证明全协议等价。保留 blackhole，待最低内核版本支持 firewall 后复测 TCP、UDP 和 IPv6。

两版 Xray 对部分用户选择的 VMess、Trojan、Shadowsocks、WebSocket、gRPC、HTTPUpgrade 仍提示弃用，WireGuard 样例还会输出使用内核 TUN 的提示。新版增加 blackhole 弃用提示。没有更改用户节点协议，未将这些上游提示从观察结果中过滤掉。

## 二、CLI、TUI 与诊断

| 位置 | 可观察的问题与根因 | 改动 | 回归证据 |
| --- | --- | --- | --- |
| `cli/update.rs:10,65`、`cli/commands/system.rs:48`、`cli/commands/ruleset.rs:80` | 更新命令对默认代理选择不一致，自更新在独立进程中无法从本地配置准确推断在线端口 | 统一显式代理、强制直连、自动三种选择。自更新通过认证 IPC 读取在线状态和环境，复核回环地址与端口，无需初始化数据库。离线直连失败给出中文启动建议 | `cli/update.rs:374`、`cli/ipc.rs:640`。回环上游拒绝 HTTPS 并记录请求域名，三命令 × 三内核 × 两版本共 18 次确认使用在线代理。强制代理离线、冲突参数各 3 次验证退出码 5、2 |
| `cli/tui.rs:22,46,81`、`cli/mod.rs:81` | 小尺寸仍渲染完整表格，输入等待和嵌套交互可能干扰退出清理 | 小于 80 列或 24 行时降级，禁止行操作，异步等待输入及退出信号，守卫还原终端 | `cli/tui.rs:788`、`scripts/test-cli.py:61`，45×12 与 80×24 切换，正常退出和 SIGINT、SIGTERM、SIGHUP 后比对终端属性 |
| `cli/tui.rs:115,286,325` | 以列表下标保留选择，排序、删除、守护进程重启可能选错行 | 以 ID 保留选择，失联重取只读快照，不重放写操作，失效选择不落到替代行 | `cli/tui.rs:843` 和同一伪终端内两轮守护进程重启 |
| `cli/tui.rs:96,273,360,610`、`storage/db/settings.rs:372` | 场景开关和策略组状态不可见，保存后不能区分热切与待重启 | 展示策略组，按开关显示场景和组选择，按结果提示生效方式。通过轻量读取获取场景开关 | `cli/tui.rs:817`、`scripts/test-cli.py:106`、真实 Mihomo 场景切换 |
| `cli/tui.rs:248`、`cli/output.rs:233` | 详情可显示过多节点信息，状态有英文短标签 | 详情仅呈现允许的字段，隐藏地址、原始设置和分享信息。终端状态中文化，保留 JSON 枚举 | `cli/tui.rs:861`、`cli/output.rs:452`，伪终端检查测试凭据及 UUID |
| `service/diagnose.rs:74` | 同名前置节点解析顺序与内核不同，循环链重复计入一跳 | 按引擎匹配首个或最后一个可用同名节点，区分失效、循环和深度限制 | `service/diagnose.rs:514,594` |
| `service/diagnose.rs:239,260`、`service/groups.rs:108`、`generator/rule_simulator/matching.rs:205,230` | 组成员计数包含重复、缺失或不可运行节点，空订阅组、空用户组和场景标签会给出错误动作或缺失原因 | 按实际可生成的候选去重，区分直连、默认代理回退、未生成计划等结果。原因采用有限代码，不回传规则原文。CLI 和 GUI 显示本地化解释 | `service/diagnose.rs:541,664,818`、`scripts/test-cli.py:150`、`src/components/TargetDiagnostics.test.tsx:65` |
| `cli/commands/ruleset.rs:12,34`、`cli/commands/system.rs:181`、`cli/output.rs:286` | doctor 缺少锁定清单对应的缓存状态，仅凭文件存在无法判断内容损坏 | 只读核对长度和 SHA-256，区分未缓存、已损坏、检查不可用，不删除文件或展示镜像凭据 | `cli/commands/ruleset.rs:133` 同长度损坏、`scripts/test-cli.py:158` 短文件及未缓存项 |

## 三、图形界面

| 位置 | 可观察的问题与根因 | 改动 | 回归证据 |
| --- | --- | --- | --- |
| `src/lib/mobileBackStack.ts:96` | 关闭抽屉时浏览器后退尚未结束，立即换页或打开新弹层会写错历史 | 等待 popstate 后按当前页面和弹层重新同步 | `src/lib/mobileBackStack.test.ts:146,162,178`，该文件共 11 项 |
| `src/components/MobileSheet.tsx:50`、`src/components/LazyModalBoundary.tsx:40,84`、`src/pages/dashboard/ConnectionSheets.tsx:122` | 异步加载和失败界面脱离弹层返回栈，保存或安装期间拒绝关闭仍会出栈 | 加载、失败、忙碌状态共用有名称的弹层，明确禁止关闭时保留栈项，表单避免重复提交 | `src/components/MobileSheet.test.tsx:9,19`、返回栈测试及浏览器 Escape 检查 |
| `src/lib/shortcuts.ts:33`、`src/pages/proxies/NodeGrid.tsx:133,291` | 子按钮按键冒泡导致误切节点，输入法确认键误触快捷键 | 限定节点行自身激活，处理组合输入和 WebKit 键码 229 | `src/lib/shortcuts.test.ts` 7 项，浏览器验证测速不误切节点 |
| `src/pages/proxies/NodeGrid.tsx:305,357`、`src/lib/utils.ts:22` | 桌面批选控件无法用键盘，测速按钮缺少可读名称，超时提示为英文 | 改为原生按钮，标明选中状态、本地化操作和结果 | `src/pages/localization.test.tsx:62`、`src/lib/utils.test.ts:36`，桌面 10 组空格和 Enter 验证 |
| `src/components/QuickNodeSheet.tsx:26,122` | 快切面板一次挂载全部节点 | 每页最多 60 项，打开时定位当前节点，保留全集搜索和最快选择 | `src/components/QuickNodeSheet.test.tsx:13`，5,000 节点，末页 20 项，关闭时零读取 |
| `src/components/TrafficStatsCard.tsx:34,97,134` | 清空流量与切换统计周期并发会把旧周期数据画进新图表 | 响应绑定周期，清空期间暂停轮询，完成后按最新周期读取 | `src/pages/asyncState.test.tsx:76` |
| `src/pages/logs/useLogs.ts:46,440`、`src/pages/Logs.tsx:157` | 旧弹层响应覆盖新配置，错误可作为配置复制，默认值晚到覆盖编辑，卸载后仍可能创建计时器 | 关闭时废弃旧请求，隔离错误、草稿和有效值，卸载后停止复制反馈 | `src/pages/asyncState.test.tsx:96,108,117,129` |
| `src/pages/rules/useRules.ts:63,306,357` | 旧规则快照或保存响应覆盖后续规则、DNS 和镜像输入 | 读取使用序号，保存仅同步期间未变更的字段 | `src/pages/asyncState.test.tsx:177,189,200` |
| `src/components/RuleSimulatorPanel.tsx:23,45` | 模拟请求发出后编辑目标、进程或端口仍会显示旧结果和旧诊断入口 | 编辑即作废请求与当前结果，禁止过期结果、错误和结束状态串写 | `src/pages/asyncState.test.tsx:141` |
| `src/lib/rulePresentation.ts:5,12`、`src/pages/rules/CustomRules.tsx:191`、`src/components/TargetDiagnostics.tsx:42` | 原始规则类型、模拟摘要、轨迹和原因直接显示英文，中文类型不能搜索 | 按结构化动作和来源翻译，保留脱敏规则模式、区别未命中和待内核判定，中文与原始类型均能搜索 | `src/components/RuleSimulatorPanel.test.ts`、`src/pages/asyncState.test.tsx:165`、`src/components/TargetDiagnostics.test.tsx:65` |
| `src/i18n/locales/zh-CN.json:78,106,223`、`src/components/node-modal/ProtocolFields.tsx:31`、`src/pages/logs/useLogs.ts:647` | 图版、页面标题、日志级别和表单提示存在硬编码短标签 | 使用对齐的双语资源，保留协议标识和序列化值 | `src/pages/localization.test.tsx` 覆盖 20 组外观组合、23 种协议表单和裸 HSL 检查 |

五套皮肤保持 architectural-sketch 默认，另有 soft-sketch、classic-modern、moonlit-sketch、v10-clean。保留首页方案 4 和顶栏、侧栏皮肤入口。中英文各 1,058 个叶键，差集 0。对 src 下 124 份非测试 TS、TSX、CSS、SVG 文件扫描，指定四类 HSL 令牌裸用 0 项。

Chromium 137 使用本地 Vite、模拟 Tauri IPC、73 个节点、空订阅和停止状态。5 套皮肤 × 2 种明暗 × 390×844 或 1440×900 × 7 页，共 140/140 次通过。根容器和 main 最大水平溢出 0 px，控制台告警、错误和页面异常均为 0。20/20 组验证焦点、皮肤选项、Escape、快捷键、搜索和测速。移动端 10/10 组确认 Toast 在固定顶栏下方。浏览器矩阵在最后的规则模拟器和筛选补丁前完成。补丁后重跑全部前端门禁，包含异步响应及中文展示测试。

`model/routing.rs:323`、`model/settings.rs:186,187` 中场景分流、出口检测、规则模拟默认均为 false。关闭时的入口与相应探测 IPC 通过页面渲染和浏览器检查，场景关闭时的三核配置另有 `test_scene_routing_default_off_and_enabled_across_cores` 验证。

## 四、生命周期、存储和操作系统

| 位置 | 可观察的问题与根因 | 改动 | 回归证据 |
| --- | --- | --- | --- |
| `core/manager/lifecycle.rs:46,538`、`core/manager/supervisor.rs:60,157`、`core/manager/switching.rs:80` | 排队启动、崩溃重放或热切失败重启可能把稍后编辑的配置误记为已生效。手动启动失败后旧自愈仍可继续 | 启动和重放携带原请求所属代次，手动启动使旧重试失效 | `core/manager/tests/mod.rs:297`、`tests/chaos/process.rs:104`，三轮退避重启保留待应用状态，第四次进入熔断 |
| `storage/db/nodes.rs:87`、`storage/db/groups.rs:167`、`storage/db/subscriptions.rs:155` | 刷新时删除重建存续组使外键置空，旧 JSON 又会复活已删除归属 | 读取以当前列为准，保留存续组，仅删除消失的组并同步返回值 | `storage/db/tests/transactions.rs:303,346` |
| `storage/db/nodes.rs:278,293,359` | 不可读记录可能被跳过，排序号达到上限后导入可能溢出 | 事务内严格读取和检查转换，出错整体回滚，只在提交后通知 | `storage/db/tests/transactions.rs:368,390` |
| `storage/db/routing.rs:9,169`、`storage/db/groups.rs:293` | 规则引用与组删除之间存在竞态，过期或重复的排序列表可写入部分优先级 | 在写事务内核对引用和当前组，重排必须是完整且无重复的当前 ID 集合，统一删除提示 | `storage/db/tests/transactions.rs:419,441`，两个操作顺序均验证 |
| `system/network.rs:254,427` | 旧监听线程未退出又启动新线程可能让旧线程恢复工作 | 线程持有运行资格至实际退出，阻止重叠启动，退出或启动失败后释放 | `system/network.rs:600`、`stability_test` 监听生命周期 |
| `system/sysproxy/macos.rs:132,153` | 以单个服务或端点概括全机基线会丢失不同服务及协议的配置 | 分服务记录 HTTP、HTTPS、SOCKS、绕过列表和 PAC 开关，保留 PAC 原地址。恢复尝试所有步骤并保留首个错误以便重试 | `system/sysproxy/macos/tests.rs:29,84` 两项命令模拟，Linux 独立后端还原由 `system_test` 验证 |
| `system/deeplink/instance.rs:302` | 基线调用多借用一层，严格 Clippy 拒绝 | 直接传递已有名称引用，保持互斥体隔离逻辑 | 三组 Clippy，单实例目录隔离、重新获取锁和 IPC 转发测试 |
| `RootTunnelRoutes.kt:13,21`、`RootProxyManager.kt:287,476,535` | Android Root 模式清理仅凭优先级或路由表号会波及共享表，路由冲突仍可能继续安装规则 | 精确匹配 IPv4、IPv6 子网、标记、优先级和隧道设备，路由冲突立即停止 | `RootTunnelRoutesTest.kt:26`，6 组安装、清理和冲突模拟，200 轮启动并发回归。接口桩还检查 6 组模式生成脚本的 DNS 顺序与 7 份脚本语法 |

Android 主文件位于 `src-tauri/plugins/tauri-plugin-android-vpn/android/src/main/java/com/novaproxy/androidvpn/`，测试位于对应的 `src/test/java/` 包。Kotlin/JVM 2.0.20 使用 `-Werror`。未更改主机路由。

## 五、门禁与计数

| 检查 | 结果 |
| --- | --- |
| `pnpm exec tsc --noEmit`、`pnpm lint`、`pnpm build` | 3/3 通过，ESLint 0 告警 |
| `pnpm vitest run` | 30/30 文件，229/229 用例 |
| `cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check` | 通过 |
| `cargo clippy --locked --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings` | 默认、`--no-default-features --features cli`、`--all-features` 共 3/3 通过 |
| `cargo test --locked --manifest-path src-tauri/Cargo.toml --lib` | 默认 343/343，CLI 350/350 |
| generator_check_test、protocol_matrix_fuzz_test、chaos_resilience_test | 13/13、6/6、5/5 |
| contracts_test、stability_test、system_test | 3/3、6/6、8/8 常规用例，另有 1 项默认忽略 |
| 单独运行默认忽略的 GitHub 实时更新测试 | 1/1。下载 v0.2.31 Linux 安装包，未安装。该次发布元数据中没有预期 SHA-256，下载计算值不能单独证明签名或来源 |
| Release CLI | 构建 1/1，`scripts/check-cli.sh` 通过，Ubuntu 22.04 加载器启动成功，报告版本 0.2.31 |
| 附加 CLI 回归 | `scripts/test-cli.py` 完整及 `--tui-only` 均通过。两套版本分别通过 `scripts/test-multicore.py` 的转发、切换、更新代理、遥测、中继、阻断和停止检查 |

Rust 常规门禁合计 734 次通过，另跑在线用例后合计 735 次通过。按不同构建配置分别计数，未将系统测试的嵌套子进程、两套内核复跑或回环脚本重复加进总数。

Release 使用 `cargo rustc --locked --manifest-path src-tauri/Cargo.toml --no-default-features --features cli --release --bin novaproxy-cli`，末端链接指定临时 Ubuntu 22.04 glibc 2.35 sysroot 及其两个 x86_64 库目录。宿主原有构建曾引用 GLIBC 2.39，兼容性结论限于本次成品。未替换系统库。清理后 `src-tauri/target/release/novaproxy-cli` 可运行，`readelf -d` 仅列出 libgcc_s.so.1、libm.so.6、libc.so.6，GTK 和 WebKit 等图形依赖为 0，`readelf -V` 最高 GLIBC 2.34。

两个指定临时目录和仓库内临时内核链接均已删除。仅复用并保留 `src-tauri/target`，未提交二进制或会话文件。

## 六、边界与后续

- 本轮覆盖功能一致性和防御性维护。Helper 已运行现有 8 项协议单测，包含真实生成配置的兼容性验证。未做漏洞发现、绕过尝试或渗透测试。未实测提权 Helper 的跨平台 socket、命名管道权限或子核崩溃通知。
- macOS 使用模拟 networksetup，Windows 未实机运行。Android 未做完整 SDK 构建、设备安装、分应用 DNS 抓包、系统返回键、Tile、小组件或通知栏联动实测。VpnService 与这些系统界面未做推测性修改。
- GUI 覆盖受测状态。模拟 IPC 不能替代原生 WebView、读屏器和真实网络。部分 IPC 采用丢弃过期结果的方式，底层任务可能继续完成。第三方内核原始日志、用户自定义名称和协议标识保留原文。
- 局域网认证由 URL 构造、认证 IPC 及配置生成测试覆盖，未在真实局域网开放端口或用外部账户完成下载。伪终端能验证可捕获信号和正常退出，无法保证 SIGKILL、断电等情况下由应用恢复终端。
- 在发布环境延续 Ubuntu 22.04 或等效 sysroot，并复跑动态依赖检查。优先安排原生 Android、macOS 和 Windows 的系统集成复测，其次在 Xray 最低支持版本变化时重新执行阻断对照。
