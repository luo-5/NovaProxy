# NovaProxy 0.2.31 第二轮实测修复

分支 `feat/deep-polish-max-r2`，基线 `8ec0977`。先复现，再修改。新增 10 个 Rust 用例、4 个 Vitest 用例，并让已有 Chromium 对比度检查覆盖停用规则。这些检查在修复前均失败。

## 复现与修复

下表 Rust 路径相对 `src-tauri/src/`，前端路径相对 `src/`。同一目录下的测试只写文件名。

| 故障与根因 | 修复位置及行为 | 回归证据 |
| --- | --- | --- |
| 无端口的 IPv6 回环地址 `::1` 被拆成主机 `:` 和端口 1 | `system/sysproxy/mod.rs:43` 先识别完整 IPv6 字面量，无端口时仍用 7890 | `tests.rs:120` 覆盖裸地址、方括号与显式端口 |
| GNOME 分开选取地址和端口，HTTP 主机为空时可能漏掉 SOCKS 或拼错端口 | `system/sysproxy/linux.rs:38` 按协议查找完整端点，IPv6 带方括号 | `linux.rs:453` 模拟 HTTP 默认端口与有效 SOCKS 配置并存 |
| KDE 逐个替换空格，连续空格或制表符破坏端口分隔 | `system/sysproxy/linux.rs:114` 按空白分词并规范 IPv6 端点 | `linux.rs:437` 域名、多空格、制表符和 IPv6 |
| Mihomo 监听端口解析把行尾注释中的数字当作控制端口，也会漏掉混合端口冲突 | `core/process/ports.rs:286` 探测和提取都先剥离顶层监听值的注释 | `tests.rs:285` 实际占用两个回环端口，核对拒绝、重分配和嵌套 DNS 配置 |
| 旧备份用名称保存当前线路，清洗仅认 ID，可能改选第一条 | `service/backup.rs:360` 复用启动选点逻辑，解析后写入稳定 ID | 同文件 670 行对照带空格名称和 ID，覆盖恢复后查库 |
| 合并时，源规则引用已丢失的策略组，目标库恰有同标识组，规则会意外生效 | `storage/db/backup.rs:220` 发现悬空标签与目标组冲突时拒绝合并 | 同文件 381 行验证无新增订阅或规则，原组不变 |
| 探测失败到评估告警之间手动换线，旧失败被算到新节点 | `monitor/health/failover.rs:283` 按节点与内核实例复核失败归属，切换时重置连续计数 | `tests.rs:375` 旧节点达到阈值后改选，核对零误报 |
| 已删除的活动节点在网络恢复冷却期仍被记为失败 | `monitor/health/probe.rs:82` 冷却判断先于缺失节点计数 | `tests.rs:400` 验证不计失败、不写入探测样本 |
| 启停再启动共用运行标志，旧监控任务首次调度时可能复活 | `monitor/health/mod.rs:264` 每次启动独立持有停止信号，任务丢弃后运行状态随之失效 | `tests.rs:417` 首次调度前连续启停，无固定等待 |
| 流量首帧取重复连接的最后一行，后续取第一行，导致直连增量偏大 | `monitor/traffic_stats.rs:86` 首帧也跳过空 ID 和后续重复行 | 同文件 382 行，连续两次 25 字节增量均为直连 1、代理 24 |
| 快速导入解析完成时弹窗已卸载，仍发起写库 | `components/AddNodeModal.tsx:145` 提交绑定弹窗生命周期，解析后与保存后均复核 | `AddNodeModal.test.tsx:65` 延迟解析，卸载后零写入和成功回调 |
| 有效链接保存失败被报为格式错误 | 同一提交路径区分解析和保存，保留原输入供重试 | `AddNodeModal.test.tsx:77` 首次写入失败，原值重试成功 |
| 移动规则只变数组位置，随后开关操作会把旧优先级写回 SQLite | `pages/rules/useRules.ts:328` 与数据库同步重排序号，开关以最近提交的规则为准 | `pages/asyncState.test.tsx:136` 第二条上移后停用，写入序号 0 |
| 排序失败时回滚整个旧列表，可能撤销后续开关或让已删除项重现 | `pages/rules/useRules.ts:125` 顺序提交排序、启停与删除，保留并发读取的过期响应保护 | `pages/asyncState.test.tsx:146` 延迟拒绝排序，验证后续停用、删除及原优先级 |
| 停用规则整行透明度为 60%，浅色建筑皮肤的代理徽章仅 2.64∶1 | `pages/rules/CustomRules.tsx:132` 去掉整行淡化，保留删除线和开关状态 | 仓库 `scripts/test-browser.cjs:109` 将第三条设为停用。相同 360px 样本修复后全组最低 4.7583∶1 |

## Linux x86_64 实测

| 项目 | 结果 |
| --- | --- |
| Rust 格式、静态检查 | `cargo fmt --check` 通过。默认与仅 CLI 两组 Clippy 均为 `--all-targets -- -D warnings`，0 告警 |
| 库测试 | 默认 484 通过，CLI 494 通过，均 0 失败。两组各忽略同一项手动 Release 计时基准 `generator::profile::normal_scale` |
| 集成测试 | `contracts_test` 4、`redaction_contract_test` 1、`core_intent_matrix_test` 6、`chaos_resilience_test` 7、`protocol_matrix_fuzz_test` 9，共 27/27。要求三核齐备，脱敏测试使用本轮 Debug CLI |
| CLI | `scripts/test-cli.py` 通过 88 条 JSON 帮助路径与 74 个命令叶子，含拒绝场景 |
| 多核回环 | `scripts/test-multicore.py` 普通与仅回环网络各通过 1 次。覆盖三核实际转发、三次自愈与第四次熔断、双跳 204 和独立 200 响应体。隔离网络下 8 个空目录或损坏缓存冷启动均通过，1.085–1.253 秒 |
| 前端 | TypeScript、ESLint、生产构建通过，0 告警。Vitest 43 个文件，360/360。中英各 1,153 个叶键一致，非测试前端源码裸 HSL 误用 0 |
| 定向 Chromium 140.0.7339.0 | 生产构建配模拟 Tauri IPC，512 节点、16 条规则。建筑彩铅与青绿岚卷 × 浅深 × 360×800、1440×900，8/8 组。48 个检查点，2,060 次文字采样，最低 4.7375∶1。控制台错误和告警、页面异常、横向溢出均 0 |

- 定向浏览器检查依次覆盖规则初始、移动后停用、再启用、添加节点、保存失败和重试后重开。另核对 Ctrl+Enter、Escape 与焦点归还。仓库内可用 `node scripts/test-browser.cjs '^architectural-sketch light 360 loaded$'` 复查停用规则对比度。
- 在 4 个测试线程上重复新增的 10 个 Rust 用例 20 轮，200 次均通过。另在私有挂载与网络命名空间内映射内核资源，单核启停、双核中继、选择器缓存重启及配置正反例 4/4，均未重复计入门禁。使用仓库脚本经 SHA-256 校验的 sing-box 1.14.10、Mihomo 1.19.35、Xray 26.11.9。
- 复核了 Helper 帧处理、TUN、深链与网络监听退出、迁移与规则集缓存、测速与出口体检取消、设置及其他页面弹窗。没有复现依据的路径未改动。桌面代理测试使用模拟设置，未接管宿主代理、提权 Helper 或 TUN。未实测 Windows、macOS、Android 和真实 GNOME/KDE 会话，未跑全皮肤矩阵。
- 保留七套皮肤和三个默认关闭的增强选项。前端、Cargo、Tauri 版本均为 `0.2.31`，指定六个保护文件相对 `origin/master`（`e2d5b75`）差异为 0。未打标签，未推送。
