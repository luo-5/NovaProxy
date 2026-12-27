# NovaProxy 0.2.31 第九阶段 · 运行状态可信度

基线 `2089f30`，分支 `feat/runtime-trust-p0`。本轮保持七套皮肤和现有布局。场景分流、出口体检、规则模拟默认关闭。

## 规则集在当前内核里是否生效

`CoreStatusInfo`、生成的 TypeScript 绑定、`status --json` 和 `doctor --json` 共用实例快照。保留 `ruleset_warning` 及旧的 `doctor.rulesets` 路径。`ruleset_degraded_items` 表示运行配置中降级的类别，缓存补齐后仍保留到重新加载。自定义源只报告 `custom`，不暴露名称或 URL。

| `ruleset_phase` | 运行中使用的配置 | 用户操作 |
| --- | --- | --- |
| `complete` | 当前模式所需规则已生效 | 无额外状态行 |
| `fallback_refilling` | 基础分流，正在通过本机代理补拉 | 等待结果，可继续使用 |
| `refilled_pending_restart` | 缓存已校验，运行中仍为基础分流 | 点击「重启并应用」或执行 `novaproxy-cli restart` |
| `fallback_failed` | 部分或全部补拉失败，仍为基础分流 | 检查网络和缓存，更新后重启 |

仅待应用阶段的 `ruleset_requires_restart` 为真。补拉不自动重启，也不重新设置系统代理或 Android VPN。`core/manager/supervisor.rs` 在发布前核对运行状态、实例、模式和原阶段。切至全局或直连、停服、崩溃及新实例启动会清理旧状态。前端拒绝旧实例和已结束补拉的迟到回复。首页按钮复用现有重启流程，操作中禁用。

## 连接、性能和诊断

- **连接真实性**　停服、真实空列表、首读失败、同实例刷新失败分别展示。旧快照注明秒数，单条和全部断开均禁用。切核、PID、端口或实例变化时清空。后端删除操作也检查实例并与重启互斥。Clash 接口故障时 `conn ls` 退出 5，错误只含故障类别、内核和实例。独立 Xray 没有该接口，保留原空数组契约，自动化应先看 `supports_clash_api` 和 `connections_available`。
- **并发读取**　每个管理器按实例、PID 和回环端口合并正在进行的请求。三个并发读者只发一次请求、共享一次解析，完成后的下一次读取重新请求。弱引用不保留结果。删除操作使在途读取失效。回环 HTTP 测试按顺序覆盖有效列表、503、真实空列表、Mihomo 空闲格式及畸形响应。
- **启动耗时**　`startup_timing` 从进入管理器本次启动到就绪或失败计时。配置准备、规则集获取等待、主核与上游预检、拉起至就绪四项之和等于 `total_ms`。此前规划耗时仍单列在 `config_gen_ms`。规则集等待从本地耗时中扣除。旧样本保留在历史均值里，有分段记录后只用分段样本判断慢在哪一步。移除了建议降低系统防护或放宽后台限制的推断。
- **选核原因**　复用能力注册表和 `SelectionReason`，区分首选不兼容、内核缺失、自动换核和双核中继。普通单核运行不增加提示。
- **合成脱敏契约**　修复二次编码 JSON 密码残留和导出时转义 YAML 破坏 JSONL 的问题。单一合成事件含密码、UUID、私钥、查询令牌、带认证代理及嵌套 JSON/YAML。检查内存环、轮转文件、CLI 文本和 JSON 的错误与状态、诊断报告、解压后的 ZIP 各成员，同时验证有效上下文和 JSON 可读性。默认测试本次通过 `NOVAPROXY_TEST_CLI` 指向新编译的 CLI，Linux CI 已接线到现有发布构建。

## 验收记录

Linux x86_64。不同特性组合有重叠用例，分项列出，不累加。

| 范围 | 结果 |
| --- | --- |
| 前端 | TypeScript、ESLint、生产构建通过，0 告警。Vitest 42 个文件，327/327 |
| 文案与样式 | 中英文各 1,103 个叶键，差集 0。135 个非测试源文件裸 HSL 和四项三元组误用 0 |
| Chromium 136 生产构建 | `node scripts/test-browser.cjs runtime`，建筑彩铅素描与青绿岚卷 × 明暗 × 320×700 / 1440×900。8 组 96/96 项，3,820 次文字对比度检查，最低 4.7375∶1。控制台错误、页面异常、横向溢出均为 0 |
| Rust | fmt、默认与 CLI 两组全目标 Clippy `-D warnings` 通过。默认库 450/450，CLI 库 460/460 |
| 契约 | 默认 `contracts_test` 4/4，含旧快照反序列化与四阶段往返。CLI 特性复核 5/5。默认 `redaction_contract_test` 1/1 |
| Linux 调试版 CLI | `test-cli.py` 83 条 JSON 帮助路径、70 个实际执行的叶命令，另跑 `--tui-only` 通过 |
| 真实内核 | SHA-256 校验后的 sing-box 1.14.10、Mihomo 1.19.35、Xray 26.11.9。普通和仅回环网络命名空间下的 `NOVAPROXY_TEST_OFFLINE=1` 两轮 `test-multicore.py` 通过 |

离线环境中，两个主核各跑全局、直连、规则空缓存、规则损坏缓存，最后一轮 8 次 `up` 用时 1.085–1.235 秒。验证补拉中到失败、损坏文件保留、Mihomo 热切全局及崩溃恢复后不再降级。仅暂停测试守护进程自己的 sing-box 子进程，确认 `conn ls` 超时退出 5，恢复后同一实例可读。双跳验证返回 204 和带唯一正文的 200。

**验证边界**　补拉成功写入、待重启状态和用户点击分别通过受控代理、管理器测试和 Chromium 模拟 IPC 验证。未连接公网镜像做完整成功链路，离线时间不代表公网或 ARM 真机性能。未跑七皮肤全矩阵、原生桌面 WebView、Windows、macOS、Android VPN 或 Root 真机，也未触发远端 CI。

**冻结核验**　相对 `origin/master`（`e2d5b75`），`src-tauri/src/storage/secrets.rs`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`package.json`、`pnpm-lock.yaml`、`src-tauri/tauri.conf.json` 均无差异。版本保持 0.2.31，无打标或推送。
