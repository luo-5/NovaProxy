# NovaProxy 0.2.31 第十三阶段 · 第一轮实测修复

基于 `a89babe`，分支 `feat/deep-polish-max-r1`。以下各项均先在修复前观察到失败，再用相同用例复核。Rust 源码路径相对 `src-tauri/src/`，测试路径相对 `src-tauri/tests/`。

## 复现与修复

| 现象与根因 | 修复位置及行为 | 回归证据 |
| --- | --- | --- |
| 预检已写入运行配置，此时取消启动会跳过 `await` 后的错误清理，配置留在磁盘，状态停在 Starting | `core/manager/lifecycle.rs:27,102,678` 在释放生命周期锁前清理未发布的启动，删除运行配置并回到 Stopped | `chaos/process.rs:173` 等文件出现再取消，随后并发启动和两次停服，核对实例、文件与端口释放 |
| 停服等待子进程锁时取消，再停服会报 `Stopping → Stopping` 非法转换 | `core/manager/lifecycle.rs:598,632,653` 允许接续停服。中断后在生命周期锁内复核仍处于 Stopping 才继续回收 | `core/manager/tests/runtime.rs:467` 主动占用子进程锁，分别验证立即重试和无后续命令两条路径 |
| 停服及崩溃后仍报告已关闭的混合端口，`status`、`doctor`、`env` 会优先使用旧值 | `core/manager/mod.rs:218` 清除监听、重分配、配置路径和启动时间。停服前先保存查询选择器所需的地址 | `chaos/process.rs:64,173,233` 正常停服和进程退出原先均读到非空端口，现逐次核对退出快照 |
| Clash YAML、sing-box 与 Xray JSON 的通用字符串读取会裁掉认证字段两端的有效空白 | `parser/mod.rs:36` 保留认证文本原值，其他配置字段维持原有规范化 | `protocol_matrix_fuzz_test.rs:172` 对照三种格式的 SOCKS5 用户名、密码、IPv6、65535 端口和分享链接往返 |
| `logs --follow` 把缺少换行的结束帧当成功，未核对请求编号，错误帧可能当日志输出 | `cli/ipc.rs:324,583` 校验帧边界、编号及事件内容，沿用普通 IPC 的错误码处理 | `cli/ipc.rs:786` 原先截断帧返回 0，现覆盖截断、错号、服务端错误码 5、无效 UTF-8、缺字段及连续两帧 |
| 订阅刷新移除切换目标后，迟到的成功回调把旧节点写回全局状态 | `src/pages/proxies/useProxyActions.ts:310` 列表修订号变化时重读节点和设置 | `src/pages/proxies/useProxies.test.tsx:101` 人工延迟切换响应，验证刷新后的替代节点与忙碌状态 |
| 批删部分失败会清空所有勾选，手机也退出多选，无法直接重试 | `src/pages/proxies/useProxies.ts:37` 从当下选择中仅移除成功项，失败时保留批量操作 | `src/pages/proxies/useProxies.test.tsx:115` 三选一失败，重试只提交失败项，全部成功后退出 |

## Linux x86_64 验收

| 门禁 | 实测结果 |
| --- | --- |
| Rust 格式和 Clippy | `fmt --check` 通过，默认与仅 CLI 两组 `--all-targets -- -D warnings` 通过 |
| 库测试 | 默认 474 通过，CLI 484 通过，均 0 失败。两组各忽略同一项手动 Release 计时基准 `generator::profile::normal_scale` |
| 5 个集成目标 | `chaos_resilience_test` 7、`contracts_test` 4、`core_intent_matrix_test` 6、`protocol_matrix_fuzz_test` 9、`redaction_contract_test` 1，共 27/27。要求三核齐备，并给脱敏测试提供本轮 CLI 可执行文件 |
| CLI 与 TUI | Debug 仅 CLI 构建通过，`test-cli.py` 88 条 JSON 帮助路径、74 个命令叶子含拒绝场景。单独的 `--tui-only` 通过 PTY 缩放、重连、选择和信号退出 |
| 多核回环 | `test-multicore.py` 普通和仅回环网络各通过 1 次，均验证三核转发、三次自愈与第四次熔断、sing-box → Xray → XHTTP 的 204 和独立 200 响应体。断网额外 8 个空目录或损坏缓存启动场景均通过，1.084–1.421 秒 |
| 前端 | TypeScript、ESLint、生产构建通过，0 告警。Vitest 43 个文件 356/356。中英各 1,153 个叶键一致，`src/` 非测试前端源码裸 HSL 误用 0 |
| 定向 Chromium 140.0.7339.0 | 生产构建配模拟 Tauri IPC，512 节点。建筑彩铅与青绿岚卷 × 浅深 × 360×800、1440×900，8/8 组。初始、刷新与切换交叠、确认、部分失败、重试共 40 个检查点。检查 Enter 选择、Escape 关闭与焦点恢复。控制台错误和告警、页面异常、横向溢出均 0。3,108 次文字采样最低对比度 4.7375∶1 |

### 补充验证与边界

- 在上述门禁之外，重复运行 8 个并发与状态用例 20 轮，覆盖排队热切、网络变化、健康冷却、连接代次、规则补拉、停服取消和流量采样。另重复 Linux 进程用例 10 轮，共 50 次中断预检、50 次启动与双停服交叠，均通过。重复执行未累加到门禁计数。
- 三核使用仓库脚本校验的 sing-box 1.14.10、mihomo 1.19.35、Xray 26.11.9。另有 3 个既有单测仅查看打包资源目录，缺少内核时会提前返回。在私有挂载与网络命名空间中映射这批二进制后，首次 2 项因继承的 sudo 身份未映射导致 sing-box 无法更改缓存归属。按离线脚本的做法只对测试进程移除 `SUDO_USER`、`SUDO_UID`、`SUDO_GID` 后，单核启停、双核中继及重启选择器缓存实跑 3/3。
- 核对了深链确认、订阅与备份体积边界、故障转移、流量、守护进程和 TUI 的相关路径。未对没有复现依据的部分作改动。协议矩阵覆盖 23 种协议的本地样本与适配内核预检，未逐协议连接公网服务器。未实测 Windows、macOS、Android、宿主系统代理或 TUN 接管，未重跑全皮肤矩阵。
- 版本在前端、Cargo 和 Tauri 三处均为 `0.2.31`。相对 `origin/master`（`e2d5b75`）核对指定的 6 个保护文件，差异为 0。未创建标签，未推送。
