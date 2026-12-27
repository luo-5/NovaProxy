# NovaProxy 0.2.31 · 阶段六至十二收口记录

本轮复查 `2089f30..3811784`，分支 `feat/final-cross-audit-p12`。下表概括已交付行为，历史验收与性能数据不重复计入本轮。

| 阶段 | 用户能感知的变化 |
|---|---|
| [六](POST_V0_2_31_PHASE6_SKINS.md)、[八](POST_V0_2_31_PHASE8_SKIN_AND_ADVICE.md) | 升级默认建筑彩铅素描，新增星穹海图和青绿岚卷，共七套皮肤。保留首页布局和顶栏入口 |
| [七](POST_V0_2_31_PHASE7.md) | 全局、直连跳过无关下载，规则模式主核和中继共享 2 秒规则集网络等待预算。冷启动可用基础分流连通，再经本机代理补拉。Android 测试接入 JUnit 4 |
| [九](POST_V0_2_31_PHASE9_RUNTIME_TRUST.md) | 区分规则集补拉中、待重启、失败和完整状态，不自动重启。按实例隔离连接快照，旧数据禁用关闭操作。分解启动耗时，合并同时进行的连接请求 |
| [十](POST_V0_2_31_PHASE10_P1_HARDENING.md) | 升级前用真实配置预检，失败可恢复上一版。手动订阅只确认高影响变化，定时刷新保持静默。统一插画清单、Android 双服务时序测试和分层 CI |
| [十一](POST_V0_2_31_PHASE11_ASSERTIONS_AND_PERF.md) | 规则模拟器支持本机离线预期，CLI 支持 `rule expect`，结果不证明真实转发。增加三核意图矩阵。此前 Release 配对试验中 200、2,000 节点生成 P50 分别下降 4.8%–10.1%、6.0%–15.9%，10 节点有两项 P95 略升 |
| 十二 | 核对升级恢复、备份隔离、订阅确认、模拟结果时效、三核目标解析和跨平台编译边界 |

## 阶段十二发现与回归

下列 Rust 源码路径相对 `src-tauri/src/`。

| 证据 | 处理与验证 |
|---|---|
| `core/updater/transaction.rs` 在创建回滚槽后、发布前中断，下一次更新因同名文件存在而失败 | 持有更新锁时只回收与当前安装文件 SHA-256 相同的普通文件。锁竞争、摘要不同、目录占位均拒绝。真实 sing-box 夹具覆盖拒绝预检、替换后失败并恢复、正常升级，检查实例、计时、选核和规则集状态 |
| `service/backup.rs` 严格解码会因额外的顶层 `routing_expectations` 拒绝整个已认证载荷 | 延续阶段十一的仅本机约定，导出不携带目标或备注，合并与覆盖均保留本机列表。仅跳过这个额外字段，不导入外来条目。回归覆盖缺字段、错误类型、65 条、其他未知字段仍拒绝。文件大小和认证限制不变。另验证覆盖后旧订阅计划不能提交 |
| `storage/db/settings.rs` 反序列化错误消息包含未知枚举的原值 | 合成私密值在修复前进入日志，现仅记录设置键、错误类别和行列。检查订阅预览三类名称、CLI 备注与组名、诊断 ZIP 全部成员 |
| `src/components/RuleSimulatorPanel.tsx` 和 `RoutingExpectations.tsx` 在节点或组成员变化后仍显示旧结论 | 节点更新、活动节点或实例切换使已有结果及迟到响应失效，保留输入，不自动重跑。Vitest 覆盖单次和批量检查 |
| `src/pages/subscriptions/useSubscriptions.ts` 在批量提交中离开页面，后续预览取消会跳过刷新通知 | 修复前已确认的第一项落库后通知数为 0。改为批次结束时有成功提交才通知一次，未提交则为 0 |
| `generator/mihomo/mod.rs` 同 ID 策略组覆盖节点映射，`generator/rule_simulator/matching.rs` 靠前的同名节点遮住真实 ID | 对生成的 YAML 断言裸 ID 指向节点，显式组标签指向策略组。Xray 规则与场景回归断言按 ID 优先显示目标 |

未复现回滚后旧实例的待重启标记、连接行、计数器或忙状态串入新实例。未发现前置链索引优化本身改变语义。复查了 `status`、`doctor`、`conn ls`、`sub update --preview` 和四个 `rule expect` 叶命令，保留既有退出码与 JSON 约定。独立 Xray 的连接列表仍按兼容约定返回空数组，须结合 `supports_clash_api` 判断。静态复核 Windows、macOS、Android 与 CLI 条件编译边界，未发现新增的对侧平台未使用导入或辅助项。

## 本轮实测 · Linux x86_64

| 门禁 | 结果 |
|---|---|
| Rust 格式与静态检查 | `cargo fmt --check` 通过，默认、仅 CLI 两组 `clippy --all-targets -- -D warnings` 零告警 |
| 库测试 | 默认 473 通过，仅 CLI 482 通过，均 0 失败。两组有重叠，各忽略同一项阶段十一手动 Release 基准 |
| 集成测试 | `contracts_test` 4/4，`redaction_contract_test` 1/1，`core_intent_matrix_test` 6/6。脱敏契约启用实际 CLI 和 GUI 诊断 ZIP |
| 前端 | TypeScript、ESLint 和生产构建通过。Vitest 43 个文件、354/354，未跑 308 组浏览器矩阵 |
| CLI | 调试构建。运行 `scripts/test-cli.py`，88 个 JSON 帮助路径、74 个叶命令通过，含拒绝路径 |
| 三核 | SHA-256 校验锁定 sing-box 1.14.10、Mihomo 1.19.35、Xray 26.11.9。`scripts/test-multicore.py` 常规模式通过，含连接接口超时退出码 5 及恢复、只读订阅预览、崩溃熔断和真实双跳 204 与唯一正文 200 |

对比 `origin/master`，`src-tauri/src/storage/secrets.rs`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`package.json`、`pnpm-lock.yaml`、`src-tauri/tauri.conf.json` 均无差异。版本保持 0.2.31。场景分流、出口体检和规则模拟器仍默认关闭。

## 合并和发版前待验

- [ ] Windows 11 原生安装和覆盖升级，WebView2 订阅确认与页面切换，UAC、Wintun、文件占用和回滚后系统代理。
- [ ] macOS 签名应用中的 Helper、权限提示、升级失败后 TUN 与系统代理恢复。
- [ ] Android 真机分别快速切换 VPN、Root，覆盖通知停止、授权撤回、后台重启及路由清理。
- [ ] GitHub Actions 实际运行跨平台构建、离线回环、Android JUnit、定向及定时浏览器任务。

用户反馈阶段九至十一已在 Windows 11 和 Android SDK 36 通过验收。本轮未在这些环境或 macOS 重跑。二进制替换后中断且回滚槽与安装文件内容不同的情况保留现场，需人工确认可用版本。
