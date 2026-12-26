# NovaProxy 架构

NovaProxy 的 GUI 与 CLI 共用 Rust 库 `novaproxy_lib`。每个长期运行的进程有自己的 `AppState`、内核会话和后台任务。即使 GUI 与 CLI Daemon 打开同一个 SQLite 文件，它们也各自管理子进程、端口和锁。排查状态差异时，先确认正在查询哪个进程。

下文中 Rust 路径相对 [src-tauri/src](../src-tauri/src/)，前端和打包路径相对仓库根目录。构建入口见 [Cargo.toml](../src-tauri/Cargo.toml)，无头部署见 [CLI 指南](CLI_GUIDE.md)。

## 入口与分层

```mermaid
flowchart TD
    UI["React 页面与 src/lib/ipc"] -->|Tauri invoke| GUI["gui 与 commands"]
    CLI["novaproxy-cli 与 TUI"] -->|本机 IPC| D["CLI Daemon"]
    CLI -->|离线操作| C["cli/commands"]
    D --> C
    GUI --> S["service 与 AppState"]
    C --> S
    S --> P["parser 与 model"]
    S --> DB[("storage/db · SQLite")]
    S --> M["CoreManager"]
    M --> G["capabilities 与 generator"]
    M --> L["本地子进程"]
    M -->|特权 TUN 主核| H["Windows 或 macOS Helper"]
    S --> OS["系统代理与 Android VPN 插件"]
    M -->|状态与日志| E["monitor 与 CoreEventSink"]
    E -->|确认故障后按策略切换| M
```

| 层 | 职责与入口 |
| --- | --- |
| GUI | 默认特性 `gui`。桌面入口 `main.rs` 与 Android 移动入口进入 `gui/mod.rs`。这里装配服务、注册命令和后台任务，`commands/` 适配 Tauri 参数与平台回调。 |
| CLI 与容器 | 特性 `cli` 提供 `bin/novaproxy-cli.rs`。命令行和 TUI 通过 `cli/mod.rs` 的 `Context::request` 优先连接 Daemon。启动类请求可拉起 Daemon，允许离线的命令可本地打开数据目录。容器由 `scripts/docker-entrypoint.sh` 初始化后执行 `novaproxy-cli daemon --auto-connect`。 |
| 业务服务 | `service/mod.rs` 的 `AppState` 持有数据库、内核管理器、系统代理管理器和流量统计器等。节点、分组、路由、订阅、备份与运行时编排在 `service/`。阻塞任务可通过 `run_blocking` 交给 Tokio 阻塞线程池。 |
| 数据与配置 | `parser/` 将分享链接、订阅和配置转换成 `model/` 中的节点与分组。`storage/` 负责持久化和迁移。`generator/` 将节点、DNS、路由与平台设置转换成各内核配置。 |
| 执行与观测 | `core/manager/` 管理会话，`core/process/` 管理命令、端口和子进程，`system/` 封装 OS 接口。`monitor/` 提供日志、健康检查、测速、连接与流量观测。 |

### 各平台如何接管流量

| 平台 | 系统接入与权限 |
| --- | --- |
| Windows | `system/sysproxy/windows.rs` 管理系统代理。非提权进程启动 TUN 时由 Windows 服务托管 sing-box 或 mihomo 主核，已提权时可本地启动。 |
| macOS | `system/sysproxy/macos.rs` 管理系统代理。非提权的 TUN 路径使用 launchd 管理的 Helper。 |
| Linux | `system/sysproxy/linux.rs` 处理桌面代理。`system/tun.rs` 检查 `/dev/net/tun` 和 root 或 `CAP_NET_ADMIN` 能力，内核在本地启动。无头 CLI 新库默认关闭系统代理。 |
| Android | `commands/core.rs` 实现 `Platform`。规划保留用户的 TUN 请求，同时关闭主核配置中的 TUN 入站。[Android 插件](../src-tauri/plugins/tauri-plugin-android-vpn/) 的 `NovaProxyVpnService` 通过隧道将流量交给本地代理，Root 模式由 `RootProxyManager` 管理独立桥接和路由。 |

## 从连接请求到内核进程

1. 前端 `src/lib/ipc/core.ts` 的 `coreStart` 调用 `core_start`，经 `commands/core.rs` 进入 [service/runtime](../src-tauri/src/service/runtime/mod.rs)。CLI 的 `cli/commands/lifecycle.rs` 也调用该服务。
2. 请求未带 `config_json` 时，`plan_core_request_with_auto_download` 读取应用设置、节点、分组、DNS、路由，用应用的 `routing_mode` 同步规划输入，再解析目标地址。指定原始配置的请求跳过自动规划，仍经过启动预检。
3. [planning.rs](../src-tauri/src/core/manager/planning.rs) 的 `plan_start_request_with_resolved_ips` 计算有效 DNS、IPv6 策略和 TUN 排除地址，校验 LAN 设置，构造 `CoreStartRequest`。桌面构建在没有可用兼容内核时可按需下载并重新规划。启动前还会检查计划所需的主核与上游。
4. [preflight.rs](../src-tauri/src/core/manager/preflight.rs) 先解析上游端口，若重分配则改写主核中继目标。主核避开上游已占用的端口。主核和可选的上游配置分别经过规则集校验和改写、私有文件写入及 `check_core_config` 检查。
5. [lifecycle.rs](../src-tauri/src/core/manager/lifecycle.rs) 等待上游监听就绪后启动主核，检查主核监听端口，按计划核对默认选择器和场景分组。发布 `Running` 后，服务按实际端口同步系统代理或 Android VPN。VPN 同步失败会停止内核并回滚平台状态。

### 选核与中继

[能力表](../src-tauri/src/core/capabilities/mod.rs) 先匹配协议和传输方式的专用规则，再查协议通用规则。带 SIP003 插件的 Shadowsocks 会排除 Xray。节点偏好优先于请求指定的内核，后者优先于全局偏好。偏好不可用时依次尝试规则默认核和其他可用候选。空的可用内核列表允许规划阶段先生成候选，实际可执行文件仍需启动前确认。

| 选择结果 | 运行拓扑 |
| --- | --- |
| sing-box 或 mihomo 可直接处理节点 | 通常使用单核。显式指定 sing-box、选中 mihomo 且节点未固定 mihomo 时，可由可用的 sing-box 担任主核，mihomo 担任上游。 |
| 节点由 Xray 处理 | 非 TUN 且明确偏好 Xray 时可独立运行。自动规划可选 sing-box 或 mihomo 作主核，Xray 作上游。需要内核 TUN 却没有可用主核时规划失败。 |

双核模式中，主核负责入站与路由。`generator/mod.rs` 合成一个指向回环地址的 SOCKS5 节点，选中它的流量经 `relay_port` 进入上游，再连接远端。启动顺序与该流量方向相反。独立 Xray 缺少 Clash API，调用方应查看 `supports_clash_api` 和 `actual_clash_api_port` 再使用连接管理、流量查询或热切换。

## 生命周期与并发

下图列出 [CoreLifecycleState::can_transition_to](../src-tauri/src/core/manager/mod.rs) 允许的全部迁移。重启在同一把 `lifecycle_lock` 下依次停止和启动。

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> Stopped
    Stopped --> Starting
    Starting --> Running
    Starting --> Stopping
    Starting --> Stopped
    Starting --> Crashed
    Running --> Stopping
    Running --> Crashed
    Stopping --> Stopped
    Stopping --> Crashed
    Crashed --> Starting
    Crashed --> Stopped
```

- **状态读取**。`CoreManager::status_changes` 发送失效通知。先订阅再读 `status()`，后续唤醒时重新读取锁内的 `CoreStatusInfo`。GUI 的 `gui/events.rs` 另向前端发送 `core://status` 和 `core://log`。桌面窗口隐藏时暂停推送实时日志，仍保留环形缓冲。
- **停止与恢复**。`core_stop` 先停止会话，再刷写统计、停止 VPN、恢复原系统代理。[supervisor.rs](../src-tauri/src/core/manager/supervisor.rs) 同时等待主动停止信号和两个子进程。任一内核意外退出时清理同组进程，记录 `Crashed`。GUI 和 Daemon 的事件接收器尝试恢复原系统代理，Android 同时停止 VPN。开启自愈时按上次启动请求退避重试，60 秒内超过 3 次或 10 分钟内超过 6 次崩溃会暂停恢复。重试前核对实例 ID 和停止意图，避免恢复旧会话。
- **节点切换**。[hot_switch_or_restart_node](../src-tauri/src/service/runtime/switching.rs) 持有切换锁重新规划。配置未变、主核相同、无上游、有效 DNS、IPv6 和 TUN 排除地址一致且有 API 端口时，可尝试热切换。选择器请求采用运行中的路由模式，等待 API 时不持有生命周期锁，允许用户中途停止。[begin_node_switch](../src-tauri/src/core/manager/switching.rs) 在提交前核对实例、节点和配置代次。过期操作退出，仍有效但无法热切换的计划走重启。若选择器已更新，则记录实际选择并保留并发编辑的脏标记。
- **首选与实际节点**。运行期间，手动切换成功后才写入 `active_node_id`。故障切换保留用户首选，用 `preferred_node_id`、`runtime_active_node_id` 和 `is_failover_active` 反映运行差异。自动规划重启时，若首选未改且备用节点仍存在，可继续使用备用节点。

## 两条本机 IPC 边界

| 边界 | 身份与传输 | 可执行操作 |
| --- | --- | --- |
| `novaproxy-helper` | Windows 命名管道拒绝远程客户端，DACL 授权 SYSTEM、管理员和安装策略记录的 SID。macOS Unix 套接字通过对端凭据允许 root 或策略记录的 UID。 | [helper_protocol](../src-tauri/src/system/helper_protocol/mod.rs) 定义 `Ping`、`Status`、`Start`、`Stop`。逐行 JSON 上限 8 MiB。服务端从安装目录选择 sing-box 或 mihomo，并验证授权工作目录、配置文件路径及控制器监听地址等。 |
| CLI Daemon | Unix 使用私有目录中的 `cli.sock`，目录权限 0700，套接字 0600，对端 UID 限当前有效用户或 root。非 Unix 使用回环 TCP 动态端口及保存在私有 `cli-daemon.json` 的随机令牌。 | [cli/ipc.rs](../src-tauri/src/cli/ipc.rs) 对首行请求施加 15 秒超时和 4 MiB 上限，检查身份、方法和参数，再分派到 CLI 命令。Daemon 以启动它的身份维护运行时。 |

Helper 接收内核类型、配置内容和工作目录，返回 PID、日志和退出事件。客户端断开后服务端终止托管进程。安装同步检查会比较版本、目录和已安装内核摘要。Xray 上游由应用本地启动。Daemon 的 IPC 锁保护其本机监听端点，GUI 使用自己的实例管理。

## 密钥与存储事务

[storage/secrets.rs](../src-tauri/src/storage/secrets.rs) 中的 `SecretBox` 持有 32 字节数据库主密钥。平台负责保护或提供该密钥，SQLite 通过 AES-256-GCM 分别保护 `nodes.node_json`、`subscriptions.url`、`allow_lan_password` 与 `clash_api_secret`。密文使用 `enc:v1:` 前缀。调度时间、索引等元数据仍可查询，备份和共享数据库时仍需保护整个目录。

- Windows 使用 DPAPI 包装主密钥。macOS 使用 Keychain，Linux 桌面使用 Secret Service。macOS 和 Linux 正式构建在系统密钥环不可用时禁止自动退回明文文件。Android 在打开数据库前安装由 AndroidKeyStore 保护的主密钥。
- [CLI 主密钥选择](../src-tauri/src/cli/keyring.rs) 优先处理显式密钥文件和 systemd 凭据。`auto` 模式随后检查桌面密钥环、口令加密文件和具有明确文件策略的本地密钥文件。口令模式通过 PBKDF2-HMAC-SHA256 派生包装密钥，再用 AES-256-GCM 保护随机生成的数据库主密钥。高优先级来源损坏会报错。已有数据库会在打开时检查设置、节点及订阅能否解密。
- [可移植备份](../src-tauri/src/service/backup.rs) 使用备份口令单独派生加密密钥，恢复时由目标数据库重新保护字段。运行时 Clash API 凭据和 Daemon 令牌各有独立用途。自动规划在未配置 Clash API 密钥时生成临时值。运行配置含明文凭据，启动失败和停止时会清理，诊断时避免导出完整启动请求。

**数据库连接锁不可重入。** `Database` 的克隆共享 `Arc<Mutex<Connection>>`。持久库使用 WAL，独立进程通过 SQLite 事务协调写入。维护者修改 [settings.rs](../src-tauri/src/storage/db/settings.rs) 时应遵守以下顺序。

1. 在事务外完成网络请求和耗时计算。需要原子决策时，在同一事务内复核最新记录。
2. `modify_app_settings_atomic` 通过 `update_settings_in_tx` 开启立即写事务，读取并解密当前设置。闭包只能修改传入值。调用 `db.get_node()` 等会再次获取连接锁，导致死锁。涉及节点存在性的判断可参考 `clear_deleted_selection`，把事务传给 `node_id_exists`。
3. 按需同步路由模式与 DNS 的 IPv6 设置，重新加密后提交。提交成功再通知观察者。进程内 `settings_changes`、`node_edits` 和 `subscription_changes` 分别对应不同范围，接收方应重新读取所需数据。

## 后台任务与通知

### 订阅刷新

[run_scheduler](../src-tauri/src/service/subscription.rs) 在 GUI 和 Daemon 中各运行一份。先订阅变化，再读 ID、刷新间隔与更新时间。启动刷新集合在首次读取时确定，启动约 15 秒后开始处理。周期任务按最近到期时间休眠，失败后延迟 300 秒重试。空计划只等待通知。手动刷新项、禁用项和本地源跳过自动刷新。

同一进程按订阅 ID 串行刷新。获取和解析完成后，[commit_subscription_report](../src-tauri/src/storage/db/subscriptions.rs) 在立即写事务中复核来源、请求选项和启用状态，拒绝应用已删除或已改变来源的结果。订阅信息、节点和分组一并提交。随后标记运行配置已变更，若原节点消失，仅在用户选择仍未改变时写入替代节点。GUI 自动刷新成功时发出 `subscription://auto-refreshed`。

**跨进程唤醒仅适用于 Linux 和 macOS 的私有文件数据库。** [subscription_peer.rs](../src-tauri/src/storage/db/subscription_peer.rs) 检查数据库文件和目录属主一致，且目录未向组或其他用户开放权限。GUI 与 Daemon 分别监听数据库路径旁的 `.sub-gui`、`.sub-cli`。提交方尽力向另一角色发送空 Unix 数据报，离线 CLI 通知两方。接收方唤醒本地观察者并重读数据库。数据报不携带订阅内容，也不提供跨进程互斥。其他平台或监听不可用时仅有进程内通知。

### 健康检查与被动告警

[HealthMonitor](../src-tauri/src/monitor/health/mod.rs) 根据实际运行模式决定是否探测。会话未运行或处于 `Direct` 时等待状态变化。网络变化或系统恢复会触发抑制窗口，避免短暂断网造成误切换。

| 条件 | 唤醒与处理 |
| --- | --- |
| 自动故障切换开启 | 周期检查当前节点。连续失败达到阈值并满足冷却条件后探测兼容候选，临时切换，首选节点恢复稳定后可切回。GUI 通过 `core://failover` 通知。 |
| 自动故障切换关闭，GUI 已注册告警回调 | 只在内核标准输出或错误流出现 Warn 或 Error 时触发确认。[日志环形缓冲](../src-tauri/src/monitor/logs/ring.rs) 将 30 秒内的提示合并，排除应用日志。探测期间解除提示监听，防止自触发。日志本身不计入失败次数。连续确认失败达到阈值并满足告警冷却条件后发送 `core://health-alert`，保留当前节点。 |
| 自动故障切换关闭，CLI Daemon 无告警回调 | 等待控制、设置或内核状态变化，不安排周期探测，也不监听被动提示。 |

[probe.rs](../src-tauri/src/monitor/health/probe.rs) 按当前运行节点执行双目标确认，根据拓扑使用 Clash API 或本地 SOCKS 入口。节点或启动时间改变时重置失败上下文。[failover.rs](../src-tauri/src/monitor/health/failover.rs) 在切换前复核设置、网络事件与会话快照，避免旧探测覆盖手动选择。

## 改动后的回归检查

| 变更范围 | 可复用的测试 |
| --- | --- |
| 选核、双核启动与停止 | [规划用例](../src-tauri/src/core/manager/tests/planning.rs)、[运行时用例](../src-tauri/src/core/manager/tests/runtime.rs) |
| 热切换与停止竞争 | [切换快照失效测试](../src-tauri/src/core/manager/switching.rs) |
| Helper 请求与配置限制 | [协议测试](../src-tauri/src/system/helper_protocol/tests.rs) |
| 设置同步、订阅提交与密钥迁移 | [事务测试](../src-tauri/src/storage/db/tests/transactions.rs)、[加密测试](../src-tauri/src/storage/db/tests/encryption.rs) |
| 跨进程订阅唤醒与被动健康提示 | [独立数据库连接测试](../src-tauri/src/storage/db/subscription_peer.rs)、[日志测试](../src-tauri/src/monitor/logs/tests.rs)、[健康检查测试](../src-tauri/src/monitor/health/tests.rs) |
