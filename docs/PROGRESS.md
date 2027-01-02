# 进度记录与交接清单

## 当前状态

当前版本为 `0.2.36`（在 `0.2.35` 基础上收口移动端专属默认皮肤「琉璃微光（`translucent-mist`）」，并全量落地跨版本回归取证后的 P0/P1 响应速度与稳定性治理：修复 `RoutingMode::Global` 配置生成与内核监督器停止唤醒竞态、为内核预检缓存绑定规则集与提权服务二进制指纹；引入单调状态序号 `status_seq` 并统一前端状态源消除按钮状态回弹；将 Windows 服务状态查询切换至原生 Win32 SCM API、为并发只读 IPC 去重并拆分实时网速/运行时长独立订阅彻底消除每秒整树重绘；SQLite 引入常驻只读 WAL 连接并缓存 AES-GCM 密钥与异步遥测落盘；常态桌面 TUN 域名节点切换改为 Clash API 毫秒热切、提权服务先绑定命名管道再宣告就绪且抢占预算升级为事件唤醒；移动端精简滚动毛玻璃渲染预算、压缩冻结看门狗至 1.2 秒、通知栏停服直接桥接 Rust 回收内核，并将 Android Root 分应用规则升级为 `iptables-restore` 原子导入）。

- 终端支持订阅编辑、节点中继与独立测速、规则集缓存、自更新验签和场景仪表盘。Docker Compose 默认只向本机发布端口。
- 桌面、安卓和 CLI 共用加密备份与策略组。场景分流、出口检测、规则模拟仍需主动开启。
- 安卓新增可选商店变体与轻量包，分发仓库只可手动生成。离线测试覆盖三核转发与 2,000 节点订阅。
- 发布前按[检查清单](./RELEASE_CHECKLIST.md)核对各系统安装包、签名、核心源码要约和安卓设备兼容性。

### 2026-12-26 · 深度重构分支

- 比较基线为 `origin/master@f3adeec`，代码验证点为 `6357b59`。版本保持 `0.1.31`，没有发布或新增依赖。
- `novaproxy-cli diagnose example.org` 默认在本地推演。用 `rule preset preview dev` 预览，确认后用 `rule preset apply dev` 追加。详见[CLI 手册](CLI_GUIDE.md)与[图形界面手册](USER_MANUAL.md)。
- 核心停止时流量与健康监控等待事件。订阅按到期时间调度。关闭自动切换时，GUI 仅在内核告警后确认可用性，CLI 不做周期健康探测。
- 本轮在 Linux x86_64 验证三核回环转发与中继。Windows 与 Android 做交叉检查，macOS 做依赖解析。原生安装、实体设备、系统级权限与电量验证仍需对应平台环境。
- 参阅[本轮实测与限制](DEEP_AUDIT_AND_OPTIMIZATION_REPORT.md)、[架构](ARCHITECTURE.md)、[安全边界](SECURITY.md)与[协议矩阵](PROTOCOL_SUPPORT.md)。上一轮结果留在[原审计报告](AUDIT_AND_HARDENING_REPORT.md)，另见[内核源码要约](CORE_SOURCE_OFFER.md)与[发布检查清单](RELEASE_CHECKLIST.md)。

---

## 阶段任务清单

### 阶段 P0：环境与脚手架（🤖 Gemini-3.8-flash）- 【已完成】
- [x] 1. 安装 Rust 工具链（rustup, stable-x86_64-pc-windows-gnu 搭配 MinGW-w64 UCRT，规避 VS BuildTools UAC 依赖），配置 WebView2 与 pnpm
- [x] 2. 创建 Tauri 2 + React + TS + Vite 项目（NovaProxy），配置 Tailwind CSS、Zustand、i18next、cargo clippy/rustfmt（实际采用自定义设计 Token 与类型化 `src/lib/ipc.ts`）
- [x] 3. 按架构规范建立完整目录结构骨架（`model`, `parser`, `generator`, `core`, `system`, `monitor`, `storage`, `commands` 及其对应子模块）
- [x] 4. 编写 `scripts/fetch-cores.ps1`，成功下载 sing-box (v1.14.4)、mihomo (v1.19.33)、Xray-core (v26.10.31) 二进制，记录校验和至 `cores.lock.json`
- [x] 5. 配置 Tauri `externalBin` / resources 资源打包规则，并在 `src-tauri/.cargo/config.toml` 配置默认构建目标与 ASCII target-dir
- [x] 6. 初始化 Git 仓库，完善 `.gitignore`（严格忽略内核二进制与构建产物，保留 .gitkeep）
- [x] 7. 确立 `docs/PLAN.md` 与 `docs/PROGRESS.md`，验收标准检查全绿（`cargo fmt`、`cargo clippy`、`cargo test`、`pnpm build` 全部通过）

### 阶段 P1：核心数据模型 + 内核管理器（🧠 Gemini-4-Argon）- 【已完成】
- [x] 1. 定义统一中间模型 `ProxyNode`、`Subscription`、`Settings`、`RoutingMode` 并支持 Serde/TS 类型导出（`src/types/bindings.ts`）
- [x] 2. SQLite 存储层实现（schema、`001_initial.sql` migrations、线程安全 `Database` CRUD 与级联删除）
- [x] 3. 内核能力与选核矩阵 `core/capabilities.rs`（覆盖全部 17 种协议与 8 种传输层、XHTTP/mKCP 特殊路由、热重载 JSON 能力表与自动降级选核）
- [x] 4. 内核生命周期管理 `core/process.rs`、`manager.rs`（Windows Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 防残留进程、`CREATE_NO_WINDOW`、`Stopped → Starting → Running → Stopping / Crashed` 状态机、`LogRingBuffer` 实时日志推送、端口占用检测与自动顺延重写）
- [x] 5. 内核自动更新逻辑 `core/updater.rs`（支持经当前代理 HTTP/SOCKS 下载、SHA-256 校验、版本启动自检、失败自动回滚并更新 `cores.lock.json`）
- [x] 6. Tauri 基础命令导出与简单调试（`core_start`, `core_stop`, `core_restart`, `core_status`, `core_logs`, `core_clear_logs`, `core_default_config`，并在前端 `Dashboard.tsx` 与 `Logs.tsx` 联调最小可运行 `sing-box` 配置）

### 阶段 P2：分享链接与订阅解析（🧠 Gemini-4-Argon）- 【已完成】
- [x] 1. 各协议单链接解析器与生成器（`vmess`, `vless`, `trojan`, `ss`, `ssr`, `hysteria`, `hysteria2`, `tuic`, `wireguard`, 以及 `anytls`, `shadowtls`, `naive`, `snell`, `mieru`, `ssh`, `socks5`, `http` 共 17 种协议的 `parse` 与 `to_uri` 双向实现）
- [x] 2. 订阅格式自动识别与容错解析（自动识别纯文本多行分享链接、Base64/URL-safe Base64 编码订阅、Clash/Mihomo YAML、sing-box JSON、SIP008 JSON、WireGuard `.conf` INI，自动剥离 BOM/CRLF，单行损坏记录警告并跳过而不中断整体导入）
- [x] 3. 订阅网络下载与流量信息解析（支持自定义 `User-Agent`、超时与失败指数退避重试、可选经本地混合代理端口更新、解析 `subscription-userinfo` / `profile-update-interval` / `profile-web-page-url` 响应头）
- [x] 4. 节点去重与增量更新逻辑（基于 SHA-256 节点指纹 `compute_fingerprint()` 去重，`Database::sync_subscription_nodes` 在单事务内增量合并，保留已有节点的 `id`、用户自定义名称 `name`、排序 `sort_order`、测速延迟 `latency` 与分组归属）
- [x] 5. 剪贴板批量导入与二维码编解码（`qrcode` 生成 SVG/PNG 二维码，`rqrr` + `image` 解码图片二维码，Win32 GDI 虚拟屏幕截屏识别桌面二维码，并导出对应 Tauri IPC 命令与 `src/lib/ipc.ts` 封装）
- [x] 6. 测试用例与 Fixture 验证（`src-tauri/tests/fixtures/` 覆盖各协议 >= 5 个样本，含 IPv6、中文/Emoji 名称、URL 编码、缺可选字段、Clash YAML、sing-box JSON、SIP008 JSON、WireGuard `.conf`，全部通过 `parse -> to_uri -> parse` 往返一致性测试与 HTTP 模拟订阅服务器重试测试）

### 阶段 P3：配置生成器、路由与 DNS（🤖 Gemini-3.8-flash 代跑，记录至 docs/FLASH_AUDIT_LOG.md）- 【已完成】
- [x] 1. `ProxyNode` -> sing-box / mihomo / Xray 配置生成器（`generator/singbox.rs`, `generator/mihomo.rs`, `generator/xray.rs`，覆盖 17 种协议、全部 8 种传输层、TLS/REALITY/Vision 参数）
- [x] 2. 入站、出站组、分流模式定义（mixed 端口、可选局域网共享与认证，自动测速 `urltest`、手动选择 `selector`、故障转移 `fallback`、负载均衡 `loadbalance`）
- [x] 3. 路由规则集（`generator/routing.rs`：中国大陆直连 geosite/geoip、广告拦截、私网绕行，sing-box .srs 远程规则集与 mihomo rule-providers，用户自定义分流规则拖拽排序与图形化模型）
- [x] 4. DNS 分流与防泄露机制（`generator/dns.rs`：分流 DNS 国内直连 + 远程加密 DoH、Fake-IP 地址池分配与规则劫持）
- [x] 5. 跨内核协同与链式代理方案（`generator/mod.rs`：`generate_multi_core_relay` 实现 Xray 独占协议如 XHTTP/mKCP 作为上游 SOCKS5 本地中继，sing-box 作为主内核负责路由与 TUN；支持 `dialer_proxy` 前置代理）
- [x] 6. 快照测试与内核配置有效性 check（`tests/generator_check_test.rs`：调用实际 `sing-box.exe check`、`mihomo.exe -t`、`xray.exe run -test` 对生成配置进行端到端静态校验，全部绿灯通过）

### 阶段 P4：系统代理与 TUN 模式（🤖 Gemini-3.8-flash 代跑，记录至 docs/FLASH_AUDIT_LOG.md）- 【已完成】
- [x] 1. WinINet 系统代理设置与异常恢复（`system/sysproxy.rs`：Win32 注册表 + WinINet `InternetSetOptionW` 广播刷新，基线快照持久化，应用退出/崩溃 Drop 自动还原，局域网与自定义白名单 bypass）
- [x] 2. TUN 虚拟网卡配置与提权/后台服务方案（`system/tun.rs`：`TunSettings` 适配 Wintun 与 sing-box 1.14 / mihomo 1.19 TUN 入站语法注入，`system/elevation.rs`：TokenElevation 检测与 `ShellExecuteExW` "runas" 提权请求）
- [x] 3. 开机自启、系统托盘菜单（`system/autostart.rs`：注册表 `Run` 项静默启动管理，`lib.rs`：系统托盘右键菜单显隐窗口、一键开关系统代理与安全退出）
- [x] 4. 单实例互斥与 URL Scheme 协议注册（`system/deeplink.rs`：`novaproxy://` 与 `clash://` 协议注册与参数解析，单实例快速唤醒并导入订阅）
- [x] 5. 系统级端到端测试与真实内核静态校验（`tests/system_test.rs`：验证深层链接、系统代理周期、开机自启开关、以及启用 TUN 模式下 `sing-box.exe check` 与 `mihomo.exe -t` 配置校验）

### 阶段 P5：完整 UI（🤖 Gemini-3.8-flash 代跑，记录至 docs/FLASH_AUDIT_LOG.md）- 【已完成】
- [x] 1. 仪表盘（`src/pages/Dashboard.tsx`、`components/SpeedChart.tsx`：双曲线平滑实时速率图、光晕大开关、系统代理/TUN/路由模式切换、当前活动节点与内核状态）
- [x] 2. 节点列表（`src/pages/Proxies.tsx`、`components/AddNodeModal.tsx`、`components/QrCodeModal.tsx`：17 种协议颜色标签、TCP ping 并发批量测速、模糊搜索与订阅/协议筛选、多选批量删除、URI/二维码分享）
- [x] 3. 订阅管理（`src/pages/Subscriptions.tsx`、`components/AddSubscriptionModal.tsx`：流量配额进度条、到期倒计时、一键更新全部、剪贴板导入与屏幕二维码扫描）
- [x] 4. 路由规则编辑器（`src/pages/Rules.tsx`、`components/AddRuleModal.tsx`：内置分流规则开关、自定义规则上下排序与增删、DoH 与 Fake-IP 地址池控制）
- [x] 5. 连接管理与日志查看器（`src/pages/Connections.tsx`、`src/pages/Logs.tsx`：实时连接监控与单项/全部断开，日志级别筛选、关键词搜索与配置编辑器）
- [x] 6. 设置面板（`src/pages/Settings.tsx`、`components/Sidebar.tsx`、`locales/*.json`：首选内核切换、端口冲突自动顺延、开机自启、管理员提权状态、深浅主题与中英文切换）

### 阶段 P6：稳定性加固（🤖 Gemini-3.8-flash 代跑，记录至 docs/FLASH_AUDIT_LOG.md）- 【已完成】
- [x] 1. 内核崩溃自愈与守护重试（`core/manager.rs`：滑动 60s 窗口指数退避重试 `[1s, 2s, 4s]`，最多 3 次防死循环熔断，采用 Pin-Box Future 打破异步递归 E0391）
- [x] 2. 节点健康探测与自动故障转移（`monitor/health.rs`：`HealthMonitor` 后台巡检任务，探测活动节点 RTT，连续失败 2 次自动 Failover 到最低延迟备选健康节点并切线）
- [x] 3. 网络接口变更与休眠唤醒监听自适应（`system/network.rs`：早期采用 `NotifyAddrChange`，已在 P15 升级为 Win32 `NotifyIpInterfaceChange` + `NotifyUnicastIpAddressChange` + `CancelMibChangeNotify2` 监听并重刷 WinINet option 39/37）
- [x] 4. 热重载（Clash API）避免重启断流（`core/hot_reload.rs`：`PUT /proxies/{group}` <5ms 内存动态切换活动节点，不掐断已建立 TCP 流；失败时自适应降级重启）
- [x] 5. 配置原子写入与数据库容灾（`storage/atomic.rs`：UUID 中间文件、fsync 强刷盘与原子重命名写入；`storage/db.rs`：`PRAGMA integrity_check` 与 `VACUUM INTO` 在线快照热备份）
- [x] 6. 稳定性集成测试与容灾验收（`tests/stability_test.rs`：包含 5 个系统容灾与自愈测试，全套 54 个测试全部通过）

### 阶段 P7：测试、打包与发布（🤖 Gemini-3.8-flash 代跑，记录至 docs/FLASH_AUDIT_LOG.md）- 【已完成】
- [x] 1. 完整单元测试与集成测试（前端 Vitest 6 个单元测试通过，后端 54 个集成与单元测试通过，全绿 100% 通过）
- [x] 2. 全局错误边界与脱敏诊断导出（`components/ErrorBoundary.tsx` 优雅降级与堆栈复制，`commands/mod.rs` 凭据脱敏诊断报告生成）
- [x] 3. Windows NSIS 多语言打包配置（`src-tauri/tauri.conf.json`：配置 English 与 SimpChinese 安装向导、currentUser 安装模式）
- [x] 4. GitHub Actions 自动化双流水线（`.github/workflows/ci.yml` 完整自动化测试验证，`.github/workflows/release.yml` 自动打包 NSIS 安装包、便携版 zip、SHA256 校验并发布 Release）
- [x] 5. 用户文档、操作手册与开源合规（中英双语 `README.md`、详尽 `docs/USER_MANUAL.md`、`LICENSE` MIT 许可与 `docs/THIRD_PARTY_LICENSES.md` 三方核心合规清单）

---

## 决策记录（Architecture Decision Log）
- **2026-11-07 P0**：选定技术栈 Tauri 2 (Rust) + React 18 + TS + Tailwind + Vite。内核采用多内核架构（主 sing-box，副 mihomo 与 Xray），通过子进程 + Job Object 隔离运行。
- **2026-11-07 P0**：Windows 端默认启用 WebView2，系统代理使用 WinINet API，TUN 规划支持提权服务。
- **2026-11-07 P1**：
  - 使用 `ts-rs` 将 Rust 端核心数据模型自动生成到 `src/types/bindings.ts`（通过 `model::tests::test_export_typescript_bindings` 在 `cargo test` 时自动同步更新），确保前后端类型 100% 对齐。
  - 在 `core/process.rs` 中直接通过 Win32 FFI 调用 `CreateJobObjectW` + `SetInformationJobObject(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)` + `AssignProcessToJobObject`，保证主进程异常退出或被强杀时 Windows 内核自动清理所有内核子进程。
  - 在 `src-tauri/build.rs` 中为 `--lib` 单元测试可执行文件注入 `libresource.a`（包含 `Microsoft.Windows.Common-Controls v6.0.0.0` SxS Manifest），解决 Windows GNU 目标下 `comctl32.dll` 的 `TaskDialogIndirect` 符号加载问题。
- **2026-11-07 P2**：
  - 统一抽象 `parser/uri_common.rs` 处理 v2rayN / Xray / sing-box 的传输层参数（`type`, `host`, `path`, `serviceName`, `mode`, `headerType`, `seed`, `ed`, `eh`）与安全层参数（`security`, `sni`, `alpn`, `fp`, `pbk`, `sid`, `spx`, `allowInsecure`），以及 IPv6 `[...]` 规范化。
  - 屏幕二维码扫描在 `parser/qrcode.rs` 中使用纯 Win32 GDI (`GetSystemMetrics` + `BitBlt` + `GetDIBits`) 捕获多显示器虚拟桌面并交由 `rqrr` 识别，避免引入额外 C/C++ 编译依赖。
  - 订阅增量更新 (`Database::sync_subscription_nodes`) 通过 SHA-256 节点指纹匹配已有节点，在更新连接参数的同时无损保留用户自定义节点名称、自定义排序、历史延迟及分组绑定。
- **2026-11-07 P3**：
  - 因 Gemini 4 Argon token 耗尽，阶段 P3 由 **Gemini 3.8 Flash** 完成全部功能实现并整理详细交接审计文档：`docs/FLASH_AUDIT_LOG.md` 与 `docs/FLASH_AUDIT_LOG.json`。
  - sing-box 1.14 语法调整：WireGuard 按照最新标准生成顶级 `endpoints: [{"type": "wireguard", "peers": [{"allowed_ips": ["0.0.0.0/0", "::/0"], ...}]}]`，outbound/selector 直连其 tag；ShadowTLS 采用外层 shadowtls 出站 + 内层 Shadowsocks 的 `detour` 链式调用；NaiveProxy 在无 `libcronet.dll` 时自动降级为具有相同 HTTP/2 CONNECT + TLS/uTLS 特性的 `http` 出站。
  - Xray-core 私有 IP 绕行规则使用显式 CIDR 列表生成，规避内核运行目录缺少 `geoip.dat` 时的解析失败。
  - 编写 `tests/generator_check_test.rs`，端到端调用真实的 `sing-box.exe check`、`mihomo.exe -t`、`xray.exe run -test` 对生成配置进行校验，并验证多内核协同中继（Xray 上游 + sing-box 主控）。全部 35 个测试（22 单元 + 4 内核校验 + 9 订阅与链接往返）全部通过。
- **2026-11-07 P4**：
  - 阶段 P4 持续由 **Gemini 3.8 Flash** 实现并记录至 `docs/FLASH_AUDIT_LOG.md` 与 `docs/FLASH_AUDIT_LOG.json`。
  - 系统代理使用 Windows 注册表 + WinINet API（`InternetSetOptionW` 39 与 37），确保 Chrome/Edge/系统组件免重启即刻感知代理变更；引入 `baseline` 快照机制，在应用异常退出或崩溃 Drop 时无条件恢复用户初始代理状态，杜绝断网痛点。
  - TUN 模式适配 sing-box 1.14 与 mihomo 1.19 最新标准（sing-box 废弃 `inet4_address` 改用 `address: ["172.19.0.1/30"]`，废弃 inbound 级 `sniff: true` 改用 route rule 级 `action: "sniff"`）。
  - UAC 提权使用 `GetTokenInformation(TokenElevation)` 精确检测管理员权限，并实现 `ShellExecuteExW("runas")` 平滑拉起。
  - 注册表协议关联实现 `novaproxy://` 和 `clash://` 协议支持，并在单实例机制下安全传递 Deep Link URL 到已有实例。
  - 编写 `tests/system_test.rs`，全套 45 个测试全绿通过。
- **2026-11-07 P5**：
  - 阶段 P5 持续由 **Gemini 3.8 Flash** 完成全套 7 大页面及弹窗组件开发并记录至审计日志。
  - 延迟测速：后端实现轻量级 `tcp_ping` 并通过 `tokio::spawn` 实现百级节点并发非阻塞测速，持久化到 SQLite `latency_history`。
  - 流量与连接：对接本地 Clash API `/traffic` 与 `/connections`，在内核未运行时自动优雅降级，杜绝报错或白屏。
  - 节点热切：`select_active_node` 联动后端自动重新生成目标配置并无缝平滑重载内核。
  - 国际化与主题：全套中英文字典补齐，无任何硬编码英文；深色/浅色模式平滑切换。全套质量检查（cargo fmt, clippy, cargo test 45/45, pnpm lint, pnpm tsc, pnpm build）全绿通过。
- **2026-11-07 P6**：
  - 阶段 P6 持续由 **Gemini 3.8 Flash** 完成稳定性加固与容灾体系建设并记录至审计日志。
  - 配置文件原子写入：基于 UUID 中间文件、`sync_all` 强刷盘与原子重命名写入，杜绝系统断电或崩溃导致的 JSON 零字节损坏。
  - 数据库容灾：启动自检 `PRAGMA integrity_check` 与在线 `VACUUM INTO` 快照冷热备份。
  - 进程自愈守护：`monitor_child_exit` 监听崩溃退出，以指数退避 `[1s, 2s, 4s]` 在 60 秒滑动窗口内最多自愈重试 3 次，超过则熔断告警，杜绝死循环高 CPU 占用；采用 `Pin<Box<dyn Future...>>` 彻底打破编译器类型推导环（E0391）。
  - 零停机热切换：对接 Clash REST API `PUT /proxies/{group}`，活动节点可在 5ms 内动态无感切换，不掐断已建立 TCP 长连接。
  - 健康探测与故障转移：`HealthMonitor` 后台巡检任务自动探测活动节点时延，连续失败 2 次自动从 SQLite 切换至最低时延健康备选节点。
  - 网络栈自适应：独立原生线程运行 Win32 网络变更监听（P15 已由旧 API 升级为 `NotifyIpInterfaceChange` + `NotifyUnicastIpAddressChange`），在休眠唤醒、WiFi 漫游切换时刷新 WinINet 系统代理广播（option 39/37）。全套 54 个测试全绿通过。
- **2026-11-07 P7**：
  - 阶段 P7 持续由 **Gemini 3.8 Flash** 完成全套测试、打包配置、CI/CD 自动化流水线与用户文档编写，全量审计信息记录至 `docs/FLASH_AUDIT_LOG.md` 与 `docs/FLASH_AUDIT_LOG.json`。
  - 前端测试：配置 Vitest 2.1 编写 6 个核心工具函数单元测试，结合 ESLint 与 TypeScript 形成多重质量关卡。
  - 全局容错与诊断：引入 `ErrorBoundary` 彻底避免前端未捕获异常白屏，增加 `export_diagnostics_report` 凭据脱敏诊断报告导出功能。
  - 打包与分发：配置 Windows NSIS 中英文双语安装包；编写 `.github/workflows/ci.yml`（全套 lint, test, build 自动化检查）与 `release.yml`（Tag 触发全自动打包 NSIS 安装包、便携版 zip、生成 SHA256 校验并发布 Release）。
  - 用户手册与合规：产出详尽中英双语 `README.md`、`docs/USER_MANUAL.md`（含 5 大 FAQ 排查）、MIT `LICENSE` 与 `docs/THIRD_PARTY_LICENSES.md`（明确 sing-box GPL、mihomo GPL、Xray MPL 合规使用边界）。全库质量自检 100% 绿灯。

---

## 决策与审计补充（2026-11-16 P8 全量审计与可发布级加固）
- **2026-11-16 P8**：
  - 修复 Hysteria 2 端口跳跃（`server_ports` / `hop_interval` 与 `ports` / `hop-interval`）在生成器中被忽略的问题，修复 `generator/dns.rs` 对 sing-box 1.14.4 直连 DNS 服务器误写 `"detour": "direct"` 导致启动致命退出的问题。
  - 接通 `CoreManager::plan_start_request` 多内核自动选核与协同中继（支持 Xray 上游 + sing-box 前置协同、clash `proxy-groups` 通过 `Database::sync_groups` 持久化），清除 `monitor/traffic.rs` 与 `monitor/connections.rs` 占位 Stub，解决 Clash `/traffic` chunked NDJSON 阻塞和 `reqwest` 本地系统代理回环问题。
  - 完善 `monitor/latency.rs`（有界 TCP Ping + 真实代理 URL 延迟测速，支持单节点临时内核 SOCKS5 204 端到端探测）与 `monitor/health.rs`（运行期真实代理探活、cooldown 防抖动、`run_loop` 脱离同步 Setup 线程 panic）。
  - 完成非测试 `.unwrap()` / `.expect()` 清零（扫描 `src-tauri/src/` 0 命中），实现 Windows 单实例命名互斥锁与本地 IPC 唤醒、opt-in `clash://` 协议关联、`sc.exe` 服务状态探测、`WintunStatus` 诊断与安全退出 IPC/子进程/WinINet 清理。
  - 前端补全 `Proxies.tsx` 虚拟滚动与 TCP/URL 双模式及 Clash 策略组筛选、`Rules.tsx` 自定义规则拖拽重排、`Settings.tsx` 内核版本/在线更新器/TUN 服务检测/`clash://` 开关与 Toast 提示、`Dashboard.tsx` 协同中继显示及 Vite 分包优化。
  - 全量验证全绿：`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test`（73/73 通过，含新增 `e2e_workflow_test.rs`）、`pnpm lint`、`pnpm tsc --noEmit`、`pnpm test`（10/10 通过）、`pnpm build`、`pnpm tauri build --debug --no-bundle` 与 `novaproxy.exe` 启动/窗口/安全退出实测。
- **2026-11-17 P8 深度排错加固（Round 2 全面审核）**：
  - **Tauri 2 运行时权限补全**：补充 `src-tauri/capabilities/default.json`（为 `main` 窗口授权 `core:default` 与 `shell:allow-open`），修复构建期 `gen/schemas/capabilities.json` 为空导致前端无法接收 `core://log`、`core://status`、`app://deep-link` 事件的隐性故障。
  - **后端多处隐蔽缺陷修复**：
    - `model/node.rs`：将 Hy2 跳跃端口、传输层参数、TLS SNI 与 Reality PublicKey 纳入 `compute_fingerprint()`，避免同域名/UUID 的不同 CDN/SNI 变体在订阅同步时误判重复合并。
    - `system/sysproxy.rs` & `commands/mod.rs`：修正停止内核停流黑洞与外部代理误覆盖——启动/重启同步 WinINet，停止内核自动还原基线，未运行内核时开启系统代理仅持久化偏好而不接管 WinINet；无基线且未激活时 `restore_original()` 不误清外部代理；删除节点/订阅同步清理失效的 `active_node_id`。
    - `core/{manager.rs, hot_reload.rs, process.rs}` & `monitor/{health.rs, latency.rs}` & `generator/{mod.rs, mihomo.rs, singbox.rs, routing.rs}`：新增 `config_generation` / `mark_config_dirty()` 追踪配置变更防止基于陈旧配置错误热切；导出并接入 `resolve_mihomo_proxy_names` 修复重名节点与 Mihomo 热切/批测查找失败；修复 Mihomo Shadowsocks `plugin-opts`（改输出 YAML 映射并规范 `obfs-local`）、YAML 多行控制字符转义、悬空 `dialer-proxy` 防护；修复 sing-box TUN 首入站端口顺延、端口范围规则 `"8000-9000"` 转 `"8000:9000"`、Mihomo 逗号分隔 `DST-PORT` 与 Xray 去空格端口列表、以及 `tcp_ping` IPv6 bracket 格式化。
    - `parser/{extra_uris.rs, clash_yaml.rs}`：`socks5`/`https` URI 往返保留 TLS 参数、`anytls` 兼容 `user:pass` 与 `?password=`、`mieru` 支持 `port-range` 别名、Clash WireGuard YAML 支持 `peers` 数组回退及 `[u8; 3]` `reserved` 解析。
  - **前端表单、状态同步与体验修复**：修复 `AddNodeModal.tsx` 手动添加缺少 `ProtocolConfig` `"kind"` 标签且仅传 SS 字段导致 9 种协议保存反序列化失败的 BUG；`Settings.tsx` / `Rules.tsx` 端口与逗号分隔 DNS 改为失焦/回车校验提交并清理 Toast 定时器；`Dashboard.tsx` 监听 `core://status` 重同步后台 Failover 后的 `activeNode` 与真实 `sysproxy` 状态；`Proxies.tsx` / `Subscriptions.tsx` / `Logs.tsx` / `Connections.tsx` / `QrCodeModal.tsx` 修复超时红色 `Timeout` 标记、`Logs` 切换 `mihomo`/`xray` 误发 `sing-box` JSON、`seq` 去重、批量/订阅删除清理 `activeNode`、虚拟网格滚动归零与中英双语键 100% 同步。
  - **全量回归与新增用例验证**：Rust 新增 6 项针对性回归测试后全部 **79 / 79** 通过（48 单元 + 7 内核校验 + 13 解析器 + 5 稳定性 + 5 系统集成 + 1 E2E），前端 **10 / 10** Vitest + ESLint + `tsc` + Vite 0 警告，真实 `novaproxy.exe` 构建启动存活 >4s 并向 `"Tauri Window" ("NovaProxy")` 发送 `WM_CLOSE` 正常退出（exit 0、`instance_ipc.json` 清除、WinINet 基线无损）。

### 阶段 P9：四平台全兼容（Windows / macOS / Linux / Android）与全链路日志遥测诊断系统 - 【已完成】
- **2026-11-17 P9 跨平台架构与诊断日志升级**：
  - **四平台系统集成层（`src-tauri/src/system/*`, `core/{process, updater, manager}.rs`, `model/node.rs`, `parser/qrcode.rs`）**：
    - `system/sysproxy.rs` 新增 macOS `networksetup`、Linux `gsettings`/`kwriteconfig` 及 Android 安全空操作实现，保留 Windows WinINet 基线快照与退出恢复。
    - `system/autostart.rs` / `elevation.rs` / `service.rs` / `tun.rs` / `network.rs` / `deeplink.rs` 实现 Windows/macOS/Linux/Android 适配（macOS LaunchAgent / `osascript` / `launchctl` / `utun` / `RunEvent::Opened` + `Info.plist`；Linux XDG `.desktop` / `xdg-mime` / `CAP_NET_ADMIN` / `systemctl` / `/dev/net/tun` / `flock` IPC；Android 沙箱适配与出站接口监控）。
    - `core/process.rs` 新增 Unix `setpgid(0, 0)` + Linux/Android `PR_SET_PDEATHSIG(SIGKILL)` + 进程组 `JobObject` 同生共死，升级 `updater.rs` 支持 `.zip`/`.tar.gz`/`.gz` 多平台内核更新包，升级 `reqwest` 为纯 Rust `rustls-tls` 消除 Android/Linux OpenSSL 交叉编译阻塞。
    - `build.rs` 与 `.cargo/config.toml` 移除全局 Windows 目标锁定，Windows MinGW-w64 增加 `-specs` 禁用不兼容 GCC 16 `default-manifest.o` 并配合 `--exclude-all-symbols` 解决 `cdylib` 导出符号超限与测试可执行文件 `TaskDialogIndirect` 问题。
  - **Android 原生 VPN 与三内核全量打包（`src-tauri/plugins/tauri-plugin-android-vpn`）**：
    - 实现 Tauri 2 Mobile 原生插件 `AndroidVpnPlugin.kt` + `NovaProxyVpnService.kt` + `hev-socks5-tunnel` v2.20.0（提取自 `hev-socks5-tunnel.aar` 为 `libs/hev-socks5-tunnel.jar` 与全 ABI `libhev-socks5-tunnel.so`），通过 `VpnService.Builder` + `addDisallowedApplication(packageName)` 防回环并将 `tunFd` 转发至本地 core 混合端口；自动从 `nativeLibraryDir` 加载打包为 `libsingbox.so` / `libmihomo.so` / `libxray.so` 的三内核二进制（符合 Android 10+ W^X 执行规范）。
    - 新增 `tauri.android.conf.json`、`scripts/configure-android.mjs`、`scripts/build-android.ps1`、`scripts/fetch-cores.sh` 及跨平台增强 `scripts/fetch-cores.ps1`，本地完成 `aarch64-linux-android` & `x86_64-linux-android` 交叉编译与 `app-universal-debug.apk`（`294,905,078` 字节）实包组装与 `aapt2` 清单校验。
  - **全链路持久化日志与性能遥测优化系统（`monitor/logs.rs`, `monitor/telemetry.rs`, `commands/mod.rs`, `src/pages/Logs.tsx`）**：
    - `PersistentLogWriter` 将全部内核 stdout/stderr、Rust `tracing` 事件（`NovaTracingLayer`）与前端未捕获异常（`ErrorBoundary` / `window.onerror` / `unhandledrejection`）经 `sanitize_log_message` 凭据脱敏后同步写入 4 MiB 轮转文件 `novaproxy.log` 与结构化 `events.jsonl`。
    - `TelemetryTracker` 采集内核启动阶段耗时（配置生成/端口检测/拉起）、故障转移次数、崩溃记录、网络变更与各协议延迟/超时率，自动生成中英双语 `OptimizationInsight` 建议。
    - `export_diagnostic_bundle` 命令一键打包脱敏环境报告与全量磁盘日志文件为 `.zip`；前端新增 `PlatformInfo` 自适应桌面/移动端（底部导航栏、按端隐藏不适用桌面特性）、日志台实时/磁盘文件双视图、模块来源筛选及一键导出诊断包。
  - **CI/CD 四端全量自动化**：升级 `.github/workflows/ci.yml`（前端 + Windows/Ubuntu/macOS 三桌面矩阵 + Android NDK/APK 检查）与 `.github/workflows/release.yml`（Windows NSIS/Portable + macOS arm64/x64 DMG + Linux deb/AppImage + Android 通用 APK + `SHA256SUMS.txt`）。

## 已知问题与遗留项
- `scripts/fetch-cores.ps1` 仍保留用于下载各平台官方核心二进制，Windows GNU 环境编译需保证 WinLibs MinGW-w64 与 Rust `.cargo/bin` 在 `PATH` 中，并通过 `$env:CARGO_TARGET_DIR` 指定 ASCII 构建目录以兼容非 ASCII 工作区路径。
- 本机实际运行与实测覆盖 Windows x86_64（全部 83 项 Rust 测试、10 项 Vitest、`novaproxy.exe` 启动与日志落盘/退出清理）以及 Android NDK `arm64-v8a` + `x86_64`（交叉编译与 `app-universal-debug.apk` 打包）；macOS `.dmg` 与 Linux `.deb`/`.AppImage` 构建及运行依赖 GitHub Actions 对应 runner 或真实目标设备进一步集成验证。
- Android 实机安装运行（真机/模拟器上的 `VpnService` 系统授权弹窗与隧道流量端到端转发）受限于当前无连接 Android 设备尚未真机运行调试，已通过 NDK 编译、APK 静态剖析（`aapt2`）与插件服务/JNI manifest 验证，可在真机/模拟器安装 `app-universal-debug.apk` 后进一步测试。

---

### 阶段 P10：协议全栈扩展（17 → 23 种）与多发行版/全架构跨平台深化兼容 - 【已完成】
- **2026-11-28 P10 双机协同大规模扩展与 CI 修复**：
  - **23 种开源协议与高级传输特性全栈贯通**：
    - `model/node.rs` 新增 6 种原生协议：`AmneziaWg`、`MASQUE`、`TrustTunnel`、`Tailscale/Headscale`、`Tor`、`Sudoku`，以及 `MultiplexConfig`、`TlsConfig.ech_config`、`TlsConfig.fragment` 与 VLESS PQ Encryption。
    - `parser/` 支持 `awg://`、`masque://`、`trusttunnel://`、`tailscale://`/`headscale://`、`tor://`、`sudoku://`、`trojan-go://`、`mux=1`、`fragment=1`、AmneziaWG `.conf` 段落、Clash YAML `xhttp`/`shadow-tls`/`smux`/`ech-opts`、sing-box `endpoints` 以及全新 `parser/xray_json.rs`（Xray JSON 订阅直导）。
    - `generator/{singbox,mihomo,xray,routing,mod}.rs` 对接真实内核最新版本能力：`sing-box 1.14.x` 支持 `tor`、`tailscale` endpoints、`multiplex`+`brutal`、`tls.ech`/`tls.fragment`；`mihomo 1.19.x` 支持 `amnezia-wg-option`、`trusttunnel`、`masque`、`sudoku`、`shadow-tls`、`vless xhttp`、`smux`、`ech-opts`、`geox-url` 与按需 CDN `rule-providers`；`Xray 26.x` 支持原生 `hysteria` v2（含 `udphop`）、`echConfigList` 与 `finalmask` TLS Fragment。
    - `core/capabilities.rs` 升级能力表至 `v2026.11.2`，支持将 mihomo 独占协议（AmneziaWG/MASQUE/TrustTunnel/Sudoku）与 Xray/sing-box 能力自动选核及 SOCKS5 级联中继；`monitor/{health,latency}.rs` 将 mihomo/xray 专属节点正确分发到对应后端探活与测速。
  - **Windows / macOS / Linux 多发行版 / Android 三架构深度兼容**：
    - `system/elevation.rs` & `tun.rs` & `Settings.tsx`：修复 Linux 条件编译错误，新增 `CAP_NET_ADMIN` 探测与 `pkexec setcap` 一键授予 TUN 权限，Linux 下支持 `/etc/os-release` 发行版识别并在 UI 展示。
    - `system/sysproxy.rs` & `network.rs` & `main.rs`：修复 Windows 基线恢复 `RegDeleteValueW` 残留并串行化测试锁；Linux 代理支持 GNOME `gsettings` + KDE `kreadconfig`/`kwriteconfig` + systemd `~/.config/environment.d/99-novaproxy.conf` 并在网络切换时自动 `reapply_active()`；Linux Wayland/NVIDIA 下启动自动注入 `WEBKIT_DISABLE_DMABUF_RENDERER=1` 防止白屏；`qrcode.rs` 增加 KDE `spectacle` 截屏回退。
    - Android：扩展至 `arm64-v8a`、`armeabi-v7a`、`x86_64` 三架构，`AndroidManifest.xml` 补齐 `FOREGROUND_SERVICE_SPECIAL_USE` 与 `foregroundServiceType="specialUse"` 适配 Android 14+，`fetch-cores.sh`/`.ps1` 对缺失官方 32 位 `android:arm` 包的 Xray 优雅降级处理。
  - **前端管理与 CI/CD 全流程打通**：
    - `AddNodeModal.tsx` 支持「新建 + 编辑」双模式及全 23 种协议配置、折叠式 Transport/TLS/Reality/Multiplex/Chain 面板；`Proxies.tsx` 支持节点行内编辑与 23 协议筛选，前后端 283 条 i18n 键值 100% 对等。
    - `.github/workflows/{ci,release}.yml`：解决 Linux `python3` 参数过长、`ANDROID_HOME` 在 `$GITHUB_ENV` 丢失以及 `e2e_workflow_test` 跨平台后缀问题，新增 Windows `ARM64`（NSIS + 便携 ZIP）、Ubuntu `22.04`/`24.04-arm` 多架构 `.deb` + `.rpm` + `.AppImage` 全套发布构建矩阵。

### 阶段 P12：全平台并存直装 Debug 详细日志版（`v0.0.4`）- 【已完成】
- **2026-11-28 P12 全平台 Debug 安装包与状态隔离**：
  - **桌面端并存 Overlay 与运行时隔离**：新增 `src-tauri/tauri.debug.conf.json`（`productName: "NovaProxy-Debug"`、`mainBinaryName: "novaproxy-debug"`、`identifier: "com.novaproxy.app.debug"`）；在 `lib.rs`、`system/deeplink.rs`、`system/autostart.rs`、`generator/routing.rs` 中将 Debug 数据目录（`NovaProxy-Debug`）、单实例互斥锁、开机自启项、Linux `.desktop` 与 TUN 放行进程名完全与正式版隔离，并禁止 Debug 版抢占正式版 URL Scheme。
  - **Android 端并存构建**：`scripts/configure-android.mjs` 支持 `--debug-flavor`（切换 `applicationId` 至 `com.novaproxy.app.debug`、`app_name` 至 `NovaProxy Debug` 并保持 JNI `namespace` 与显式 `MainActivity` 完整不破坏），`NovaProxyVpnService.kt` 动态读取应用标签用于前台通知与 VPN 会话名。
  - **四平台 Release 工作流升级**：`.github/workflows/release.yml` 为 Windows（NSIS `.exe` + 便携 ZIP）、macOS（`.dmg` + `.app.tar.gz`）、Linux（`.deb` / `.rpm` / `.AppImage` + 便携包）与 Android（`.apk`）全部产出可与正式版并存直接安装的 `NovaProxy-Debug` 包，并加入 Linux `.deb`/`.rpm` 文件冲突扫描与 Android `aapt2` 双包名自动化校验。

### 阶段 P13：运行时详细日志开关、软件内应用更新与 Android 固定签名（`v0.0.9`）- 【已完成】
- **2026-12-10 `v0.0.9` 体验与发版流水线升级**：
  - **运行时详细日志开关 + 取消独立 Debug 构建**：`AppSettings::effective_log_level()` 在开启 `verbose_diagnostics` 时自动将 `sing-box`、`mihomo`、`xray` 与 Android `hev-socks5-tunnel` 有效日志级别提升至 `debug`（不覆盖用户原 `log_level`，关闭即恢复 `info`），`PersistentLogWriter` 动态切换 `4 MiB × 4` ↔ `10 MiB × 6` 轮转上限；`Settings.tsx` 桌面/移动两套布局补齐拨动开关与运行中内核一键重启入口；全面清理 `tauri.debug.conf.json`、`--debug-flavor`、`novaproxy_debug_diagnostics` 残留及 `.github/workflows/release.yml` 中的独立 `NovaProxy-Debug` 构建任务。
  - **跨平台软件内应用更新**：扩展 `AppReleaseCheckResult`、`AppUpdateProgress`、`AppUpdateInstallResult` 与流式下载取消/缓存复用机制，强制校验官方 `SHA256SUMS.txt` 与各平台安装包魔数（Fail-Closed）；Windows 优雅停核还原系统代理并释放单实例锁后，通过 Win32 `raw_arg` 传入末尾不加引号的 `/D=<原安装目录>` 交互式拉起 NSIS 安装向导；Android 补齐 `REQUEST_INSTALL_PACKAGES`、`FileProvider`（`novaproxy_file_paths.xml`）及 `AndroidVpnPlugin.installApk`（含 Android 8+ 未知应用授权跳转与免重下续装）；macOS/Linux 自动校验并打开 `.dmg`/`.deb`/`.rpm`/`.AppImage`；仪表盘横幅与设置页「关于与软件更新」接入统一进度条、失败重试与浏览器兜底链接。
  - **Android 正式版固定签名**：在 `scripts/configure-android.mjs` 与 `.github/workflows/release.yml` 接入 GitHub Secrets（`ANDROID_KEYSTORE_BASE64` 等 4 项），正式生成 RSA-4096 固定签名证书并完成 Gradle `universalRelease` 签名验证，自 `v0.0.9` 起永久支持 Android 应用内无缝覆盖升级。

### 阶段 P14：Android VPN 稳定化、原生剪贴板与离线二维码导入（`v0.0.10`）- 【已完成】
- **2026-12-11 `v0.0.10` 移动端稳定性与导入体验修复**：
  - **Android VPN 生命周期与主线程 ANR 根治**：反汇编确认 `TProxyService.TProxyStartService` 为非阻塞异步创建原生 pthread；重构 `NovaProxyVpnService.kt` 与 `AndroidVpnPlugin.kt`，引入全局单线程串行执行器 `vpnExecutor`、启动返回值校验 + `150ms` 健康复检 + `500ms` 守护看门狗，并将 `TProxyStopService()`（含 `pthread_join`）与 `tunInterface.close()` 严格顺序化且全部移出主线程，彻底消除启动 56ms 自杀、`onDestroy` 主线程 ANR 及 43% CPU 空转；同时在 `build.rs` 与 `default.toml` 补齐 `register_listener` / `remove_listener` 权限声明。
  - **Android 原生剪贴板读写与智能导入**：在 `AndroidVpnPlugin.kt` 新增 `readClipboardText` / `writeClipboardText` 原生通道并封装跨端 `src/lib/clipboard.ts`，解决 Android System WebView 拦截 `navigator.clipboard` 导致的剪贴板导入失败；新增 `src/lib/importPayload.ts`（含 Vitest 单测）统一支持 `novaproxy://` / `clash://` 深链、单行 `http(s)://` 订阅地址与分享链接/YAML/JSON 配置一键导入。
  - **移动端离线二维码导入（摄像头扫码 + 相册识码）**：引入离线 ZXing（`zxing-android-embedded` + `zxing/core`）与竖屏 `NovaQrCaptureActivity`，实现相机权限自动申请扫码（`scanQrCode`）与相册选图采样解码（`pickAndDecodeQrImage`）；补齐「订阅管理」2×2 快捷导入栏、「节点列表」快速导入弹窗与双语文案，并在小米 Redmi K70（Android 16）正式签名 Release APK 上完成真机端到端实测验收。

### 阶段 P15：自动故障转移隔离、节点持久记忆与核心稳定性加固（`v0.0.11`）- 【已完成】
- **2026-12-13 `v0.0.11` 节点记忆、防乱跳与运行稳定性全面加固**：
  - **重构 `monitor::health` 自动故障转移**：新增 `auto_failover_enabled`（默认关闭）与 `failover_failure_threshold`（默认 `4`）设置开关；每次判死要求双目标探测均失败，接入网络变化与休眠唤醒后 30 秒抑制窗口；严格隔离海外节点与 `ChinaMainland`/内网节点防止跨区回落；临时故障转移不再覆写用户偏好 `active_node_id`，并在原节点恢复后支持自动切回与仪表盘一键切回。
  - **节点记忆与订阅刷新稳定保留 ID**：`merge_subscription_nodes` 采用 4 层贪心 1 对 1 匹配原地保留 `nodes.id` 与用户元数据，移除节点时优先回退同订阅/同区域；消除 `sing-box` `cache.db` 与 UI 双状态源漂移（`cache_id` 代际隔离 + 启动后 2s Clash API `GET/PUT /proxies/proxy` 校准；Mihomo 显式 `profile.store-selected: false`）；隔离 `auto`/`AUTO`/`FALLBACK` 测速组避免国内节点混入并设 `tolerance: 100`、`interrupt_exist_connections: false`。
  - **三项高频稳定性与吞吐修复**：Windows 网络监听升级为 `NotifyIpInterfaceChange` + `NotifyUnicastIpAddressChange` + `CancelMibChangeNotify2` 消除 `code=6` 刷屏；完整解析并透传 Hysteria 2 的 `up`/`down`、`mport`/`ports` 与 `hop-interval`；为单栈 IPv4 出口提供 `AAAA -> predefined NOERROR`、仅 IPv4 Fake-IP、`ip_version: 6` 拒绝规则及运行时一键切换横幅。

### 阶段 P16：全仓多轮安全审计与跨端稳定性收敛（`v0.0.12`）- 【已完成】
- **2026-12-19 `v0.0.12` P0–P3 深度评审全量加固**：
  - 收敛安全边界（Tor 参数/路径白名单、供应链 Fail-Closed 校验、UTF-8 日志截断边界、多核中继循环与缺失阻断、运行时 Clash API Secret、CSP 与安全二维码渲染、SSRF/OOM 限制及 Unix `0700`/`0600` 权限）；加固 Mihomo YAML 转义、Android VPN 生命周期锁、系统代理顺序化回滚、单飞订阅刷新与移动端界面排布。

### 阶段 P17：双节点协议保真、规则集镜像、严格节点选择与体验打磨（`v0.0.13`）- 【已完成】
- **2026-12-22 `v0.0.13` 协议保真升级与边界收口**：
  - **协议参数无损贯通与内核版本升级**：支持 Mihomo 后量子 Reality（`support-x25519mlkem768`）、VLESS `packet-encoding`、Hysteria 2 `disable-mtu-discovery`（含分享链接/二维码双向往返）及 Sing-box `server_ports` 主端口优先抽取与单端口去冗余；保留 Sing-box `selector`/`urltest` 策略组；新增节点级 `ipv4_only_egress` 标记并在编辑弹窗完整支持；三核锁表升级至 `mihomo v1.19.35`、`sing-box v1.14.10`、`xray v26.11.9`（官方 SHA-256 核验）。
  - **自定义规则集镜像与安全转义**：`RoutingSettings` 新增 `ruleset_mirror_base` 支持自建国内分流规则集镜像（`.srs`/`.mrs`），前后端统一严格 URL 校验、协议大小写规范化与回车快捷保存；Mihomo 配置生成阶段全面为 `flow`、`packet-encoding` 与规则集镜像 URL 补齐 YAML 安全转义。
  - **严格节点选中与多页面同步收口**：`CoreManager` 与启动前 DNS 预解析在选定节点失配时严格报错不再静默回落首节点；修复本地配置覆盖导入后悬空 `active_node_id` 导致的启动报错；放宽跨境健康检查防抖阈值（超时 `6s` / 冷却 `180s` / 回切 `3` 次）；同步校准 Dashboard、Subscriptions 与 Proxies 页面的活跃节点状态，并修复离线启动时更新检查失败误锁 30 分钟冷却的问题。

### 阶段 P18：跨平台应用内更新下载校验与拉起安装修复（`v0.0.14`）- 【已完成】
- **2026-12-22 `v0.0.14` 应用内更新可靠性全面修复**：
  - **Android `FileProvider` 与缓存目录对齐**：补齐 `novaproxy_file_paths.xml` `<external-cache-path>` 声明，并在 `AndroidVpnPlugin.installApk` 中增加多级 `FileProvider` URI 获取与内部 `cacheDir/updates` 拷贝兜底，根治 Tauri `app_cache_dir()` 映射外部缓存导致的 `IllegalArgumentException` 拉起安装失败。
  - **Fail-Closed 多源断点续传下载器**：重构 `core/updater.rs` 支持 GitHub Release API `digest` 字段兜底与 `SHA256SUMS.txt` 多路校验、HTML 误报页面拦截、多候选源自动容错切换、HTTP `Range` (`206 Partial Content`) 断点续传与下载完整性二次校验。
  - **Windows UAC 740 提权拉起兜底与文案修正**：针对安装包触发 Windows `ERROR_ELEVATION_REQUIRED (740)` 的场景新增 `ShellExecuteW` 提权回退拉起；细化 `dashboard.updateStageFailed` 中英文错误提示，避免把拉起失败误报为下载或校验失败。

### 阶段 P19：Android 分架构瘦身、全栈架构重构与 10 模型深度捉虫加固（`v0.0.15`）- 【已完成】
- **2026-12-22 `v0.0.15` 全栈瘦身、性能重构与安全闭环**：
  - **Android 分 ABI 瘦身与应用内更新精准匹配**：剔除冗余 32 位 `x86` 原生库并启用 ABI 分包构建，同时发布 `arm64-v8a` / `armeabi-v7a` / `x86_64` 精简包与 `universal` 通用包；应用内更新器按本机 CPU 架构自动拉取对应精简 APK（不支持 ABI Fail-Closed）；CI 增设严格的 16 KB ELF 对齐门禁、`libnovaproxy_lib.so` 哈希一致性与 `apksigner` 证书指纹校验。
  - **前后端模块化拆分与异步性能提升**：将 `commands` / `core/updater` / `monitor/logs` / `storage/db` 与前端 `AddNodeModal` 拆分为高内聚子模块；重阻塞 IPC、数据库维护与移动扫码/剪贴板全部下沉独立线程池；前端重型弹窗按需懒加载并加装局部 `LazyModalBoundary` 与标签页级错误隔离，移动端设置页跳过桌面专属 IPC 探测。
  - **10 模型多组捉虫全量闭环（55 项）**：根治 `sanitize_log_message` 多字节 UTF-8 panic 及 24/27 脱敏盲区、Mihomo 23 处 YAML 转义与路由/Xray 端口校验、并发设置补丁单事务原子写、只读 WAL 备份与 `0600` 权限、下载 300 MiB 硬上限与严格 HTTP 206 续传、菱形分组 DAG 记忆化防 DoS、链式节点 Fail-Closed 测速及 Dashboard/Logs/Connections/Proxies 并发竞态修复。

### 阶段 P20：Android 源码裁剪 `sing-box` 进一步瘦身与全栈 16 KB 对齐（`v0.0.16`）- 【已完成】
- **2026-12-22 `v0.0.16` Android 源码裁剪内核与 16 KB 全栈合规**：
  - **源码裁剪编译 `libsingbox.so`（零功能退化）**：CI/Release 改为使用 Go 1.26 + NDK r28 从 `sing-box v1.14.10` 官方 Tag 源码裁剪构建三架构 `libsingbox.so`（剔除 Cronet、Tailscale、Cloudflared、ACME、DHCP、USBIP、OpenVPN、OpenConnect，完整保留 WireGuard/gVisor、QUIC/Hysteria/Hysteria2/TUIC、uTLS/REALITY、ECH、Clash API 及 HTTP/2 Naive），并保留 `libxray.so` 以支持 XHTTP/mKCP。
  - **体积与 16 KB 页对齐双收口**：三架构 `libsingbox.so` 解压体积直降 ~34%（`arm64-v8a` 从 70.9 MB → 47 MB），同时编译注入 `-Wl,-z,max-page-size=16384`，使 Android 包内全部 `arm64-v8a`/`x86_64` 原生库与内核 100% 满足 16 KB ELF 页对齐并通过 CI 强制门禁。

### 阶段 P21：测速口径统一、热点网络变更去噪与跨境延迟体验优化（`v0.0.17`）- 【已完成】
- **2026-12-22 `v0.0.17` 测速口径与热点网络体验收口**：
  - **统一停服单点 / 批量 / 运行态测速口径**：停服单点回退临时 `sing-box` / `mihomo` 核心时先探测控制端口 HTTP `/version` 就绪并优先走 Clash API `/proxies/{tag}/delay`（关闭临时 `sing-box` `cache_file` 防磁盘锁，按核心精确排序候选 tag 避免多余 404）；`mihomo` 配置显式开启 `unified-delay: true` 对齐剥离握手口径。
  - **`sing-box` 丢弃 `http://` 测速地址防护与两步预热回退**：基于上游 `SagerNet/sing-box@v1.14.10` 源码行为保持默认海外/国内测速 URL 为 `https://`（防止国内节点被静默劫持至 `gstatic` 超时），对 `Xray` 专属节点及 `sing-box` 显式传入的 `http://` 探测地址改走独立 keep-alive 客户端两步预热 `socks5h` 稳态测速；单点 UDP/QUIC 节点入库类型统一记为 `url`。
  - **Windows 热点动态 IPv6 去噪与前端体验优化**：Windows 网络监听过滤 IPv6 生命周期参数刷新，去抖后仅在默认出站 IPv4 或 IPv6 `/64` 前缀实际变更时触发日志与健康检查静默期；前端测速开关明确区分「连接延时 (TCP)」与「代理延时 (URL)」，并将延迟色标阈值调整为 `< 250 / 250–599 / >= 600 ms`。

### 阶段 P22：订阅刷新策略重构、全局 TUN Fake-IP 兼容与移动端测速稳定性增强（`v0.0.18`）- 【已完成】
- **2026-12-22 `v0.0.18` 订阅体验与弱网测速收口**：
  - **修复后台每 5 分钟强制刷新 Bug 并引入三档策略**：修复 `subscriptions.updated_at`（秒级）与调度器 `timestamp_millis()`（毫秒级）单位错配问题（并兼容历史毫秒戳）；复用 `update_interval_mins` 增加 `手动刷新（0，新建默认）` / `仅启动时刷新一次（1）` / `定时自动刷新（>=10 分钟）`，前端弹窗补齐策略切换与「通过代理更新订阅」开关，卡片显示策略标签。
  - **全局 TUN + Fake-IP 下订阅刷新兼容**：严格保留内网/回环/云元数据 SSRF 拦截；仅当解析结果全部位于 Fake-IP 段（`198.18.0.0/15` / `fc00::/18`）且本地代理在线时，自动改走本地代理完成订阅拉取。
  - **弱网与安卓冷启动离线测速稳定性增强**：单节点临时 `sing-box` 测速剔除后台 `auto` urltest 组避免与显式测速并发撞车；放宽 URL 测速超时（`4.5s → 6s`）与临时内核冷启动就绪窗口（`1.8s → 3.6s`）。

### 阶段 P23：测速端口就绪竞态根治与双栈 Fake-IP SSRF 加固（`v0.0.19`）- 【已完成】
- **2026-12-22 `v0.0.19` 竞态与安全边界收口**：
  - **根治临时测速核心“抢端口”竞态**：`spawn_ephemeral_probe_core` 就绪轮询不再调用执行 `TcpListener::bind` 的 `is_port_available`，改为纯非绑定 `TcpStream::connect` 与 Clash API `/version` HTTP 探测，彻底消除 Windows/Android 弱网下偶发单点测速秒败（及 `v0.0.18` Windows CI 红灯）。
  - **加固双栈/混合 Fake-IP 订阅判定与 SSRF 防护**：抽取 `evaluate_resolved_subscription_ips`，只要解析结果中存在任意 Fake-IP（且无私网/回环/云元数据地址），有本地代理即自动走本地代理、无本地代理即严格拒绝，避免双栈混合响应绕过保护。

### 阶段 P24：远程规则集直连 HTTP 客户端与启动早退 `FATAL` 报错透出（`v0.0.20`）- 【已完成】
- **2026-12-23 `v0.0.20` 规则集启动稳定性与诊断体验收口**：
  - **远程规则集显式绑定直连 `http_clients`**：`sing-box` 规则分流模式下自动声明无 `detour` 的顶层直连 HTTP 客户端 `rule-set-direct` 并设置 `route.default_http_client`，不再隐式回落到 `outbounds[0]`（当前代理节点），既避免单节点故障（如手机时钟偏差引发 `reality verification failed`）导致规则集初始化失败而炸掉整个核心，也消除 `sing-box 1.14` 废弃警告；全局/直连模式自动省略。
  - **启动早退透出真实 `FATAL` 报错原因**：主核或上游中继核在就绪前早退时，短暂等待管道日志读取任务刷完（最多 250 ms），按 `FATAL` → `ERROR` → 最后一行 stdout/stderr 的优先级提取已脱敏关键行并安全截断拼入错误提示，不再只显示 `exit code: Some(1)`。

### 阶段 P25：建筑素描全应用 UI、全平台新图标与可扩展三套主题切换系统（`v0.0.21`）- 【已完成】
- **2026-12-23 `v0.0.21` 视觉体系与主题架构升级**：
  - **全平台建筑素描立体「N」图标套件**：基于原画生成 `public/app-icon.png`、桌面端全尺寸/托盘图标（小尺寸智能裁切中央主体并增强对比度）与 Android 全密度自适应图标（无缝温润米纸底色），并同步对齐 Android 系统栏默认浅/深配色。
  - **方案 A（建筑彩铅点睛）全应用重构**：由香橙派 3B 三组模型（Kimi K3.1 Pro → GLM-5.3 → Gemini Helium XHigh）接力重塑全部 7 页面、侧栏、弹窗/抽屉、65 枚几何制图线稿图标（全面移除旧第三方图标库依赖）、独立 Y 轴实时速率折线图与统一建筑尖角下拉箭头，默认启用浅色素描纸面并完整支持深色炭黑银尖纸面。
  - **可扩展「风格 × 明暗」双维度正交主题系统**：新增 `AppSettings.ui_theme`（默认 `architectural-sketch`、向后兼容反序列化、切换不触发代理核心重启）及声明式主题注册表 `src/lib/themes.ts` + 模块化 CSS `src/styles/themes/`，首批内置 **建筑彩铅素描 / 柔和静物素描 / 经典现代风（原版 v0.0.20）** 三套风格并与明暗开关自由组合，设置页桌面端与移动端均可一键实时预览切换。
  - **验证与门禁**：前端 `tsc --noEmit` / `eslint --max-warnings 0` / `vitest run`（11 文件 · 46 用例）/ `vite build` 全部通过；Rust `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` / 全量 `cargo test`（185 项通过、1 项忽略）全部通过；浏览器真实运行态多端多主题实拍 0 console error、0 横向溢出。

### 阶段 P26：方案 4 画册立绘沉浸首页与「月光素描」全手绘皮肤（`v0.0.22`）- 【已完成】
- **2026-12-23 `v0.0.22` 沉浸式首页重构与第 4 套插画皮肤**：
  - **方案 4（画册立绘沉浸台）正式上线**：桌面端改为左 `~42%` 画册立绘舞台 + 右 `~58%` 清晰监控主控列；手机端重构为全宽通栏大画幅立绘舞台（底部柔和羽化融入纸面 + 悬浮电源/节点融合控制卡），原有 3 套主题同步适配几何素描/指南针画册舞台。方案 1（Bento 极简指挥台）归档记录至 `docs/DASHBOARD_LAYOUT_ARCHIVE.md` 留作备用。
  - **第 4 套主题 `moonlit-sketch`（月光素描 · 铅笔少女）**：新增 71 个经水印清除、保色白底透明提取、精灵图精准切分与轻量化 WebP 压缩的手绘资产（`public/themes/moonlit-sketch/`，总计 **1.53 MB**），覆盖率 **71/71（100%）**，且仅在选中该皮肤时按需加载，不影响其他主题。
  - **全站精致元素落位**：桌面待机/微风星芒/深色月光炭纸立绘（`A01`/`A02`/`D07`）、手机竖版通栏立绘（`A03`）、侧栏折纸 N 徽标/7 枚导航图标/探头少女装饰（`D08`/`C01`/`A04`）、三态电源徽章/切换双纸飞机/测速怀表/路由与接管图标（`B01`–`B10`）、节点列表 9 枚操作按键与协议票签（`C02`/`C04`）、胶囊分段微纹理（`C05`）、角花/蝴蝶结分割线与星芒羽毛散件（`C06`）、订阅/规则页头横幅（`D04`/`D03`）、空状态插画（`A07`/`D01`/`D02`）、设置页 4 主题卡片封面与系统图标（`A08`/`C03`）、无缝冷压纸纹（`D06`）与更新礼物信封（`D05`）。
  - **验证与门禁**：前端 `tsc --noEmit` / `eslint --max-warnings 0` / `vitest run`（11 文件 · 47 用例）/ `vite build` 全部通过；Rust `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` / `cargo test` 全部通过；真实 React 前端 + 本地 Mock 浏览器验收 0 console error、0 图片 404、手机端 0 横向溢出。

### 阶段 P27：全主题方案 4 统一、分层固定背景滚动、动态测绘仪与「月光素描」全站深度装饰（`v0.0.23`）- 【已完成】
- **2026-12-24 `v0.0.23` 全面打磨与三模型最高思考强度互纠**：
  - **全 4 套主题统一方案 4 首页**：新增 `src/components/StructuralStudyArt.tsx`，移除非月光主题遗留的旧版巨型球形转盘，使 `architectural-sketch` / `soft-sketch` / `classic-modern` 在桌面与手机端均 1:1 采用 `PLATE — 04` 等轴指南针舞台与悬浮「电源 + 节点」融合胶囊。
  - **真分层固定背景滚动**：首页改用 `overflow-x-clip` + `block lg:grid lg:items-start`，手机端与桌面矮视口下背景舞台 `sticky` 固定不动，前景磨砂纸卡（`backdrop-filter: blur(14px)`）丝滑分层滑过。
  - **默认主题动态建筑测绘仪**：外刻度环慢转、内虚线环反向微转（精确围绕 `(230, 275)` 居中不偏心）、中央立方体呼吸悬浮，已连接态中心释放双层柔和同心波纹脉冲，完整遵守 `prefers-reduced-motion: reduce`。
  - **「月光素描」全站 6 子页 + 弹窗抽屉深度装饰（有数据态同样精致）**：由香橙派 `Kimi K3.1 Pro (max)` → `GLM-5.3 (max)` → `Gemini Helium (XHigh)` 三轮互纠收口，完善节点、订阅（渐变流量条）、规则（对称飘羽）、实时连接、日志与诊断、设置四列主题卡与 `QuickNodeSheet` / `MobileSheet` 细节装饰，并修强实心主按钮文字对比度。
  - **验证与门禁**：前端 `tsc --noEmit` / `eslint --max-warnings 0` / `vitest run`（13 文件 · 52 用例）/ `vite build` 全部通过；Rust `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` / `cargo test` 全部通过；真实浏览器 9 组有数据态与滚动实拍 0 报错、0 破图、0 横向溢出。

### 阶段 P28：外部审计包 v5 全量安全与可靠性加固（`v0.0.24`）- 【已完成】
- **2026-12-24 `v0.0.24` 分批全量闭环（Batch 1–3 + Xray `udphop` + Android 证书指纹强校验）**：
  - **Batch 1 / P0 安全与发布供应链（`687c3b1`）**：修复订阅抓取 DNS Rebinding TOCTOU 与 302 重定向 SSRF 绕过（`NP-01`，手动重定向限 5 跳 + `lookup_host` fail-closed + `resolve_to_addrs` IP 钉扎）；修复 Mihomo `ss.plugin_opts` 键名与自定义代理组 `test_url` YAML 注入（`NP-19`、`NP-07`）；补齐 `fetch-cores.ps1` 的 `wintun-0.14.1.zip` SHA-256 校验、放开 `windows/arm64` 读取锁文件并兼容 PS 5.1、清洗脚本侧资产名（`NP-03`、`NP-04`、`NP-02`）。
  - **Batch 2 / P1 协议解析、配置生成、更新器、系统集成与 Android VPN（`d1dc5ec`）**：保留 Snell v6（`v1–v6`）并同步 `capabilities.rs` 与 `ProtocolFields.tsx`，修复 Trojan/Snell 含 `:` 密码/PSK 截断、Clash 带宽 `MBps`/`Mbps` 8× 误差、`u16→u8` 回绕与 ShadowTLS 越界（`NP-21`/`NP-22`/`NP-25`/`NP-26`/`NP-28`）；sing-box 对 Hysteria v1/v2、TUIC、AnyTLS 强制开启 TLS 并回退空白 `server_name`（`NP-20`）；Mihomo `ProcessName` 拦截逗号注入（`NP-27`）；Xray HTTP `headers` 过滤非法键/CRLF 并同步三处解析器，修复空白 `fingerprint`（`NP-29`/`NP-30`，明确拒绝误报项 `NP-31`）；加固核心更新流式哈希与先验证再原子替换（`NP-02`/`NP-11`/`NP-10`）、Windows 提权参数引号转义（`NP-08`）、非 Windows `172.17.*` 绕过列表（`NP-23`）、数据库备份限定 `backups/`（`NP-17`）、订阅数值边界与 `http(s)` 主页校验（`NP-15`）、深链大写 scheme 与 IPC CR/LF 拦截（`NP-13`/`NP-14`）；修复 Android VPN 启动超时假成功、`controlEpoch` 竞态与 `logFile` 私有目录白名单（`NP-05`/`NP-06`）。
  - **Batch 3 / P2 收尾（`dc1fc89`）**：日志脱敏支持 Hysteria v1 `obfs` 密码遮盖且递归保留 Hysteria2 `obfs.type` 与公开模式名（`NP-24`）；清理 `Logs`/`QrCodeModal`/`ErrorBoundary` 未回收 `setTimeout`（`NP-16`）；校验和脚本对齐多文件清单防误匹配保护（`NP-18`）。
  - **发版前收尾（`52dcc79`）**：将 Xray 26.x Hysteria2 `udphop` 迁移至 `streamSettings.finalmask.udp[]`（`mode: "intervalremote"`、`remotePorts`、`interval >= 5`）并双向兼容解析；配置 `ANDROID_EXPECTED_CERT_SHA256` GitHub Secret 并将 Android 证书指纹校验升级为严格 fail-closed。

### 阶段 P29：首页几何重绘、品牌图标换肤、详细日志增强与安卓 Root 模式（`v0.1.24`）- 【已完成】
- **2026-12-24 `v0.1.24` 香橙派 3B 协同开发 + 深度审查修复 10 项隐患**：
  - **首页立方体内构重绘（`StructuralStudyArt.tsx`）**：移除透视畸形的双折页图形，改用与外立方体完全平行的等轴基向量数学计算嵌套核立方体、中心投射线与对称面心标记，保证严格左右对称与等轴平行性。
  - **品牌图标换肤弹窗与设置页精简（`SkinPickerModal.tsx`、`Sidebar.tsx`、`Settings.tsx`）**：点击桌面侧栏或移动端抽屉头部方形 App 图标即可唤起 4 皮肤选择器（含移动端原子历史栈衔接与返回键支持）；移除设置页中重复的皮肤选择与深浅色切换，仅保留语言选项。
  - **详细日志模式升级（`monitor/logs/*`、`commands/logs.rs`、`ipc.ts`、`main.tsx`、`Logs.tsx`）**：详细模式下放宽限流至 `800/s`、`WARN`/`ERROR` 永不折叠去重、文本日志附带 `#<seq>` 与结构化环境快照横幅；诊断包新增脱敏 `bug_report_summary.md`；前端自动捕获未处理 JS 异常与失败/慢 IPC（`>1500ms`，防递归且严密脱敏）；日志页新增录制状态徽标、「仅看错误/告警」快捷筛选与一键复制排错摘要。
  - **安卓端 Root 透明代理模式（参考 `2dust/v2rayNG` PR #5812）**：零额外 APK 体积复用已内置 16 KB 对齐的 `libsingbox.so` 创建 `novatun0` 并经 `iptables`/`ip6tables` + 路由表 `2024` 接管全系统流量（DNS 53 防 `netd` 泄漏、IPv6 关闭时 `icmp6-adm-prohibited` 防直连泄漏、OOM 守护、`/proc/<pid>/cmdline` 防 PID 复用误杀、`hidepid=2` 下网卡状态回退防误断）；支持与标准 `VpnService` 互斥切换、Root 状态重测与一键清理路由残留。

### 阶段 P30：`v0.1.25` 安全加固 Wave 1–4（旧编号 WP-01 ~ WP-16）- 【已完成，v0.1.25 已发布】
- **Wave 1–3**：CI `pipefail`/here-string 与最小权限 + Node 24 Actions（WP-01）；深链确认后入库（WP-02）；局域网共享强制认证后端与生成器（WP-03）；运行时配置私有写入/Windows ACL/停核清理（WP-04）；SQLite 节点 JSON 与订阅 URL AES-256-GCM 加密（WP-05）；Minisign 0.12 方案 A Fail-Closed 更新验签与签名工作流（WP-06）；订阅默认仅 HTTPS 与 HTTP 显式确认（WP-08）；有效运行时配置与诊断包统一 JSON/YAML 结构化脱敏（WP-09）；Release `panic = "unwind"` 恢复 `catch_unwind` 与代理还原钩子（WP-10）；规则集版本 commit 与 SHA-256 钉扎（WP-12）。
- **Wave 4**：补齐设置页桌面/移动局域网认证 UI、告警横幅与双向 i18n（WP-03 UI）；校正 NaiveProxy / Tailscale / Tor 能力表与文档口径并增加校验单测（WP-07）；补齐 `CoreStatusInfo.supports_clash_api` 及 Dashboard / Connections / Proxies 的独立 Xray 提示（WP-11）；清理未使用的 `lucide-react` 并同步手册、规划、许可证与 README（WP-13）；补齐 `deepLinkConfirm.test.ts` / `lanAuth.test.ts`、`windows-latest` ARM64 `cargo check` CI 任务与 `RELEASE_CHECKLIST.md`（WP-14）；新增 `CORE_SOURCE_OFFER.md` 并随 Release 产物发布及哈希签名（WP-15）；正式记录桌面 TUN 整应用提权架构限制（WP-16）。
- **正式已知架构限制（WP-16）**：Windows 与 macOS 暂未内置独立最小权限 TUN Helper 服务，启用 TUN 模式会以管理员/root 权限重启完整主程序；如需普通用户运行，请使用系统代理模式。

### 阶段 P31：`v0.1.25` 后续安全加固（随 `v0.1.26` 发布，WP-01 ~ WP-11）- 【已完成】
- `v0.1.25` 正式版（`6662b48`）已发布；以下为针对发布后复审意见的独立工作包状态（与 P30 历史编号相互独立）：
  - [x] **WP-01**（`029e6c0`）：迁移完成后删除明文预加密备份 — Windows `cargo` 门禁已通过。
  - [x] **WP-02**（`3cd0052`）：加密设置表 `allow_lan_password` 与 `clash_api_secret` — Windows `cargo` 门禁已通过。
  - [x] **WP-03**（`54576d2`）：OS keyring Fail-Closed（仅 debug/test 且显式设置 `NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1` 才允许文件回退）及 macOS `security -i` stdin 消除 `argv` 密钥 — Windows `cargo` 门禁已通过；**macOS Keychain / Linux Secret Service 真机待签收**。
  - [x] **WP-04**（`c19d1ce`）：启动与崩溃恢复中止时清理陈旧运行时配置 — Windows `cargo` 门禁已通过。
  - [x] **WP-05**（`9fbcd71`）：深链订阅确认绑定一次性服务端票据（TTL 与取消） — Windows `cargo` 与前端门禁已通过。
  - [x] **WP-06**（`22ac1bc`）：客户端下载并按 `rulesets.lock.json` 校验规则集 SHA-256 与字节大小后仅向 `sing-box`/`mihomo` 传入本地文件，自定义 `ruleset_mirror_base` 同样 Fail-Closed — Windows `cargo` 门禁已通过。
  - [x] **WP-07**（`ca8889e`）：发布工作流钉扎 `minisign-0.12-linux.tar.gz` 官方 SHA-256（解压与使用 `MINISIGN_SECRET_KEY` 前 Fail-Closed） — 已提交，**待下次 Tag 发布实跑验证**。
  - [x] **WP-08**（`75406d4`）：Windows 签名时间戳切换 HTTPS（`https://timestamp.digicert.com`）并更新 `RELEASE_CHECKLIST.md` — 已提交；**桌面签名 Secrets 与 `REQUIRE_DESKTOP_SIGNING=true` 待所有者配置，真机验收项待签收**。
  - [x] **WP-09**（`81ba37a`）：对齐 `USER_MANUAL.md`、`PROGRESS.md`、`PLAN.md` 与当前实现（核查 `README.md` 无矛盾） — 已完成。
  - [x] **WP-10**（`f07c6f0`）：对齐订阅 UA、私网订阅环境变量限定测试、TLS `insecure` 警告与 Android `android:allowBackup="false"` — Windows `cargo` 与前端门禁已通过；**正式 APK 清单待拆包检查**。
  - [x] **WP-11**（`7cbb8dc`）：核对 WP-01 ~ WP-06 单元测试、CI 新增非默认桌面架构 `cargo check`（`rust-macos-intel-check`: `x86_64-apple-darwin`）；本机前端门禁（`pnpm lint` / `tsc --noEmit` / `vitest` 15 文件 67 用例 / `vite build`）与 Rust 门禁（`cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` / `cargo test -- --test-threads=4` 248 passed, 0 failed, 1 ignored）全部通过 — **待推送后 GitHub CI 实跑**。

### 阶段 P32：`v0.1.26` 复审残留、节点选择对齐与 v10 墨稿皮肤（随 `v0.1.27` 发布）- 【已完成】
- 合并 PR #3：自定义 GeoSite/GeoIP 规则集由客户端下载并按 SHA-256 sidecar 校验；规则集下载复用订阅路径的私网 / DNS 防护；遗留不匹配 `master.key` 在密钥库已有主密钥时删除；运行时配置预览改为只读缓存；HTTP 深链确认由后端强制执行。
- 合并 PR #5：自动规划启动后把实际节点写回 `active_node_id`；无法解析的陈旧选择按未设置回退；Dashboard / Proxies / Subscriptions 同步该回退；连接中修改首选内核或端口回退时提示需要重启；日志页有效运行时配置优先读取正在运行内核的落盘文件。
- 合并 PR #4：新增 `v10-clean`（v10 墨稿）皮肤，其他既有皮肤保持可用。

### 阶段 P33：更新器 TUN/镜像修复与全套交互/UI 打磨（随 `v0.1.28` 发布）- 【已完成】
- 更新器与代理认证修复（`1d45cd8`）：规避 TUN 模式启动竞态并支持短暂等待启动中内核；优化更新代理地址构造（优先本地代理端口、正确编码 `allow_lan` 认证凭据并在报错中脱敏）；为校验和下载增加 `gh-proxy.com` / `ghfast.top` 镜像回退并严格强制 Ed25519 Minisign 验签。
- 日常操作顺手度与全局快捷键（`813badb`）：仪表盘支持点击复制 `:port` 与实时运行时长徽标；节点页与快捷切换面板支持一键选最快节点、按延迟排序与自动定位；补充 `Ctrl/Cmd+1..7`、`Ctrl/Cmd+K`、`/` 与 `Escape` 全局快捷键；活跃连接支持暂停轮询、排序与点击复制主机；日志页移动端 3 键同行布局与警告/错误计数徽标；设置页增加加密数据库备份入口。
- 全局通知栈、动效与七大页面 UI 全面打磨（`5a60886`）：上线统一全局 Toast 通知栈与快捷键说明窗；为 `<dialog>` 模态框与抽屉补齐 top-layer 入场动效与 `prefers-reduced-motion` / `forced-colors` 适配；全页面完善空状态引导、筛选重置、IME 安全回车确认、移动端来源筛选条、日志警告/错误行着色及设置页分区快速跳转；补齐日志页残留英文短标签的中英对称汉化。

### 阶段 P34：香橙派 ARM64 兼容与 `v0.1.28` 三端实测体验收口（随 `v0.1.29` 发布）- 【已完成】
- Linux ARM64 构建基线降至 Ubuntu 22.04（`GLIBC 2.35` 容器），并在 `build-linux` 与 `build-linux-arm64` 中新增 Fail-Closed `GLIBC <= 2.35` 兼容门禁，解决香橙派 3B 等 Ubuntu 22.04 ARM64 设备无法启动的问题。
- 移动端 Toast 调整至顶栏下方并适配自上而下入场动效，避开 Android 13/14 左下角系统剪贴板预览浮窗遮挡。
- 活跃连接页新增 `formatConnectionChains` 映射，将节点 UUID 解析为可读节点名、标准化 `DIRECT`/`REJECT`，并支持按节点名搜索。
- 检查更新提速：新增轻量元数据快速超时客户端（connect 5s / total 10s），`SHA256SUMS.txt` 与 `.minisig` 改为 `tokio::join!` 并行拉取，取消官方通道失败后的重复阻塞等待，且仅在检测到新版本时预取校验和（安装阶段仍严格强制 Minisign Fail-Closed 验签）。
- 修复 Android `NovaProxyVpnService` 沙箱根目录校验遗漏 `dataDir` 导致的 `Rejected out-of-sandbox hev log file path` 警告，并清理本地 3 条已合并的 `p11/*` 旧分支引用。

### 阶段 P35：香橙派 Linux 便携包自发现、启动状态防闪现与平台化遥测建议（随 `v0.1.30` 发布）- 【已完成】
- 便携包内核目录解析（`src-tauri/src/lib.rs`）：新增 `resolve_cores_dir_from_candidates` 与 `dir_has_core_binary`，优先查找可执行文件同级 `resources/cores` / `cores`，再回退系统 `resource_dir` 与开发目录，确保 Linux/Windows 便携包解压即识别内置 `sing-box` 且不被空目录遮蔽。
- 仪表盘启停状态防闪现（`src/lib/listHelpers.ts`、`src/pages/Dashboard.tsx`）：将单一 `busy` 布尔值升级为显式操作意图 `pendingOp`（`starting` / `stopping` / `updating`）并结合内核真实生命周期解析展示态，根治启动尾声短暂闪现「正在停止内核…」与停止尾声闪现启动中的问题。
- 遥测慢启动建议平台化（`src-tauri/src/monitor/telemetry.rs`）：新增 `slow_startup_suggestion(os)`，仅在 Windows 提示 Windows Defender 排除目录，Linux/macOS/Android 展示对应规则集缓存、存储 I/O 或后台省电策略建议。

### 阶段 P36：Windows 独立 TUN 权限服务与 Android 分应用代理 / 下拉快捷磁贴（随 `v0.1.31` 发布）- 【已完成】
- **Windows `NovaProxyHelper` 独立提权服务**：新增 `novaproxy-helper.exe`（安装于仅 `SYSTEM` + 管理员可写的 `%ProgramData%\NovaProxy\helper\`）、核级 DACL 加固的本地命名管道 `\\.\pipe\novaproxy-helper-v1`、流式日志与断连 EOF 自动回收 `JobObject`，主程序全程保持普通用户权限免 UAC 切换 TUN 且不阻塞覆盖升级；设置页与提权弹窗支持一键安装/同步/卸载并保留管理员重启回退。
- **Android 分应用代理（Per-App Proxy）**：新增 `AndroidProxyAppMode`（`all` / `bypass` / `only`）及包名规范化与自排除，同时生效于免 Root `VpnService` 与 Root 透明代理 `iptables/ip6tables` UID 规则；新增 `AndroidPerAppModal`（搜索、系统应用过滤、已选置顶与白名单空选提醒）。
- **Android 系统下拉快捷磁贴（Quick Settings Tile）**：新增 `NovaProxyTileService` 与矢量图标 `ic_qs_novaproxy`，支持副标题显示当前节点、后台存活静默启停、Android 14+ `PendingIntent` 安全唤起及 3.5s 断开兜底回收。

### 阶段 P37：四批新功能扩展（桌面小组件与实时网速通知 / 流量统计与 macOS Helper / 场景分流 / 出口体检与规则模拟器，随 `v0.1.31` 发布）- 【已完成】
- **阶段 1（`3702214`）Android 桌面小组件 & 前台通知栏实时网速**：新增 `NovaProxyWidgetProvider`（non-exported `NovaProxyWidgetActionReceiver` 防伪造广播、2×1/3×1 浅深色自适应背景），改造 `NovaProxyVpnService` / `NovaProxyRootService` / `NovaProxyTileService` 支持单色 `ic_qs_novaproxy` 小图标、`setOnlyAlertOnce(true)`、实时 `↑/↓` 速率、独立 Xray 优雅降级、一键「断开」Action（3.5s 守护兜底）与息屏省电降频；新增插件命令 `update_traffic_notification` 并重生成 permissions/schemas。
- **阶段 2（`ab9943a`）每日 / 每月流量统计面板 & macOS LaunchDaemon TUN Helper & 跨版本自更新单测**：新增迁移 `003_traffic_stats.sql`、`storage/db/traffic.rs`、`monitor/traffic_stats.rs`（内存聚合 + 30s 及停核/退出前批量刷盘 + 重启防负值/防翻倍）与 `TrafficStatsCard.tsx`（7/30 天 SVG 堆叠柱状图、订阅配额对照、清空确认）；补齐 macOS `com.novaproxy.helper` LaunchDaemon（Unix Domain Socket + peer UID 校验、`libc::signal` 优雅停服、`osascript` 安全转义安装/卸载、CI/Release 编译与条件签名）；补充跨平台资产匹配、非 semver 拒绝与 Minisign Fail-Closed 边界单测并更新 `RELEASE_CHECKLIST.md`。
- **阶段 3（`5f98835`）按场景分流独立策略组（默认关闭）**：`RoutingSettings` 新增 `scene_routing_enabled`（默认 `false`）与 `scene_groups`（预设 AI/流媒体/常规代理 + 自定义场景），关闭态零改动；开启态支持 `sing-box`（Block 场景直接输出 `action: reject`，零 `type: block` outbound）、`mihomo`（`type: select` 代理组）与 `Xray`（静态解析目标）；支持 Clash API 单场景热切（`switch_scene_group_target`）；新增 `SceneRoutingPanel.tsx` 并扩展 `AddRuleModal.tsx`。
- **阶段 4（`52b8329`）节点一键「真实出口体检」 & 分流规则模拟器（均默认关闭）**：`AppSettings` 新增 `exit_check_enabled` 与 `rule_simulator_enabled`（均默认 `false`，切换不标脏核心配置）；新增 `monitor/exit_check.rs`（可取消、复用当前运行代理或临时核、并行 HTTPS 探测出口 IP/ASN 与 5 大 AI/流媒体服务 + 可选 3 MiB 下载吞吐，不落盘出口 IP）与懒加载 `NodeExitCheckModal.tsx`；新增纯本地零网络 `generator/rule_simulator.rs`（复用 `cn_ip` 与 `regex`，诚实输出 GeoSite/GeoIP caveats）与 `RuleSimulatorPanel.tsx`。

### 阶段 P38：全栈深度捉虫、提权与防泄漏加固及三台 Android 真机验收（随 `v0.1.31` 发布）- 【已完成】
- **提权 Helper 安全加固与生命周期防卡死**：收紧 `validate_helper_config`（拦截 `sing-box` `log.output` / `cache_file.path` / `external_ui` 与 `mihomo` `external-ui` / 绝对路径 provider 及符号链接/硬链接穿越）；修复 macOS Unix Socket 绑定权限窗口、hardlink/TOCTOU 与 `kill_process_group(0)` 隐患；修复取消安全 IPC 与 Helper 托管子核异常退出同步。
- **Android 防 DNS/IPv6 泄漏与 Root 透明代理实机修复**：VpnService 切至虚拟 TUN DNS（`172.19.0.2` / `fdfe:dcba:9876::2`）并在 Android 端阻断对其 TCP/853 DoT 探测，彻底拦截 Android 9+ 机会性 Private DNS 旁路与 Android 7–11 IPv6 泄漏；Root 透明代理 TUN 桥切至 `stack: "system"` + `default_mark: 0x2025` + `ip rule 5009`（修复裁剪版 `libsingbox.so` 无 `gVisor` 启动崩溃），补齐 `netd`/`AID_DNS`（UID `0`/`1051`）端口 53/853 拦截并全 Root 模式自动关闭运行时 Fake-IP 防止 `netd` 缓存污染；修复桌面小组件 Android 10–15 后台唤起（BAL）与后台通知栏停止状态同步。
- **核心路由、并发状态机与前端打磨**：修复节点真实出口体检在 `Direct`/`Rule` 下复用主核串链路问题；修复 Mihomo 场景 `Direct`/`Block` 初始态无法热切与规则模拟器 `ipv4_only`/排序口径偏差；修复删除订阅数据库锁死、流量统计跨午夜与清空并发竞态；修复 `TrafficStatsCard` / `NodeExitCheckModal` / `SceneRoutingPanel` / `RuleSimulatorPanel` 异步竞态、缺失文案、裸 HSL 回退与窄屏 `AndroidPerAppModal` 排版；经 Redmi 12C（Android 16 Magisk）、Redmi K50（Android 14 非 Root）与 Samsung S10+（Android 14 KernelSU Next）三台真机完整实测。

### 阶段 P39：无头 Linux CLI、深度架构重构、低功耗事件驱动与多端验收（随 `v0.2.31` 发布）- 【已完成】
- **无头 CLI 与跨端迁移能力**：新增独立 `novaproxy-cli`（零 GUI 依赖、TUI 终端仪表盘、Docker Compose 支持、systemd 集成、加密备份迁移、策略组管理、规则集缓存、离线/在线目标诊断 `diagnose` 与幂等路由预设模板 `rule preset`），并支持 F-Droid Lite 安卓商店变体构建。
- **深度重构、低功耗改造与原生加固**：拆解核心管理器/规则集/前端页面巨型文件，缩减并 RAII 封装 34 处原生平台 `unsafe` 句柄与 SQLite `query_only` 快照完整性校验；核心停止态改用事件驱动零轮询，补齐跨进程订阅变更唤醒（Linux/macOS Unix Socket + Windows 私有令牌回环唤醒）与桌面可见性防冻结。
- **多端深度捉虫与发版前真机闭环验收**：修复被动健康告警跟进复测、订阅启动失败有限重试与单订阅编辑清退避、Android 通知栏/快捷磁贴/小组件节点名同步清理、桌面窗口系统唤醒自愈、策略组模拟与 UUID 子域名诊断、CLI `config set` 空 DNS 防呆，以及 Windows `novaproxy-cli up` 后台守护进程继承调用方标准句柄导致管道挂死问题；通过 GitHub Actions 6/6 CI、本机 Windows、香橙派 3B ARM64（三核与双核中继）及 Redmi 12C / Samsung S10+（VPN 热切 + KernelSU Root 透明代理）多端实测验收。

### 阶段 P40：全栈可信度加固、双原创插画皮肤、安全升级与多轮深度捉虫（随 `v0.2.32` 发布）- 【已完成】
- **7 套皮肤体系与全量可读性打磨**：新增原创插画皮肤「星穹海图」（`celestial-atlas`）与「青绿岚卷」（`jade-landscape`），升级默认皮肤「建筑彩铅素描」插画装饰并统一 7 套皮肤类型化资源注册表；全 7 皮肤 308 组浏览器矩阵（294,996 标签）与原生 Edge WebView2 引擎实测 0 溢出、修补多处悬停/停用状态文字对比度至 WCAG AA 以上。
- **大陆无代理冷启动与运行态可信度（P0）**：去除 Mihomo 冗余外部 GeoX 预拉，规则模式 2 秒预算内降级基础分流秒启并通过运行中代理后台补齐；贯通 Rust/CLI/IPC/GUI 展示分流完整度与「重启并应用」入口（绝不静默断网）；连接监控打通失联错误态、保留同实例过期快照并锁定断开操作、合并并发 `/connections` 读取；启动耗时四段拆解并移除低依据系统防护放宽建议，统一全链路敏感信息脱敏契约测试。
- **安全升级、订阅预览、离线断言与三轮深度捉虫（P1/P2 + 阶段 12–15）**：内核更新前先用候选核预检真实主核/中继配置并在换入失败时按摘要校验自动回滚上一版；手动订阅更新仅高影响变更触发确认预览并带修订号防竞态；规则模拟器内新增默认关闭的纯离线路由预期断言（`rule expect`）；优化常规规模配置生成性能（200–2,000 节点提速 4.8%–15.9%）并补齐三核意图一致性矩阵、Android VPN/Root 双服务生命周期共测与 CI 闭网/JVM/Chromium 缺口；三轮深度捉虫实证修复 25 项可复现并发、解析、系统代理、备份、Helper 帧边界、深链与前端异步竞态缺陷，经 Windows 11 原生 Tauri + NSIS 覆盖安装、Samsung S10+（Android 14 KernelSU VPN/Root）及香橙派 3B ARM64 全量闭环实测。

### 阶段 P41：v0.2.32 交接审查 6 项定向补丁与全平台 CI 修复（随 `v0.2.33` 发布）- 【已完成】
- **CI、状态竞态与输入安全边界**：CI 升级 `playwright-core@1.66.1` 修复 `ubuntu-latest`（Ubuntu 26.04）Chromium 安装与浏览器回归；仪表盘停止路径对齐启动路径核对会话 `instance_id`，丢弃被更新运行会话取代的过期停止结果；`normalize_subscription_for_save` 统一接入 `validate_subscription_url_with_options`，使 GUI 订阅保存、编辑与导入与 CLI/深链/备份口径一致地拦截私网、回环及元数据地址（保留 `local://` 例外）。
- **监督器清理、版本探测与预览票据健壮性**：监督器 `wait()` I/O 错误分支补齐按实例代次核对后的 `cleanup_runtime_configs()` 凭据擦除且不误删新会话文件；`CoreUpdater` 抽出 `resolve_current_version` 优先探测磁盘实际运行二进制（用户目录 → 捆绑目录），仅缺失或失败时回退 `cores.lock.json`；订阅刷新预览票据 `take()` 改为先判过期与修订号再消费，允许有效期内因修订号不匹配失败后重试且成功应用严格一次性。

### 阶段 P42：热切换无感保流、提权竞态、移动端接管分流与备份容错加固（随 `v0.2.34` 发布）- 【已完成】
- **运行态广播解耦与提权服务抢占保护**：将节点手动热切、故障转移及内核日志告警切换至纯界面详情广播（`on_runtime_detail`），并将系统代理与 Android 隧道自动恢复收敛至专用后台自愈回调（`on_auto_recovered`），根治手机热切误拆隧道、正常启动双次建连及桌面未重启设置提前串改系统代理；Windows 与 macOS 提权服务收紧为在释放活跃槽位与回写 `Stopped`/`Exited` 前完成运行时目录擦除与归属还原。
- **Android 首页模式对齐、多订阅链隔离与跨端边界加固**：Android 首页在 Root 透明代理下跳过 `VpnService` 授权、未开启全局接管时保留仅启动本地端口入口、已连接态切模式统一走 `coreRestart` 保留故障转移状态；订阅合并与批量导入优先在同批次内将唯一前置节点名绑定为稳定 ID；加密备份导出前自动清洗控制字符、规范化 `LOCAL://` 前缀、清理悬空前置引用并分流导出/导入错误文案；补齐 macOS 热插拔网卡系统代理增量基线扩展与 CLI `run` 子进程退出码防 8 位截断。

### 阶段 P43：Windows TUN 启动提速与 Android Root 孤儿拆网及日志上限加固（随 `v0.2.35` 发布）- 【已完成】
- **Windows 桌面 TUN 启动与热切换响应加速**：将 `listener_ready` 单次本地回环连接探测收紧至 `150 ms` 上限消除 Windows Winsock 未监听端口的 SYN 重传卡顿；`sing-box` TUN 启动时在 `mixed-in` 就绪后仅对 Clash API 作 `350 ms` 同步快探，慢 `PostStart` 路径直接发布 `Running` 并将 Selector Guard 与场景组对账移至绑定 `(instance_id, 初始活跃节点, stop_notify)` 的后台任务完成；直连模式跳过全部冗余 Clash API 同步/停机前查询，放宽 `reconcile_startup_selector` 单次请求超时至 `1000 ms`，并将 Windows 提权服务抢占轮询间隔降至 `15 ms` 及优化临时目录覆写刷盘；实测桌面冷启耗时由 11–22 秒降至 0.78–1.28 秒且零超时失败。
- **Android Root 模式防断网与日志防爆盘（3 项 P0）**：将 Root TUN 桥接 `libsingbox.so` 日志等级收敛为 `error`/`fatal`，杜绝按连接输出 `info`/`debug` 导致 `tun-bridge.log` 暴涨至数 GB；补齐应用层目录级 `unlink` 清理及 Root 侧启动/30 秒巡检/停机三处 `> 2 MiB` 自动截断与删除；升级 `oomguard` 守护在规则就绪后挂载，检测到主应用或桥接进程异常退出后 2 秒内自动 `exec teardown-root-tun.sh` 拆除 `iptables`/`ip rule`/`novatun0`（并校验 `$OOM_PID != $$` 避免拆网时自杀），同时在 `AndroidVpnPlugin.load()` 增加冷启动孤儿残留自动自愈（已在三星 S10+ 真机面对真实 1.87 GB 孤儿残留实测清零），补充 `RootProxyManagerTest` 单元测试。

### 阶段 P44：移动端专属琉璃微光皮肤与全栈 P0/P1 响应速度及稳定性治理（随 `v0.2.36` 发布）- 【已完成】
- **移动端专属皮肤收口与渲染预算优化**：将「琉璃微光（`translucent-mist`）」严格限定为移动端（Android / iOS）专属与默认皮肤，桌面端恢复默认建筑手绘皮肤并对旧配置静默降级、清理桌面冗余资源；保留固定顶栏/底栏/弹窗真实毛玻璃，将滚动卡片收敛为高透拟玻璃纯底并移除固定背景附件与待机波浪重绘，确保中低端机滚动满帧。
- **核心生命周期、预检缓存与状态一致性加固**：修复监督器停止唤醒锁竞争死锁与 `sing-box` TUN 延迟 Clash API 守卫竞态，升级内核配置预检缓存至 v2（绑定规则集变更、Mihomo 密钥归一化与提权服务核心摘要并在失败时回退实时校验）；新增跨会话单调递增 `status_seq` 并统一仪表盘状态源，根治连点启停/热切换状态回弹与路由模式切换失败后未回滚问题。
- **冷启动、IPC 并发、桌面 TUN 热切与 Android 后台链路全面提速**：Windows 服务状态查询改为原生 Win32 SCM API、短时缓存提权服务心跳与核心哈希并按需失效；前端并发只读 IPC 去重、按端隔离跨端监听与检测、拆分实时网速/时长叶子组件、改为按视口单树挂载并按需门控 `core://log` 推送；SQLite 启用独立只读 WAL 连接并缓存加密器、异步化遥测与流量落盘；常态无热点桌面 TUN 切换域名节点走 Clash API 毫秒热切，非 LAN 开关系统代理不再误脏配置，Windows 系统代理兼容 `REG_EXPAND_SZ`；Android 通知栏/小组件降频并缓存系统对象、停服桥接 Rust 直接停核且冻结看门狗缩至 `1.2 s`，Root 分应用规则改为单次 `su` + `iptables-restore --noflush -w` 原子导入。
