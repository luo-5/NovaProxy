# NovaProxy CLI 设计与实现规范（Linux 优先 · 跨平台无头架构）

> **文档用途**：本规范面向开发与实现执行方（如 GPT-6.3 Astra High），作为为 **NovaProxy** 新增命令行版本（`novaproxy-cli`）的**单一事实来源（Single Source of Truth）**。文档已结合当前仓库（基线 `master @ 4f01548`，版本 `0.1.31`）的真实代码结构、安全约束、开源协议合规与 CI/Release 门禁编写，可直接照此分阶段落地。

---

## 1. 产品定位与不可违背的红线

### 1.1 目标定位
为 NovaProxy 提供一个**原生、零桌面图形库依赖、开箱即用、兼顾交互体验与脚本自动化**的 CLI 版本（二进制名 `novaproxy-cli`），重点覆盖以下 Linux 高频场景：
1. **无头 Linux（VPS / SSH / 香橙派 / 树莓派 / WSL2 / Docker）**：无需安装 `libwebkit2gtk` / `libgtk-3` / X11 / Wayland / D-Bus 桌面密钥环即可直接运行、拉取订阅、启动代理或注册为 `systemd` 服务。
2. **桌面 Linux（Ubuntu / Arch / Fedora 等）**：默认与桌面 GUI 共享同一份 `~/.local/share/NovaProxy/novaproxy.db` 与 OS Secret Service（`secret-tool`），终端操作与 GUI 状态无缝衔接。
3. **开发与运维工作流**：支持 `eval "$(novaproxy-cli env)"`、`novaproxy-cli run -- curl ...`、无参模糊切节点、`novaproxy-cli tui` 终端仪表盘、全命令 `--json` 结构化输出、`bash/zsh/fish` 自动补全。
4. **跨平台编译**：以 Linux 为第一公民（Unix Socket、`SO_PEERCRED`、`setcap`、`systemd`），同时确保在 macOS 与 Windows 上也能干净编译并通过完整单元/IPC 测试。

### 1.2 项目红线（严禁触碰）
- **暂不升版本号、不打 `v*` Tag、不触发 Release 构建**（任何 `v*` Tag 推送都会自动触发 `.github/workflows/release.yml`）。
- **零破坏现有 GUI / Android / Windows / macOS 构建**：`src-tauri/Cargo.toml` 默认启用 `gui` 特性，现有的 `pnpm tauri build`、`pnpm tauri android build`、`cargo test --lib`、`cargo clippy --all-targets -- -D warnings` 与 245 项已有 Rust 测试必须 100% 保持通过。
- **严禁破坏 GUI 生产版 Keyring Fail-Closed**：`ci.yml` 中的 `Assert Release Builds Keep Keyring Fail-Closed` 门禁与 `storage::secrets` 中 GUI 禁止静默降级明文 `master.key` 的策略必须原样保留（详见第 3 节）。
- **严守 MIT 协议与依赖合规**：NovaProxy 保持标准 **MIT License**。新增任何 Rust 依赖**仅允许 MIT / Apache-2.0 / BSD / ISC / Zlib 等宽松许可**，严禁引入 GPL / AGPL / LGPL / MPL / Commons Clause 依赖；新增第三方组件需同步记录到 `docs/THIRD_PARTY_LICENSES.md`。
- **严守默认简洁与测速口径统一**：
  - `scene_routing_enabled`、`exit_check_enabled`、`rule_simulator_enabled` 默认值仍为 `false`（CLI 中只有用户主动调用 `scene enable` / `node check` / `rule test` 时按规则执行或提示启用，不得静默改写默认值）。
  - 节点测速复用现有 `monitor::latency`（Clash API `/proxies/{tag}/delay` 优先，Mihomo 启用 `unified-delay: true`），严禁另写一套不一致的冷连接测速逻辑。
- **Linux GLIBC 门禁**：Linux 发布产物（含 `novaproxy-cli`）必须在 Ubuntu 22.04 环境构建并通过 `GLIBC <= 2.35` 校验，且 `novaproxy-cli` 不得动态链接任何 GTK / WebKit / X11 / Wayland / AppIndicator 共享库。
- **不打印/不落盘明文凭据**：CLI 日志、错误输出、`config show`、`node show`、`config preview`、`doctor` 默认必须对订阅 Token、节点密码/UUID/私钥、Clash API Secret、代理密码做脱敏（复用 `parser::redact_url_query`、`system::mask_url_sensitive_params`、`monitor::sanitize_config_text`、`monitor::sanitize_log_message`）。

---

## 2. 现有代码架构与零 GTK 无头解耦方案

### 2.1 现有依赖盘点（已核实）
通过全库排查，`src-tauri/src/` 中除 `src/lib.rs` 和 `src/commands/*` 外，核心后端模块（`core/`、`generator/`、`model/`、`monitor/`、`parser/`、`storage/`、`system/`）仅有 **2 处** 与 GUI/Tauri 强耦合：
1. `src-tauri/src/monitor/traffic_stats.rs`（约 L220）：`start_loop` 内调用了 `tauri::async_runtime::spawn(async move { ... })`。
2. `src-tauri/src/parser/qrcode.rs`：非移动端导入了 `image` 和 `rqrr`（仅用于 PNG 生成、图片解码和桌面截屏扫码）；而 `qrcode` 本身是纯 Rust，可直接保留用于终端 Unicode 二维码渲染。

### 2.2 `src-tauri/Cargo.toml` 特性拆分方案
采用 **单 Crate 可选 Feature 解耦**（避免拆 Cargo Workspace 引发 `tauri android build`、`ts-rs` 路径、`Swatinem/rust-cache` 震荡）：

```toml
[features]
default = ["gui"]
gui = [
    "dep:tauri",
    "dep:tauri-plugin-shell",
    "dep:tauri-plugin-android-vpn",
    "dep:rqrr",
    "dep:image",
    "qrcode/image",
]
cli = [
    "dep:clap",
    "dep:clap_complete",
    "dep:ratatui",
    "dep:crossterm",
]
```

**关键细节校验**：
1. `tokio` 增加 `"signal"` 特性（用于异步处理 `SIGINT` / `SIGTERM` / `SIGHUP`）：
   ```toml
   tokio = { version = "1.41", features = ["rt-multi-thread", "macros", "net", "process", "sync", "time", "io-util", "fs", "signal"] }
   ```
2. `tauri`、`tauri-plugin-shell`、`tauri-plugin-android-vpn` 全部标为 `optional = true`：
   - 注意 Android 端不启 `tray-icon`、桌面端启 `tray-icon`：在 `[dependencies]` 声明 `tauri = { version = "2.1", optional = true }`，在 `[target.'cfg(not(any(target_os = "android", target_os = "ios")))'.dependencies]` 中同样保持 `tauri = { version = "2.1", features = ["tray-icon"], optional = true }`，`rqrr = { version = "0.8", optional = true }`，`image = { version = "0.25", default-features = false, features = ["png", "jpeg", "bmp", "webp"], optional = true }`。
   - 注意 `qrcode/image` 在 Android 目标下不要破坏 Android 构建：建议将 `qrcode` 在 `[dependencies]` 保持 `features = ["svg"]`，而在桌面目标下不再强绑 `qrcode/image` 或新增内部 feature（如避免 Android `gui` 误拉 `image`！**重要避坑**：Android 目标没有 `[target.'cfg(not(android))']` 下的 `image` 依赖，因此 `gui` 特性列表里**不能**无条件写 `"dep:rqrr", "dep:image", "qrcode/image"`，否则 `cargo clippy --target aarch64-linux-android` 会报 feature 依赖缺失！）。
   - **正确写法**：
     - 保持 `rqrr`、`image` 仍在 `[target.'cfg(not(any(target_os = "android", target_os = "ios")))'.dependencies]`，并标记 `optional = true`；
     - 在 `[features]` 中使用弱语法或目标安全写法：
       - `gui = ["dep:tauri", "dep:tauri-plugin-shell", "dep:tauri-plugin-android-vpn", "dep:rqrr", "dep:image", "qrcode/image"]` 会在 Android 上因 target-specific dep 仍解析成功吗？**务必实测 `cargo check --target aarch64-linux-android --lib`**！若 Cargo 报 `image` 仅在部分 target 定义，则使用 `image` / `rqrr` 放在 `[target.'cfg(not(any(target_os = "android", target_os = "ios")))'.dependencies]` 且 `qrcode` 保留 `default-features = false, features = ["svg"]`，将 `qrcode/image` 仅通过 `desktop-gui` 或保持 `gui` 时验证 `cargo metadata` 在 Linux/Windows/Android 均无报错；或者更简单干净：`image` 和 `rqrr` 属于纯 Rust、零系统 C 库依赖（`image` 仅开了 `png/jpeg/bmp/webp`），但如果追求 CLI 体积极致精简（减少 ~1.5 MB），可通过 `gui-desktop` 或验证 Cargo target-gated optional dep 行为后再锁定。
3. 二进制目标声明：
   ```toml
   [[bin]]
   name = "novaproxy"
   path = "src/main.rs"
   required-features = ["gui"]
   test = false

   [[bin]]
   name = "novaproxy-helper"
   path = "src/bin/novaproxy-helper.rs"
   test = false

   [[bin]]
   name = "novaproxy-cli"
   path = "src/bin/novaproxy-cli.rs"
   required-features = ["cli"]
   test = false
   ```
4. 新增 CLI 依赖（全部纯 Rust、MIT / Apache-2.0、零 C 依赖）：
   ```toml
   clap = { version = "4.5", features = ["derive", "env", "wrap_help"], optional = true }
   clap_complete = { version = "4.5", optional = true }
   ratatui = { version = "0.29", default-features = false, features = ["crossterm"], optional = true }
   crossterm = { version = "0.28", optional = true }
   ```
   > 若有版本约束冲突，使用最新兼容的 4.x / 0.28+ / 0.29+ 版本，并在引入后用 `cargo metadata` 复核全部新增传递依赖的许可证。

### 2.3 `src-tauri/build.rs` 条件跳过 `tauri-build`
- 仅在 `std::env::var_os("CARGO_FEATURE_GUI").is_some()` 时执行图标拷贝与 `tauri_build::try_build(attrs)`。
- **收益**：在无头 Linux 机器或 CI 中构建 `cargo build --release --no-default-features --features cli --bin novaproxy-cli` 时，**无需先执行 `pnpm build` 生成前端 `dist/` 目录，也无需生成 Tauri 上下文资源**，真正做到纯 Rust 极速编译！

### 2.4 现有模块的最小侵入改动
1. **`src-tauri/src/monitor/traffic_stats.rs`**：
   - 将后台循环主体抽为 `pub async fn run_loop(&self, core_manager: CoreManager)`（或保留 `start_loop` 签名不变，内部使用 `#[cfg(feature = "gui")] tauri::async_runtime::spawn(...)` 与 `#[cfg(not(feature = "gui"))] tokio::spawn(...)`）。
   - 注意：GUI 在 `lib.rs` 的 `setup()` 同步闭包中调用 `start_loop`，因此 `#[cfg(feature = "gui")]` 必须继续使用 `tauri::async_runtime::spawn` 避免无 Tokio 上下文 panic；CLI 在 `#[tokio::main]` 异步上下文内运行，使用 `tokio::spawn` 完全安全。
2. **`src-tauri/src/parser/qrcode.rs`**：
   - 新增纯 Rust 终端二维码渲染函数：
     ```rust
     /// Renders a share link or text as compact UTF-8 half-block (`▀`/`▄`/`█`/` `) QR art for terminals.
     pub fn encode_qr_terminal(content: &str) -> ParseResult<String>
     ```
     使用 `qrcode::render::unicode::Dense1x2`（上下双像素合并为单行，在终端中高度减半、方正易扫，带 1~2 格静区 quiet zone！）。
   - 将 `image` / `rqrr` 导入与 `encode_qr_png_bytes` / `decode_qr_from_gray_image` 门控改为 `#[cfg(all(feature = "gui", not(any(target_os = "android", target_os = "ios"))))]`（若在 Cargo 中 gating 了 `image`/`rqrr`）。
3. **`src-tauri/src/lib.rs`**：
   - 保持 `pub mod core; pub mod generator; pub mod model; pub mod monitor; pub mod parser; pub mod storage; pub mod system;` 始终公开。
   - 新增 `pub mod service;`（GUI 与 CLI 共享的无 Tauri 业务编排层）与 `#[cfg(feature = "cli")] pub mod cli;`。
   - 将 `pub mod commands;`、`TauriEventSink`、`RuntimeHandles`、`pub fn run()` 及 Tauri 相关 import 全部门控为 `#[cfg(feature = "gui")]`。
   - 将 `resolve_cores_dir_from_candidates`、`should_auto_refresh_subscription`、`APP_DATA_DIR_NAME` 移入 `service`（或保留 `pub` 导出），让 GUI 与 CLI 复用完全一致的核心目录查找和订阅自动刷新判定逻辑，同时保留原有单元测试。

### 2.5 共享无 Tauri 业务层（`src-tauri/src/service/`）
为避免 GUI（`commands/*`）与 CLI（`cli/*`）出现两套漂移逻辑，将 `commands/` 中不依赖 `AppHandle` / `State` 的核心编排逻辑抽到 `src-tauri/src/service/`，让 `commands/*` 成为薄封装，CLI 直接调用同一套函数：
- `service::runtime`：
  - `resolve_default_data_dir() -> PathBuf`（默认 `dirs::data_local_dir()/NovaProxy`，与 GUI 一致）
  - `resolve_cores_dir_from_candidates(...) -> PathBuf`（同时增加 Linux 标准安装路径候选：`/usr/lib/novaproxy/resources/cores`、`/usr/local/lib/novaproxy/resources/cores`、`<exe_dir>/resources/cores`、`<exe_dir>/cores`、`<data_dir>/cores`）
  - `build_core_updater(core_manager: &CoreManager) -> CoreUpdater`（自动落盘内置 `cores.lock.json`）
  - `find_target_node`、`resolve_target_node_ips`、`pick_fallback_node`、`clear_stale_active_node_in_db`、`resolve_persisted_active_node_id`、`clear_unresolvable_active_node`
  - `plan_core_request_with_auto_download`、`ensure_required_cores_installed`
  - `hot_switch_or_restart_node`（完整复用现有 Clash API 热切 + 拓扑/DNS/IPv6/TUN 差异检测 + 失败回滚逻辑）
- `service::subscription`：
  - `normalize_subscription_for_save`、`refresh_subscription_by_id`、`should_auto_refresh_subscription`、`import_local_config_file`
- `service::routing`：
  - `switch_scene_group_target_impl`（包含 Mihomo/sing-box 热切与 `hot_switched` 判定）
  - `resolve_simulator_ipv4_only`、`simulate_routing_rule_impl`
  - `generate_effective_runtime_config_preview`（已脱敏）
- `service::settings`：
  - `merge_app_settings_patch`（保留未知字段拒绝、端口校验、TUN 与系统代理互斥等全套不变量）
  - `apply_app_settings_patch`

> **约束**：移动函数后，`commands/mod.rs` 中的 `wave1_tests` 与 `wave2_tests` 必须全部通过，不得删减断言。

---

## 3. 无头 Linux 主密钥安全架构（5 级策略 · 零静默降级）

### 3.1 必须解决的真实痛点
当前 `src-tauri/src/storage/secrets.rs` 在 Linux Release 构建中依赖 `DBUS_SESSION_BUS_ADDRESS` + `secret-tool`，无桌面密钥环时严格 Fail-Closed。这在桌面 GUI 上是正确安全设计，但如果在无头 Linux（SSH / VPS / 香橙派 / systemd 服务 / Docker）运行 `novaproxy-cli`，直接调用 `Database::open` 会直接报错退出。

### 3.2 解决方案（不破坏 GUI Fail-Closed）
`storage::secrets` 已提供 `pub fn install_platform_key(key: [u8; 32]) -> Arc<SecretBox>`（目前由 Android KeyStore 在打开 DB 前调用）。**`storage/secrets.rs` 的桌面默认路径与 Release Fail-Closed 逻辑一字不改**；改为在 `novaproxy-cli` 启动打开数据库之前，由 `cli::keyring::prepare_cli_master_key(...)` 按以下 **5 级优先级** 显式解析并安装主密钥：

| 优先级 | 触发条件 | 密钥来源与安全校验 | 典型场景 |
| :---: | :--- | :--- | :--- |
| **1** | 显式传入 `--key-file <PATH>` 或环境变量 `NOVAPROXY_MASTER_KEY_FILE` | 读取 64 字符 Hex 或 32 字节原始密钥；Unix 下强制校验 `symlink_metadata` 非符号链接、常规文件、属主为当前 UID 或 root、权限 `(mode & 0o077) == 0`（否则拒绝并提示 `chmod 600`） | 高级运维、容器挂载 Secret、自动化测试 |
| **2** | 存在 `$CREDENTIALS_DIRECTORY/novaproxy-master-key`（systemd 原生凭据） | 读取 systemd 解密到 tmpfs 的 32 字节 / 64 Hex 密钥，加载后立即清零缓冲区 | `systemd` 服务（推荐搭配 `systemd-creds encrypt`，磁盘零明文） |
| **3** | 检测到可用桌面密钥环（Windows DPAPI / macOS Keychain / Linux `DBUS_SESSION_BUS_ADDRESS` + `secret-tool` 可用） | **不调用** `install_platform_key`，直接走现有 `Database::open` -> `init_or_load_master_key`，与桌面 GUI **100% 共享同一把主密钥与数据库** | 桌面 Linux / macOS / Windows 本机终端 |
| **4** | `<data_dir>/cli-master.key.enc` 存在（口令加密密钥文件） | JSON 信封：`{"version":1,"kdf":"pbkdf2-hmac-sha256","iterations":600000,"salt_b64":"...","nonce_b64":"...","ciphertext_b64":"..."}`。优先读 `NOVAPROXY_PASSPHRASE` 环境变量，否则在交互 TTY 下无回显提示输入口令；派生 32 字节 KEK 后用 AES-256-GCM 解密真实 DB 主密钥并清零口令内存 | 高安全需求的无头服务器（守护进程常驻内存中，后续 CLI 命令免重复输口令） |
| **5** | `<data_dir>/cli-master.key` 存在且 `<data_dir>/cli-key-policy.json` 记录 `{"mode":"file"}` | 仅在用户**显式授权**创建后存在（与 GUI 禁止的 `master.key` 名称隔离）。Unix 下严格校验非符号链接、属主与 `mode & 0o077 == 0` | 个人无头 Linux / 香橙派 / 树莓派（重启免输密码、简单可靠） |

### 3.3 首次无头运行的友好引导（绝不给晦涩报错）
当以上 5 级均未命中（例如用户首次通过 SSH 登录无头 Linux 运行 `novaproxy-cli`）：
- **在交互式 TTY 下**：直接弹出清晰的中文引导，说明未检测到桌面密钥环，并让用户选择：
  1. `本机 0600 密钥文件`（无桌面个人服务器/开发板推荐，自动生成 CSPRNG 32 字节密钥，权限 `0600`，重启免输口令）
  2. `口令加密密钥文件`（设置并二次确认主口令，PBKDF2-HMAC-SHA256 600,000 轮 + AES-256-GCM 保护）
  3. `取消（自行配置 systemd-creds / Secret Service / --key-file）`
- **在非交互式环境（管道 / 脚本 / systemd / `--json`）下**：**严格 Fail-Closed**，返回退出码 `4`（认证/密钥错误），并在 stderr（或 JSON `error`）输出清晰的修复指令：
  - `novaproxy-cli init --key-mode file`
  - 或 `novaproxy-cli init --key-mode passphrase`（配合 `NOVAPROXY_PASSPHRASE`）
  - 或设置 `NOVAPROXY_MASTER_KEY_FILE` / systemd `LoadCredentialEncrypted=novaproxy-master-key:...`

### 3.4 安全实现要点
- PBKDF2-HMAC-SHA256 可直接基于已有 `sha2` crate 实现（约 30 行标准 RFC 2898 代码，零额外依赖），**必须补充 RFC 6070 官方测试向量单元测试**。
- 所有临时密钥字节、口令字节、解密缓冲区在退出作用域前统一做 volatile zeroize（可复用/公开 `storage::secrets::zeroize_bytes`）。
- 仅在 `cli::keyring` 使用 `cli-master.key` / `cli-master.key.enc`，绝不触碰或放宽 `storage/secrets.rs` 对 `master.key` 的 Fail-Closed 校验。
- 提供 `novaproxy-cli init --migrate-to-keyring`：当无头设备后续接入桌面 Secret Service 时，可将 `cli-master.key` 安全迁移至系统密钥环并删除本地密钥文件。

---

## 4. 运行架构：守护进程 + 自动拉起 + IPC + 离线直连

### 4.1 为什么必须采用“守护进程 + 轻量控制客户端”双模？
Linux 终端用户既需要**代理在后台持续运行**（关掉 SSH 会话不断网），又需要随时在任意新终端查询实时网速、热切节点、改路由模式、测速、看实时日志，或者在未连接时也能离线添加订阅、导入节点、检查规则。

因此 `novaproxy-cli` 单二进制内置 3 种协作模式：
1. **常驻守护模式（`novaproxy-cli daemon`）**：
   - 运行完整的 `CliRuntime`：`Database` + `CoreManager` + `HealthMonitor`（自动故障转移）+ `TrafficStatsRecorder`（每 3s 采样、30s 落盘）+ `NetworkChangeListener` + 后台订阅定时刷新 + 滚动日志 `PersistentLogWriter`。
   - 监听本地控制 IPC 端点，接收客户端控制命令与实时日志/遥测流订阅。
   - 优雅捕获 `SIGINT` / `SIGTERM`：停止核心 -> 刷新流量统计 -> 回滚 GNOME/KDE 系统代理（如开启）-> 清理 socket/state 文件 -> 退出。
2. **智能客户端模式（所有常规命令）**：
   - `up` / `start`（未带 `-f`）：若守护进程未运行，自动以 detached 后台方式拉起 `novaproxy-cli daemon --auto-spawned`（Unix 使用 `setsid` + 重定向 stdio 到 `/dev/null` / `<data_dir>/logs/daemon.log`，Windows 使用 `DETACHED_PROCESS | CREATE_NO_WINDOW`），轮询等待 IPC 就绪（超时 5 秒），再发送 `core.start` 并等待核心进入 `Running` 状态后返回简洁连接卡片。
   - `down` / `stop`：发送 `core.stop`。若守护进程是 `--auto-spawned` 且未传 `--keep-daemon`，顺带优雅退出后台守护进程，不留空转进程；若守护进程是由 `systemd` 或显式 `novaproxy-cli daemon` 启动的，则只停代理核心，保持守护进程在线等待下次 `up`。
   - **运行中联动**：当守护进程在线时，所有读写/变更类命令（`status`、`use`、`mode`、`scene set`、`node rm`、`sub update`、`config set`、`logs`、`conn`、`traffic`、`node test`、`node check`）均通过 IPC 发给守护进程执行，确保 `CoreManager` 内存态、热切换、配置脏标记和 `TrafficStatsRecorder` 始终一致。
   - **离线直连**：当守护进程未运行时，所有不要求代理正在运行的命令（`status`、`node ls/add/import/show/export/rm/use/test/check`、`sub ls/add/update/rm`、`mode`、`rule ls/add/rm/test`、`scene ls/enable/disable/set`、`traffic`、`config show/get/set/preview/path`、`core ls/update`、`tun status/on/off/grant`、`logs --file`、`doctor`、`env`）直接打开本地 SQLite 执行，**无需先启动守护进程**！
3. **前台阻塞模式（`novaproxy-cli up -f` / `novaproxy-cli daemon --auto-connect`）**：
   - 适合 Docker 容器、`systemd`（`Type=simple` / `sd_notify`）、临时调试；核心日志可实时回显到 stderr，`Ctrl+C` 干净退出并清理。

### 4.2 IPC 传输与安全边界
- **Linux / macOS（Unix Domain Socket）**：
  - 默认路径解析顺序：
    1. `--socket <PATH>` 或 `NOVAPROXY_CLI_SOCKET`
    2. 若显式传入 `--data-dir <DIR>`：`<DIR>/cli.sock`（确保多实例隔离不冲突）
    3. 否则若 `$XDG_RUNTIME_DIR` 存在且归属当前 UID：`$XDG_RUNTIME_DIR/novaproxy/cli.sock`
    4. 回退：`<data_dir>/cli.sock`
  - **无竞态权限创建**：创建父目录并强制 `chmod 0700`（拒绝符号链接父目录）；绑定前先尝试 `UnixStream::connect` 探活——若能连通则说明已有活着的守护进程，直接报错退出防止双开；仅在确认陈旧（`ConnectionRefused` / `NotFound`）时才 `remove_file` 旧 socket；绑定时确保 socket 文件权限 `0600`。
  - **连接级鉴权**：Linux 上每次 `accept()` 后通过 `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ...)`（macOS 用 `getpeereid`）校验对端 `uid == geteuid() || uid == 0`，否则立即断开连接。
- **Windows（本地回环降级，保证跨平台开发测试闭环）**：
  - 绑定 `127.0.0.1:0`，生成 32 字节 CSPRNG Hex Token，通过 `storage::atomic::atomic_write_private_file` 写入 `<data_dir>/cli-daemon.json`（含 `port`、`token`、`pid`、`version`、`auto_spawned`、`started_at`）。
  - 每次 IPC 请求校验 constant-time `token`。
- **协议格式（NDJSON JSON-RPC）**：
  - 请求单行 JSON（上限 4 MiB）：`{"id":1,"token":"...","method":"core.status","params":{...}}\n`
  - 普通响应单行 JSON：`{"id":1,"ok":true,"result":{...},"error":null,"code":0}\n`
  - 流式响应（如 `logs.follow`、`node.test_stream`）：多行 `{"id":1,"event":"log","data":{...}}\n`，结束时发送 `{"id":1,"done":true,"ok":true}\n`。
  - 单请求默认超时控制（普通请求 15s，测速/出口体检/内核下载/订阅刷新等长操作 180s 或流式心跳）。
  - 配套写入 `<runtime_dir>/daemon.json`（`0600`）记录 `pid`、`version`、`socket_path`、`data_dir`、`auto_spawned`、`started_at`、`managed_by_systemd`（通过 `INVOCATION_ID` 环境变量自动检测！）。

---

## 5. 命令行交互体系与完整命令参考

### 5.1 交互设计哲学（“新手不迷路，老手飞快”）
1. **短命令 + 自然别名**：常用动作都放一级入口（`up`、`down`、`status`、`use`、`mode`、`env`、`run`、`tui`、`logs`），同时提供直觉别名（`start`/`stop`/`st`/`n`/`sub`/`cfg`/`stats`/`conn`）。
2. **智能目标选择器（Selector）**：所有 `<NODE>` 和 `<SUB>` 参数**绝不强迫用户记 UUID**，统一按以下顺序解析：
   - **纯正整数（1-based 序号）**：如 `novaproxy-cli use 3`（对应 `node ls` 当前排序的第 3 行）。
   - **精确 ID 或唯一 ID 前缀**（≥4 位）：如 `novaproxy-cli use a1b2c3`。
   - **精确名称**（忽略大小写与首尾空白）。
   - **模糊子串匹配**（忽略大小写，支持中文/地区/旗帜关键词，如 `novaproxy-cli use 日本`、`novaproxy-cli use hk`）：
     - 若唯一命中 → 直接执行；
     - 若命中多个且在交互式 TTY → 弹出**交互列表**让用户上下键/数字一键确认；
     - 若命中多个且为非 TTY / `--json` → 返回退出码 `2` 并列出全部候选序号与名称。
3. **无参友好体验**：
   - 仅运行 `novaproxy-cli`（无子命令）：
     - 若 stdout 为 TTY：打印一行紧凑状态横幅（运行中/已停止、当前节点、代理地址、模式）+ 分组速查命令（`常用` / `节点与订阅` / `诊断与服务`），不刷屏！
     - 若非 TTY：打印标准精简帮助信息。
   - 运行 `novaproxy-cli use`（不带参数，TTY 下）：直接进入**实时搜索模糊节点选择器**（支持输入过滤、方向键 / `j`/`k` 移动、`t` 现场测速、`Enter` 切换并可选自动启动、`Esc`/`q` 取消）。
4. **终端视觉与脚本友好**：
   - 自动检测 `NO_COLOR`、`CLICOLOR=0`、非 TTY stdout 以及 `--no-color` 全局参数；关闭颜色时不输出任何 ANSI 转义符。
   - 延迟着色标准：`≤ 150ms` 绿色、`151–350ms` 黄色、`> 350ms` 橙/红色、超时/失败灰红色 `超时`。
   - 所有表格支持中文等宽字符宽度对齐（按显示宽度计算而非字节长度，避免中文节点名列错位！）。
   - 所有命令均支持全局 `--json` 输出统一信封或稳定结构，且 stdout 只输出纯 JSON，进度提示/警告一律走 stderr。

### 5.2 全局参数与统一退出码

#### 全局参数（放在子命令前后均可生效，Clap `global = true`）
| 参数 | 环境变量 | 说明 |
| :--- | :--- | :--- |
| `-d, --data-dir <PATH>` | `NOVAPROXY_DATA_DIR` | 指定数据目录（默认 `~/.local/share/NovaProxy`，与 GUI 共享） |
| `-s, --socket <PATH>` | `NOVAPROXY_CLI_SOCKET` | 指定守护进程 IPC Socket 路径 |
| `--key-file <PATH>` | `NOVAPROXY_MASTER_KEY_FILE` | 指定 `0600` 主密钥文件 |
| `--json` | `NOVAPROXY_JSON` | 输出严格 JSON（禁用颜色与交互提示） |
| `-q, --quiet` | — | 仅输出必要结果或错误 |
| `--no-color` | `NO_COLOR` | 禁用 ANSI 彩色输出 |
| `-V, --version` | — | 输出版本号、目标平台与核心模式 |

#### 统一退出码规范
| 退出码 | 含义 | 典型场景 |
| :---: | :--- | :--- |
| `0` | 成功 | 正常完成 |
| `1` | 通用运行错误 | 内核启动失败、网络请求失败、I/O 错误 |
| `2` | 参数或选择器错误 | 参数无效、节点/订阅不存在或匹配歧义（非 TTY） |
| `3` | 权限或前置条件不足 | 非 root/无 `CAP_NET_ADMIN` 开启 TUN、缺少 `/dev/net/tun`、核心二进制缺失 |
| `4` | 密钥环/主密钥不可用 | 无头环境未初始化密钥策略、密钥文件权限过宽、口令错误 |
| `5` | 守护进程未运行或连接失败 | 仅限要求在线态的操作（如 `conn close`） |
| `130` | 用户取消（SIGINT / Ctrl+C） | 中断前台运行、退出交互选择 |

### 5.3 全量子命令规范（18 组命令）

#### A. 连接与代理日常控制
1. **`up`（别名：`start`, `connect`）`[NODE]`**
   - 参数：
     - `[NODE]`：可选，先选中/切换该节点再启动
     - `-m, --mode <rule|global|direct>`：覆盖并持久化本次路由模式
     - `-c, --core <auto|sing-box|mihomo|xray>`：指定本次内核（`auto` 自动选核）
     - `-p, --port <U16>`：覆盖混合代理端口
     - `--tun` / `--no-tun`：开启或关闭 TUN 模式（开启时自动检查权限并互斥关闭 sysproxy）
     - `--lan` / `--no-lan`：局域网共享开关
     - `--sysproxy` / `--no-sysproxy`：GNOME/KDE 系统代理开关
     - `-f, --foreground`：前台阻塞运行（支持 Ctrl+C 优雅退出，适合 Docker / 调试）
   - 输出示例（成功启动后）：
     ```text
     ● NovaProxy 已连接
       节点:   香港 01 (VLESS · 68ms)
       内核:   sing-box (PID 14285) · 规则模式 (rule)
       代理:   http://127.0.0.1:7890  |  socks5://127.0.0.1:7890
       TUN:    未启用 (开启请运行 novaproxy-cli tun on)
       提示:   在当前终端生效代理请运行: eval "$(novaproxy-cli env)"
     ```
2. **`down`（别名：`stop`, `disconnect`）**
   - 参数：`--keep-daemon`（仅停止代理核心，保留后台守护进程）
3. **`restart`**
   - 参数：`-c, --core <auto|sing-box|mihomo|xray>`、`-p, --port <U16>`
   - 说明：保留与 GUI 一致的故障转移节点保护逻辑（未手动改首选节点时不回弹到已知故障节点）。
4. **`status`（别名：`st`）**
   - 参数：`-w, --watch`（每秒刷新一次：实时上传/下载速度、累计流量、运行时长、活跃连接数、故障转移提示、TUN/系统代理状态）
   - 说明：离线时同样正常返回 `已停止`、当前已选默认节点、配置端口与模式、守护进程状态。
5. **`use` `[NODE]`**（一级快捷入口，等价于 `node use`）
   - 无参 TTY 进入模糊交互选择器；有参支持序号/ID前缀/模糊名；代理运行中优先走 Clash API 无感热切，拓扑/DNS/内核变化时自动平滑重启；代理未运行时仅保存为默认节点（附加 `--up` / `-u` 可切换后立即启动！）。
6. **`mode` `[rule|global|direct]`**
   - 无参查看当前模式；有参持久化并热切运行中核心（Clash API `PATCH /configs {"mode":...}`，不支持热切或 Xray 时自动平滑重启）。
7. **`env`**
   - 参数：`-u, --unset`（输出取消环境变量命令）、`--shell <auto|sh|bash|zsh|fish|powershell>`（默认根据 `$SHELL` / OS 自动识别）
   - 行为：优先读取运行中实际监听端口（`local_sysproxy_port` -> `actual_mixed_port` -> `settings.mixed_port`），安全处理 LAN 认证凭据（仅非空时拼入，或默认走本地免密 `local_sysproxy_port`），输出 `http_proxy`、`https_proxy`、`all_proxy`、`HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`no_proxy`、`NO_PROXY`。
   - 典型用法：`eval "$(novaproxy-cli env)"` / `eval "$(novaproxy-cli env -u)"`。
8. **`run`（别名：`exec`）`-- <COMMAND>...`**
   - 行为：以当前活跃代理端口自动注入上述代理环境变量并执行子命令，完整继承 stdin/stdout/stderr 与退出码。若代理未运行，默认报错并提示 `novaproxy-cli up`（可加 `--auto-up` 临时拉起）。
   - 典型用法：`novaproxy-cli run -- curl -s https://ipinfo.io`。

#### B. 终端交互仪表盘
9. **`tui`（别名：`ui`, `dashboard`）**
   - 详见第 6 节完整交互设计。

#### C. 节点管理（`node`，别名：`n`, `nodes`）
10. **`node <SUBCOMMAND>`**
    - `node ls`（别名：`list`）：
      - 参数：`--sub <SUB>`、`--protocol <PROTO>`、`--search <KW>`、`--sort <order|latency|name>`、`--limit <N>`
      - 表格列：`#` | `当前(*)` | `名称` | `协议` | `地址:端口` | `延迟` | `所属订阅`
    - `node use [NODE]`（参数：`--up` / `-u`）
    - `node add <URI>`：解析并导入单条分享链接（`vless://` `vmess://` `trojan://` `ss://` `ssr://` `hysteria2://` `tuic://` `wireguard://`），支持 `--use` 导入后立即设为当前节点。
    - `node import <FILE|->`：导入本地配置文件（`.yaml/.yml/.json/.txt/.conf/.ini/.sub/.uri`）或从标准输入 `-` 读取多行链接/Base64/Clash YAML/sing-box JSON/Xray JSON（大小限制 10 MiB，防符号链接）。
    - `node test [NODE]`（别名：`ping`, `speedtest`）：
      - 参数：`--all`（测全部节点）、`--sub <SUB>`（仅测指定订阅）、`-m, --mode <url|tcp>`（默认 `url` 或对 UDP 节点自动 `url`）、`--url <TEST_URL>`、`--best`（测完自动切换到延迟最低的可用节点！）、`--top <N>`（只显示前 N 个最快节点）
      - 实时输出进度（TTY 显示进度条/滚动计数），结束后按延迟升序展示结果并持久化至 SQLite。
    - `node check [NODE]`（真实出口体检）：
      - 参数：`--speed`（附加下载速度测试）
      - 复用 `monitor::check_node_exit_health_impl`（包含已修复的独立临时核心防分流误测隔离逻辑），展示出口 IP、国家/地区、ISP、延迟、流媒体/AI 服务解锁结果（ChatGPT / Claude / Netflix / YouTube / Disney+ 等）。
      - 注意：遵循默认简洁原则，出口体检默认关闭。交互终端只询问是否执行本次体检，脚本可用 `--force` 执行一次。两种方式均保留原设置。
    - `node show <NODE>`：展示节点详细参数（密码/UUID/私钥默认脱敏为 `***`，显式加 `--reveal` 才展示明文）。
    - `node export <NODE> --reveal` 导出标准分享链接。也可单独传 `--qr` 打印二维码。两者均含真实凭据，互斥且必须选一项，遗漏时退出码为 2。
    - `node rm <NODE>`（别名：`del`, `delete`, `remove`）：删除节点（带 `-y/--yes` 跳过确认；自动清理失效 `active_node_id` 并标记配置脏）。

#### D. 订阅管理（`sub`，别名：`subscription`, `subs`）
11. **`sub <SUBCOMMAND>`**
    - `sub ls`：表格展示 `#`、`名称`、`节点数`、`已用/总流量`（含小型文本进度条 `[████░░] 62%`）、`到期时间`、`上次更新`、`脱敏链接`。
    - `sub add <URL>`：
      - 参数：`-n, --name <NAME>`、`--proxy`（经当前代理拉取）、`--interval <MINS>`（`0` 手动 / `1` 启动刷新 / `>=10` 按分钟定时刷新）、`--allow-http`（显式允许明文 HTTP，保留 SSRF 内网拦截）、`--no-refresh`（只保存暂不拉取）
      - 默认添加后立即拉取解析。`sub edit` 与 `sub add` 共用间隔校验。
    - `sub update [SUB]`（别名：`refresh`）：参数 `--all` 刷新全部已启用订阅，显示每个订阅刷新前后节点数变化与流量信息更新。
    - `sub rm <SUB>`：删除订阅及其关联节点（带 `-y/--yes` 确认，复用无死锁的 `clear_stale_active_node_in_db`）。

#### E. 路由、自定义规则与场景分流
12. **`rule`（别名：`rules`）**
    - `rule ls`：展示序号、启用状态、类型、匹配值、动作（`PROXY` / `DIRECT` / `BLOCK`）、备注。
    - `rule add <TYPE> <VALUE> <ACTION>`：
      - `<TYPE>`：`domain` | `domain-suffix` | `domain-keyword` | `ip-cidr` | `process` | `port`
      - `<ACTION>`：`proxy` | `direct` | `block`
      - 参数：`--note <TEXT>`、`--disabled`
    - `rule rm <INDEX_OR_ID>`
    - `rule test <TARGET>`（规则模拟器）：
      - 参数：`--port <U16>`（默认 443）、`--proto <tcp|udp>`（默认 tcp）、`--process <NAME>`
      - 复用 `generator::rule_simulator::simulate_routing_rule`（含完整的 `ipv4_only` 生效策略计算），清晰输出：最终动作、命中的规则/场景、命中原因与实际出站节点。
13. **`scene`（别名：`scenes`）**
    - `scene ls`：展示总开关状态及各场景（AI、流媒体、开发、游戏等）的启用状态、当前策略（`auto`/`direct`/`block`/`node:<name>`）。
    - `scene enable` / `scene disable`：更改总开关。默认关闭。内核运行中返回 `requires_restart=true`，需手动重启。
    - `scene set <SCENE_ID> <auto|direct|block|node>`（参数：`--node <NODE>`）：绑定策略组可用 `scene set <SCENE_ID> auto --group <GROUP>`，保存目标不会打开总开关。以 `hot_switched` 和 `requires_restart` 判断运行状态。

#### F. 流量、连接与日志监控
14. **`traffic`（别名：`stats`）**
    - 参数：`--days <7|30>`（默认 7）、`--clear`（需 `-y` 确认）
    - 输出：今日上传/下载/合计、近 N 天代理流量 vs 直连流量占比，以及终端 ASCII/Unicode 横向柱状图（按日展示）。
15. **`conn`（别名：`connections`）**
    - `conn ls`：参数 `--filter <KW>`、`--sort <time|down|up>`、`--limit <N>`（默认 30）；展示 ID 前缀、目标主机:端口、协议/网络、命中规则、出站链、上传/下载量、存活时长。
    - `conn close [ID_PREFIX]`（参数：`--all` 关闭全部活跃连接）。
16. **`logs`（别名：`log`）**
    - 参数：`-n, --lines <N>`（默认 50）、`-f, --follow`（实时追踪守护进程日志流）、`--level <debug|info|warn|error>`、`--file`（读取磁盘滚动日志文件，离线可用）、`--clear`。

#### G. 配置、内核、TUN、系统服务与诊断
17. **`config`（别名：`cfg`, `settings`）**
    - `config show`：按区块（常规/网络/代理/DNS/路由/故障转移）展示易读摘要（敏感字段脱敏）。
    - `config get <KEY>` / `config set <KEY> <VALUE>`：支持常用别名键自动映射到 `AppSettings` / `DnsSettings` / `RoutingSettings`，如：
      - `mixed-port`、`clash-api-port`、`allow-lan`、`ipv6`、`tun`、`sysproxy`、`mode`、`core`、`log-level`、`verbose`、`failover`、`failover-threshold`、`exit-check`、`rule-simulator`、`scene-routing`、`dns.enabled`、`dns.fake-ip`、`dns.strategy`、`dns.remote`、`dns.domestic`、`ruleset-mirror`。
      - 走 `merge_app_settings_patch` 校验合法性（拒绝未知键、端口范围 1..=65535、allow-lan 凭据校验、TUN/sysproxy 互斥）。
    - `config preview`（参数：`--core <sing-box|mihomo|xray>`）：打印经过 `sanitize_config_text` 脱敏的生效运行配置（方便排错）。
    - `config path`：打印数据目录、SQLite DB、日志目录、核心目录、IPC Socket、密钥模式与路径。
18. **`core`（别名：`cores`）**
    - `core ls`：列出 `sing-box`、`mihomo`、`xray` 的安装状态、版本号、实际路径、Linux `CAP_NET_ADMIN` 能力状态。
    - `core update [sing-box|mihomo|xray]`（参数：`--all`、`--check`、`--proxy`、`--no-proxy`）：复用 `CoreUpdater` 校验 SHA-256。与 `ruleset update`、`self-update` 一样，默认优先使用在线守护进程的代理，未运行时直连。`--proxy` 强制代理，`--no-proxy` 强制直连。
19. **`tun`**
    - `tun status`：复用 `system::tun::check_wintun_status_with_context`，清晰汇报 `/dev/net/tun` 存在性、当前权限（root / `CAP_NET_ADMIN` / Helper）、就绪结论与一键修复建议。
    - `tun on` / `tun off`：切换 TUN 模式（互斥关闭 `system_proxy`），若核心正在运行则平滑重启生效（权限不足时提前拦截不破坏当前连接）。
    - `tun grant`（Linux 专属，参数：`--print-only`）：
      - 检查当前生效的 `sing-box` 与 `mihomo` 二进制路径（优先 override 目录，再 bundled 目录）。
      - 若当前已是 root，直接调用 `setcap cap_net_admin,cap_net_raw,cap_net_bind_service=+eip`；若非 root，交互式运行 `sudo setcap ...`（或 `--print-only` 仅打印确切命令供用户复制），无需桌面 `pkexec`！
20. **`service`（Linux `systemd` 一键托管）**
    - `service install`：参数 `--user`（默认，写入 `~/.config/systemd/user/novaproxy.service`）或 `--system`（需 root，写入 `/etc/systemd/system/novaproxy.service`）、`--auto-connect`（默认开启，启动服务即自动连接上次节点）、`--enable`（立即 `enable --now`）、`--user-name <USER>`（`--system` 模式下可指定运行用户）。
    - `service uninstall`（`--user` / `--system`）
    - `service status` / `start` / `stop` / `restart` / `logs`（封装 `systemctl` / `journalctl -u novaproxy -f`）。
21. **`init`**
    - 首次/无头初始化向导：
      1. 检测并配置主密钥后端（支持 `--key-mode auto|keyring|file|passphrase|systemd`）；
      2. 检查代理内核（缺失时引导或 `--download-core` 自动下载 `sing-box`）；
      3. 可选导入首个订阅（`--sub <URL>`）。
22. **`doctor`**
    - 一键体检输出清晰状态列表（`[OK]` / `[WARN]` / `[FAIL]`）：
      - OS / 架构 / Linux 发行版
      - 数据目录与 `0700` 权限检查
      - 主密钥后端与权限检查
      - SQLite 数据库 `PRAGMA integrity_check`
      - `sing-box` / `mihomo` / `xray` 可用性与版本
      - `/dev/net/tun` 与 `CAP_NET_ADMIN` 就绪度
      - 守护进程 & IPC Socket 连通性
      - 混合端口占用与活跃代理出口连通性（可选 `--online` 测试）
23. **`completion <bash|zsh|fish|elvish|powershell>`**
    - 使用 `clap_complete::generate` 向 stdout 输出对应 Shell 的补全脚本。

---

## 6. 轻量级终端仪表盘（`novaproxy-cli tui`）设计

基于纯 Rust MIT 依赖 **`ratatui` + `crossterm`**，零额外系统库，适配 **80×24 及以上 SSH 终端**（极窄终端自动精简次要列，不崩溃不截断核心信息）：

### 6.1 界面布局（简洁克制、状态一眼可见）
```text
┌─ NovaProxy CLI v0.1.31 ──────────────────────────────────────────────────────┐
│ ● 已连接  香港-01 [VLESS 68ms]  │  内核: sing-box  │  模式: 规则(rule)        │
│ 代理: 127.0.0.1:7890  │  TUN: 关 │  ↑ 128 KB/s  ↓ 2.4 MB/s │ 今日 1.24 GB   │
├─ [1] 节点(42)   [2] 订阅(3)   [3] 连接(18)   [4] 日志 ───────────────────────┤
│ / 过滤: hk_                                                                  │
│   #   名称                       协议       延迟      订阅                    │
│ ▶ *1  香港 01 - IEPL             VLESS      68 ms     主订阅                  │
│    2  香港 02 - BGP              Trojan     92 ms     主订阅                  │
│    3  香港 03 - Hysteria2        Hysteria2  54 ms     备用订阅                │
│   ...                                                                        │
├─ [Enter]切换  [s]启/停  [m]切模式  [t]测当前  [T]测全部  [/]搜索  [q]退出 ────┤
└──────────────────────────────────────────────────────────────────────────────┘
```

### 6.2 快捷键与安全行为
- **全局快捷键**：`1`–`4` / `Tab` 切标签页、`s` 启动或停止代理、`m` 循环切换 `rule -> global -> direct`、`?` 弹快捷键帮助、`q` / `Ctrl+C` **仅退出 TUI（后台代理继续运行！）**、`Q` 停止代理并退出。
- **节点页**：`↑`/`↓` 或 `j`/`k` 移动、`Enter` 热切并连接、`/` 实时模糊过滤（`Esc` 退出过滤）、`t` 测当前节点延迟、`T` 批量测速、`o` 循环切换排序（默认 / 延迟 / 名称）。
- **订阅页**：`u` 刷新选中订阅、`U` 刷新全部订阅。
- **连接页**：`x` 关闭选中连接、`X` 关闭全部连接、`/` 过滤主机。
- **日志页**：`f` 开关自动滚动、`c` 清屏、`1`/`2`/`3`/`4` 切换日志级别过滤。
- **终端清理保证（Panic Hook）**：进入 Raw Mode + Alternate Screen 前安装 drop guard 与 panic hook，确保任何异常退出都恢复终端光标与正常模式，绝不弄坏用户 SSH 终端！

---

## 7. Linux `systemd` Unit 模板规范

### 7.1 用户级服务（默认：`~/.config/systemd/user/novaproxy.service`）
适合普通用户运行 SOCKS/HTTP 代理，或已通过 `novaproxy-cli tun grant` 授予核心 `CAP_NET_ADMIN` 后的非 root TUN：
```ini
[Unit]
Description=NovaProxy CLI Daemon (User)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/novaproxy-cli daemon --auto-connect --data-dir %h/.local/share/NovaProxy
Restart=on-failure
RestartSec=3
NoNewPrivileges=no
# Note: NoNewPrivileges must stay 'no' if child sing-box/mihomo relies on file capabilities (setcap) for TUN.

[Install]
WantedBy=default.target
```

### 7.2 系统级服务（`--system`：`/etc/systemd/system/novaproxy.service`）
适合服务器/旁路由/开发板开机自启并原生支持 TUN，同时做最小权限加固：
```ini
[Unit]
Description=NovaProxy CLI Daemon
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=novaproxy
Group=novaproxy
StateDirectory=novaproxy
RuntimeDirectory=novaproxy
RuntimeDirectoryMode=0700
# Optional systemd encrypted credential (created via systemd-creds encrypt):
# LoadCredentialEncrypted=novaproxy-master-key:/etc/credstore.encrypted/novaproxy-master-key.cred
Environment=NOVAPROXY_DATA_DIR=/var/lib/novaproxy
Environment=NOVAPROXY_CLI_SOCKET=/run/novaproxy/cli.sock
ExecStart=/usr/local/bin/novaproxy-cli daemon --auto-connect
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/novaproxy /run/novaproxy
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```
> 注：若用户以 `--user-name <current_user>` 安装 `--system` 服务，则按实际用户名与数据目录渲染 `User=`、`ReadWritePaths=` 与 `NOVAPROXY_DATA_DIR=`，并确保目标目录归属正确；若检测到尚未初始化无头密钥，`service install` 应先提示用户执行 `init` 或配置 `systemd-creds`。

---

## 8. 目录与模块规划

```text
src-tauri/src/
├── bin/
│   ├── novaproxy-helper.rs        # 保持不变
│   └── novaproxy-cli.rs           # CLI 入口（tokio main、panic hook、退出码映射）
├── service/                       # 【新增】无 Tauri 共享业务层（GUI 与 CLI 共用）
│   ├── mod.rs
│   ├── runtime.rs                 # 核心目录查找、CoreUpdater、节点选择、自动下载、启动/重启/热切
│   ├── subscription.rs            # 订阅校验、单飞刷新、自动刷新判定、本地文件导入
│   ├── routing.rs                 # 场景分流热切、规则模拟器、脱敏配置预览
│   └── settings.rs                # AppSettings 原子 patch 与校验
├── cli/                           # 【新增】#[cfg(feature = "cli")]
│   ├── mod.rs                     # Clap 命令树定义（Cli / Commands / Subcommands）
│   ├── keyring.rs                 # 5 级无头密钥解析 + PBKDF2-HMAC-SHA256 + 权限检查 + init 引导
│   ├── ipc.rs                     # Unix Socket (SO_PEERCRED) / Windows Loopback Token + NDJSON 协议
│   ├── daemon.rs                  # CliRuntime 守护进程、自动拉起、信号处理、健康/流量/刷新后台任务
│   ├── selector.rs                # 节点/订阅智能解析（序号/前缀/模糊匹配/TTY 歧义交互选择）
│   ├── output.rs                  # 表格中文宽度对齐、NO_COLOR、延迟着色、流量条、ASCII 柱状图、JSON 输出
│   ├── commands/                  # 分域 CLI 子命令实现
│   │   ├── mod.rs
│   │   ├── lifecycle.rs           # up / down / restart / status / mode / env / run
│   │   ├── node.rs                # node ls/use/add/import/test/check/show/export/rm
│   │   ├── sub.rs                 # sub ls/add/update/rm
│   │   ├── routing.rs             # rule ls/add/rm/test, scene ls/enable/disable/set
│   │   ├── monitor.rs             # traffic, conn ls/close, logs
│   │   ├── system.rs              # config, core, tun, service, init, doctor, completion
│   └── tui.rs                     # ratatui + crossterm 轻量交互仪表盘 + 无参模糊节点选择器
└── ...

scripts/
└── install-cli.sh                 # 【新增】Linux 解压包一键安装脚本（装到 /usr/local/bin 或 ~/.local/bin + 补全）

docs/
├── CLI_DESIGN_SPEC.md             # 本文档
├── CLI_GUIDE.md                   # 【新增】面向终端用户的简体中文 CLI 使用手册
└── THIRD_PARTY_LICENSES.md        # 【更新】补充 clap / clap_complete / ratatui / crossterm 许可声明
```

---

## 9. CI / Release 流水线与打包规格

### 9.1 `.github/workflows/ci.yml` 补充门禁
在 `rust-desktop` 作业中（Windows / Ubuntu 22.04 / macOS）新增：
1. **无头 CLI 严格 Clippy**：
   ```bash
   cargo clippy --no-default-features --features cli --bin novaproxy-cli -- -D warnings
   ```
2. **无头 CLI 单元测试与集成测试**：
   ```bash
   cargo test --no-default-features --features cli --lib -- --test-threads=4
   ```
3. **Linux 专属零 GTK 链接与 GLIBC 门禁（`ubuntu-22.04`）**：
   - 构建 `cargo build --release --no-default-features --features cli --bin novaproxy-cli`（**验证不依赖前端构建**）。
   - 用 `readelf -d src-tauri/target/release/novaproxy-cli` 断言 `NEEDED` 列表中**绝不包含** `webkit`、`gtk`、`gdk`、`glib`、`gio`、`pango`、`cairo`、`X11`、`wayland`、`appindicator`！
   - 用与现有 `novaproxy` 相同的 `readelf -V` 脚本断言 `GLIBC <= 2.35`。
4. **保持已有 `Assert Release Builds Keep Keyring Fail-Closed` 门禁 100% 不变**，且对 `bash -n scripts/*.sh` 自动覆盖新加的 `scripts/install-cli.sh`。

### 9.2 `.github/workflows/release.yml` 补充产物（不主动打 Tag）
在 `build-linux`（amd64）与 `build-linux-arm64`（arm64）中：
1. 构建无头 CLI Release 二进制：
   ```bash
   cargo build --manifest-path src-tauri/Cargo.toml --release --no-default-features --features cli --bin novaproxy-cli
   ```
2. 同时对 `novaproxy-cli` 执行 **GLIBC <= 2.35 门禁** 与 **零 GTK/WebKit 共享库门禁**。
3. 打包独立轻量无头 CLI 压缩包：
   - `NovaProxy-${ver}-linux-amd64-cli.tar.gz`
   - `NovaProxy-${ver}-linux-arm64-cli.tar.gz`
   - 包内目录结构：
     ```text
     novaproxy-cli
     resources/cores/sing-box      # （跟随 fetch-cores.sh 的 lite 核心，其余可 core update 按需拉取）
     install-cli.sh
     LICENSE
     docs/THIRD_PARTY_LICENSES.md
     docs/CORE_SOURCE_OFFER.md
     docs/CLI_GUIDE.md
     ```
4. 同时将 `novaproxy-cli` 一并拷贝进现有 `NovaProxy-${ver}-linux-{amd64,arm64}-portable.tar.gz`，方便桌面用户解压同时获得 GUI + CLI。

---

## 10. 推荐分阶段实施顺序、测试矩阵与开发避坑清单

### 10.1 推荐执行顺序
1. **Phase 1 — 无头解耦与共享 Service 层**：
   - 改 `Cargo.toml`、`build.rs`、`traffic_stats.rs`、`parser/qrcode.rs`、`lib.rs`，抽离 `service/*`。
   - 门禁验证：默认特性（`gui`）、无头特性（`--no-default-features --features cli`）以及 Android target `cargo check --target aarch64-linux-android --lib` 全部绿灯，原有 245 项测试零回归。
2. **Phase 2 — 无头密钥 + Daemon + IPC 基础设施**：
   - 实现 `cli/keyring.rs`（含 RFC 6070 PBKDF2 向量测试与权限校验测试）、`cli/ipc.rs`（含 Unix Socket / Windows Loopback 端到端双向收发与越权拒绝测试）、`cli/daemon.rs`。
3. **Phase 3 — 全量 CLI 子命令与输出排版**：
   - 实现 `cli/mod.rs`、`cli/selector.rs`、`cli/output.rs` 与 `cli/commands/*`，完整打通连接、节点、订阅、测速、出口体检、路由/规则/场景、流量/连接/日志、配置/内核/TUN/systemd/init/doctor/completion。
4. **Phase 4 — 轻量交互终端仪表盘 (`tui`) 与模糊节点选择器**：
   - 实现 `cli/tui.rs`（含 panic/drop 终端恢复保护与 80×24 窄屏布局验证）。
5. **Phase 5 — Linux 安装脚本、CI/Release 配置与文档**：
   - 新增 `scripts/install-cli.sh`、`docs/CLI_GUIDE.md`，更新 `README.md`、`docs/THIRD_PARTY_LICENSES.md`、`.github/workflows/ci.yml`、`.github/workflows/release.yml`。

### 10.2 必补自动化测试矩阵
1. **无头解耦与特性组合测试**：
   - `gui` 默认特性编译 + 全量测试（`>= 245` 既有测试全过）
   - `--no-default-features --features cli` 编译 + CLI 单元测试全过
   - `--all-features` 编译不产生冲突或重复符号警告
2. **无头密钥单元测试（`cli::keyring`）**：
   - PBKDF2-HMAC-SHA256 RFC 6070 官方测试向量通过
   - 口令加密信封 `master.key.enc` 加密 -> 正确口令解密 -> 错误口令/篡改密文 Fail-Closed
   - Unix 下权限 `0644` / 符号链接密钥文件被严格拒绝；`0600` 正常加载
   - systemd `CREDENTIALS_DIRECTORY/novaproxy-master-key` 优先读取（支持 32B raw 与 64B hex）
   - 非交互模式无密钥策略时严格 Fail-Closed 返回退出码 `4`
3. **IPC 与守护进程集成测试（`cli::ipc` / `cli::daemon`）**：
   - 启动真实本地 IPC Server -> `ping` -> `status` -> `node.list` -> `logs.follow` 流式接收 -> `shutdown` 优雅退出
   - 错误 Token（Windows）或陈旧 socket 自动探测与清理（不误删活体 socket）
4. **选择器与输出测试（`cli::selector` / `cli::output`）**：
   - 1-based 序号、ID 前缀、精确名、大小写不敏感模糊匹配、多匹配歧义报错
   - 中英文混排宽度计算对齐、`NO_COLOR` 无 ANSI 转义符校验、终端 Unicode QR 码非空且可解析/结构完整
   - `env` 命令对 `bash` / `zsh` / `fish` / `powershell` 及 `--unset` 的精确输出格式
   - `systemd` user / system unit 渲染快照测试（验证 `NoNewPrivileges`、`AmbientCapabilities`、`ReadWritePaths` 等关键字段）
   - 敏感信息脱敏测试：`config show` / `node show` / `sub ls` 均不泄露明文密码与订阅 Token

### 10.3 环境与工程避坑提示（Windows 本机 & Linux）
- **Windows 本机编译仓库在中文路径下**：执行任何本机 `cargo` 命令前必须设置：
  ```powershell
  $env:CARGO_TARGET_DIR = "C:\Users\31752\.cargo\target_novaproxy"
  ```
- **Windows PowerShell 5.1**：禁止使用 `&&` / `||`；禁止调用 `Get-NetAdapter` / `Test-Connection` / `route` / `netsh`。
- **切勿关闭或影响本机 `D:\NovaProxy` 常驻代理进程**；测试 CLI 时一律使用临时目录 `--data-dir <temp>` 与空闲随机端口，**禁止修改本机系统代理或启用本机 TUN**。
- **本机完整门禁命令清单**：
  ```powershell
  $env:CARGO_TARGET_DIR = "C:\Users\31752\.cargo\target_novaproxy"
  cd src-tauri
  cargo fmt --check
  cargo clippy --all-targets -- -D warnings
  cargo clippy --no-default-features --features cli --bin novaproxy-cli -- -D warnings
  cargo clippy --all-features --all-targets -- -D warnings
  cargo test --lib
  cargo test --no-default-features --features cli --lib
  ```
- **Linux 实机验证清单**（建议在真实无头 Linux，如 Ubuntu 22.04/ARM64 开发板上使用独立 `--data-dir /tmp/nvp-cli-test` 验证）：
  1. `ldd ./novaproxy-cli` 与 `readelf -d ./novaproxy-cli` 确认零 GTK/WebKit/X11 依赖；
  2. `readelf -V ./novaproxy-cli` 确认 `GLIBC <= 2.35`（Ubuntu 22.04 构建产物）；
  3. 无 `DBUS_SESSION_BUS_ADDRESS` SSH 环境下：`init --key-mode file` -> `node add` / `sub add` -> `node ls` -> `node test` -> `up --port 17899` -> `status` -> `eval "$(./novaproxy-cli env)"` -> `run -- curl -I ...` -> `use` -> `mode global` -> `logs -n 20` -> `tui`（80×24 终端正常渲染且 `q` 退出后终端状态完好）-> `down`（确认无残留进程与孤儿 socket）-> `doctor`。
