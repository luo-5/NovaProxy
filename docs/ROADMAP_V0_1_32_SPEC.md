# NovaProxy 下一阶段全栈开发与验收规范（任务包 A + B + C + D）

> **文档定位**：本文档是 NovaProxy 下一阶段（目标面向未来 `v0.1.32`，**本轮暂不升版本号、不打 `v*` Tag、不触发 Release 构建**）的**单一事实来源（Single Source of Truth）**。
> **开发基线**：`origin/feat/linux-cli @ f9f3b84`（含 PR #7 全部无头 Linux CLI、共享 `service/` 层、跨模块加固与 Windows GNU `build.rs` 修复），开发分支：`feat/v0.1.32-roadmap`。
> **执行策略**：按 **Pack B → Pack A → Pack C → Pack D → 全面防御性审查与回归** 的顺序分阶段推进并按清晰语义分段提交，每个阶段完成后先跑通阶段门禁再进入下一阶段。

---

## 0. 全局不可违背的红线与产品不变量

1. **版本与发布冻结**：
   - 保持版本号 **`0.1.31`** 不变，**禁止**修改 `package.json` / `src-tauri/Cargo.toml` / `src-tauri/tauri.conf.json` 中的版本号，**禁止**创建或推送任何 `v*` Tag，**禁止**直接修改或强推 `master`。
2. **MIT 开源协议与依赖合规**：
   - NovaProxy 保持标准 **MIT License**。
   - 新增任何 Rust / npm 依赖**仅允许 MIT / Apache-2.0 / BSD / ISC / Zlib** 等宽松许可，严禁引入 GPL / AGPL / LGPL / MPL / Commons Clause 新依赖；每次改动依赖后用 `cargo metadata` 复核并同步记录至 `docs/THIRD_PARTY_LICENSES.md`。
   - 将 `pbkdf2`、`zeroize`（原仅挂在 `cli` 特性）提升为 `[dependencies]` 通用依赖时，确保零新增禁用许可、且不影响 `aarch64-linux-android`、`x86_64-pc-windows-gnu`、`x86_64-unknown-linux-gnu` 与无头 CLI 零 GTK 链接门禁。
3. **UI 审美、5 套皮肤与前端不变量（严禁破坏）**：
   - 完整保留 5 套皮肤（`architectural-sketch` / `soft-sketch` / `classic-modern` / `moonlit-sketch` / `v10-clean`）、首页「方案 4」布局、顶栏皮肤切换、移动端 Toast 顶栏下方位置与全量自然简体中文文案。
   - **CSS 令牌铁律**：严禁在 SVG `fill`/`stroke` 或 `border-[color:var(...)]` 中直接使用裸 HSL 三元组（`--border`、`--secondary`、`--card`、`--muted-foreground`），必须使用具体色值令牌（`--accent-blue`、`--ink-hb`、`--line`、`--line-soft`、`--paper`、`--paper-muted`、`--control-line`）。
   - **默认简洁铁律**：`scene_routing_enabled`、`exit_check_enabled`、`rule_simulator_enabled` 默认值继续保持 `false`。
   - **中英文 i18n 严格对称**：任何新增前端文案键必须同时写入 `src/i18n/locales/zh-CN.json` 与 `src/i18n/locales/en-US.json`，确保 `src/i18n/i18nParity.test.ts` 100% 通过。
   - **前端 TypeScript 类型绑定**：修改任何带 `#[cfg_attr(test, derive(TS))]` 的 Rust 模型后，运行 `cargo test --lib model::tests::test_export_typescript_bindings`（或全量 `cargo test --lib`）同步 `src/types/bindings.ts` 并保持 `pnpm exec tsc --noEmit` 0 错误。
4. **安全与隐私铁律**：
   - **绝不放宽 `src-tauri/src/storage/secrets.rs`** 中 GUI 生产版的 Keyring Fail-Closed 逻辑（`ci.yml` 的 `Assert Release Builds Keep Keyring Fail-Closed` 必须持续通过）。
   - **绝不向日志、stderr、stdout 默认输出、诊断包或未加密文件写入明文密码、UUID、私钥、订阅 Token、备份口令或 Clash API Secret**。
   - **SQLite 非重入锁红线**：`Database` 内部使用非重入 `parking_lot::Mutex<Connection>`，严禁在 `modify_app_settings_atomic` 闭包或事务持锁期间重入调用 `db.*` 公开方法。
   - **Android / Release 兼容红线**：`scripts/configure-android.mjs` 在默认无参模式下必须 100% 保持现有输出与签名/权限行为不变（避免破坏现有 `ci.yml` 与 `release.yml` 门禁）。

---

## 1. 任务包 B：CLI 2.0 生产增强 + Docker 容器化 + 文档与发布合规收口

### B1. CLI 高频功能补齐（`src-tauri/src/cli/` + `src-tauri/src/service/`）
1. **订阅编辑 `sub edit <SUB>`**：
   - 支持 `--name <NAME>`、`--interval <MINS>`（`0` 手动 / `1` 启动刷新 / `>= 10` 定时分钟，复用 `SUBSCRIPTION_REFRESH_MIN_PERIODIC_MINS`）、`--proxy <true|false>`、`--enable` / `--disable`、`--allow-http <true|false>`。
   - 修改持久化通过原子更新完成，自动保留原有 `id`、`updated_at`、流量统计与关联节点，标记配置脏。
2. **节点管理增强**：
   - `node rename <NODE> <NEW_NAME>`：重命名节点（校验非空与控制字符清洗，标记配置脏）。
   - `node chain <NODE> [--via <UPSTREAM_NODE> | --clear]`：设置或清除前置中继代理 `dialer_proxy`。
     - **必须做循环引用环检测**（直接自环 `A -> A` 与间接环 `A -> B -> C -> A` 一律拒绝返回退出码 `2`），并同步把该环检测下沉到 `service/` 层供 GUI 与 CLI 共享。
   - `node speed [NODE]`（真实吞吐测速）：
     - 参数：`--url <PUBLIC_HTTPS_URL>`（默认安全公共大文件测速 URL，必须经 `parser::validate_public_http_url(url, false)` 拦截内网/回环 SSRF）、`--bytes <MAX_BYTES>`（默认 `10_485_760` 即 10 MiB，上限 `50_000_000` 防滥用）、`--timeout <SECS>`（默认 15s）。
     - 走隔离临时核心（或严格绑定目标节点的代理通道，复用 `monitor::exit_check` 相同的独立隔离思想，避免直连/场景分流误测），汇报实测下载字节数、耗时、`Mbps` / `MB/s` 与稳定 `--json` 输出。
3. **规则集缓存管理 `ruleset`（别名 `rulesets`）**：
   - `ruleset ls`：遍历嵌入式 `rulesets.lock.json` 与 `<data_dir>/runtime/rulesets/`，显示每项规则集 key、锁定大小、是否已缓存、SHA-256 校验状态（`valid` / `missing` / `corrupt`）以及当前镜像源。
   - `ruleset update [KEY | --all]`（参数：`--proxy` / `--no-proxy`）：复用 `core::rulesets` 严格 SHA-256 校验下载并落盘至缓存目录，任何哈希/长度不匹配立即 Fail-Closed。
   - `ruleset clear`（参数：`-y/--yes`）：安全清理缓存目录中的规则集文件（拒绝符号链接与路径穿越）。
4. **CLI 自更新 `self-update`（Minisign Ed25519 Fail-Closed）**：
   - 参数：`--check`（仅检查不安装）、`--yes` / `-y`（跳过确认）、`--proxy` / `--no-proxy`。
   - **安全铁律**：直接复用 `core::updater::release::UPDATER_MINISIGN_PUBLIC_KEY` 与 `verify_signed_checksums_for_asset`，必须先验证 `SHA256SUMS.txt` + `SHA256SUMS.txt.minisig` 签名，再按平台架构精准匹配 `NovaProxy-{ver}-linux-{amd64,arm64}-cli.tar.gz`，下载压缩包并逐字节验证 SHA-256，解压到安全临时目录（防 zip/tar-slip `..` 与符号链接提取），校验新二进制可执行性（`--version`）后再原子替换当前 `novaproxy-cli`（同目录写入临时文件 + 保留 `.bak` 失败回滚），可选同步更新随包 `sing-box`。
   - 补齐本地模拟 HTTP Server + 真实 Minisign/伪造签名测试，验证篡改签名、缺失 `.minisig`、哈希不匹配、tar 路径穿越均严格 Fail-Closed。
5. **终端仪表盘 `tui` 2.0 增强**：
   - 顶部状态区增加 `ratatui::widgets::Sparkline` 实时下载速率波形（保留最近 60 个采样点，极窄 80×24 终端下自动优雅折叠/紧凑排版不溢出）；
   - 节点页按 `i` 弹出脱敏节点详情浮层（展示协议、地址、TLS/Transport、`dialer_proxy` 前置链、延迟、所属订阅，绝不泄露密码/UUID）；
   - 新增 `[5] 场景` 标签页（展示 `scene_routing_enabled` 开关与各场景当前目标，支持 `e` 开关、`Enter` 切换 `auto`/`direct`/`block`/`node` 并显示热切或需重启提示）。

### B2. Docker 容器化与编排模板
- 新增根级 **`Dockerfile`**（多阶段构建）：
  - Builder 阶段：`ubuntu:22.04`（或与 `GLIBC <= 2.35` 兼容镜像）编译 `--no-default-features --features cli --bin novaproxy-cli` 并校验零 GTK 依赖；同时拉取对应架构校验过的 `sing-box`（`TARGETARCH` 适配 `amd64`/`arm64`）；
  - Runtime 阶段：`ubuntu:22.04`（精简仅含 `ca-certificates`、`iproute2`、`iptables`、`curl`），创建非 root `novaproxy` 用户与 `0700` 数据目录 `/var/lib/novaproxy`，入口脚本 `scripts/docker-entrypoint.sh` 支持：
    - 挂载 `/run/secrets/novaproxy_master_key`（自动映射 `NOVAPROXY_MASTER_KEY_FILE`）或 `NOVAPROXY_KEY_MODE=file|passphrase`；
    - 首次无节点时按环境变量 `NOVAPROXY_SUB_URL` / `NOVAPROXY_NODE_URI` 初始化（支持从文件读取 `*_FILE`，不向 stdout 打印敏感 URI）；
    - 前台运行 `exec novaproxy-cli daemon --auto-connect`（`SIGTERM` 优雅退出）；
  - 内置 `HEALTHCHECK` 通过 `novaproxy-cli status --json` 校验守护进程与核心状态。
- 新增 **`docker-compose.yml`**（默认仅映射 `127.0.0.1:7890:7890`，提供注释说明如何按需开启局域网认证或 `NET_ADMIN` + `/dev/net/tun`）。
- 校验 `bash -n scripts/docker-entrypoint.sh` 与 YAML 语法合法性。

### B3. 文档纠偏与发布包开源合规彻底收口
1. **文档全面同步**：
   - 修正 `README.md`（中英文）：将过时的“Windows and macOS do not yet ship a separate privileged TUN helper service”更新为已实现的 `NovaProxyHelper`（Windows 服务）与 `com.novaproxy.helper`（macOS LaunchDaemon），补充无头 CLI、Docker、加密备份迁移、策略组与 F-Droid 分发章节。
   - 更新 `docs/PROGRESS.md` 顶部当前状态至最新阶段（含 `v0.1.31`、无头 CLI 与本轮能力）。
   - 更新 `docs/USER_MANUAL.md`、`docs/CLI_GUIDE.md`、`docs/RELEASE_CHECKLIST.md`，使全部文档口径一致。
2. **发布产物内置合规文件（`.github/workflows/release.yml` & `src-tauri/tauri.conf.json`）**：
   - 在 Windows Portable ZIP、Windows NSIS（通过额外资源目录或打包脚本，确保不破坏现有 `ci.yml` 与 `tauri.conf.json`）、macOS `.app.tar.gz`/DMG、Linux `portable.tar.gz`/`cli.tar.gz`（`.deb`/`.rpm` 可按 Tauri bundle 资源一并携带）及 Android APK `assets/licenses/` 中随包内置：`LICENSE`、`docs/THIRD_PARTY_LICENSES.md`、`docs/CORE_SOURCE_OFFER.md`。
   - **注意**：不要把大文件塞入 APK 影响体积（这 3 个 Markdown/文本总计 < 30 KB，压缩后 < 10 KB），同时确认现有 CI 的 APK 校验门禁不受影响。

---

## 2. 任务包 A：跨端加密备份迁移（`.nvpbackup`）+ 策略组自动优选/容灾

### A1. 跨端加密备份与恢复（`src-tauri/src/service/backup.rs`）
1. **统一加密信封格式（`.nvpbackup`，JSON UTF-8，上限 16 MiB）**：
   ```json
   {
     "format": "novaproxy-backup",
     "version": 1,
     "created_at": "2026-12-27T00:00:00Z",
     "app_version": "0.1.31",
     "kdf": "pbkdf2-hmac-sha256",
     "iterations": 600000,
     "salt_b64": "...",
     "nonce_b64": "...",
     "ciphertext_b64": "..."
   }
   ```
   - 密文内为 JSON `BackupPayload`（**仅包含配置语义数据，绝不导出本机主密钥、绝对本机路径或运行时临时 Secret**）：
     - `subscriptions: Vec<Subscription>`（保留 `allow_insecure_http`、名称、周期等）
     - `nodes: Vec<ProxyNode>`（含 `dialer_proxy`、`preferred_core`、`sort_order` 等，延迟历史不导出）
     - `groups: Vec<NodeGroup>`
     - `routing_settings: RoutingSettings`（含自定义 `scene_groups` 与 `custom_rules`）
     - `dns_settings: DnsSettings`
     - `app_settings: AppSettings`（可安全迁移的通用偏好；排除设备强绑定状态如不兼容的 `active_node_id` 悬空引用；在导入时根据目标设备自动做安全清洗，如目标端 `allow_lan` 无凭据时强制回落为 `false`）
   - **安全要求**：
     - 导出/导入口令最短 8 字符，使用 `Zeroizing` 在作用域结束立即清零；
     - 文件读写拒绝符号链接，导出文件使用 `atomic_write_private_file`（Unix `0600` / Windows 仅当前用户 ACL）；
     - 提供 **预检函数 `inspect_backup(bytes, passphrase) -> BackupPreview`**（仅解密校验并返回将要导入的订阅数、节点数、策略组数、规则数、场景分流状态与警告列表，不落盘数据库）；
     - 提供 **导入函数 `restore_backup(db, core_manager, bytes, passphrase, mode: BackupRestoreMode) -> BackupRestoreSummary`**：
       - `BackupRestoreMode::Replace`：在**单个 SQLite 事务内**先清空旧订阅/节点/策略组/自定义规则，再写入备份内容并校验/修复 `active_node_id`（若原活跃节点不存在则回落到有效节点或 `None`）；失败自动完整回滚，零损坏原库！
       - `BackupRestoreMode::Merge`：在**单个 SQLite 事务内**按 URL（订阅）与节点指纹（节点）增量去重合并、按名称去重合并策略组与规则，保留本机已有设置不被意外覆盖。
       - 导入前对每条订阅与节点执行合法性校验（拒绝畸形 URL、`file://` 或未授权的 `http://` 明文订阅），完成后调用 `core_manager.mark_config_dirty()`。
2. **全端接入**：
   - **CLI**：
     - `novaproxy-cli backup export <OUT_FILE>`（支持 `NOVAPROXY_BACKUP_PASSPHRASE` 环境变量或交互 TTY 二次确认输入口令，非 TTY 缺口令 Fail-Closed 返回退出码 `4`）；
     - `novaproxy-cli backup inspect <IN_FILE>`（脱敏展示备份内统计摘要，支持 `--json`）；
     - `novaproxy-cli backup import <IN_FILE> --mode <merge|replace>`（`replace` 需 `-y/--yes` 确认）。
   - **GUI（Tauri IPC + 前端 Settings 页）**：
     - 新增 Tauri 命令：`export_encrypted_backup_file`、`preview_encrypted_backup_file`、`import_encrypted_backup_file`（支持文件选择或 Base64/文本内容以兼容 Android 端无直接绝对路径场景！）；
     - 在 `src/pages/Settings.tsx` 数据/维护区块中新增简洁的「加密备份与跨端迁移」入口（导出备份弹窗 + 导入预览确认弹窗，支持 `合并导入` / `完全覆盖` 选择），严格遵守现有皮肤色值令牌与中英文双语 `i18n` 对称。

### A2. 策略组自动优选与容灾（URL-Test / Fallback / Regex 过滤）
1. **数据模型与 SQLite 平滑迁移（`004_group_filters.sql`）**：
   - 为 `NodeGroup` 新增向后兼容的可选字段（全部 `#[serde(default)]`，老数据零破坏）：
     - `filter_regex: Option<String>`（按节点名称正则/关键词动态匹配节点，例如 `香港|HK|HongKong`，支持安全长度上限 ≤ 256 且编译校验防止恶意 ReDoS）；
     - `exclude_regex: Option<String>`（排除正则，如 `过期|剩余|官网`）；
     - `subscription_id: Option<String>`（可选限定仅匹配某订阅内节点）；
     - `tolerance_ms: Option<u32>`（URL-Test 容差，默认 50ms）；
     - `is_user_defined: bool`（区分用户自建策略组与订阅导入组，防止订阅刷新误删用户自建策略组！）。
   - 提供纯函数 `resolve_group_member_node_ids(group, all_nodes) -> Vec<String>`：优先结合显式 `node_ids`（过滤已删除节点）与 `filter_regex`/`exclude_regex`/`subscription_id` 动态求交并去重，同时写严格单元测试验证订阅刷新后用户策略组自动匹配新节点。
2. **多内核配置生成与场景联动（`generator/singbox.rs`、`generator/mihomo.rs`、`generator/routing.rs`）**：
   - 将用户自定义的 `UrlTest` / `Fallback` / `Selector` / `LoadBalance` 策略组正确生成为 sing-box（`urltest` / `selector`，其中 `Fallback` 在 sing-box 侧可按优先级顺序映射或明确回退说明）与 mihomo（`url-test` / `fallback` / `select` / `load-balance`）真实出站组，tag 使用防冲突前缀（如 `grp-<short_id>` 或安全映射表，绝不与内置 `proxy`/`auto`/`direct`/`block`/`scene-*` 冲突！）。
   - 允许：
     - 将策略组直接设为当前活跃出站目标（或在 `AppSettings` / `SceneGroup` 中选择 `target_group_id: Option<String>`，向后兼容现有 `SceneTargetMode`）；
     - 在运行中通过 Clash API 查询策略组当前自动选中的真实节点（`now` 字段）与延迟。
3. **CLI + GUI 双端管理**：
   - **CLI**：新增 `group`（别名 `groups`）子命令：
     - `group ls`（展示 `#`、名称、类型 `urltest/fallback/selector/loadbalance`、匹配节点数、过滤正则、运行中当前选中节点）；
     - `group add <NAME> --type <urltest|fallback|selector|loadbalance> [--filter <REGEX>] [--exclude <REGEX>] [--nodes <1,2,3>] [--sub <SUB>] [--interval <SECS>] [--tolerance <MS>]`；
     - `group edit <GROUP> ...`、`group rm <GROUP> [-y]`、`group show <GROUP>`（列出实际匹配到的节点清单）。
   - **GUI**：
     - 新增 Tauri 命令：`upsert_node_group`、`delete_node_group`、`preview_node_group_members`、`get_group_runtime_selection`；
     - 在 `Proxies.tsx` 或 `SceneRoutingPanel.tsx` 提供轻量无侵扰的「策略组」管理弹窗与场景目标绑定选项（默认折叠/零新增主页噪音，保持方案 4 与 5 套皮肤色值令牌零违规）。

---

## 3. 任务包 C：F-Droid / IzzyOnDroid / 自建安卓应用源分发体系

### C1. 标准 Fastlane 元数据（`fastlane/metadata/android/`）
- 创建 `fastlane/metadata/android/en-US/` 与 `fastlane/metadata/android/zh-CN/`：
  - `title.txt`（`NovaProxy`）
  - `short_description.txt`（<= 80 字符）
  - `full_description.txt`（清晰准确描述功能、MIT 许可、多内核架构与本地优先隐私特性）
  - `changelogs/default.txt`（更新日志模板）
  - `images/icon.png`（复用仓库 `src-tauri/icons/128x128@2x.png` 或 `512x512` 品牌图标）

### C2. Android 构建变体扩展（`scripts/configure-android.mjs` + `AndroidVpnPlugin.kt` + `src/lib/appUpdater.ts`）
- **绝对不破坏默认构建**：无新增参数时，`node scripts/configure-android.mjs` 的行为与产物必须与当前完全一致。
- 新增显式 CLI 开关：
  1. **`--fdroid`**（F-Droid / IzzyOnDroid 合规构建模式）：
     - 不向 `AndroidManifest.xml` 写入 `REQUEST_INSTALL_PACKAGES` 权限；
     - 注入构建常量 / Manifest metadata `novaproxy.distribution_channel = "fdroid"`（或 Rust 编译 feature `fdroid` / 环境变量 `NOVAPROXY_DISTRIBUTION_CHANNEL=fdroid`），在 `PlatformInfo` 中暴露 `distribution_channel: String`（默认 `"standard"`）与 `supports_in_app_update: bool`（`fdroid` 渠道下为 `false`，前端自动隐藏应用内 APK 检查/安装按钮并提示由应用商店更新）。
  2. **`--singbox-only`**（IzzyOnDroid `< 30 MB` 瘦身模式）：
     - 在 `packaging.jniLibs.excludes` 中排除 `lib/**/libmihomo.so` 与 `lib/**/libxray.so`，仅打包裁剪后的 `libsingbox.so` + `libhev-socks5-tunnel.so` + `libnovaproxy_lib.so`，确保 `arm64-v8a` APK 体积控制在 **30 MB 以内**；
     - 运行时缺失 `mihomo`/`xray` 时继续优雅走现有能力降级与清晰提示。
- 编写自动化验证脚本或单测（如 Node 测试脚本 `scripts/test-configure-android.mjs`），在临时拷贝的 mock Android 目录中测试：
  - 默认模式：包含 `REQUEST_INSTALL_PACKAGES`、`allowBackup="false"`、不排除 `libmihomo.so`；
  - `--fdroid --singbox-only` 模式：绝不含 `REQUEST_INSTALL_PACKAGES`、保留 `allowBackup="false"`、包含 `libmihomo.so`/`libxray.so` 排除规则与 `fdroid` 渠道标识。

### C3. 自建 F-Droid 仓库流水线 + Obtainium 配置 + 指南文档
- 新增 **`.github/workflows/fdroid-repo.yml`**：
  - 仅在 `workflow_dispatch`（手动传入 Release Tag，如 `v0.1.32`）触发，**不自动干扰现有 `ci.yml` / `release.yml`**；
  - 下载指定 GitHub Release 的已验证签名 APK（先用 `minisign` 验 `SHA256SUMS.txt.minisig` + `SHA256SUMS.txt`！），检测所需 Secrets（`FDROID_KEYSTORE_BASE64` 等，缺失时 Fail-Closed 清晰报错），调用 `fdroid update` 生成静态仓库索引并部署至 GitHub Pages（`gh-pages`）。
- 新增 **`docs/FDROID_DISTRIBUTION.md`**（完整说明：自建 F-Droid 仓库开启步骤、Obtainium 一键导入步骤、IzzyOnDroid 提交检查清单与 `< 30 MB` 瘦身构建命令、以及官方 F-Droid 主仓库全源码构建路线）。
- 新增 **`obtainium.json`**（位于 `docs/obtainium.json`，标准 Obtainium 导入模板，指向 `https://github.com/luo-5/NovaProxy` 并匹配对应 ABI APK 过滤正则）。
- 更新 `.github/workflows/release.yml` 的 `build-android` 作业：在现有 4 个标准签名 APK 之外，额外复用同一批已编译 `.so` 组装 1 个 **`NovaProxy-${ver}-android-arm64-v8a-fdroid-lite.apk`**（无 `REQUEST_INSTALL_PACKAGES`、单 `sing-box` 内核，并断言大小 `< 30 MiB` 与 16 KB ELF 对齐），若打包逻辑会改动 `src-tauri/gen/android` 状态，必须先完成标准 4 个 APK 打包与验签后再生成该瘦身包！

---

## 4. 任务包 D：多内核真实 E2E 回归矩阵 + 2000 节点大订阅性能基准与优化

### D1. 多内核真实转发端到端测试（`scripts/test-multicore.py`）
- 在构建机通过 `./scripts/fetch-cores.sh --platform linux --arch amd64 --core-mode full` 拉取并验证真实 `sing-box`、`mihomo`、`xray` 三个内核（注意清理前不提交二进制）。
- `scripts/test-multicore.py` 使用纯本地可控回环模拟上游 + 本地 HTTP 204 靶标（不依赖公网翻墙账号），端到端验证：
  1. **`sing-box` 真实转发 & 热切**：本地启动一个轻量 SOCKS5/HTTP 测试代理作为节点上游，通过 `novaproxy-cli up --core sing-box` 建立代理，通过 `novaproxy-cli run -- curl ...` 真实穿过代理访问本地靶标验证 `200/204`，再热切到第二个节点验证 PID 不变且流量切换成功；
  2. **`mihomo` 真实转发、场景分流热切 & 策略组**：启动 `--core mihomo`，验证真实转发、Clash API 节点热切、场景分流热切（验证此前修复的 `Direct/Block <-> Node` 规则组真正生效）以及 `urltest`/`fallback` 策略组配置校验通过；
  3. **`xray` 独立启动 & 真实转发**：启动 `--core xray`，验证真实转发、连接/流量查询优雅降级不报错、以及切节点自动平滑重启；
  4. **多核中继（`xray` 上游 + `sing-box` 主核）**：构造需要 `xray` 独占传输（如 `xhttp` 或强制双核中继测试夹具）或调用 `generate_multi_core_relay` 配置通过真实 `xray run -test` + `sing-box check` 校验并验证启动/关闭无孤儿进程。
- 在 `.github/workflows/ci.yml` 的 `ubuntu-22.04` 作业中评估接入轻量版多核检查（若 `fetch-cores.sh --core-mode full` 在 CI 网络稳定则全跑，或至少在 `scripts/test-multicore.py` 支持按已有内核自动执行并对存在的内核严格断言）。

### D2. 2000 节点大订阅性能剖析与优化
- 新增自动化基准与回归测试（`src-tauri/tests/scale_perf_test.rs`）：
  1. 合成包含 **2,000 个混合协议节点 + 10 个策略组** 的 Clash YAML 与 Base64 订阅；
  2. 实测并设置合理上限断言：
     - 解析耗时（`parse_subscription_content`）
     - 首次加密入库（`sync_subscription_nodes`）
     - 增量二次刷新（保留自定义名/延迟/排序的 `sync_subscription_nodes`）
     - `list_nodes()` 全量解密读取耗时
     - `resolve_group_member_node_ids` 正则策略组匹配耗时（含 2,000 节点）
     - `generate_core_config` 生成 sing-box / mihomo 配置耗时
     - `.nvpbackup` 2,000 节点加密导出 + 校验导入耗时
- 针对实测瓶颈进行真实优化（而非盲改），重点检查：
  - SQLite 索引（`004_group_filters.sql` 可一并检查 `nodes(subscription_id, sort_order)`、`latency_history(node_id, tested_at)` 等索引）；
  - 避免 `sync_subscription_nodes` / `sync_groups` / `list_nodes` 中的 $O(N^2)$ 查找或重复预编译正则；
  - 前端 `Proxies.tsx` 在 2,000 节点下筛选/排序/渲染无明显卡顿（如合理的 `useMemo`、分页/分段渐进渲染或轻量化列表项，**严禁破坏现有卡片视觉与 5 套皮肤样式**）。

---

## 5. 全量自动化门禁与验收标准（交付前必须 100% 通过）

### 5.1 后端与跨平台门禁
```bash
cd src-tauri
cargo fmt --check
cargo clippy --no-default-features --features cli --bin novaproxy-cli -- -D warnings
cargo clippy --no-default-features --features cli --all-targets -- -D warnings
cargo clippy --all-targets -- -D warnings
cargo clippy --all-features --all-targets -- -D warnings
cargo test --no-default-features --features cli --lib -- --test-threads=4
NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1 cargo test --lib -- --test-threads=4
NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1 cargo test --test parser_fixtures_test --test stability_test --test scale_perf_test -- --test-threads=4
cargo build --release --no-default-features --features cli --bin novaproxy-cli
```
- **零 GTK 校验**（移走 `dist/` 验证不依赖前端）：`readelf -d` + `ldd` 不含任何图形/窗口共享库；
- **Android 交叉解析校验**：`cargo metadata --filter-platform aarch64-linux-android`（以及若装有 NDK 则跑 `cargo clippy --target aarch64-linux-android --lib -- -D warnings`）；
- **依赖许可证审计**：用 `cargo metadata --all-features --format-version 1` 核对所有新增 crate，确保 100% 宽松许可并完整写入 `docs/THIRD_PARTY_LICENSES.md`。

### 5.2 前端与脚本门禁
```bash
pnpm lint
pnpm exec tsc --noEmit
pnpm test
pnpm build
node scripts/test-configure-android.mjs
for f in scripts/*.sh; do bash -n "$f"; done
```
- 裸 HSL 令牌扫描 0 命中；
- `src/i18n/i18nParity.test.ts` 100% 通过；
- 所有新增 `.yml` 工作流和 `docker-compose.yml` 通过 YAML 语法解析校验。

### 5.3 Linux 实机端到端实测
1. `python3 scripts/test-cli.py src-tauri/target/release/novaproxy-cli`（覆盖原有全部 CLI 回归 + 新增 `sub edit` / `node rename` / `node chain`（含环检测）/ `ruleset ls` / `backup export|inspect|import` / `group ls|add|edit|rm` / `self-update` 验签 Fail-Closed / `tui` 80×24）；
2. `python3 scripts/test-multicore.py src-tauri/target/release/novaproxy-cli`（真实 `sing-box` + `mihomo` + `xray` 本地回环代理端到端转发、热切、场景分流与清理）；
3. 清理全部临时测试目录与下载的核心二进制（`src-tauri/resources/cores/*` 仅保留 `.gitkeep`），确保 `git status` 干净。

### 5.4 交付与交接要求
- 按清晰语义分 commit 提交至 `feat/v0.1.32-roadmap` 分支（基准 `origin/feat/linux-cli @ f9f3b84`）；
- 全部阶段做完并通过一轮独立的**防御性深度代码审查与捉虫修复**（重跑上述全部门禁）后：
  - 若具备 GitHub 认证凭据则推送并提 PR；
  - 否则导出离线增量包：`git bundle create /root/novaproxy-roadmap.bundle origin/feat/linux-cli..HEAD` 并执行 `git bundle verify`，同步生成详尽交接文档 `/root/ROADMAP_HANDOFF.md`（包含 Base/HEAD SHA、Bundle SHA-256、全部测试数据、2000 节点性能实测指标、深度审查修复清单与未在实体 Windows/macOS/Android 硬件验证的诚实边界清单）。
