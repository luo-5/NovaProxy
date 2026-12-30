# NovaProxy iOS 兼容架构设计与分阶段路线图

本文档记录 NovaProxy 在 **无本地 macOS / 无实体 iOS 设备（全链路依托 GitHub Actions `macos-latest` 云端编译）** 条件下的 iOS 架构设计、安全与内存红线，以及分阶段实施里程碑。

---

## 1. 为什么 iOS 与桌面 / Android 架构不同

- **禁止子进程执行**：iOS 沙盒严禁主 App 或扩展通过 `fork/exec` 拉起外部代理内核（`sing-box` / `mihomo` / `xray`），代理引擎必须以原生框架 **`Libbox.xcframework`**（基于 `sing-box` 官方 gomobile `libbox` 从 `cores.lock.json` 固定版本源码裁剪构建）直接静态/动态链接进入独立的 **`NEPacketTunnelProvider`** Network Extension 进程。
- **50 MiB Jetsam 物理内存红线**：iOS 系统对 Network Extension 实施严格的约 50 MiB 内存上限，超限会被 Jetsam 静默强杀并导致断网。
- **双进程隔离通信**：主 App（Tauri 2 WebView + Rust 业务层）与 `PacketTunnelExtension` 之间不共享内存，通过 **App Group 共享容器目录** 传递运行时配置文件、规则集缓存与数据库快照，并通过 `NETunnelProviderSession.sendProviderMessage` / 本地 `127.0.0.1` Clash API（带随机鉴权 Secret）同步运行态、速率与节点热切。

---

## 2. 平台能力边界与明确取舍

| 能力项 | iOS 行为与设计 |
| :--- | :--- |
| **代理引擎** | 仅支持内置 `sing-box` (`Libbox.xcframework`) 单核；不支持 Mihomo / Xray 独立二进制。 |
| **核心协议** | 支持全部 `sing-box` 原生协议（VLESS/Reality、VMess、Trojan、SS、Hysteria/Hy2、TUIC、WireGuard、AnyTLS、ShadowTLS、Naive、SSH、HTTP/SOCKS5 等）；SSR / Snell / Mieru / XHTTP / mKCP 在 iOS 端明确标为不支持并 Fail-Closed。 |
| **内存与配置瘦身** | 使用 `generate_singbox_ios_extension_config`：默认最多保留 `64` 个可运行节点（强制保底活动节点、完整 `dialer_proxy` 前置链与已启用场景/策略目标，其余按低延迟优先），日志等级强制收敛为 `warn`/`error`，关闭 `store_rdrc` 与 `auto_detect_interface`，剔除沙盒不可用的 `process_name` 规则，TUN 固定 `stack: "gvisor"` + `mtu: 1280..=1500`，Go 运行时配置 `GOMEMLIMIT=28MiB`、`GOGC=40`。 |
| **数据库主密钥** | 与 Android 保持同源架构：由 Swift 原生插件从 iOS Keychain（`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`）读取或生成 32 字节主密钥，并在打开 SQLite 前经 `storage::secrets::install_platform_key_base64` 注入，缺失时严格 Fail-Closed。 |
| **不支持的桌面/安卓特性** | 系统代理（System Proxy）、Root 透明代理、按 App 分应用代理（iOS 系统 API 限制）、开机自启开关（由系统 VPN On-Demand 管理）、应用内安装包自更新（`distribution_channel = "ios"` 自动关闭后台安装包下载）。 |

---

## 3. 分阶段实施路线与状态

### 阶段 1：Rust 跨平台编译就绪与 iOS 50 MiB 配置档（当前分支 `feat/ios-support`）
- [x] `storage/secrets.rs`：显式接入 `target_os = "ios"` Keychain 注入 Fail-Closed 契约。
- [x] `system/{mod,tun,elevation,autostart}.rs` 与 `core/{process,updater}`：补齐 iOS 平台能力声明（`utun0`、`NEPacketTunnelProvider` 就绪状态、`distribution_channel = "ios"` 关闭自更新下载、嵌入式 Libbox 健康检查、28 MiB Go 内存档位、`.ipa` 资产识别但禁止自动安装）。
- [x] `generator/singbox/ios.rs` 与 `generator/routing/singbox.rs`：实现 `generate_singbox_ios_extension_config`（50 MiB 内存节点裁剪、日志收敛、gVisor TUN 与沙盒规则清理）并补齐 Rust 单元测试。
- [x] `.github/workflows/ci.yml`：新增 `rust-ios-check`（`macos-latest` 上跑通 `aarch64-apple-ios` 严格 `clippy -D warnings` 与 `aarch64-apple-ios-sim` 编译检查）。

### 阶段 2：原生 `tauri-plugin-ios-vpn` + `PacketTunnelExtension` + `Libbox.xcframework`（已完成代码落地，待云端编译实跑）
- [x] `scripts/build-trimmed-cores.sh --ios-libbox`：在 macOS 上基于 `cores.lock.json` 固定版本使用 `sagernet/gomobile` 裁剪编译 `Libbox.xcframework`（启用 `with_low_memory,grpcnotrace`）。
- [x] `src-tauri/plugins/tauri-plugin-ios-vpn`（Rust + Swift）：封装 iOS Keychain 密钥注入、`NETunnelProviderManager` 权限与启停、App Group 配置投递、热重载消息、运行态监听与原生剪贴板桥接。
- [x] `src-tauri/src/commands/ios_core.rs` + `src-tauri/ios-extension/PacketTunnel/PacketTunnelProvider.swift`：打通主程序与 `NEPacketTunnelProvider`（内嵌 `LibboxCommandServer`、`openTun`、`NWPathMonitor`、OOM 保护与错误回传）。
- [x] `scripts/configure-ios.mjs` + `scripts/test-configure-ios.mjs`：幂等修补 Tauri 生成的 `project.yml`，注入 App Group、NetworkExtension Entitlements、`novaproxy://`/`clash://` URL Scheme 与 `PacketTunnel` 扩展目标。

### 阶段 3：iOS 前端交互适配与云端无签名 `.ipa` 自动发布（已完成代码落地，待云端出包验收）
- [x] 前端适配：`src/lib/clipboard.ts` 接入 iOS 原生剪贴板桥接，`src/pages/settings/MobileSettings.tsx` 在 iOS 端收敛为 `sing-box (Libbox 内嵌)` 单核展示、隐藏 LAN 共享开关并展示 iOS 托管说明。
- [x] CI 与 Release 流水线：`.github/workflows/ci.yml` 与 `release.yml` 新增 `macos-latest` 全量编译 `Libbox.xcframework` + `NovaProxy.app` + `PacketTunnel.appex` 并打包校验 **`NovaProxy-<ver>-ios-arm64-unsigned.ipa`**（可供 TrollStore / 越狱设备 / 自备带 Network Extension 权限证书重签；未完成实体 iPhone 实测前标注为实验预览版）。
