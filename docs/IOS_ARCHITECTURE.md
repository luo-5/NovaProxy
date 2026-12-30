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

### 阶段 2：原生 `tauri-plugin-ios-vpn` + `PacketTunnelExtension` + `Libbox.xcframework`
- 扩展 `scripts/build-trimmed-cores.sh` 支持在 macOS 上基于 `cores.lock.json` 固定版本编译 `Libbox.xcframework`。
- 新建 `src-tauri/plugins/tauri-plugin-ios-vpn`（Rust + Swift）：封装 iOS Keychain 密钥注入、`NETunnelProviderManager` 权限与启停、App Group 配置投递、运行态事件推送与剪贴板/二维码能力。
- 配置 Xcode Extension Target (`PacketTunnelExtension`)、App Groups (`group.com.novaproxy.app`) 与 `com.apple.developer.networking.networkextension` Entitlements，并在 CI 跑通 Swift 编译与逻辑测试。

### 阶段 3：iOS 前端交互适配与云端无签名 `.ipa` 自动发布
- 前端识别 `platformInfo.os === "ios"` 自动隐藏多内核切换、Root 模式、分应用代理与桌面专属项，补齐刘海/灵动岛/底部安全区与手势返回适配。
- 在 Release 流水线新增 `Build iOS (arm64 Unsigned IPA)`，默认产出**未签名 `.ipa`**（可供 TrollStore / 越狱设备 / 自备带 Network Extension 权限证书重签），并预留 Apple Developer 证书 Secrets 钩子支持一键切换正式签名或 TestFlight；在未完成实体 iPhone 真机验收前持续标注为 **iOS 实验预览版**。
