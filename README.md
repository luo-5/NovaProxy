# NovaProxy 🚀

<div align="center">

**Next-Generation Cross-Platform Multi-Core VPN & Proxy Orchestrator**  
下一代全平台多内核 VPN / 代理客户端（Windows · macOS · Linux · Android）

[![Version](https://img.shields.io/badge/Version-v0.2.35-emerald.svg)](https://github.com/luo-5/NovaProxy/releases)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Tauri-v2.1-24C8D8.svg?logo=tauri)](https://tauri.app/)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg?logo=react)](https://react.dev/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-v3.4-38B2AC.svg?logo=tailwindcss)](https://tailwindcss.com/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-0078D6.svg)](#)

[English](#english) | [简体中文](#简体中文)

</div>

## 无头部署与跨端迁移 / Headless deployment and migration

本分支提供[无头 CLI 与 Docker Compose 部署](docs/CLI_GUIDE.md)。在[设置中导出加密备份](docs/USER_MANUAL.md)可跨设备迁移配置。代理页可按订阅或名称建立自动优选与容灾策略组，再按需绑定到场景。安卓商店渠道、轻量包和自建源见 [F-Droid 分发指南](docs/FDROID_DISTRIBUTION.md)。

This branch includes a [headless Linux CLI and Docker Compose setup](docs/CLI_GUIDE.md). Transfer settings with an encrypted backup, or build policy groups with subscription and name filters for automatic selection and failover. See the [user manual](docs/USER_MANUAL.md) and the [Android distribution guide](docs/FDROID_DISTRIBUTION.md) for F-Droid, IzzyOnDroid and self-hosted feeds.

## Linux CLI

无桌面服务器和 SSH 终端可使用独立的 `novaproxy-cli`。解压对应架构的 CLI 包后执行 `./install-cli.sh --user`，再运行 `novaproxy-cli init --key-mode file`。口令、systemd 凭据、源码构建与终端仪表盘见[CLI 使用手册](docs/CLI_GUIDE.md)。

**升级脚本前请检查导出命令。** `node export 1 --reveal` 导出分享链接，`--qr` 导出二维码。两者都含真实凭据，必须二选一。三个更新命令（`self-update`、`core update`、`ruleset update`）默认复用正在运行的代理，未启动时直连。场景分流、出口体检和规则模拟器默认关闭。订阅周期 0 为手动，1 为启动时刷新，定时刷新至少间隔 10 分钟。

**Check export scripts before upgrading.** Use either `node export 1 --reveal` for a link or `node export 1 --qr` for a QR code. Both expose credentials. The three update commands use the active proxy by default and connect directly when it is offline. Scene routing, exit checks and the rule simulator are off by default. Subscription intervals are 0 for manual refresh, 1 for startup, or at least 10 minutes for scheduled refreshes.

### 路由排查与工程资料 / Routing and engineering guides

```bash
novaproxy-cli diagnose api.github.com --port 443 --proto tcp --json
novaproxy-cli rule preset ls
novaproxy-cli rule preset preview dev
```

默认离线推演 DNS、规则、策略组与出站链。仅在允许系统解析和直接连接目标端口时使用 `--online`。确认预览后可用 `novaproxy-cli rule preset apply dev` 追加缺失的规则。详见[命令与示例](docs/CLI_GUIDE.md#排查域名或-ip-的出站路径)。

The diagnosis runs locally by default. With `--online`, domain names go to the system resolver and TCP checks connect directly to the destination. Preview a preset before applying it. The merge preserves existing rules.

[架构与运行机制](docs/ARCHITECTURE.md) · [协议与平台矩阵](docs/PROTOCOL_SUPPORT.md) · [安全与披露](docs/SECURITY.md) · [重构与实测报告](docs/DEEP_AUDIT_AND_OPTIMIZATION_REPORT.md)

---

<a name="english"></a>
## 🌐 English

### Overview

**NovaProxy** coordinates sing-box, mihomo and Xray-core with **Tauri 2**, **Rust**, **Kotlin** and **React 18**. Desktop packages default to sing-box. Standard Android packages omit mihomo by default, and F-Droid Lite includes only a trimmed sing-box. See the [support matrix](docs/PROTOCOL_SUPPORT.md) for the 23 protocol models, supported transports and package-specific limits.

### Key Features

- **Multi-Architecture & Multi-Distro 4-Platform Compatibility (Windows · macOS · Linux · Android)**:
  - **Windows (`x64` & `ARM64`)**: Registry + WinINet (`InternetSetOptionW`) system proxy with baseline recovery, Job Object child tracking (`KILL_ON_JOB_CLOSE`), Wintun TUN, `NotifyIpInterfaceChange` listener, optional TUN helper service, NSIS installer, and portable ZIP.
  - **macOS (`arm64` & `x64`)**: `networksetup` system proxy, LaunchAgents autostart, `osascript` admin prompts, `utun` support, and Apple Silicon + Intel `.dmg` / `.app.tar.gz` bundles.
  - **Linux Multi-Distro (`x64` & `arm64`)**: Official packages cover **Ubuntu / Debian** (`.deb`), **Fedora / RHEL 10+ / Rocky Linux 10+** (`.rpm` on `x86_64` & `aarch64`), universal self-contained **`.AppImage`** (compatible with **Rocky Linux 9 / RHEL 9**), and portable `.tar.gz`; GNOME/KDE (`gsettings` / `kwriteconfig`) + systemd `environment.d` proxy sync, `pkexec setcap` passwordless `CAP_NET_ADMIN` TUN capability granting, XDG autostart & `.desktop` deep links, `spectacle`/Wayland QR capture, and Wayland/NVIDIA `WEBKIT_DISABLE_DMABUF_RENDERER=1` stability guard.
  - **Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`)**: Native `NovaProxyVpnService` (`specialUse` FGS) + `hev-socks5-tunnel` JNI forwarding, W^X-compliant `nativeLibraryDir` core loading, and responsive mobile top bar + slide-out navigation drawer.
- **23 Open-Source Proxy & VPN Protocols + Advanced Extensions**:
  - **Mainstream & Classic**: VLESS (XTLS / Reality / Vision / PQ Encryption), VMess, Trojan (incl. `trojan-go://`), Shadowsocks (incl. SS2022 & obfs/v2ray-plugin), ShadowsocksR, SOCKS5, HTTP / HTTPS
  - **Modern QUIC / WireGuard & Anti-Censorship**: Hysteria, Hysteria 2 (port hopping + Xray `udphop`), TUIC v5, WireGuard, **AmneziaWG** (`Jc`/`Jmin`/`Jmax`/`S1`/`S2`/`H1`–`H4` obfuscation), **MASQUE** (HTTP/3 proxy), **TrustTunnel**, **Sudoku**
  - **Stealth, Mesh & Overlay**: ShadowTLS v2/v3 (sing-box + mihomo), NaiveProxy (**degraded**: generators currently emit an HTTP CONNECT + TLS/uTLS fallback on every platform, and the Android trimmed `sing-box` build strips Cronet/Naive), Snell v4–v6, Mieru, AnyTLS, SSH Tunnel, **Tailscale / Headscale** (official desktop `sing-box` only; stripped on Android trimmed `sing-box` build, unsupported on mihomo), **Tor** (requires an external local `tor` executable — official desktop `sing-box` is not built with `with_embedded_tor` and no `tor` binary is bundled; unavailable on Android)
  - **Transport & TLS Capabilities**: All 8 transports (incl. XHTTP on Xray & mihomo, mKCP, gRPC, HTTPUpgrade, WS, QUIC), Multiplex (`h2mux`/`smux`/`yamux` + Brutal), ECH (Encrypted Client Hello), and TLS Fragment (`fragment` / Xray `finalmask`).
- **Multi-Core Orchestration & Relay**:
  - Automatically routes protocols to their optimal engine (e.g., sing-box for Reality/Tailscale/Tor/TUN, Xray for mKCP/XHTTP/Hysteria2 udphop, mihomo for AmneziaWG/MASQUE/TrustTunnel/Sudoku/SSR/Snell/Mieru).
  - Multi-tier local relay support (e.g. Xray or mihomo upstream SOCKS relay chained into sing-box routing) with automatic port conflict fallback.
- **Hot Switching & Real Availability Probes**:
  - Dynamic active node switching via local Clash REST API (`PUT /proxies/{group}`) when the active configuration supports it — **available when `sing-box` or `mihomo` is the primary core**. Standalone `Xray` mode does not expose a Clash REST API, so switching nodes restarts the core and live traffic/connection monitoring is paused with explicit UI notices.
  - TCP checks and URL delay tests are separate. URL tests prefer the Clash delay API when available. Isolated probes use a temporary core when needed. Mihomo uses `unified-delay: true`.
- **Persistent Rolling Logs, Telemetry & Optimization Insights**:
  - Full-pipeline persistence (`novaproxy.log` + structured `events.jsonl` with 4 MiB rotation and credential sanitization) capturing Rust `tracing`, core stdout/stderr, and frontend runtime errors.
  - Startup phase breakdown timings, protocol latency/timeout telemetry, automated optimization insights, and one-click sanitized `.zip` diagnostic bundle export.
- **Self-Healing Supervisor & Atomic Disaster Recovery**:
  - Process group / Job Object isolation prevents orphan core processes; exponential backoff recovery (`[1s, 2s, 4s]`, max 3 retries in 60s) and cooldown-protected active health failover.
  - UUID staging files + fsync + atomic rename, SQLite `PRAGMA integrity_check` + `VACUUM INTO` hot backups.
- **Deep Link, Drag-and-Drop & Multi-Format Subscription Engine**:
  - One-click import via `novaproxy://install-config?url=...` and `clash://install-config?url=...`, plus **global window drag-and-drop & file picker** for local `.yaml`, `.yml`, `.json`, `.conf`, and `.txt` profiles.
  - Parses Base64, Clash YAML (with strategy groups), sing-box JSON (`outbounds` + `endpoints`), **Xray JSON** (`outbounds`), SIP008, and **WireGuard / AmneziaWG** `.conf` INI with fingerprint deduplication.
- **Runtime Detailed Logging & In-App Self-Updater**:
  - Toggle **Detailed Logging (Diagnostics Mode)** at runtime inside Settings (off by default at normal `info` / `4 MiB × 4` rotation; enabling immediately captures detailed tracing, elevates core/tunnel logging to `debug` without overwriting your saved level, and expands rotation to `10 MiB × 6`), eliminating the need for separate Debug builds.
  - One-click **in-app update** across Windows, standard Android builds, macOS, and Linux with live progress, **Plan A Minisign Fail-Closed verification** (requires both `SHA256SUMS.txt` and `SHA256SUMS.txt.minisig` verified against the embedded Ed25519 public key before parsing any hash; unsigned GitHub API digest fallback is removed) plus magic-bytes validation, interactive Windows NSIS upgrade preserving your previous install directory (`/D=<prev_dir>`), and native Android `FileProvider` package installer handoff backed by persistent Release signing.
  - **TUN helpers**. On Windows install the `NovaProxyHelper` service and on macOS install the `com.novaproxy.helper` LaunchDaemon to keep the app running as a regular user. A one-time elevated restart remains available without the helper. Linux uses `pkexec setcap` to grant `CAP_NET_ADMIN`.
  - Seamless one-click elevation handoff (single-instance lock release + `--elevated-relaunch`), bundled/user core fallback detection, and in-app `wintun.dll` / core downloader from the Dashboard.

### Architecture

```mermaid
flowchart TD
    UI["Frontend UI (React 18 + Tailwind + Zustand)"]
    IPC["Tauri 2 IPC Bridge (Type-safe TS Bindings)"]
    
    subgraph RustBackend ["NovaProxy Backend (Rust)"]
        CM["CoreManager (Lifecycle & Job Objects)"]
        GEN["Multi-Core Config Generator"]
        SUB["Subscription & Share Link Parser"]
        DB[("SQLite Storage & Atomic Files")]
        SP["WinINet System Proxy Manager"]
        TUN["Wintun TUN Driver Controller"]
        NET["Network Change Listener (NotifyIpInterfaceChange)"]
        HLT["Health Monitor & Auto-Failover"]
        HOT["Clash API Hot-Switch Client"]
    end
    
    subgraph Cores ["Managed Core Subprocesses"]
        SB["sing-box 1.14 (Primary Core)"]
        MH["mihomo 1.19 (Secondary Core)"]
        XR["Xray-core 26.11 (Auxiliary Core)"]
    end
    
    UI <--> IPC
    IPC <--> RustBackend
    CM --> SB
    CM --> MH
    CM --> XR
    HOT -. "Clash API hot switch" .-> SB
    HOT -. "Clash API hot switch" .-> MH
```

---

<a name="简体中文"></a>
## 🇨🇳 简体中文

### 项目简介

**NovaProxy** 面向 Windows、macOS、Linux 和 Android，使用 **Tauri 2**、**Rust**、**Kotlin** 与 **React 18** 构建。桌面默认提供 sing-box，可按需安装 mihomo 和 Xray。标准 Android 包默认不含 mihomo，F-Droid Lite 只提供裁剪版 sing-box。23 种协议模型及其可用组合见[协议矩阵](docs/PROTOCOL_SUPPORT.md)。

### 核心特性

- **支持的平台与构建架构**：
  - **Windows（`x64` & `ARM64`）**：注册表 + WinINet 广播与基线还原、Job Object 进程托管、Wintun TUN、`NotifyIpInterfaceChange` 监听与 可选 TUN Helper 服务，提供 NSIS 安装包与便携 ZIP。
  - **macOS（`arm64` & `x64`）**：`networksetup` 系统代理、LaunchAgents 自启、`osascript` 提权、`utun` 支持，同步分发 Apple Silicon 与 Intel `.dmg`。
  - **Linux 多发行版（`x64` & `arm64`）**：官方打包覆盖 **Ubuntu / Debian**（`.deb`）、**Fedora / RHEL 10+ / Rocky Linux 10+**（`x86_64` & `aarch64` `.rpm`）、自包含通用 **`.AppImage`**（免依赖兼容 **Rocky Linux 9 / RHEL 9**）与便携 `.tar.gz`；兼容 GNOME / KDE 系统代理与 `~/.config/environment.d` 环境变量同步，支持 `pkexec setcap` 一键授予 `CAP_NET_ADMIN` 免密码启用 TUN，Wayland/NVIDIA 下自动防护 DMABUF 白屏。
  - **Android（`arm64-v8a` / `armeabi-v7a` / `x86_64`）**：原生 `NovaProxyVpnService`（`specialUse` 前台服务）+ `hev-socks5-tunnel` JNI 隧道转发、W^X 合规 `nativeLibraryDir` 内核加载与移动端紧凑顶栏 + 侧滑抽屉导航。
- **23 种协议模型与扩展能力**：
  - 经典与通用：VMess, VLESS (Reality / Vision / PQ 加密), Trojan (`trojan-go://`), Shadowsocks, ShadowsocksR, SOCKS5, HTTP
  - QUIC / 混淆 WG 与新一代传输：Hysteria, Hysteria 2 (端口跳跃 + Xray `udphop`), TUIC v5, WireGuard, **AmneziaWG**, **MASQUE**, **TrustTunnel**, **Sudoku**
  - 隐蔽隧道与组网：ShadowTLS v2/v3、NaiveProxy（**降级说明**：当前生成器在全平台均输出 HTTP CONNECT + TLS/uTLS 回退而非完整 NaiveProxy 协议，且 Android 裁剪 `sing-box` 已移除 Cronet/Naive）、Snell v4–v6、Mieru、AnyTLS、SSH Tunnel、**Tailscale / Headscale**（仅桌面官方 `sing-box` 支持；Android 裁剪 `sing-box` 已移除，mihomo 不支持）、**Tor**（需本机外部 `tor` 可执行文件，桌面官方 `sing-box` 不含 `with_embedded_tor` 且安装包不内置 `tor`；Android 不可用）
  - 高级传输特性：全 8 种传输层（XHTTP 同时兼容 Xray 与 mihomo）、Multiplex 多路复用（`h2mux`/`smux`/`yamux` + Brutal）、ECH 与 TLS Fragment 分片。
- **多内核智能选核与中继协同**：
  - 协议能力矩阵自动推荐最优内核（sing-box 负责 Reality / WireGuard / Tailscale / Tor / TUN，Xray 负责 mKCP / XHTTP / Hy2 udphop，mihomo 负责 AmneziaWG / MASQUE / TrustTunnel / Sudoku / SSR / Snell / Mieru）。
  - 支持本地双层级联中继（Xray 或 mihomo 前置桥接接入 sing-box 主分流引擎），端口冲突自动顺延。
- **节点切换与可用性测速**：
  - 节点切换优先经由本地 Clash REST API（`PUT /proxies/{group}`）尝试热切换——**依赖 `sing-box` / `mihomo` 主核的 Clash API**。独立 `Xray` 主核未暴露 Clash API，切节点会重启内核，且仪表盘速率与实时连接监控将暂停并展示提示。
  - 支持 TCP 测试与 URL 延迟测试。后者优先调用 Clash 延迟接口，必要时使用临时内核隔离探测。Mihomo 启用 `unified-delay: true`。
- **全链路持久化日志与性能遥测优化台**：
  - 全量收集内核 stdout/stderr、Rust `tracing` 事件与前端运行时异常，脱敏凭据后写入 4 MiB 轮转日志 `novaproxy.log` 与结构化 `events.jsonl`。
  - 内置启动拆解耗时、协议测速成功率统计、故障转移告警与中英双语自动优化建议，并支持一键导出脱敏 `.zip` 诊断压缩包。
- **崩溃自愈、健康故障转移与原子容灾**：
  - 60 秒滑动窗口指数退避自愈守护 + 冷却防抖动的健康自动 Failover。
  - 临时 UUID 文件 + `sync_all` + 原子重命名，配合 SQLite `PRAGMA integrity_check` 与 `VACUUM INTO` 热备。
- **深层链接、全局拖拽导入与多格式订阅引擎**：
  - 支持 `novaproxy://install-config?url=...` 与 `clash://install-config?url=...` 单实例唤醒导入，并支持**全局窗口拖拽或文件选择导入**本地 `.yaml` / `.yml` / `.json` / `.conf` / `.txt` 配置文件。
  - 智能解析 Base64、Clash YAML（含智能策略组）、sing-box JSON（`outbounds` + `endpoints`）、**Xray JSON**、SIP008、**WireGuard / AmneziaWG** `.conf` INI 并按指纹增量同步去重。
- **设置页运行时详细日志开关与应用内原路径覆盖更新**：
  - 设置页内置「详细日志（诊断模式）」运行时开关（默认关闭，普通 `info` 日志 + `4 MiB × 4` 轮转；开启后立即记录详细追踪日志、自动将代理内核与隧道提升至 `debug` 且不覆盖原级别设定、动态放宽至 `10 MiB × 6` 轮转），无需再维护独立 `NovaProxy-Debug` 构建包。
  - 覆盖 Windows / 标准版 Android / macOS / Linux 的软件内一键更新：流式下载实时进度 + **方案 A Minisign Fail-Closed 校验**（必须同时取得 `SHA256SUMS.txt` 与 `SHA256SUMS.txt.minisig` 并通过内置 Ed25519 公钥验签后才解析哈希，已移除无签名 GitHub API digest 回退）+ 文件头魔数验签；Windows 优雅停核还原代理后交互式拉起 NSIS 安装向导并默认回填原安装路径（`/D=<原路径>`）；Android 经 `FileProvider` 直接拉起系统应用更新确认页并采用固定正式 Release 密钥签名，支持永久平滑覆盖升级。
  - **TUN 授权**。Windows 可安装 `NovaProxyHelper` 服务，macOS 可安装 `com.novaproxy.helper` LaunchDaemon，主程序以普通用户权限运行。未安装时仍可选择本次提权重启。Linux 使用 `pkexec setcap` 授予 `CAP_NET_ADMIN`。
  - 支持单实例锁无缝交接的一键弹窗提权（自动重开并启用 TUN）、系统代理与 TUN 左右互斥切换、新手启动未开接管提醒，以及主页直接检测并一键下载缺失内核或 `wintun.dll`。

---

## 🛠️ 构建与开发指南 (Build & Development)

### 系统要求
- **桌面支持**：Windows 10/11 (`x64` / `ARM64`)、macOS 12+ (`arm64` / `x64`)、Linux（推荐优先安装体积更小的 `.deb` / `.rpm` 原生包；同时提供 `.AppImage` 兼容 Rocky Linux 9 / RHEL 等发行版，支持 `x64` / `arm64`）
- **移动支持**：Android 7.0+（API 24+）。标准版提供 `arm64-v8a`、`armeabi-v7a`、`x86_64` 单架构包和包含三者的通用包。F-Droid Lite 仅发布 `arm64-v8a`，不含应用内更新。详见 [Android 内核与 16 KB 对齐检查](docs/CORE_SOURCE_OFFER.md)。
- **Node.js**：>= 20.0 (推荐 Node 22+) & **pnpm** >= 9.0
- **Rust** 使用当前稳定版。Android 构建另需 SDK、NDK 与对应的 Rust target。Windows 脚本默认使用 NDK 28.2.13676358。通用包需要 `aarch64-linux-android`、`armv7-linux-androideabi`、`x86_64-linux-android`。

### 1. 克隆项目与安装依赖
```bash
git clone https://github.com/luo-5/NovaProxy.git
cd NovaProxy
pnpm install
```

### 2. 下载与校验内核二进制 (sing-box, mihomo, Xray)
仓库不提交预编译内核。桌面下载脚本默认以 `lite` 模式获取 sing-box。要运行三核静态检查，可按本机平台选择下方的 `full` 示例。版本与摘要来源见 [cores.lock.json](cores.lock.json) 和[安全说明](docs/SECURITY.md)。
```powershell
# Windows PowerShell
./scripts/fetch-cores.ps1 -CoreMode full
```
```bash
# macOS 或 Linux 桌面
chmod +x scripts/fetch-cores.sh
./scripts/fetch-cores.sh --core-mode full
```

### 3. 本地开发与调试
```bash
# 启动桌面端热重载开发模式
pnpm tauri dev
```

### 4. 运行前端与 Rust 测试
```bash
# 运行前端 Lint、类型检查、Vitest 单元测试与构建
pnpm lint
pnpm exec tsc --noEmit
pnpm test
pnpm build

# 运行后端格式化、Clippy 与全部集成测试 (包含三内核静态校验与端到端测试)
cd src-tauri
cargo fmt --check
cargo clippy --all-targets -- -D warnings
NOVAPROXY_REQUIRE_CORES=1 cargo test --tests -- --test-threads=4
```

无头 CLI、交叉检查、Linux 转发测试与调试环境的密钥要求见[验证报告](docs/DEEP_AUDIT_AND_OPTIMIZATION_REPORT.md)。

### 5. 打包桌面端与 Android APK
```powershell
# Windows 构建 NSIS 安装包 (产物: src-tauri/target/release/bundle/nsis/NovaProxy_0.2.35_x64-setup.exe)
pnpm tauri build --bundles nsis

# Android 脚本默认只构建 arm64。以下通用包覆盖 arm64-v8a、armeabi-v7a 和 x86_64
./scripts/build-android.ps1 -Abi universal
```

---

## 📄 开源许可与第三方声明 (Licenses)

NovaProxy 源码基于 **MIT License** 开源。集成或调用的三方开源项目遵循其各自独立协议：

- **sing-box**：[GPL-3.0-or-later](https://github.com/SagerNet/sing-box/blob/main/LICENSE)
- **mihomo**：[GPL-3.0-or-later](https://github.com/MetaCubeX/mihomo/blob/Alpha/LICENSE)
- **Xray-core**：[MPL-2.0](https://github.com/XTLS/Xray-core/blob/main/LICENSE)
- **Wintun**：[WireGuard LLC Prebuilt Binaries License](https://www.wintun.net/)（源码为 [GPL-2.0](https://git.zx2c4.com/wintun/about/)）
- **hev-socks5-tunnel**：[MIT License](https://github.com/heiher/hev-socks5-tunnel/blob/main/LICENSE)

详见 [`docs/THIRD_PARTY_LICENSES.md`](docs/THIRD_PARTY_LICENSES.md) 与内核源码获取要约 [`docs/CORE_SOURCE_OFFER.md`](docs/CORE_SOURCE_OFFER.md)。
