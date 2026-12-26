# 第三方开源许可证与合规清单 (Third-Party Licenses)

NovaProxy 在开发与构建过程中集成、依赖或调用了以下开源项目。本项目严格遵守各上游项目的开源协议规范。

---

## 1. 代理与 VPN 核心引擎 (Proxy Cores)

NovaProxy 通过子进程隔离调度外部编译好的二进制程序，不与 GPL 代码进行静态或动态链接，遵循松散耦合进程间通信规范：

| 核心名称 | 项目仓库 | 开源许可证 | 使用形式 | 许可说明 |
|---|---|---|---|---|
| **sing-box** | [SagerNet/sing-box](https://github.com/SagerNet/sing-box) | **GPL-3.0-or-later** | 独立可执行文件 (`sing-box.exe`) | 经进程命令行 `run -c` 启动，通过标准管道和 Clash API 通信 |
| **mihomo** | [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) | **GPL-3.0-or-later** | 独立可执行文件 (`mihomo.exe`) | 经进程命令行 `-d` 启动，通过 RESTful Clash API 通信 |
| **Xray-core** | [XTLS/Xray-core](https://github.com/XTLS/Xray-core) | **MPL-2.0** | 独立可执行文件 (`xray.exe`) | 经进程命令行 `run -c` 启动，负责特定协议本地中继 |
| **Wintun** | [WireGuard/wintun](https://git.zx2c4.com/wintun/) | **WireGuard LLC Prebuilt Binaries License**（源码为 **GPL-2.0**） | 动态链接库 (`wintun.dll`) | 分发官方未修改微软签名预编译二进制，仅经 `wintun.h` 公开 API 调用，严禁修改或反编译 |
| **hev-socks5-tunnel** | [heiher/hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) | **MIT**（底层含 BSD-3-Clause `lwIP`） | JNI 共享库 (`libhev-socks5-tunnel.so`) | Android `VpnService` tun2socks 底层隧道转发库 |

---

## 2. 客户端框架、基础组件与离线数据 (Frameworks, Libraries & Data)

| 组件 / 库 | 所属机构 / 作者 | 开源许可证 | 用途 |
|---|---|---|---|
| **Tauri** | Tauri Programme within The Commons Conservancy | **MIT OR Apache-2.0** | 跨平台桌面/移动应用外壳与 Rust IPC 桥接 |
| **React** | Meta Platforms, Inc. | **MIT** | 前端声明式 UI 渲染引擎 |
| **Tailwind CSS** | Tailwind Labs Inc. | **MIT** | 前端实用优先样式系统 |
| **Zustand** | Paul Henschel & contributors | **MIT** | 轻量级响应式前端状态管理 |
| **Rusqlite** | The Rusqlite Developers | **MIT** | 嵌入式 SQLite 驱动 |
| **Tokio** | Tokio Contributors | **MIT** | 异步网络运行时与后台调度任务 |
| **Reqwest** | Sean McArthur | **MIT OR Apache-2.0** | HTTP 客户端 (订阅拉取与 Clash API) |
| **minisign-verify** | Frank Denis (`jedisct1`) | **MIT** | 经典 Minisign `0.12` Ed25519 更新清单验签 (`0.2`) |
| **aes-gcm** | RustCrypto Authors | **MIT OR Apache-2.0** | SQLite 节点 JSON 与订阅 URL AEAD 加密 (`0.10`) |
| **Windows API** | Microsoft / win32 | **MIT / Apache-2.0** | 注册表、WinINet 系统代理与网络事件监听 |
| **china-operator-ip** | Yifan Gao ([gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip)) | **MIT** | 离线中国大陆 IPv4/IPv6 段匹配表 (`src-tauri/src/generator/cn_ip.rs`) |
| **AndroidX / Jackson / ZXing** | Google / FasterXML / ZXing Contributors | **Apache-2.0** | Android 原生插件 UI、JSON 序列化与二维码扫码 |

---

## 3. 传递依赖中的弱 Copyleft / 特殊数据许可声明

NovaProxy 通过 Tauri 与 Rust 依赖树间接链接了以下未修改的上游组件（不构成对主程序 MIT 协议的传染，按上游协议披露源码位置）：

| 组件 | 开源许可证 | 上游源码仓库 | 说明 |
|---|---|---|---|
| **cssparser** / **cssparser-macros** | **MPL-2.0** | https://github.com/servo/rust-cssparser | 由 Tauri 间接引入，未修改源码 |
| **selectors** | **MPL-2.0** | https://github.com/servo/stylo | 由 Tauri 间接引入，未修改源码 |
| **dtoa-short** | **MPL-2.0** | https://github.com/servo/stylo | 由 Tauri 间接引入，未修改源码 |
| **option-ext** | **MPL-2.0** | https://github.com/soc/option-ext-rs | 由 `dirs-sys` 间接引入，未修改源码 |
| **webpki-roots** | **CDLA-Permissive-2.0** | https://github.com/rustls/webpki-roots | `rustls` Mozilla 根证书数据包 |
| **r-efi** | **MIT OR Apache-2.0 OR LGPL-2.1-or-later** | https://github.com/r-efi/r-efi | 本项目按 `MIT` / `Apache-2.0` 选项使用 |

---

## 4. 运行时动态拉取的外部规则集（不随包分发）

客户端在 `rulesets.lock.json` 中仅记录以下外部规则集的校验哈希与钉扎地址，**不随安装包打包分发**，由用户在运行时按需从上游镜像下载：

- **MetaCubeX/meta-rules-dat**：[GPL-3.0](https://github.com/MetaCubeX/meta-rules-dat)
- **Loyalsoldier/clash-rules**：[GPL-3.0](https://github.com/Loyalsoldier/clash-rules)

---

## 5. 内核源码获取与合规声明

- 内置代理内核的精确版本、许可证、Android 裁剪构建标签与源码获取要约详见 [`docs/CORE_SOURCE_OFFER.md`](CORE_SOURCE_OFFER.md)。
- 本客户端**不提供任何代理服务器节点或科学上网服务**。
- 用户必须自行提供合法有效的订阅或自建节点配置。
- 使用本项目及相关核心必须严格遵守所在国家或地区的法律法规。
