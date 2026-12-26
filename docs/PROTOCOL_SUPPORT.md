# NovaProxy 协议支持矩阵

**23 种协议 × 8 种传输 × 3 个内核 × 4 个平台**。先查协议的候选内核，再按传输和安装包筛选。若没有可用的候选内核，即使导入成功，也无法按该组合连接。

本文依据内置能力表 `2026.12.24` 和 [内核版本锁](../cores.lock.json)。表中的静态检查结果来自 Linux amd64，覆盖生成配置和内核验收。未逐项验证远端握手、实际流量或四个平台的 2,208 种排列。

## 1. 协议、分享链接和出站配置

[分享链接解析器](../src-tauri/src/parser/mod.rs) 接受下列 URI 前缀，导出时会规范化。每个协议取[一个代表节点](../src-tauri/tests/support/generator_nodes.rs)，将其设为全局模式下唯一选中的节点。三列内核给出该样本的选核和生成结果。

- **默认** 表示内置规则首选该内核，**可选** 表示同一规则也允许该内核。两者均通过该内核的静态配置检查。
- **仅生成** 表示直接调用生成器可通过静态检查，自动选核不列入候选。**—** 表示该样本不在候选中，生成器也拒绝生成。
- VMess、VLESS、Trojan 换用其他传输时，以第 2 表覆盖整行的内核选择。其余 20 种协议使用各自的通用选核规则。

| 协议 | URI 前缀 | sing-box | mihomo | Xray-core | 样本或限制 |
| --- | --- | --- | --- | --- | --- |
| Shadowsocks | `ss` | 默认 | 可选 | 可选 | 指定非空插件时排除 Xray |
| ShadowsocksR | `ssr` | — | 默认 | — | mihomo 输出 `ssr` |
| VMess | `vmess` | 默认 | 可选 | 可选 | WebSocket |
| VLESS | `vless` | 默认 | 可选 | 可选 | TCP + REALITY |
| Trojan | `trojan`、`trojan-go` | 默认 | 可选 | 可选 | gRPC |
| Hysteria v1 | `hysteria`、`hy` | 默认 | 可选 | — | 协议自带 QUIC |
| Hysteria2 | `hysteria2`、`hy2` | 默认 | 可选 | 可选 | Xray 输出 `hysteria` |
| TUIC | `tuic` | 默认 | 可选 | — | v5 |
| WireGuard | `wireguard`、`wg` | 默认 | 可选 | 可选 | sing-box 写入 `endpoints` |
| AnyTLS | `anytls` | 默认 | 可选 | — | 样本无额外传输 |
| ShadowTLS | `shadowtls` | 默认 | 可选 | — | sing-box 用 Shadowsocks 经 ShadowTLS 转发，mihomo 用 `shadow-tls` 插件 |
| NaiveProxy | `naive`、`naive+https`、`naive+quic` | 默认 | 仅生成 | — | **降级**，两核均输出 HTTP CONNECT + TLS |
| Snell | `snell` | — | 默认 | — | 需 mihomo |
| Mieru | `mieru` | — | 默认 | — | 协议内独立选择 TCP 或 UDP |
| SSH | `ssh` | 默认 | 可选 | — | SSH 隧道 |
| SOCKS5 | `socks5`、`socks5h`、`socks` | 默认 | 可选 | 可选 | sing-box 和 Xray 输出 `socks` |
| HTTP / HTTPS 代理 | `http`、`https` | 默认 | 可选 | 可选 | 与第 2 表的 HTTP 传输分开处理 |
| AmneziaWG | `awg`、`amneziawg` | — | 默认 | — | `wireguard` 加 `amnezia-wg-option` |
| TrustTunnel | `trusttunnel` | — | 默认 | — | 需 mihomo |
| MASQUE | `masque` | — | 默认 | — | HTTP/3 CONNECT-IP |
| Tailscale | `tailscale`、`headscale` | 默认 | — | — | 仅桌面，选中时写入 `endpoints` |
| Tor | `tor` | 默认 | — | — | 仅桌面，选中时生成，另需本机 `tor` 程序 |
| Sudoku | `sudoku` | — | 默认 | — | 需 mihomo |

[内置规则](../src-tauri/src/core/capabilities/defaults.rs) 中的 `default_core` 指负责出站的内核。[选核逻辑](../src-tauri/src/core/capabilities/mod.rs) 会考虑节点偏好、请求或全局偏好及可用内核。指定传输的规则优先，空的 `transports` 列表用于回退。缺少传输字段时，[节点模型](../src-tauri/src/model/node/proxy.rs) 用 TCP 作为查表键，协议自己的网络行为仍由出站配置决定。

**NaiveProxy 的限制适用于全部平台。** 即使桌面 sing-box 编译时启用了 `with_naive_outbound`，当前生成器也只生成启用 TLS 的 `http` 出站。导入 `naive+quic` 也无法启用原生 NaiveProxy 或 Cronet。

## 2. VMess、VLESS、Trojan 的 8 种传输

三种协议共用下表。内核列列出实际写入的传输值，空缺的组合用 **—** 标记。普通 TCP 可以省略传输字段。每种协议有 18 个可选的传输与内核组合。

| 传输 | URI 测试值 | 默认内核 | sing-box | mihomo | Xray-core |
| --- | --- | --- | --- | --- | --- |
| TCP | `tcp` | sing-box | 省略 | 省略 | `tcp` |
| WebSocket | `ws` | sing-box | `ws` | `ws` | `ws` |
| gRPC | `grpc` | sing-box | `grpc` | `grpc` | `grpc` |
| HTTP / H2 | `http` | sing-box | `http` | `h2` | — |
| HTTPUpgrade | `httpupgrade` | sing-box | `httpupgrade` | `ws` 加 `v2ray-http-upgrade` | `httpupgrade` |
| XHTTP | `xhttp` | Xray-core | — | `xhttp` | `xhttp` |
| mKCP | `kcp` | Xray-core | — | — | `mkcp` |
| QUIC | `quic` | sing-box | `quic` | — | — |

[sing-box](../src-tauri/src/generator/singbox/transport.rs)、[mihomo](../src-tauri/src/generator/mihomo/transport.rs) 和 [Xray](../src-tauri/src/generator/xray/stream.rs) 各自映射传输字段。表中 QUIC 指 V2Ray 传输。Hysteria、TUIC 等协议自行使用 QUIC，按第 1 表查找。单项参数还有限制，例如 sing-box 的 QUIC 映射只写入类型。

**AnyTLS 是分享链接的特例。** 它能往返保存以上 8 种传输参数，但 [sing-box](../src-tauri/src/generator/singbox/outbound.rs) 和 [mihomo](../src-tauri/src/generator/mihomo/outbound.rs) 的 AnyTLS 出站都没有应用这组参数。以 `type=ws` 为例，重新导出仍可保留该值，实际生成的 AnyTLS 出站不会启用 WebSocket。sing-box 还会过滤 XHTTP 和 mKCP，mihomo 会过滤 QUIC 和 mKCP。其余 19 种协议的 URI 样本都没有共用的传输选择字段。

## 3. 平台与发布包

下表按[发布工作流](../.github/workflows/release.yml) 从干净目录构建时的默认内容填写。桌面下载脚本默认采用 `lite`，可另装可选内核或构建 `full` 包。实际以目标设备已安装的内核为准。

| 平台和架构 | sing-box | mihomo | Xray-core |
| --- | --- | --- | --- |
| Windows x64、arm64 | 随包 | 可另装 | 可另装 |
| macOS x64、arm64 | 随包 | 可另装 | 可另装 |
| Linux amd64、arm64 | 随包，独立 CLI 包也包含 | 可另装 | 可另装 |
| Android 标准 APK，arm64-v8a、armeabi-v7a、x86_64 及通用包 | 随包，裁剪版 | 默认不带 | 随包，armeabi-v7a 缺少上游构件时允许跳过 |
| Android F-Droid Lite，arm64-v8a | 随包，裁剪版 | 排除 | 排除 |

[Windows 下载脚本](../scripts/fetch-cores.ps1) 和 [Unix 下载脚本](../scripts/fetch-cores.sh) 决定默认内核。[Android 裁剪脚本](../scripts/build-trimmed-cores.sh) 保留 WireGuard、QUIC、uTLS，移除 Tailscale 和 Cronet，Android 包也无法使用 Tor。桌面包未内置 `tor` 程序。[Lite 打包规则](../scripts/configure-android.mjs) 额外排除 mihomo 和 Xray。[Android 内核更新](../src-tauri/src/core/updater/core_update.rs) 需通过 APK 完成。

**读表示例**

- VLESS + XHTTP 在桌面首选 Xray，只有 mihomo 可用时也能生成。只安装 sing-box 时，初次规划没有匹配项，[桌面启动流程](../src-tauri/src/service/runtime/mod.rs) 会尝试下载 Xray 并重新规划。离线诊断不会下载内核。Android 需要包含兼容内核的 APK，标准 arm64 包可选 Xray，F-Droid Lite 缺少这两种候选内核。
- 桌面开启 TUN 后，VLESS + mKCP 仍需要 Xray 出站。[启动规划](../src-tauri/src/core/manager/planning.rs) 会安排 sing-box 或 mihomo 担任主路由内核，Xray 作为上游。Android 通过 VpnService 接管流量，子内核配置关闭内核 TUN。

## 4. 实测范围与复核

Linux amd64 的 [6 项矩阵测试](../src-tauri/tests/protocol_matrix_fuzz_test.rs) 在三核齐备时通过。内核版本为 sing-box 1.14.10、mihomo 1.19.35、Xray 26.11.9。

| 检查 | 样本和断言 |
| --- | --- |
| [URI 往返](../src-tauri/tests/protocol_matrix/roundtrip.rs) | 58 个固定样本、19 × 48 个协议样本、4 × 8 × 48 个传输样本，合计 2,506 次。核对节点字段、TLS、复用和指纹 |
| 默认能力表 | 23 × 8 组规则逐一检查默认内核，并完成 552 次候选内核判断 |
| [代表节点](../src-tauri/tests/protocol_matrix/cores.rs) | 69 对中，44 对符合规划，加上 mihomo 的 Naive 兼容配置，共 45 对通过选中断言和内核静态检查。三核依次为 16、21、8 对，其余 24 对按预期拒绝生成 |
| [传输映射](../src-tauri/tests/protocol_matrix/transport_validation.rs) | 3 × 18 = 54 次，逐项核对选中节点、传输字段及内核静态检查。与代表节点有重叠 |
| 订阅等价性 | 512 个合成 Trojan 节点各测 mihomo YAML、sing-box JSON、Xray JSON，共 1,536 份。检查导入、配置脱敏及 Helper 校验，另测 512 次路由模拟和日志脱敏。Helper 明确拒绝 Xray 配置 |

将目标系统的三个内核放入 `src-tauri/resources/cores` 后，从仓库根目录执行以下命令即可强制检查三核。

```bash
cd src-tauri
NOVAPROXY_REQUIRE_CORES=1 cargo test --test protocol_matrix_fuzz_test -- --nocapture
```

[内核检查函数](../src-tauri/src/core/process/mod.rs) 分别调用 `sing-box check`、`mihomo -t` 和 `xray run -test`。[常规 CI](../.github/workflows/ci.yml) 未强制三核齐备。未设置上述环境变量时，缺少某个内核会跳过其二进制检查，仍执行配置生成断言。复核时请确认输出中的 `binary checked` 分别达到 16、21、8。
