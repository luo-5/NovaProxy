# NovaProxy 用户手册与使用指南 (User Manual & FAQ)

---

## 换机与自动选路

1. 在设置里打开加密备份，选择导出，输入至少 8 个字符的独立口令。保存好 `.nvpbackup` 与口令，分开传输。移动端可以直接传递完整的加密文本。备份不含设备主密钥，也不能恢复忘记的口令。
2. 在目标设备停止代理，选择备份文件或粘贴密文，核对预览中的订阅、节点、策略组、规则与警告。先备份目标设备。合并会保留已有偏好，按订阅地址、节点指纹和组名等去重。覆盖会替换现有配置。确认后再检查活动节点、局域网认证及设备相关设置。
3. 在代理页管理策略组，选择订阅、显式成员、包含与排除正则，并预览匹配结果。需要随订阅更新自动纳入新节点时，留空显式成员。可在场景分流中绑定组，删除前先解除绑定。场景分流、出口检测和规则模拟默认关闭。
4. Mihomo 支持自动测速、容灾、手选和负载均衡。sing-box 将容灾与负载均衡映射为测速优选。负载均衡可能没有固定的当前节点。修改组后按提示重启代理以应用配置。

服务器部署与迁移命令见 [CLI 手册](CLI_GUIDE.md)。F-Droid 渠道由商店更新，轻量版仅含 sing-box，详见[分发指南](FDROID_DISTRIBUTION.md)。

## 1. 安装与卸载

### 1.1 系统要求
- **桌面端**：Windows 10/11 (`x64` / `ARM64`，内置 Edge WebView2)、macOS 12+ (`arm64` Apple Silicon / `x64` Intel)、Linux（Ubuntu 22.04+ / Debian 12+ / Fedora / Rocky Linux 9/10 / RHEL，`x64` / `arm64`）
- **移动端**：Android 7.0+ (API 24+，`arm64-v8a` / `armeabi-v7a` / `x86_64`)

### 1.2 四平台权限模型与已知架构限制
- **系统代理模式**：Windows / macOS / Linux 均只需普通用户权限即可正常使用。
- **TUN 虚拟网卡 / 全局接管模式**：
  - **Windows（`x64` / `ARM64`）**：推荐通过弹窗或「系统设置」一次性授权安装独立的 **`NovaProxyHelper`** 服务（部署于仅 `SYSTEM` 与管理员可写的 `%ProgramData%\NovaProxy\helper\`，主程序全程保持普通用户权限，免 UAC 切换 TUN 且不阻塞后续无感升级）；未安装服务时仍保留「仅本次以管理员重启」回退方案。
  - **macOS（`arm64` / `x64`）**：支持在弹窗或「系统设置」一次性授权安装独立的 **`com.novaproxy.helper` LaunchDaemon**（部署于 `/Library/PrivilegedHelperTools/novaproxy-helper` 与 `/Library/Application Support/NovaProxy/helper/`，经 `/var/run/novaproxy-helper.sock` 校验 peer UID，主程序全程普通权限免弹窗切换 `utun`）；未安装时平滑回退 `osascript` 管理员重启方案。
  - **Linux（Ubuntu / Debian / Fedora / Rocky Linux）**：支持在「系统设置」一键通过 `pkexec setcap` 为内核及主程序授予 `CAP_NET_ADMIN`，授权后普通用户即可免密码启用 TUN。
  - **Android**：默认使用免 Root 的系统 `VpnService` + `hev-socks5-tunnel`（首次连接需授权系统 VPN 弹窗；应用清单显式声明 `android:allowBackup="false"` 禁止系统云备份/ADB 备份带出敏感数据）；若设备具备 Magisk / KernelSU / APatch Root 授权，可在「系统设置」中切换至 **Root 透明代理模式**。两种模式均支持**分应用代理**（全部应用 / 绕过所选 / 仅代理所选），支持在控制中心添加 **NovaProxy 下拉快捷磁贴**与在桌面添加 **2×1 / 3×1 桌面小组件**一键启停，且连接后前台常驻通知栏会实时显示当前节点、上下行速率与一键「断开」按钮（息屏自动省电降频，独立 Xray 主核仅显示状态）。

### 1.3 安装方式（当前版本 `0.2.31`）
- **Windows 标准安装包 (`NovaProxy_0.2.31_x64-setup.exe` / `arm64-setup.exe`)**：
  - 双击安装包，跟随安装向导完成安装；
  - 自动创建桌面快捷方式与开始菜单项；
  - 默认注册 `novaproxy://` 协议关联（`clash://` 需在「系统设置」中按需手动开启接管）。
- **Windows 免安装便携版 (`NovaProxy-0.2.31-windows-x64-portable.zip` / `arm64-portable.zip`)**：
  - 解压至任意不含中文与特殊字符的文件夹；
  - 直接双击 `NovaProxy.exe` 即可运行，配置与数据库存放在仅当前用户可读写的本地数据目录中（Windows ACL / Unix `0700`+`0600` 保护）。
- **Linux 多发行版安装包**：
  - **Ubuntu / Debian**：安装 `.deb`（`amd64` / `arm64`）。
  - **Fedora / RHEL 10+ / Rocky Linux 10+**：可直接 `sudo dnf install ./NovaProxy-*.rpm`；Rocky Linux 9 / RHEL 9 推荐使用自包含所有运行库的 `.AppImage` 或便携 `.tar.gz`。
- **macOS & Android 版本**：
  - macOS 端提供 `.dmg` 与 `.app.tar.gz`（Apple Silicon `arm64` & Intel `x64`）；
  - Android 端优先提供按 CPU 架构拆分并内置源码裁剪 `sing-box` 的精简安装包（`NovaProxy-0.2.31-android-arm64-v8a.apk` 主流真机首选 / `armeabi-v7a` / `x86_64`），并保留 `NovaProxy-0.2.31-android-universal.apk` 通用包（应用内更新自动匹配本机架构）。

### 1.4 卸载说明
- 卸载前请先正常退出 NovaProxy，客户端退出时会自动停止内核、清理临时运行时配置文件，并将系统代理还原至启动前基线。
- 随后通过操作系统应用管理卸载 NovaProxy（如曾开启开机自启或 `clash://` 接管，可在卸载前于「系统设置」关闭以清理注册表/关联项）。

---

## 2. 快速入门

### 2.1 导入订阅或节点
NovaProxy 提供多种导入方式：
1. **订阅链接导入（默认强制 HTTPS）**：
   - 进入「订阅管理」，点击「添加订阅」，默认仅接受 `https://` 订阅链接；
   - 如确需使用明文 `http://` 订阅，必须手动勾选「允许不安全的 HTTP 订阅」以确认 Token 与节点列表可能被窃听或篡改的风险（改回 `https://` 后自动清除该标记）；
   - 自动识别 Base64、Clash YAML、sing-box JSON（`outbounds/endpoints`）、Xray JSON、SIP008 与 WireGuard / AmneziaWG `.conf`。
2. **网页一键唤醒导入（Deep Link 确认后入库）**：
   - 在服务商页面点击 `novaproxy://` 或 `clash://` 一键导入链接；
   - 客户端**不会**在收到深链时直接写入数据库或发起拉取，而是弹出确认窗口（敏感查询参数会脱敏掩码显示）；仅在用户点击确认后才入库并刷新。若为 `http://` 链接，确认窗必须勾选风险确认项，且后端确认接口也会要求该标志，未确认时拒绝入库。
3. **剪贴板批量导入与本地配置导入**：
   - 支持一键导入剪贴板分享链接/订阅地址，或通过文件选择器/全局窗口拖拽导入本地 `.yaml` / `.yml` / `.json` / `.conf` / `.txt` 配置。
4. **二维码导入**：
   - 桌面端支持多显示器屏幕二维码扫描；Android 端支持离线摄像头扫码与相册识码。

### 2.2 局域网共享与强制入站认证
- 默认关闭「允许局域网设备连接」（`allow_lan = false`，代理仅监听 `127.0.0.1`）。
- 开启局域网共享前会弹出风险确认框并强制要求填写有效的**用户名与密码**（用户名不可包含 `:` 或控制字符），mixed / SOCKS / HTTP 非回环入站均会写入认证配置；未填凭据的旧配置将被拒绝启动并在设置页显示告警横幅。
- 无论是否开启局域网共享，本地 **Clash REST API 始终只绑定 `127.0.0.1`** 并使用运行时随机 secret，绝不暴露至局域网。

### 2.3 节点测速、选择与 Xray 主核说明
1. 在「节点列表」点击「全部测速」（支持真实代理 **URL (204)** 与并发 **TCP Ping**）。
2. 点击节点卡片切换活动节点。若主核为 **sing-box** 或 **mihomo** 且配置支持，应用优先通过 Clash API 尝试热切换。独立 Xray 或热切换不可用时可能重启内核并短暂中断连接。
3. **独立 Xray 主核限制**：Xray 不暴露 Clash REST API，因此切节点需重启内核（页面顶部与提示会明确告知），仪表盘实时速率轮询与连接管理列表会暂停并显示空状态说明。

### 2.4 协议平台差异说明
- **NaiveProxy**：当前全平台生成器均输出 HTTP CONNECT + TLS/uTLS 回退（`type: http`），非完整 NaiveProxy/Cronet 协议；Android 裁剪 `sing-box` 已移除 Cronet/Naive。
- **Tailscale / Headscale**：仅桌面官方 `sing-box` 支持（包含 `with_tailscale`）；Android 裁剪 `sing-box` 已移除，mihomo 不支持。
- **Tor**：桌面官方 `sing-box` 不含 `with_embedded_tor` 且安装包不内置 `tor` 二进制，需用户自行安装外部 `tor`；Android 不可用。

### 2.5 Android Root 透明代理模式（可选）
- 在已获取 Magisk / KernelSU / APatch 授权的 Android 设备上，可于「系统设置 -> Android 系统托管状态」开启 **Root 透明代理模式**。
- 该模式复用内置且满足 16 KB ELF 页对齐的 `libsingbox.so` 桥接 `novatun0`，配合 `iptables` / `ip6tables` 与策略路由表 `2024` 接管流量（兼容 sing-box、mihomo、Xray，不显示系统 VPN 钥匙图标）。
- 停止服务时会自动清理路由规则；若应用被系统强杀导致断网，可重新进入设置页点击「清理 Root 规则」恢复。

---

## 3. 工作模式说明

| 模式 | 适用场景 | 原理与特性 |
|---|---|---|
| **系统代理模式** | 网页浏览与遵循系统代理的日常应用 | 配置 OS 系统 HTTP/SOCKS 代理并支持基线自动还原，无需管理员权限 |
| **TUN / VPN 模式** | 游戏、终端与不遵循系统代理的程序 | 接管系统层 TCP/UDP 流量；Windows/macOS 可安装独立 Helper，Linux 用 `setcap`，Android 用 `VpnService` 或 Root 模式 |

---

## 4. 应用内更新与 Minisign Fail-Closed 校验
- NovaProxy 通过 GitHub 官方 Releases 检查更新（支持通过当前代理或直连下载）。
- 更新器采用 **方案 A（Minisign Fail-Closed）**：必须同时下载 `SHA256SUMS.txt` 与独立签名 `SHA256SUMS.txt.minisig`，先使用客户端内置的经典 Minisign `0.12` Ed25519 公钥（Key ID：`2F3195656FAA2F03`）验签，再解析匹配安装包的 SHA-256 并核验文件头魔数；已移除无签名 GitHub API digest 回退。签名缺失、验签失败或哈希不匹配时均拒绝安装。发布工作流在解压与使用签名私钥前亦会钉扎校验官方 `minisign-0.12-linux.tar.gz` 的 SHA-256。
- 第三方镜像仅用于加速下载安装包字节流，不作为信任根。
- 各内核精确版本、许可证与 Android 裁剪说明详见 [`docs/CORE_SOURCE_OFFER.md`](CORE_SOURCE_OFFER.md)。

---

## 5. 分流规则、DNS 与隐私说明
- 支持「绕过大陆与局域网」「全局代理」「全局直连」三种路由模式，以及自定义域名/IP/GeoSite/GeoIP/端口/进程名规则拖拽排序。
- **每日 / 每月本地流量统计**：仪表盘提供可折叠的本地流量统计卡片（按日记录代理/直连流量，内存聚合每 30 秒及停核/退出前批量刷盘至 SQLite，支持 7/30 天堆叠柱状图、订阅配额对照与一键清空）。
- **按需进阶功能（均默认关闭，零额外开销）**：
  - **按场景分流（独立策略组）**：在「分流规则」页开启总开关后，可为 AI 服务、流媒体、常规代理及自定义场景绑定独立出口节点，支持 Clash API 运行中热切（`sing-box`/`mihomo`）与独立 `Xray` 静态解析。
  - **节点一键「真实出口体检」与分流规则模拟器**：在「系统设置 -> 进阶诊断工具」中分别按需开启；出口体检仅手动触发、HTTPS 有界读取、不持久化出口 IP，可选附带最多 3 MiB 的下载吞吐测试；规则模拟默认在本地追踪命中过程，并提示外部 GeoSite/GeoIP 规则集的判断限制。
  - 在规则模拟结果的「诊断 DNS 与出站路径」中选择「本地诊断」，可查看 DNS、AAAA、分流、主核与中继。只有主动点「联网检查」才会使用系统 DNS 解析域名，TCP 模式会直接尝试连接目标端口，UDP 模式不验证连通性。检查不会验证代理出口。仅输入愿意向本机解析器和目标披露的地址。详见[诊断结果说明](CLI_GUIDE.md#排查域名或-ip-的出站路径)。
- 默认规则集与 Geo 数据已在 `rulesets.lock.json` 中锁定具体 commit、字节大小与 SHA-256 哈希。内核启动前会由客户端先行下载并校验通过（命中本地缓存亦会复验，篡改或损坏即删除），随后仅将已校验的本地文件路径交给 `sing-box` / `mihomo`（`mihomo` 不再注入未钉扎的远程 `geox-url`）。如填写自定义镜像 `ruleset_mirror_base`，下载内容同样必须通过 `rulesets.lock.json` 校验；任何大小或 SHA-256 不匹配（含过期镜像或未钉扎格式如 `.mrs`）都会 Fail-Closed 直接报错且不写入磁盘。用户自定义 GeoSite / GeoIP 标签同样由客户端从 commit 钉扎 URL 下载，写入仅所有者可读写的本地缓存，并用 SHA-256 sidecar 复验；内核不再自行远程拉取这些规则集。规则集下载与订阅路径一样拒绝私网 / 回环 / 链路本地地址，并对解析结果做 DNS 钉扎。
- SQLite 中的节点 JSON、订阅 URL 及敏感设置字段（`allow_lan_password`、`clash_api_secret`）采用 AES-256-GCM 加密存储，迁移完成后会自动清理明文预加密备份。生产（Release）构建中加密主密钥强制由系统凭据库托管并严格 **Fail-Closed**：Windows 使用 DPAPI，macOS 使用 Keychain（经 `security -i` stdin 传入，密钥不出现在命令行参数中），Linux 使用 Secret Service（当 `DBUS_SESSION_BUS_ADDRESS` 存在时经 `secret-tool` 调用）；系统凭据库不可用时将拒绝启动，不会静默回退或创建明文主密钥文件。仅在 **debug / test 构建** 且显式设置 `NOVAPROXY_ALLOW_INSECURE_FILE_KEY=1` 时才允许使用本地文件回退密钥。
- 日志与「有效运行时配置」均经过结构化 JSON/YAML + 文本脱敏。

---

## 6. 常见问题排查 (FAQ)

### Q1：关闭客户端后电脑无法上网怎么办？
**答**：NovaProxy 具备系统代理基线快照与退出/异常还原机制（Release 构建保持 `panic = "unwind"` 确保钩子与脱敏回退生效）。若因第三方软件冲突残留代理，请在系统网络设置中关闭手动代理。

### Q2：启用 TUN 提示需要管理员或 `setcap` 权限？
**答**：
- **Windows / macOS**：可在设置中安装独立 Helper。未安装时可选择本次以管理员身份重新启动，或使用系统代理模式。
- **Linux**：在「系统设置」点击「授予 TUN 网络权限 (`setcap`)」即可持久化授予 `CAP_NET_ADMIN`。
- **Android**：免 Root 模式授权系统 VPN 弹窗即可；Root 模式需确认 Magisk / KernelSU / APatch 授权。

### Q3：网络从 Wi-Fi 切换或电脑休眠唤醒后掉代理？
**答**：Windows 端已改用基于 Win32 `NotifyIpInterfaceChange` + `NotifyUnicastIpAddressChange` + `CancelMibChangeNotify2` 的原生监听线程，在真实默认出站地址变更时去抖刷新 WinINet 广播，消除频繁无效回调。

### Q4：如何导出脱敏诊断信息反馈问题？
**答**：在「系统设置 -> 诊断与容灾备份」中点击「导出脱敏诊断包 (.zip)」或「复制诊断报告」，导出流程会对已知敏感字段做掩码。分享前请复查自定义名称、域名、IP、路径及第三方日志。详见[安全说明](SECURITY.md)。
