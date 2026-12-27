# NovaProxy CLI 使用手册

`novaproxy-cli` 支持没有桌面环境的 Linux。默认仅在本机监听，首次创建的 CLI 数据库关闭系统代理和 TUN。已有 GUI 数据库保留原设置，请先用 `config show` 确认。请勿让两个实例同时控制同一端口或系统代理。

## 安装与首次连接

校验对应架构的 `NovaProxy-…-linux-{amd64,arm64}-cli.tar.gz`，解压到空目录，再运行安装脚本。也可以在解压目录直接使用 `./novaproxy-cli`。

```bash
./install-cli.sh --user
export PATH="$HOME/.local/bin:$PATH"
novaproxy-cli init --key-mode file
novaproxy-cli node import - < nodes.txt
novaproxy-cli node ls
novaproxy-cli up 1 --port 17899 --no-tun --no-sysproxy
novaproxy-cli status
novaproxy-cli run -- curl -I https://example.org
novaproxy-cli down
```

系统安装使用 `sudo ./install-cli.sh --system`。安装位置为 `~/.local` 或 `/usr/local` 下的 `lib/novaproxy`、`bin` 和 `share`。压缩包附带独立的 sing-box 核心。可用 `core ls` 检查版本和路径，`core update mihomo --check` 检查版本，去掉 `--check` 安装。首次连接可能需要联网获取规则集或按需下载其他核心。

从源码构建只需在 `src-tauri/` 执行下列命令。自行放置已验证的核心到二进制旁的 `resources/cores/` 或数据目录的 `cores/`。

```bash
cargo build --release --no-default-features --features cli --bin novaproxy-cli
target/release/novaproxy-cli --help
```

## 密钥、环境变量与备份

Linux 默认数据目录为 `$XDG_DATA_HOME/NovaProxy` 或 `~/.local/share/NovaProxy`。桌面会话可直接复用 GUI 的 Secret Service。用 `-d DIR` 或 `NOVAPROXY_DATA_DIR` 隔离实例，每次命令都要指向同一实例。用 `config path` 确认。不要对已有密钥的数据库重新生成密钥。请将密钥和数据库分开安全备份，丢失密钥后无法恢复节点凭据。

1. `--key-file PATH` 或 `NOVAPROXY_MASTER_KEY_FILE` 接受 32 字节原始密钥或 64 位十六进制。Unix 文件必须是本人或 root 所有的普通文件，禁止符号链接和组、其他用户访问。可执行 `chmod 600 PATH`。
2. systemd 服务可配置 `LoadCredentialEncrypted=novaproxy-master-key:/etc/credstore.encrypted/novaproxy-master-key.cred`，从 `$CREDENTIALS_DIRECTORY/novaproxy-master-key` 读取。凭据内容必须和初始化时使用的主密钥一致。
3. 桌面模式使用 OS 密钥环。Linux 需可用的会话总线和 `secret-tool`。从文件模式迁移前先备份、停止守护进程，再在本人的桌面会话中执行 `init --migrate-to-keyring`。已有不同密钥时拒绝覆盖。自动选择时可用的桌面密钥环优先于数据目录中的密钥文件。切换到桌面会话后如需继续访问原文件模式的数据库，可用 `--key-file /绝对路径/cli-master.key`。
4. `init --key-mode passphrase` 在终端无回显输入两次，使用 PBKDF2-HMAC-SHA256 600000 轮与 AES-256-GCM 保护随机主密钥。自动化通过安全的环境注入方式设置 `NOVAPROXY_PASSPHRASE`，请勿写入命令历史或 unit。离线命令需要解锁，守护进程在线时免重复输入。
5. `init --key-mode file` 显式创建 `cli-master.key` 和授权记录。文件本身是明文密钥，只适合可信的专用账户。不会创建 GUI 的 `master.key`。

使用 `--json` 或管道时不会提示输入。请勿把含口令的分享链接放进共享终端的命令历史。优先使用 `node import -`。只有在可信终端运行 `node show 1 --reveal`、`node export 1 --reveal` 或 `node export 1 --qr`，这些操作会导出真实凭据。导出时必须在 `--reveal` 和 `--qr` 中二选一，同时指定或两者都省略会以退出码 2 拒绝，使用 `--json` 时也一样。启用 LAN 认证且没有本地免认证端口时，`env` 和 `run` 的代理 URL 也可能包含认证信息。

## 日常操作

| 目的 | 示例 |
|---|---|
| 查看或筛选 | `node ls --search 香港 --sort latency`、`node show 1`、`sub ls` |
| 选择节点 | `use`、`use 东京`、`use 2 --up`、`node use abcd` |
| 导入与移除 | `node add URI --use`、`node import config.yaml`、`node rm 2 -y` |
| 订阅 | `sub add URL --name 主订阅 --interval 360`、`sub update 1 --preview`、`sub update --all`、`sub rm 1 -y` |
| 测速与出口体检 | `node test --all --top 5 --best`、`node test 1 -m tcp`、`node check 1 --force --speed` |
| 路由 | `mode global`、`mode rule`、`mode direct`、`rule add domain-suffix example.org direct`、`rule test www.example.org`、`rule rm 1` |
| 场景 | `scene ls`、`scene enable`、`scene set scene-ai node --node 2`、`scene disable` |
| 观察 | `status --watch`、`traffic --days 30`、`conn ls --sort down`、`conn close ID前缀`、`logs -n 20 -f`、`logs --file` |
| 排错 | `doctor`、`doctor --online`、`config show`、`config preview --core sing-box`、`config path` |
| 配置 | `config get mixed-port`、`config set mixed-port 17899`、`config set dns.strategy prefer_ipv4`、`restart` |
| 核心与权限 | `core update --all --check`、`tun status`、`tun grant --print-only`、`tun on`、`tun off` |

用 `novaproxy-cli sub update 1 --preview --json` 下载并预览单个订阅，查看新增、移除、变更和未变数量，以及当前线路、策略组和前置链路受到的影响。预览不会写入订阅或节点，不能与 `--all` 同用。确认后执行 `novaproxy-cli sub update 1` 会重新下载并直接更新，服务端内容可能已经变化。空响应不会清空原有节点。

序号取自默认列表，筛选和排序后仍可使用显示的序号。也支持完整 ID、至少四位的唯一前缀、精确名称或唯一子串。订阅周期 0 表示手动，1 表示守护进程启动时刷新，定时刷新至少 10 分钟。默认拒绝明文 HTTP 和内网订阅，`--allow-http` 只允许明文传输。规则模拟和单次体检不会改变诊断功能默认值。修改规则或收到 `requires_restart` 提示后执行 `restart`。

```bash
eval "$(novaproxy-cli env --shell bash)"
eval "$(novaproxy-cli env --unset)"
novaproxy-cli run --auto-up -- curl -I https://example.org
novaproxy-cli completion zsh
```

`env` 支持 sh、bash、zsh、fish、powershell。补全另支持 elvish。全局参数可置于子命令前后。设置 `NO_COLOR`、`CLICOLOR=0` 或使用 `--no-color` 关闭彩色输出。使用 `--json` 获取结构化结果，持续输出采用逐行 JSON。非 JSON 的 `run` 继承标准流，返回子进程退出码。CLI 自身的退出码为 0 成功、1 运行错误、2 参数或选择歧义、3 权限或前置条件、4 密钥、5 连接、130 用户中断。

## 排查域名或 IP 的出站路径

当某个站点的走向与预期不符，先用同一数据目录查询。目标填域名、IPv4 或 IPv6 字面量，端口单独给出。不要粘贴订阅地址、账户、完整 URL 或进程命令行。

```bash
novaproxy-cli diagnose api.github.com
novaproxy-cli diagnose api.github.com --port 443 --proto tcp --process cargo --json
novaproxy-cli diagnose 223.5.5.5 --port 53 --proto udp --json
novaproxy-cli diagnose 2001:db8::1 --json
```

`diagnose` 默认只做本地推演，端口为 443，协议为 `tcp`。进程名影响进程规则匹配。这个单次命令不会打开 GUI 的进阶开关。只想看规则命中过程时可用 `rule test api.github.com`。

| 阅读顺序 | JSON 字段 | 如何判断 |
| --- | --- | --- |
| 1 | `target`、`kind`、`non_public`、`cn_ip` | 报告包含规范化后的目标。域名离线时没有地址归属，IP 归属也不能单独决定路由。 |
| 2 | `dns` | 查看解析器类型、Fake-IP、AAAA 抑制和原因。`remote_source` 区分运行时远端 DNS 快照与配置推演。 |
| 3 | `route` | 看 `mode`、`source`、`action`、`trace` 和从 1 开始的规则、场景与组序号。若 `requires_runtime_ruleset` 为真，外部二进制规则集可能影响实际结果。 |
| 4 | `engines` | `running` 为假时读取候选启动计划。`plan_available` 为假时不要假定能启动。核对主核、上游、协议、前置链及 `chain_state`。若 `dirty` 为真，已保存的规则与运行中配置可能不同。 |
| 5 | `online` | 默认是 `null`。显式联网后查看 `status`、`resolved`、`consistent` 和 `tcp_connected`，未检查的布尔值可能为 `null`。 |

例如，`cn_ip=true` 和 `action=proxy` 可以同时出现。独立 Xray 的内置中国直连使用静态域名后缀，IPv4 偏好作用于 DNS。策略组成员数量与代理链也不能证明某个成员已成功转发流量。

只有希望系统解析器看到域名、允许本机直连该端口时，才执行 `novaproxy-cli diagnose example.org --online --json`。域名由系统解析两次，共享 3 秒预算，每轮最多接受 64 个结果，其中任一地址不符合公网策略都会阻止检查，两次结果还须有共同地址。IP 字面量跳过解析。检查会拒绝非公网等不适用目标。TCP 尝试连接选中的一个地址，限时 3 秒，不发送应用数据。UDP 模式仍会对域名执行系统解析，检查不会向目标端口发送 UDP 探测包。条件满足时返回 `udp_unverified`。

- `blocked` 表示检查被目标策略阻止。`dns_failed` 表示未解析成功。`dns_inconsistent` 表示两次结果没有交集，地址轮换也可能造成这种现象。
- `tcp_connected` 或 `tcp_failed` 只反映这次连接。此检查不会分别查询配置中的两组 DoH，也不能验证代理出口、TLS 握手或站点内容。分享 JSON 前请处理目标域名、IP 等隐私信息。

## 离线复查常用线路

改规则前先保存几个你关心的域名或 IP，改完后一次检查全部预期。每个数据目录最多保存 64 条，仅保存在本机。CLI 不会打开图形界面的规则模拟器，也不会改动分流规则。

```bash
novaproxy-cli rule expect add corp.example proxy --group Office --port 443 --proto tcp --note 办公网
novaproxy-cli rule expect add 192.168.1.10 direct
novaproxy-cli rule expect ls
novaproxy-cli rule expect check
novaproxy-cli rule expect check --core mihomo --json
novaproxy-cli rule expect rm 1
```

预期动作可选 `proxy`、`direct` 或 `block`。可用 `--group` 附加策略组名或场景标识。未填端口时不会假设是 443。协议可记为 `tcp` 或 `udp`，当前规则不按协议分流。删除时可用从 1 开始的序号或完整 ID。所有子命令都支持 `--json`。

检查只用本地设置做离线推演，不查询 DNS、不读取浏览历史或活跃连接，不能证明实际转发成功。依赖外部规则集、域名解析或缺少必要上下文时会显示“无法判断”。检查执行成功即返回 0，包括空列表。自动化脚本请读取 `total`、`matched`、`changed` 和 `indeterminate`，按需要求非空且全部符合预期。分享输出前请处理域名、地址、组名和备注。

## 预览和增量应用规则模板

```bash
novaproxy-cli rule preset ls
novaproxy-cli rule preset preview dev --json
novaproxy-cli rule preset apply dev --dry-run --json
```

| 名称 | 候选后缀数 | 动作和用途 |
| --- | ---: | --- |
| `dev` | 8 | 代理 GitHub、npm、crates.io 和 Docker 相关域名 |
| `ai` | 9 | 代理 OpenAI、Anthropic、Gemini 和 Perplexity 相关域名 |
| `privacy` | 4 | 拦截预设的广告和统计域名 |
| `cn-direct` | 6 | 直连 `.cn` 及五个常用域名，范围不涵盖全部中国 IP |

`preview` 与 `apply --dry-run` 返回同一份变更预览。`rules` 只列将新增的条目，`added` 为 0，`skipped` 是跳过的数量。确认后执行 `novaproxy-cli rule preset apply dev --json`。实际写入会在一个事务里重新计算差异，追加到现有规则末尾。相同 ID 或规范化后同类型、同后缀的规则会保留，即使原规则已禁用或动作不同。再次应用而没有新条目时 `added` 为 0。

模板不切换分流模式，不启用场景，也不自动重启。若返回 `requires_restart=true`，在方便中断连接时执行 `novaproxy-cli restart`。用 `rule ls` 和 `diagnose api.github.com` 核实顺序和去向。需要撤销时，按本次新增清单逐条核对 `rule ls` 的当前序号，再用 `rule rm` 删除相应条目。

## 后台运行与仪表盘

`up` 自动启动后台进程，`down` 会同时退出自动启动的进程，`down --keep-daemon` 仅停核心。手动运行 `daemon` 或 `daemon --auto-connect` 后，`down` 保留守护进程。用 SIGTERM 停止它。`up -f` 适合前台调试。显式 `-d` 时默认 socket 位于数据目录，否则优先使用 `$XDG_RUNTIME_DIR/novaproxy/cli.sock`。可用 `--socket` 或 `NOVAPROXY_CLI_SOCKET` 指定专属目录下的路径；不要共用公共目录。单个 IPC 请求上限 4 MiB，大文件请用 `node import 文件名`，本地文件和标准输入上限 10 MiB。

在 80×24 或更大终端运行 `tui`。按 Tab 换页，方向键或 j/k 移动，/ 搜索，Enter 切换，s 启停，m 切换模式，t/T 测速，o 排序。订阅页用 u/U 刷新，连接页用 x/X 关闭，日志页用 f 跟随、c 清屏、1–4 过滤级别。顶部波形保留最近 60 次下载速率采样。节点页按 i 查看脱敏详情，地址会隐藏。按 6 查看策略组、成员数和当前节点。执行 `novaproxy-cli scene enable` 后，按 5 进入场景页，Enter 轮换目标，g 选择自定义策略组，e 关闭场景分流。屏幕会提示是否已热切换或需要重启。终端小于 80×24 时会暂停交互，放大后可继续。按 ? 查看帮助。q 或 Ctrl+C 退出并保留代理，Q 停止代理再退出。

## systemd 与 TUN

用户服务先执行 `init` 并选好节点，再用 `service install --user --enable`。默认自动连接，传 `--auto-connect=false` 可取消。用 `service status`、`service logs`、`service restart`、`service uninstall` 管理。没有交互终端的服务不能提示输入口令。系统服务安装时若检测到 `/etc/credstore.encrypted/novaproxy-master-key.cred`，模板优先使用该加密凭据。其他情况下，安装时传入的 `--key-file` 会以绝对路径写入 unit，请确保运行账户可以读取。`service logs` 默认跟随日志，加 `--json` 时只取最近 50 行。

系统服务使用专用用户和 `/var/lib/novaproxy`。先创建服务用户与归其所有的 0700 状态目录，以该用户初始化并导入节点，再由 root 运行 `service install --system --user-name novaproxy --enable`。客户端也要以服务用户运行并指定 `-d /var/lib/novaproxy -s /run/novaproxy/cli.sock`。系统级管理命令需加 `--system`。不要把系统级服务的二进制放在普通用户可替换的位置。

TUN 需要可用的 `/dev/net/tun` 和网络管理权限。请先用 `tun grant --print-only` 审核实际文件和命令。只有可信核心才应授予文件能力。更新核心后需重新检查。启用 TUN 会改变主机路由并关闭系统代理，远程管理机器请保留独立恢复通道。

## 编辑订阅、链路与策略组

以下示例的序号取自未筛选的列表。先用 `sub ls` 和 `node ls` 核对。链路两端必须是不同节点，间接循环也会拒绝保存。

```sh
novaproxy-cli sub edit 1 --name 工作 --interval 30 --proxy true --enable
novaproxy-cli node rename 1 主线路
novaproxy-cli node chain 1 --via 2
novaproxy-cli node chain 1 --clear
novaproxy-cli node speed 1 --bytes 10485760 --timeout 15 --json
novaproxy-cli group add 备用 --type fallback --sub 1 --filter '香港|东京' --exclude 过期
novaproxy-cli group edit 备用 --interval 300 --tolerance 50
novaproxy-cli group ls
novaproxy-cli group show 备用
novaproxy-cli scene set scene-ai auto --group 备用
```

订阅的 `--interval` 以分钟为单位。0 表示手动，1 表示启动时刷新，新增或编辑时不接受 2–9 分钟。旧数据中的 2–9 分钟按 10 分钟显示和调度，读取时保留原始记录。本地配置不参与自动刷新。场景分流、出口体检、规则模拟器默认关闭。保存场景目标不会打开分流开关。启停场景分流时，若返回 `requires_restart=true`，可在方便中断连接时执行 `novaproxy-cli restart`。

`rule test` 可按需模拟单条规则，不会启用图形界面入口。交互终端会在出口体检关闭时请求单次确认，脚本可用 `node check 1 --force` 明确执行一次。这两项操作都保留原来的开关状态。

`node test` 测量延迟。`node speed` 测量下载速度，会启动临时内核，使用指定节点下载公网 HTTPS 内容，消耗实际流量。可用 `--url` 指定地址，最多读取 50000000 字节。策略组支持 `urltest`、`fallback`、`selector`、`loadbalance`，可用 `--nodes 1,2` 限定成员。sing-box 用测速优选替代有序容灾和负载均衡。需要启用场景分流才会应用场景目标。用 `scene set scene-ai auto` 解除绑定，再用 `group rm 备用 -y` 删除。

## 加密备份

```sh
novaproxy-cli backup export profile.nvpbackup
novaproxy-cli backup inspect profile.nvpbackup
novaproxy-cli backup import profile.nvpbackup --mode merge
```

输入独立的备份口令，至少 8 个字符，导出时输入两次。无人值守或 `--json` 时由凭据管理工具注入 `NOVAPROXY_BACKUP_PASSPHRASE`，缺失时返回 4。请勿写进命令历史、服务定义或镜像。使用 PBKDF2-HMAC-SHA256 600000 轮和 AES-256-GCM，文件上限 16 MiB。预检只返回摘要。导入前先停止守护进程与其他使用同一数据库的客户端。合并会保留本机偏好。完全替换需显式传入 `--mode replace -y`，操作前请备份目标设备。设备主密钥和运行时密钥不会随文件迁移。

## 判断当前实例的状态

`status --json` 和 `doctor --json` 返回当前内核的 `instance_id`。它只在本次守护进程内有意义。新实例即使复用同一个 PID 和端口，也应重新读取连接列表。`startup_timing` 按毫秒记录配置准备、等待规则集、内核预检和启动就绪耗时。自动换核或使用双核中继时，`selection_notice` 会解释选择原因。

使用连接数之前请先看 `running`、`supports_clash_api` 和 `connections_available`。支持该接口的内核运行时，`conn ls --json` 返回空数组表示本次查询没有匹配项，接口超时、HTTP 失败或响应无效时退出码为 5。独立 Xray 没有 Clash 接口，出于兼容性仍返回空数组，此时无法判断实际连接数。

## 缓存与自更新

首次启动时，全局和直连模式不拉取分流数据。规则模式优先复用通过校验的缓存，启动时为缺失规则集共留 2 秒网络等待时间。如果提示“基础分流”，已启用的国内直连会用内置 IP 网段和 `.cn` 域名补足缺失项。依赖缺失列表的广告拦截和自定义规则暂不生效，请先确认这符合你的分流需求。

启动后程序会通过当前本机代理补拉一次。`status --json` 和 `doctor --json` 的 `ruleset_phase` 描述当前实例使用的规则，`ruleset_degraded_items` 列出本次启动时缺失的类别。停服后不再返回阶段。

| 阶段 | 含义与操作 |
| --- | --- |
| `complete` | 当前模式所需规则已就绪。全局、直连不要求规则模式的缓存齐全。 |
| `fallback_refilling` | 正在补拉，当前使用基础分流。 |
| `refilled_pending_restart` | 缓存已补齐，`ruleset_requires_restart=true`。在方便中断连接时执行 `novaproxy-cli restart`。 |
| `fallback_failed` | 补拉全部或部分失败，仍使用基础分流。可用 `ruleset ls` 核查锁定条目，更新后重启内核。 |

补拉不会自动重启。未校验通过的缓存不会交给内核。修复时保留的 `.corrupt-*` 文件不参与匹配。

`ruleset ls` 显示锁定条目、镜像与本地校验结果。用 `ruleset update KEY` 或 `ruleset update --all --no-proxy` 更新，完整性校验失败会拒绝写入。用 `ruleset clear -y` 清理。Linux amd64 和 arm64 可用 `self-update --check` 检查发布清单，使用 `self-update` 确认安装，自动化需加 `-y`。`self-update`、`core update` 和 `ruleset update` 默认优先复用当前守护进程中正在运行的代理，支持局域网认证与 Xray 的 `socks5h` 入口。代理未启动时使用直连。指定 `--proxy` 后若无代理则报错，`--no-proxy` 则强制直连。只有签名、匹配的 CLI 包摘要和版本探测通过才会替换程序。安装目录需可写，原程序保留为 `novaproxy-cli.bak`。更新后请重启守护进程，内核另行维护。

手动执行 `core update sing-box` 时，新内核须先通过当前配置预检。正在使用该内核时，预检通过后会短暂断开并重启整条线路。若新版本启动失败，程序会校验并尝试恢复上一版和原连接。即使恢复成功，更新命令仍会返回失败，请用 `status` 和 `core ls` 确认实际状态。只检查版本请加 `--check`。

## Docker Compose

在仓库根目录准备 `secrets/node_uri` 和 `secrets/lan_password` 两个单行文件，分别放置节点链接和随机代理密码。限制目录访问，并确保映射到容器的 UID 10001 可以读取。不要将这些文件纳入版本控制。运行 `docker compose up -d --build`，用 `docker compose ps` 检查健康状态。默认只发布宿主机 `127.0.0.1:7890`，用户名为 `novaproxy`。容器内的跨接口监听需要认证。取消密码会退回容器内部回环监听。

使用订阅时将节点文件与对应挂载改为 `NOVAPROXY_SUB_URL_FILE` 指向的订阅文件。入口仅在空节点库初始化。数据卷挂载在 `/var/lib/novaproxy`。默认文件密钥适合受信任的专用卷。也可挂载仅 UID 10001 可读的 0600 主密钥文件到 `/run/secrets/novaproxy_master_key`，或用 `NOVAPROXY_KEY_MODE=passphrase` 与 `NOVAPROXY_PASSPHRASE_FILE`。已有数据卷必须继续使用原密钥。用 `docker compose down` 停止并保留数据。
