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

使用 `--json` 或管道时不会提示输入。请勿把含口令的分享链接放进共享终端的命令历史。优先使用 `node import -`。只有在可信终端运行 `node show 1 --reveal`、`node export 1` 或 `node export 1 --qr`，这些操作会导出真实凭据。启用 LAN 认证且没有本地免认证端口时，`env` 和 `run` 的代理 URL 也可能包含认证信息。

## 日常操作

| 目的 | 示例 |
|---|---|
| 查看或筛选 | `node ls --search 香港 --sort latency`、`node show 1`、`sub ls` |
| 选择节点 | `use`、`use 东京`、`use 2 --up`、`node use abcd` |
| 导入与移除 | `node add URI --use`、`node import config.yaml`、`node rm 2 -y` |
| 订阅 | `sub add URL --name 主订阅 --interval 360`、`sub update --all`、`sub rm 1 -y` |
| 测速与出口体检 | `node test --all --top 5 --best`、`node test 1 -m tcp`、`node check 1 --force --speed` |
| 路由 | `mode global`、`mode rule`、`mode direct`、`rule add domain-suffix example.org direct`、`rule test www.example.org`、`rule rm 1` |
| 场景 | `scene ls`、`scene enable`、`scene set scene-ai node --node 2`、`scene disable` |
| 观察 | `status --watch`、`traffic --days 30`、`conn ls --sort down`、`conn close ID前缀`、`logs -n 20 -f`、`logs --file` |
| 排错 | `doctor`、`doctor --online`、`config show`、`config preview --core sing-box`、`config path` |
| 配置 | `config get mixed-port`、`config set mixed-port 17899`、`config set dns.strategy prefer_ipv4`、`restart` |
| 核心与权限 | `core update --all --check`、`tun status`、`tun grant --print-only`、`tun on`、`tun off` |

序号取自默认列表，筛选和排序后仍可使用显示的序号。也支持完整 ID、至少四位的唯一前缀、精确名称或唯一子串。订阅周期 0 表示手动，1 表示守护进程启动时刷新，定时刷新至少 60 分钟。默认拒绝明文 HTTP 和内网订阅，`--allow-http` 只允许明文传输。规则模拟和单次体检不会改变诊断功能默认值。修改规则或收到 `requires_restart` 提示后执行 `restart`。

```bash
eval "$(novaproxy-cli env --shell bash)"
eval "$(novaproxy-cli env --unset)"
novaproxy-cli run --auto-up -- curl -I https://example.org
novaproxy-cli completion zsh
```

`env` 支持 sh、bash、zsh、fish、powershell。补全另支持 elvish。全局参数可置于子命令前后。设置 `NO_COLOR`、`CLICOLOR=0` 或使用 `--no-color` 关闭彩色输出。使用 `--json` 获取结构化结果，持续输出采用逐行 JSON。非 JSON 的 `run` 继承标准流，返回子进程退出码。CLI 自身的退出码为 0 成功、1 运行错误、2 参数或选择歧义、3 权限或前置条件、4 密钥、5 连接、130 用户中断。

## 后台运行与仪表盘

`up` 自动启动后台进程，`down` 会同时退出自动启动的进程，`down --keep-daemon` 仅停核心。手动运行 `daemon` 或 `daemon --auto-connect` 后，`down` 保留守护进程。用 SIGTERM 停止它。`up -f` 适合前台调试。显式 `-d` 时默认 socket 位于数据目录，否则优先使用 `$XDG_RUNTIME_DIR/novaproxy/cli.sock`。可用 `--socket` 或 `NOVAPROXY_CLI_SOCKET` 指定专属目录下的路径；不要共用公共目录。单个 IPC 请求上限 4 MiB，大文件请用 `node import 文件名`，本地文件和标准输入上限 10 MiB。

在 80×24 或更大终端运行 `tui`。按 Tab 换页，方向键或 j/k 移动，/ 搜索，Enter 切换，s 启停，m 切换模式，t/T 测速，o 排序。订阅页用 u/U 刷新，连接页用 x/X 关闭，日志页用 f 跟随、c 清屏、1–4 过滤级别。按 ? 查看帮助。q 或 Ctrl+C 退出并保留代理，Q 停止代理再退出。

## systemd 与 TUN

用户服务先执行 `init` 并选好节点，再用 `service install --user --enable`。默认自动连接，传 `--auto-connect=false` 可取消。用 `service status`、`service logs`、`service restart`、`service uninstall` 管理。没有交互终端的服务不能提示输入口令。安装时传入的 `--key-file` 会以绝对路径写入 unit，请确保运行账户可以读取。系统服务安装时若检测到 `/etc/credstore.encrypted/novaproxy-master-key.cred`，模板会启用该加密凭据。

系统服务使用专用用户和 `/var/lib/novaproxy`。先创建服务用户与归其所有的 0700 状态目录，以该用户初始化并导入节点，再由 root 运行 `service install --system --user-name novaproxy --enable`。客户端也要以服务用户运行并指定 `-d /var/lib/novaproxy -s /run/novaproxy/cli.sock`。系统级管理命令需加 `--system`。不要把系统级服务的二进制放在普通用户可替换的位置。

TUN 需要可用的 `/dev/net/tun` 和网络管理权限。请先用 `tun grant --print-only` 审核实际文件和命令。只有可信核心才应授予文件能力。更新核心后需重新检查。启用 TUN 会改变主机路由并关闭系统代理，远程管理机器请保留独立恢复通道。
