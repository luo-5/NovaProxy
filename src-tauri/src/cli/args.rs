use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "novaproxy-cli",
    version,
    about = "NovaProxy 无头代理与节点管理",
    disable_help_subcommand = true
)]
pub struct Cli {
    #[arg(short = 'd', long, global = true, env = "NOVAPROXY_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    #[arg(short = 's', long, global = true, env = "NOVAPROXY_CLI_SOCKET")]
    pub socket: Option<PathBuf>,
    #[arg(long, global = true, env = "NOVAPROXY_MASTER_KEY_FILE")]
    pub key_file: Option<PathBuf>,
    #[arg(long,global=true,env="NOVAPROXY_JSON",value_parser=clap::builder::BoolishValueParser::new())]
    pub json: bool,
    #[arg(short, long, global = true)]
    pub quiet: bool,
    #[arg(long, global = true)]
    pub no_color: bool,
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(Clone, Args, Default, Serialize, Deserialize)]
pub struct Up {
    pub node: Option<String>,
    #[arg(short,long,value_parser=["rule","global","direct"])]
    pub mode: Option<String>,
    #[arg(short,long,value_parser=["auto","sing-box","mihomo","xray"])]
    pub core: Option<String>,
    #[arg(short, long, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: Option<u16>,
    #[arg(long,conflicts_with_all=["no_tun","sysproxy"])]
    pub tun: bool,
    #[arg(long)]
    pub no_tun: bool,
    #[arg(long, conflicts_with = "no_lan")]
    pub lan: bool,
    #[arg(long)]
    pub no_lan: bool,
    #[arg(long, conflicts_with = "no_sysproxy")]
    pub sysproxy: bool,
    #[arg(long)]
    pub no_sysproxy: bool,
    #[arg(short, long)]
    pub foreground: bool,
}

#[derive(Clone, Args, Default, Serialize, Deserialize)]
pub struct Pick {
    pub node: Option<String>,
    #[arg(short, long)]
    pub up: bool,
}

#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Cmd {
    /// 启动后台代理，-f 前台运行
    #[command(visible_aliases=["start","connect"])]
    Up(Up),
    /// 停止代理
    #[command(visible_aliases=["stop","disconnect"])]
    Down {
        #[arg(long)]
        keep_daemon: bool,
    },
    /// 保留故障转移状态重启
    Restart {
        #[arg(short,long,value_parser=["auto","sing-box","mihomo","xray"])]
        core: Option<String>,
        #[arg(short, long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
    },
    /// 连接状态与实时流量
    #[command(visible_alias = "st")]
    Status {
        #[arg(short, long)]
        watch: bool,
    },
    /// 按序号、ID、名称或关键词选节点
    Use(Pick),
    /// 查看或切换路由模式
    Mode {
        #[arg(value_parser=["rule","global","direct"])]
        mode: Option<String>,
    },
    /// 输出代理环境变量
    Env {
        #[arg(short, long)]
        unset: bool,
        #[arg(long,default_value="auto",value_parser=["auto","sh","bash","zsh","fish","powershell"])]
        shell: String,
    },
    /// 向子进程注入代理环境变量
    #[command(visible_alias = "exec")]
    Run {
        #[arg(long)]
        auto_up: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// 交互式仪表盘
    #[command(visible_aliases=["ui","dashboard"])]
    Tui,
    /// 加密备份与迁移
    #[command(subcommand)]
    Backup(super::commands::backup::Backup),
    /// 策略组
    #[command(subcommand, visible_alias = "groups")]
    Group(super::commands::group::Group),
    /// 规则集缓存
    #[command(subcommand, visible_alias = "rulesets")]
    Ruleset(Ruleset),
    /// 验签并更新当前 Linux CLI
    SelfUpdate {
        #[arg(long)]
        check: bool,
        #[arg(short, long)]
        yes: bool,
        #[arg(long, conflicts_with = "no_proxy")]
        proxy: bool,
        #[arg(long)]
        no_proxy: bool,
    },
    /// 节点、测速与分享
    #[command(subcommand,visible_aliases=["n","nodes"])]
    Node(Node),
    /// 管理订阅
    #[command(subcommand,visible_aliases=["subscription","subs"])]
    Sub(Sub),
    /// 推演域名或 IP 的 DNS、路由与出站链路。--online 会直接解析并检查公网目标
    Diagnose {
        target: String,
        #[arg(long, default_value_t = 443, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        #[arg(long,default_value="tcp",value_parser=["tcp","udp"])]
        proto: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        online: bool,
    },
    /// 自定义规则与模拟
    #[command(subcommand, visible_alias = "rules")]
    Rule(Rule),
    /// 场景分流
    #[command(subcommand, visible_alias = "scenes")]
    Scene(Scene),
    /// 查看流量统计
    #[command(visible_alias = "stats")]
    Traffic {
        #[arg(long,default_value="7",value_parser=["7","30"])]
        days: String,
        #[arg(long)]
        clear: bool,
        #[arg(short, long)]
        yes: bool,
    },
    /// 活跃连接
    #[command(subcommand, visible_alias = "connections")]
    Conn(Conn),
    /// 查看日志
    #[command(visible_alias = "log")]
    Logs {
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        #[arg(short, long)]
        follow: bool,
        #[arg(long,value_parser=["debug","info","warn","error"])]
        level: Option<String>,
        #[arg(long)]
        file: bool,
        #[arg(long, conflicts_with = "follow")]
        clear: bool,
    },
    /// 设置与配置预览
    #[command(subcommand,visible_aliases=["cfg","settings"])]
    Config(Config),
    /// 代理核心管理
    #[command(subcommand, visible_alias = "cores")]
    Core(Core),
    /// 虚拟网卡
    #[command(subcommand)]
    Tun(Tun),
    /// 管理 systemd 服务
    Service {
        #[arg(value_parser=["install","uninstall","status","start","stop","restart","logs"])]
        action: String,
        #[arg(long, conflicts_with = "system")]
        user: bool,
        #[arg(long)]
        system: bool,
        #[arg(long,default_value_t=true,num_args=0..=1,default_missing_value="true",action=clap::ArgAction::Set)]
        auto_connect: bool,
        #[arg(long)]
        enable: bool,
        #[arg(long, requires = "system")]
        user_name: Option<String>,
    },
    /// 初始化无头主密钥
    Init {
        #[arg(long,default_value="auto",value_parser=["auto","file","passphrase","systemd","keyring"])]
        key_mode: String,
        #[arg(long)]
        migrate_to_keyring: bool,
        #[arg(long)]
        download_core: bool,
        #[arg(long)]
        sub: Option<String>,
    },
    /// 运行本地诊断
    Doctor {
        #[arg(long)]
        online: bool,
    },
    /// 生成 Shell 补全脚本
    Completion {
        #[arg(value_parser=["bash","zsh","fish","elvish","powershell"])]
        shell: String,
    },
    /// 前台运行守护进程
    Daemon {
        #[arg(long)]
        auto_connect: bool,
        #[arg(long, hide = true)]
        auto_spawned: bool,
    },
    #[command(skip)]
    Ping,
    #[command(skip)]
    Shutdown,
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Ruleset {
    #[command(alias = "list")]
    Ls,
    Update {
        #[arg(conflicts_with = "all", required_unless_present = "all")]
        key: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, conflicts_with = "no_proxy")]
        proxy: bool,
        #[arg(long)]
        no_proxy: bool,
    },
    Clear {
        #[arg(short, long)]
        yes: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Node {
    Rename {
        node: String,
        new_name: String,
    },
    Chain {
        node: String,
        #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
        via: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    Speed {
        node: Option<String>,
        #[arg(
            long,
            default_value = "https://speed.cloudflare.com/__down?bytes=10485760"
        )]
        url: String,
        #[arg(long, default_value_t = 10_485_760)]
        bytes: u64,
        #[arg(long, default_value_t = 15)]
        timeout: u64,
    },
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        sub: Option<String>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long,default_value="order",value_parser=["order","latency","name"])]
        sort: String,
        #[arg(long)]
        limit: Option<usize>,
    },
    Use(Pick),
    Add {
        uri: String,
        #[arg(long = "use")]
        select: bool,
    },
    Import {
        file: String,
        #[arg(skip)]
        content: Option<String>,
    },
    #[command(aliases=["ping","speedtest"])]
    Test {
        #[arg(conflicts_with_all=["all","sub"])]
        node: Option<String>,
        #[arg(long, conflicts_with = "sub")]
        all: bool,
        #[arg(long)]
        sub: Option<String>,
        #[arg(short,long,default_value="url",value_parser=["url","tcp"])]
        mode: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        best: bool,
        #[arg(long)]
        top: Option<usize>,
    },
    Check {
        node: Option<String>,
        #[arg(long)]
        speed: bool,
        #[arg(long)]
        force: bool,
    },
    Show {
        node: String,
        #[arg(long)]
        reveal: bool,
    },
    /// 导出含真实凭据的分享链接或二维码，仅供可信终端使用
    Export {
        node: String,
        #[arg(long)]
        qr: bool,
        /// 允许在终端或 JSON 中显示完整分享链接
        #[arg(long, conflicts_with = "qr", required_unless_present = "qr")]
        #[serde(default)]
        reveal: bool,
    },
    #[command(aliases=["del","delete","remove"])]
    Rm {
        node: String,
        #[arg(short, long)]
        yes: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Sub {
    Edit {
        sub: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        interval: Option<u32>,
        #[arg(long)]
        proxy: Option<bool>,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long)]
        disable: bool,
        #[arg(long)]
        allow_http: Option<bool>,
    },
    #[command(alias = "list")]
    Ls,
    Add {
        url: String,
        #[arg(short, long)]
        name: Option<String>,
        #[arg(long)]
        proxy: bool,
        #[arg(long, default_value_t = 0)]
        interval: u32,
        #[arg(long)]
        allow_http: bool,
        #[arg(long)]
        no_refresh: bool,
    },
    #[command(alias = "refresh")]
    Update {
        #[arg(conflicts_with = "all", required_unless_present = "all")]
        sub: Option<String>,
        #[arg(long)]
        all: bool,
        /// 仅预览此订阅的节点和关联影响，不写入数据库。
        #[arg(long, conflicts_with = "all")]
        #[serde(default)]
        preview: bool,
    },
    Rm {
        sub: String,
        #[arg(short, long)]
        yes: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Rule {
    Ls,
    /// 管理本地路由预期，仅离线模拟，不发起网络请求
    #[command(subcommand)]
    Expect(RuleExpect),
    /// 预览或增量追加内置规则，不修改已有规则或分流模式
    #[command(subcommand)]
    Preset(RulePreset),
    Add {
        #[arg(value_parser=["domain","domain-suffix","domain-keyword","ip-cidr","process","port"])]
        kind: String,
        value: String,
        #[arg(value_parser=["proxy","direct","block"])]
        action: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        disabled: bool,
    },
    Rm {
        index_or_id: String,
    },
    Test {
        target: String,
        #[arg(long, default_value_t = 443, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        #[arg(long,default_value="tcp",value_parser=["tcp","udp"])]
        proto: String,
        #[arg(long)]
        process: Option<String>,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum RuleExpect {
    /// 列出已保存的预期
    Ls,
    /// 添加域名或 IP 的预期行为
    Add {
        target: String,
        #[arg(value_parser=["proxy","direct","block"])]
        action: String,
        #[arg(long, value_parser=clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
        #[arg(long, value_parser=["tcp","udp"])]
        proto: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        note: Option<String>,
    },
    /// 按序号或完整 ID 删除
    Rm { index_or_id: String },
    /// 离线检查全部预期，成功执行返回 0，差异见汇总
    Check {
        #[arg(long,value_parser=["sing-box","mihomo","xray"])]
        core: Option<String>,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum RulePreset {
    /// 列出可用的规则模板
    #[command(alias = "list")]
    Ls,
    /// 查看将要追加的规则
    Preview { name: String },
    /// 在已有规则末尾追加缺失的规则
    Apply {
        name: String,
        /// 仅预览更改，不写入数据库
        #[arg(long)]
        dry_run: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Scene {
    Ls,
    Enable,
    Disable,
    Set {
        scene_id: String,
        #[arg(long, conflicts_with = "node")]
        #[serde(default)]
        group: Option<String>,
        #[arg(default_value = "auto")]
        #[arg(value_parser=["auto","direct","block","node"])]
        target: String,
        #[arg(long)]
        node: Option<String>,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Conn {
    Ls {
        #[arg(long)]
        filter: Option<String>,
        #[arg(long,default_value="time",value_parser=["time","down","up"])]
        sort: String,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    Close {
        #[arg(conflicts_with = "all", required_unless_present = "all")]
        id_prefix: Option<String>,
        #[arg(long)]
        all: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Config {
    Show,
    Get {
        key: String,
    },
    Set {
        key: String,
        value: String,
    },
    Preview {
        #[arg(long,value_parser=["sing-box","mihomo","xray"])]
        core: Option<String>,
    },
    Path,
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Core {
    Ls,
    Update {
        #[arg(value_parser=["sing-box","mihomo","xray"],conflicts_with="all")]
        core: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        check: bool,
        #[arg(long, conflicts_with = "no_proxy")]
        proxy: bool,
        #[arg(long)]
        no_proxy: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Tun {
    Status,
    On,
    Off,
    Grant {
        #[arg(long)]
        print_only: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn validate_complete_command_tree_and_reject_invalid_mutations_before_startup() {
        Cli::command().debug_assert();
        for arguments in [
            &["logs", "--follow", "--clear"][..],
            &["logs", "--file", "--clear", "-f"],
            &["up", "--port", "0"],
            &["restart", "-p", "0"],
            &["rule", "test", "example.org", "--port", "0"],
            &["conn", "close"],
            &["sub", "update"],
            &["sub", "update", "--all", "--preview"],
        ] {
            assert!(
                Cli::try_parse_from(["novaproxy-cli"].iter().chain(arguments)).is_err(),
                "{arguments:?}"
            );
        }
        assert!(Cli::try_parse_from(["novaproxy-cli", "logs", "--file", "-f"]).is_ok());
    }
}
