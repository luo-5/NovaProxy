# Android 商店与独立软件源

NovaProxy 的标准 APK、商店 Lite APK 共用包名 `com.novaproxy.app`。发布流程先验证 3 个单架构标准包和 1 个通用标准包，再用同批 arm64 原生库生成 `NovaProxy-<版本>-android-arm64-v8a-fdroid-lite.apk`。渠道标志位于应用清单，Lite 版关闭应用内更新检查与安装入口。Lite 只包含 sing-box 内核。导入仅适用于其他内核的节点时，请先确认协议支持。

以下步骤供维护者使用。实现工作流本身不会发布版本或上架应用。

## 自建 F-Droid 软件源

该源提供已发布的 arm64 Lite APK，采用 [F-Droid 二进制软件源流程](https://f-droid.org/docs/Setup_an_F-Droid_App_Repo/)。它会替换此项目的 Pages 站点内容，已有其他站点时先使用独立的托管仓库或调整部署路径。

1. 在受控环境安装 `fdroidserver` 和 JDK。在空目录运行 `fdroid init`，备份索引签名库和配置。单独保管索引签名、APK 签名、Minisign 三类密钥。每次更新沿用原索引密钥。
2. 设置下表中的 Actions Secrets，限制能调度工作流和修改默认分支的人员。建议为索引签名设置受保护的运行环境。不要提交密钥库或含口令的配置。
3. 仓库 Settings → Pages → Build and deployment 选择 **GitHub Actions**，允许部署到 `github-pages` 环境。工作流同时向 `gh-pages` 分支追加公开文件的历史，要求对该分支有写权限。[GitHub Pages 发布源说明](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site)。
4. 在 Actions → **Publish F-Droid repository** 选择可信的工作流分支，输入**已有**正式版本标签（格式为 `vX.Y.Z`），运行一次。该版本须已附带 Lite APK、`SHA256SUMS.txt` 和 `SHA256SUMS.txt.minisig`。工作流验证清单签名、唯一匹配的 APK 哈希、APK 证书和包信息，生成并签署索引。任何一项失败均停止部署。源只提供本次选定的版本，请勿误选旧版本。
5. 客户端添加 `https://luo-5.github.io/NovaProxy/fdroid/repo`。首次启用前，把客户端显示的索引证书 SHA-256 与维护者从受控签名库运行 `keytool -list -v -keystore <索引库> -alias <索引别名>` 后通过独立可信渠道公布的指纹进行核对。若使用自定义域名，请同步调整工作流中的 `repo_url`。

| Actions Secret | 用途 |
| --- | --- |
| `FDROID_KEYSTORE_BASE64` | 索引签名库的单行 Base64 数据 |
| `FDROID_KEYSTORE_PASSWORD` | 索引签名库口令 |
| `FDROID_KEY_ALIAS` | 索引密钥别名 |
| `FDROID_KEY_PASSWORD` | 索引私钥口令 |
| `ANDROID_EXPECTED_CERT_SHA256` | 与标准 APK 发布流程共用的 Android 签名证书 SHA-256 指纹 |

## Obtainium 导入

下载仓库中的 [obtainium.json](obtainium.json) 原始文件，在 Obtainium 的导入与导出页选择从文件导入，确认应用名、包名和来源后刷新。模板使用 [Obtainium 导入格式](https://github.com/ImranR98/Obtainium/blob/main/lib/providers/apps_provider_import_export.dart)，只导入 NovaProxy，不含个人偏好或凭据。默认启用设备架构过滤，选取标准 APK。用户也可在应用配置里固定文件匹配规则。

| 目标 | APK 文件名正则末段 |
| --- | --- |
| arm64 标准 | `-android-arm64-v8a\.apk$` |
| 32 位 ARM 标准 | `-android-armeabi-v7a\.apk$` |
| x86_64 标准 | `-android-x86_64\.apk$` |
| arm64 商店版 | `-android-arm64-v8a-fdroid-lite\.apk$` |

同一包名请保留一个更新来源。切换签名来源前先导出加密备份。Obtainium 的文件名过滤只负责选包。

## IzzyOnDroid 与本地 Lite 构建

先安装项目标准的 Android SDK 36、NDK、JDK、Rust、Go 和前端依赖。配置现有 Android 签名环境变量并准备受保护的密钥库路径。以下命令从干净工程开始，适用于已完成版本审批后的构建复核。

```bash
pnpm install --frozen-lockfile
pnpm tauri android init --ci --skip-targets-install
node scripts/test-configure-android.mjs
node scripts/configure-android.mjs --fdroid --singbox-only
bash scripts/build-trimmed-cores.sh --android-singbox --arches arm64
licenses=src-tauri/gen/android/app/src/release/assets/licenses
mkdir -p "$licenses"
cp LICENSE docs/{THIRD_PARTY_LICENSES,CORE_SOURCE_OFFER}.md "$licenses/"
pnpm tauri android build --apk --split-per-abi -t aarch64
```

- 核对 APK 文件大小。工作流要求严格小于 30 MiB。向 [IzzyOnDroid](https://apt.izzysoft.de/fdroid/index/info) 提交前按其当期规则再检查实际字节数，30 MB 十进制上限为 30,000,000 字节。
- 用 `apksigner verify --verbose --print-certs` 核对签名，并用 `aapt2 dump badging` 和 `aapt2 dump xmltree` 确认包名、版本、仅 arm64、无 `REQUEST_INSTALL_PACKAGES`、禁止系统自动备份及 `fdroid` 标记。
- 核对 JNI 目录只包含 `libnovaproxy_lib.so`、`libhev-socks5-tunnel.so`、`libsingbox.so`。每个 ELF 的所有 LOAD 段对齐值均应为 16 KiB 的正整数倍。
- 提供中英文 Fastlane 元数据、更新日志、图标、源代码仓库、变更记录、隐私说明和第三方组件源码获取指引。明确用途涉及 VPN、安装应用列表与 root 模式授权，按审核方要求准备说明。

## 官方 F-Droid 主仓库路线

自建源不代表已获官方收录。按 [收录政策](https://f-droid.org/docs/Inclusion_Policy/) 与 [提交指南](https://f-droid.org/docs/Submitting_to_F-Droid_Quick_Start_Guide/) 逐项准备。固定源版本、Android 构建链和依赖，核查所有组件许可与源码链接。从源码构建 Tauri、前端、sing-box 与 Android 隧道组件，替换预编译的 JAR 和原生依赖，整理可复现构建配方与离线依赖清单。在干净的 F-Droid 构建环境复现包内容，再提交 fdroiddata 元数据和审核所需的权限说明。当前商店变体仍使用仓库已有的原生组件，不能据此宣称已完成主仓库全源码构建验收。
