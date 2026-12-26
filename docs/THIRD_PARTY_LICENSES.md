# 第三方开源许可证与合规清单 (Third-Party Licenses)

NovaProxy 在开发与构建过程中集成、依赖或调用了以下开源项目。本项目严格遵守各上游项目的开源协议规范。

---

## 本轮依赖复核

以 `origin/feat/linux-cli` 的 `f9f3b84` 为基线，使用 `cargo metadata --all-features --format-version 1` 比较全部 569 个包的 ID，新增包为 0。前端清单及锁文件无变化。跨端备份将已有 pbkdf2 0.12.2 和 zeroize 1.9.1 从 CLI 可选依赖调整为共享依赖，均采用 MIT 许可选项。AES-GCM、签名验证、归档读取、终端组件和正则匹配均复用原有依赖。独立内核的许可与源码要约仍按下文执行。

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

### 无头 CLI

命令与自动补全由 clap 和 clap_complete 提供，终端渲染使用 ratatui、crossterm 和 unicode-width。主密钥派生采用 RustCrypto pbkdf2 与 hmac。sha1 仅用于 RFC 6070 向量测试。zeroize 和 subtle 为基线已有组件。下表依据 `cargo metadata --all-features --format-version 1` 与基线 `4f01548` 的包 ID 差集，含各目标、开发和构建依赖。提供 MIT 选项的新增包均选用 MIT。

| 包 | 版本 | 上游许可 |
|---|---|---|
| [anstream](https://crates.io/crates/anstream/1.0.1) | 1.0.1 | MIT OR Apache-2.0 |
| [anstyle](https://crates.io/crates/anstyle/1.0.15) | 1.0.15 | MIT OR Apache-2.0 |
| [anstyle-parse](https://crates.io/crates/anstyle-parse/1.0.1) | 1.0.1 | MIT OR Apache-2.0 |
| [anstyle-query](https://crates.io/crates/anstyle-query/1.1.6) | 1.1.6 | MIT OR Apache-2.0 |
| [anstyle-wincon](https://crates.io/crates/anstyle-wincon/3.0.12) | 3.0.12 | MIT OR Apache-2.0 |
| [cassowary](https://crates.io/crates/cassowary/0.3.0) | 0.3.0 | MIT / Apache-2.0 |
| [castaway](https://crates.io/crates/castaway/0.2.4) | 0.2.4 | MIT |
| [clap](https://crates.io/crates/clap/4.6.7) | 4.6.7 | MIT OR Apache-2.0 |
| [clap_builder](https://crates.io/crates/clap_builder/4.6.7) | 4.6.7 | MIT OR Apache-2.0 |
| [clap_complete](https://crates.io/crates/clap_complete/4.6.12) | 4.6.12 | MIT OR Apache-2.0 |
| [clap_derive](https://crates.io/crates/clap_derive/4.6.7) | 4.6.7 | MIT OR Apache-2.0 |
| [clap_lex](https://crates.io/crates/clap_lex/1.1.2) | 1.1.2 | MIT OR Apache-2.0 |
| [colorchoice](https://crates.io/crates/colorchoice/1.0.6) | 1.0.6 | MIT OR Apache-2.0 |
| [compact_str](https://crates.io/crates/compact_str/0.8.2) | 0.8.2 | MIT |
| [crossterm](https://crates.io/crates/crossterm/0.28.1) | 0.28.1 | MIT |
| [crossterm_winapi](https://crates.io/crates/crossterm_winapi/0.9.1) | 0.9.1 | MIT |
| [either](https://crates.io/crates/either/1.19.0) | 1.19.0 | MIT OR Apache-2.0 |
| [hmac](https://crates.io/crates/hmac/0.12.1) | 0.12.1 | MIT OR Apache-2.0 |
| [indoc](https://crates.io/crates/indoc/2.0.9) | 2.0.9 | MIT OR Apache-2.0 |
| [instability](https://crates.io/crates/instability/0.3.14) | 0.3.14 | MIT |
| [is_terminal_polyfill](https://crates.io/crates/is_terminal_polyfill/1.70.2) | 1.70.2 | MIT OR Apache-2.0 |
| [itertools](https://crates.io/crates/itertools/0.13.0) | 0.13.0 | MIT OR Apache-2.0 |
| [linux-raw-sys](https://crates.io/crates/linux-raw-sys/0.4.15) | 0.4.15 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [once_cell_polyfill](https://crates.io/crates/once_cell_polyfill/1.70.2) | 1.70.2 | MIT OR Apache-2.0 |
| [paste](https://crates.io/crates/paste/1.0.15) | 1.0.15 | MIT OR Apache-2.0 |
| [pbkdf2](https://crates.io/crates/pbkdf2/0.12.2) | 0.12.2 | MIT OR Apache-2.0 |
| [ratatui](https://crates.io/crates/ratatui/0.29.0) | 0.29.0 | MIT |
| [rustix](https://crates.io/crates/rustix/0.38.44) | 0.38.44 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [sha1](https://crates.io/crates/sha1/0.10.7) | 0.10.7 | MIT OR Apache-2.0 |
| [signal-hook](https://crates.io/crates/signal-hook/0.3.18) | 0.3.18 | Apache-2.0/MIT |
| [signal-hook-mio](https://crates.io/crates/signal-hook-mio/0.2.5) | 0.2.5 | MIT OR Apache-2.0 |
| [static_assertions](https://crates.io/crates/static_assertions/1.1.0) | 1.1.0 | MIT OR Apache-2.0 |
| [strum](https://crates.io/crates/strum/0.26.3) | 0.26.3 | MIT |
| [strum_macros](https://crates.io/crates/strum_macros/0.26.4) | 0.26.4 | MIT |
| [subtle](https://crates.io/crates/subtle/2.6.1) | 2.6.1 | BSD-3-Clause |
| [terminal_size](https://crates.io/crates/terminal_size/0.4.4) | 0.4.4 | MIT OR Apache-2.0 |
| [unicode-truncate](https://crates.io/crates/unicode-truncate/1.1.0) | 1.1.0 | MIT OR Apache-2.0 |
| [unicode-width](https://crates.io/crates/unicode-width/0.1.14) | 0.1.14 | MIT OR Apache-2.0 |
| [unicode-width](https://crates.io/crates/unicode-width/0.2.0) | 0.2.0 | MIT OR Apache-2.0 |
| [utf8parse](https://crates.io/crates/utf8parse/0.2.2) | 0.2.2 | Apache-2.0 OR MIT |
| [zeroize](https://crates.io/crates/zeroize/1.9.1) | 1.9.1 | Apache-2.0 OR MIT |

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

## 6. CLI 新增组件许可原文

### anstream 1.0.1, anstyle 1.0.15, anstyle-parse 1.0.1, anstyle-query 1.1.6, anstyle-wincon 3.0.12, clap 4.6.7, clap_builder 4.6.7, clap_complete 4.6.12, clap_derive 4.6.7, clap_lex 1.1.2, colorchoice 1.0.6, is_terminal_polyfill 1.70.2, once_cell_polyfill 1.70.2

```text
Copyright (c) Individual contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### cassowary 0.3.0

```text
The MIT License (MIT)

Copyright (c) 2016 Dylan Ede

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### castaway 0.2.4

```text
MIT License

Copyright (c) 2021 Stephen M. Coakley

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### compact_str 0.8.2

```text
MIT License

Copyright (c) 2021 Parker Timmerman

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### crossterm 0.28.1, crossterm_winapi 0.9.1

```text
MIT License

Copyright (c) 2019 Timon

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### either 1.19.0, itertools 0.13.0

```text
Copyright (c) 2015

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### hmac 0.12.1

```text
Copyright (c) 2017 Artyom Pavlov

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### indoc 2.0.9, linux-raw-sys 0.4.15, paste 1.0.15, rustix 0.38.44

```text
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### instability 0.3.14

```text
# MIT License

Copyright (c) 2020 Stephen M. Coakley
Copyright (c) The Ratatui Developers

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### pbkdf2 0.12.2

```text
Copyright (c) 2017 Artyom Pavlov
Copyright (c) 2018-2023 The RustCrypto Project Developers

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### ratatui 0.29.0

```text
The MIT License (MIT)

Copyright (c) 2016-2022 Florian Dehau
Copyright (c) 2023-2024 The Ratatui Developers

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### sha1 0.10.7

```text
Copyright (c) 2006-2009 Graydon Hoare
Copyright (c) 2009-2013 Mozilla Foundation
Copyright (c) 2016 Artyom Pavlov

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### signal-hook 0.3.18, signal-hook-mio 0.2.5

```text
Copyright (c) 2017 tokio-jsonrpc developers

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### static_assertions 1.1.0

```text
MIT License

Copyright (c) 2017 Nikolai Vazquez

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### strum 0.26.3, strum_macros 0.26.4

```text
MIT License

Copyright (c) 2019 Peter Glotfelty

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### subtle 2.6.1

```text
Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence. All rights reserved.
Copyright (c) 2016-2024 Isis Agora Lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### terminal_size 0.4.4

```text
Copyright (c) 2015 The terminal-size Developers

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### unicode-truncate 1.1.0

```text
Copyright (c) 2019 Aetf <aetf at unlimitedcodeworks dot xyz>

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### unicode-width 0.1.14, unicode-width 0.2.0

```text
Copyright (c) 2015 The Rust Project Developers

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### utf8parse 0.2.2

```text
Copyright (c) 2016 Joe Wilm

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### zeroize 1.9.1

```text
Copyright (c) 2018-2026 The RustCrypto Project Developers

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```
