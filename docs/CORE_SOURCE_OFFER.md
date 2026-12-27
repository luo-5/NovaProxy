# Core Binary Source Code Offer & Build Disclosure

This document accompanies every NovaProxy release artifact to identify the exact upstream versions, licenses, source repositories, modifications, and reproducible build flags for the bundled proxy core binaries.

NovaProxy itself is licensed under the **MIT License**. It invokes `sing-box`, `mihomo`, and `Xray-core` as separate subprocesses (`execve` / `CreateProcess`) communicating only over local ports, pipes, and the loopback Clash REST API, without statically or dynamically linking GPL-3.0 code into the NovaProxy application binary.

---

## 1. Exact Core Versions, Licenses & Source Repositories

Values below match [`cores.lock.json`](../cores.lock.json):

| Core | Exact Version | License | Upstream Repository | Release Tag / Source | Desktop Binary | Locked Archive SHA-256 (`cores.lock.json`) |
| --- | --- | --- | --- | --- | --- | --- |
| **sing-box** | `v1.14.10` | **GPL-3.0-or-later** | https://github.com/SagerNet/sing-box | [`v1.14.10`](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10) | Unmodified official upstream release binary | `D7511909646E200C4E37CA518755D9C111D890EB41DB7314E88C92C5F8005A77` (`windows-amd64.zip`) |
| **mihomo** | `v1.19.35` | **GPL-3.0-or-later** | https://github.com/MetaCubeX/mihomo | [`v1.19.35`](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) | Unmodified official upstream release binary | `EF7DD4DFD66A3C0F89325B6A69A946CA0962F5419C2E35DF70D64647CDE5DC6A` (`windows-amd64-compatible-v1.19.35.zip`) |
| **Xray-core** | `v26.11.9` | **MPL-2.0** | https://github.com/XTLS/Xray-core | [`v26.11.9`](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) | Unmodified official upstream release binary | `1262522266337B824F07BEB8E1375786B437683B3890105469088F8E17E0A69D` (`Xray-windows-64.zip`) |

Additional bundled non-GPL-3.0 components:

| Component | License | Upstream Source | Usage |
| --- | --- | --- | --- |
| **Wintun** | **WireGuard LLC Prebuilt Binaries License** (source: **GPL-2.0**) | https://git.zx2c4.com/wintun/ | Unmodified official Microsoft-signed `wintun.dll` redistributed under the Wintun Prebuilt Binaries License (accessed solely via the public `wintun.h` API; no modification or reverse engineering) |
| **hev-socks5-tunnel** | **MIT** (bundles BSD-3-Clause `lwIP`) | https://github.com/heiher/hev-socks5-tunnel | Android `VpnService` tun2socks JNI library (`libhev-socks5-tunnel.so`) |

---

## 2. Android Trimmed `sing-box` Build Disclosure (`libsingbox.so`)

On **Android** (`arm64-v8a`, `armeabi-v7a`, `x86_64`), NovaProxy compiles **`sing-box v1.14.10` directly from unmodified upstream source** at tag `v1.14.10` using [`scripts/build-trimmed-cores.sh`](../scripts/build-trimmed-cores.sh) (`--android-singbox`). No source files of `sing-box` are patched; only Go build tags and linker flags are configured.

### Exact Included Build Tags (`SINGBOX_TAGS_TRIMMED`)

```text
with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,http2legacy,badlinkname,tfogo_checklinkname0
```

### Stripped / Omitted Build Features & Tags

Compared to the official desktop `sing-box v1.14.10` release (`with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_cloudflared,with_naive_outbound,with_purego,with_usbip,with_openvpn,with_openconnect,http2legacy,badlinkname,tfogo_checklinkname0`), the Android trimmed build omits:

- `with_naive_outbound` (Cronet / NaiveProxy)
- `with_tailscale` (Tailscale / Headscale endpoint)
- `with_embedded_tor` (not present in official desktop `sing-box v1.14.10` either; Tor requires an external `tor` binary and is unavailable on Android)
- `with_cloudflared`
- `with_acme`
- `with_dhcp`
- `with_usbip`
- `with_openvpn`
- `with_openconnect`
- `with_purego`

### Exact Go Compiler & Linker Flags

- Build mode: `CGO_ENABLED=1 GOOS=android` with Android NDK r28 (`28.2.13676358`, API 24 clang) and `-trimpath`
- Base `ldflags`:
  `-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=1.14.10 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0`
- 16 KB ELF page alignment (`arm64` and `amd64`):
  `-extldflags=-Wl,-z,max-page-size=16384` and `CGO_LDFLAGS=-Wl,-z,max-page-size=16384`

Standard Android `lite` releases ship separate APKs for `arm64-v8a`, `armeabi-v7a` and `x86_64`. The universal APK contains the same native files for all three ABIs. All include the trimmed source-built `libsingbox.so`. The two 64-bit ABIs also require the official upstream `libxray.so`. The 32-bit build may omit it when upstream has no matching binary. Bundling the unmodified upstream `libmihomo.so` requires `--core-mode full` in [fetch-cores.sh](../scripts/fetch-cores.sh). The F-Droid Lite release targets only `arm64-v8a`, includes only sing-box as a core and disables in-app updates.

The [release workflow](../.github/workflows/release.yml) checks the 64-bit ELF `PT_LOAD` segments. Alignment must be a positive multiple of 16 KB for JNI libraries and the source-built `libsingbox.so`. Misalignment in upstream executables (`libxray.so` or `libmihomo.so`, launched via `execve`) produces a warning. Test the installed APK on a 16 KB device before release.

---

## 3. How to Obtain Corresponding Source Code & Rebuild

1. **Upstream source code** (exact tags, git commit history, and licenses):
   - `sing-box v1.14.10`: `git clone --depth 1 --branch v1.14.10 https://github.com/SagerNet/sing-box.git`
   - `mihomo v1.19.35`: `git clone --depth 1 --branch v1.19.35 https://github.com/MetaCubeX/mihomo.git`
   - `Xray-core v26.11.9`: `git clone --depth 1 --branch v26.11.9 https://github.com/XTLS/Xray-core.git`
2. **NovaProxy build scripts and lockfile**:
   - Exact version/hash lock: [`cores.lock.json`](../cores.lock.json)
   - Reproducible Android trimmed build script: [`scripts/build-trimmed-cores.sh`](../scripts/build-trimmed-cores.sh)
   - Official binary fetcher scripts: [`scripts/fetch-cores.sh`](../scripts/fetch-cores.sh) / [`scripts/fetch-cores.ps1`](../scripts/fetch-cores.ps1)
3. **Written offer**: For at least three (3) years following any release distribution, NovaProxy maintainers will provide the corresponding source code for the GPL-3.0 binaries included in that release upon request via a GitHub issue at https://github.com/luo-5/NovaProxy/issues (referencing the release tag), in accordance with GPL-3.0 Section 6.

> Note: This document provides engineering disclosure and source availability information. Final legal assessment of distribution compliance should be performed by qualified counsel.
