package com.novaproxy.androidvpn

import android.content.Context
import android.os.Process
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

object RootProxyManager {
    const val CHAIN = "NOVAPROXY_OUT"
    const val V6_BLOCK_CHAIN = "NOVAPROXY_V6_BLOCK"
    const val TUN = "novatun0"
    const val TABLE = 2024
    const val PRIORITY = 5010
    const val SUBNET_PRIORITY = 5009
    const val MARK = "0x2024"
    const val FWMARK_EXEMPT = "0x2025"
    const val FWMARK_EXEMPT_INT = 0x2025
    const val OOM_SCORE = -1000

    private const val MAX_BRIDGE_LOG_BYTES = 2L * 1024L * 1024L

    val BYPASS_CIDRS_V4: List<String> = listOf(
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4"
    )

    val BYPASS_CIDRS_V6: List<String> = listOf(
        "::1/128",
        "fe80::/10",
        "fc00::/7",
        "ff00::/8"
    )

    private fun rootDir(context: Context): File = File(context.filesDir, "root")
    private fun bridgeConfigFile(context: Context): File = File(rootDir(context), "root-tun-bridge.json")
    private fun bridgeLogFile(context: Context): File = File(rootDir(context), "tun-bridge.log")
    private fun bridgeStdoutLogFile(context: Context): File = File(rootDir(context), "tun-bridge-stdout.log")
    private fun bridgePidFile(context: Context): File = File(rootDir(context), "bridge.pid")
    private fun oomGuardPidFile(context: Context): File = File(rootDir(context), "oomguard.pid")

    fun hasStateFiles(context: Context): Boolean {
        return bridgePidFile(context).exists() || oomGuardPidFile(context).exists()
    }

    // The Root TUN bridge is only a local TUN-to-SOCKS5 forwarder; full connection/DNS logs
    // are already emitted by the main sing-box core with 5 MB rolling rotation. Never allow
    // info/debug per-connection logging on the bridge or tun-bridge.log can grow to gigabytes.
    internal fun normalizeBridgeLogLevel(raw: String?): String {
        return when (raw?.trim()?.lowercase()) {
            "fatal", "panic" -> "fatal"
            else -> "error"
        }
    }

    fun buildBridgeConfigJson(
        mixedPort: Int,
        ipv6: Boolean,
        mtu: Int,
        logFilePath: String,
        logLevel: String
    ): String {
        val addresses = JSONArray().put("172.19.0.1/30")
        if (ipv6) {
            addresses.put("fdfe:dcba:9876::1/126")
        }

        val logObj = JSONObject()
            .put("level", normalizeBridgeLogLevel(logLevel))
            .put("output", logFilePath)
            .put("timestamp", true)

        val tunInbound = JSONObject()
            .put("type", "tun")
            .put("tag", "root-tun-in")
            .put("interface_name", TUN)
            .put("address", addresses)
            .put("mtu", mtu.coerceIn(1280, 65535))
            .put("auto_route", false)
            .put("strict_route", false)
            .put("stack", "system")

        val socksOutbound = JSONObject()
            .put("type", "socks")
            .put("tag", "local-core-socks")
            .put("server", "127.0.0.1")
            .put("server_port", mixedPort)
            .put("version", "5")

        val routeObj = JSONObject()
            .put("final", "local-core-socks")
            .put("default_mark", FWMARK_EXEMPT_INT)

        return JSONObject()
            .put("log", logObj)
            .put("inbounds", JSONArray().put(tunInbound))
            .put("outbounds", JSONArray().put(socksOutbound))
            .put("route", routeObj)
            .toString(2)
    }

    fun start(
        context: Context,
        mixedPort: Int,
        ipv6: Boolean,
        mtu: Int,
        logLevel: String,
        perAppMode: String = "all",
        perAppPackages: List<String> = emptyList()
    ): Result<Unit> {
        if (mixedPort !in 1..65535) {
            return Result.failure(TunnelFailure("本地代理端口须为 1 至 65535"))
        }

        val singboxBin = File(context.applicationInfo.nativeLibraryDir, "libsingbox.so")
        if (!singboxBin.exists()) {
            return Result.failure(
                TunnelFailure("缺少 libsingbox.so，请重新安装完整的 Android 应用")
            )
        }

        val appUid = context.applicationInfo.uid
        val appPkg = context.packageName.takeIf(TunnelApps::validPackage).orEmpty()
        val normalizedPerAppMode = perAppMode.trim().lowercase()
        val targetApps = try {
            TunnelApps.targets(normalizedPerAppMode, perAppPackages, context.packageName, appUid) { pkg ->
                try {
                    context.packageManager.getApplicationInfo(pkg, 0).uid
                } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
                    null
                }
            }
        } catch (ex: Exception) {
            return Result.failure(ex)
        }

        val dir = rootDir(context)
        if (!dir.exists()) {
            dir.mkdirs()
        }

        val cfgFile = bridgeConfigFile(context)
        val logFile = bridgeLogFile(context)
        val stdoutLog = bridgeStdoutLogFile(context)
        val bridgePid = bridgePidFile(context)
        val oomGuardPid = oomGuardPidFile(context)

        try {
            // tun-bridge.log is created by root-owned libsingbox.so (0644 root:root), so the app
            // UID cannot truncate it via writeText(""); unlink via directory permission instead
            // and let setup-root-tun.sh enforce the cap as root as well.
            if (logFile.exists() && logFile.length() > MAX_BRIDGE_LOG_BYTES) {
                runCatching { logFile.delete() }
            }
            runCatching { stdoutLog.writeText("", Charsets.UTF_8) }
                .onFailure { runCatching { stdoutLog.delete() } }
            val json = buildBridgeConfigJson(
                mixedPort = mixedPort,
                ipv6 = ipv6,
                mtu = mtu,
                logFilePath = logFile.canonicalPath,
                logLevel = logLevel
            )
            cfgFile.writeText(json, Charsets.UTF_8)
        } catch (ex: Exception) {
            return Result.failure(TunnelFailure("无法写入 Root 隧道配置，请检查存储空间"))
        }

        val corePid = Process.myPid()
        val teardownFile = try {
            RootShell.prepareScript(context, "teardown-root-tun.sh", buildTeardownScript(context))
        } catch (ex: Exception) {
            return Result.failure(TunnelFailure("无法写入 Root 清理脚本，请检查存储空间"))
        }
        val targetAppSpecLines = targetApps.joinToString("\n") { "${it.packageName}:${it.uid}" }
        val qBin = RootShell.shellSingleQuote(singboxBin.canonicalPath)
        val qCfg = RootShell.shellSingleQuote(cfgFile.canonicalPath)
        val qLog = RootShell.shellSingleQuote(logFile.canonicalPath)
        val qStdout = RootShell.shellSingleQuote(stdoutLog.canonicalPath)
        val qBridgePid = RootShell.shellSingleQuote(bridgePid.canonicalPath)
        val qOomPid = RootShell.shellSingleQuote(oomGuardPid.canonicalPath)
        val qTeardown = RootShell.shellSingleQuote(teardownFile.canonicalPath)

        val v4BypassRestoreLines = BYPASS_CIDRS_V4.joinToString("\n") { cidr ->
            "echo \"-A ${'$'}CHAIN -d $cidr -j RETURN\""
        }
        val v6BypassMangleRestoreLines = BYPASS_CIDRS_V6.joinToString("\n") { cidr ->
            "echo \"-A ${'$'}CHAIN -d $cidr -j RETURN\""
        }
        val v6BypassBlockRestoreLines = BYPASS_CIDRS_V6.joinToString("\n") { cidr ->
            "echo \"-A ${'$'}V6_BLOCK_CHAIN -d $cidr -j RETURN\""
        }
        val v4BypassRules = BYPASS_CIDRS_V4.joinToString("\n") { cidr ->
            "iptables -w -t mangle -A \"${'$'}CHAIN\" -d $cidr -j RETURN"
        }
        val v6BypassMangleRules = BYPASS_CIDRS_V6.joinToString("\n") { cidr ->
            "ip6tables -w -t mangle -A \"${'$'}CHAIN\" -d $cidr -j RETURN 2>/dev/null || true"
        }
        val v6BypassBlockRules = BYPASS_CIDRS_V6.joinToString("\n") { cidr ->
            "ip6tables -w -t filter -A \"${'$'}V6_BLOCK_CHAIN\" -d $cidr -j RETURN 2>/dev/null || true"
        }

        // Order matters for DNS leak prevention in `only` mode:
        // 1) System resolver (`netd` UID 0 / `AID_DNS` 1051) and selected-app DNS (UDP/TCP 53 + DoT 853)
        //    MUST be marked/rejected BEFORE private/LAN CIDR RETURN rules so queries to local router DNS
        //    (e.g. 192.168.x.x / 10.x.x.x / fe80::) cannot escape or suffer GFW poisoning.
        //    (`-o lo` and `$SELF_UIDS` already returned above, so root-tun-bridge and main core never loop.)
        // 2) Private/LAN CIDR bypass rules follow so non-DNS local LAN traffic stays direct.
        // 3) Remaining selected-app public traffic is marked/rejected afterwards.
        val v4RestorePerApp = if (normalizedPerAppMode == "only") {
            """
              for duid in ${'$'}DNS_SYSTEM_UIDS ${'$'}TARGET_UIDS; do
                echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p udp --dport 53 -j MARK --set-xmark ${'$'}MARK"
                echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p udp --dport 53 -j RETURN"
                echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 53 -j MARK --set-xmark ${'$'}MARK"
                echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 53 -j RETURN"
                echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 853 -j MARK --set-xmark ${'$'}MARK"
                echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 853 -j RETURN"
              done
              $v4BypassRestoreLines
              for uid in ${'$'}TARGET_UIDS; do
                echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}uid -j MARK --set-xmark ${'$'}MARK"
              done
            """.trimIndent()
        } else {
            """
              for uid in ${'$'}TARGET_UIDS; do
                echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}uid -j RETURN"
              done
              echo "-A ${'$'}CHAIN -p udp --dport 53 -j MARK --set-xmark ${'$'}MARK"
              echo "-A ${'$'}CHAIN -p udp --dport 53 -j RETURN"
              echo "-A ${'$'}CHAIN -p tcp --dport 53 -j MARK --set-xmark ${'$'}MARK"
              echo "-A ${'$'}CHAIN -p tcp --dport 53 -j RETURN"
              echo "-A ${'$'}CHAIN -p tcp --dport 853 -j MARK --set-xmark ${'$'}MARK"
              echo "-A ${'$'}CHAIN -p tcp --dport 853 -j RETURN"
              $v4BypassRestoreLines
              echo "-A ${'$'}CHAIN -j MARK --set-xmark ${'$'}MARK"
            """.trimIndent()
        }

        val v4PerAppBody = if (normalizedPerAppMode == "only") {
            """
            for duid in ${'$'}DNS_SYSTEM_UIDS ${'$'}TARGET_UIDS; do
              iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p udp --dport 53 -j MARK --set-xmark "${'$'}MARK"
              iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p udp --dport 53 -j RETURN
              iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 53 -j MARK --set-xmark "${'$'}MARK"
              iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 53 -j RETURN
              iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 853 -j MARK --set-xmark "${'$'}MARK"
              iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 853 -j RETURN
            done
            $v4BypassRules
            for uid in ${'$'}TARGET_UIDS; do
              iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}uid" -j MARK --set-xmark "${'$'}MARK"
            done
            """.trimIndent()
        } else {
            """
            for uid in ${'$'}TARGET_UIDS; do
              iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}uid" -j RETURN
            done
            iptables -w -t mangle -A "${'$'}CHAIN" -p udp --dport 53 -j MARK --set-xmark "${'$'}MARK"
            iptables -w -t mangle -A "${'$'}CHAIN" -p udp --dport 53 -j RETURN
            iptables -w -t mangle -A "${'$'}CHAIN" -p tcp --dport 53 -j MARK --set-xmark "${'$'}MARK"
            iptables -w -t mangle -A "${'$'}CHAIN" -p tcp --dport 53 -j RETURN
            iptables -w -t mangle -A "${'$'}CHAIN" -p tcp --dport 853 -j MARK --set-xmark "${'$'}MARK"
            iptables -w -t mangle -A "${'$'}CHAIN" -p tcp --dport 853 -j RETURN
            $v4BypassRules
            iptables -w -t mangle -A "${'$'}CHAIN" -j MARK --set-xmark "${'$'}MARK"
            """.trimIndent()
        }

        val ipv6Section = if (ipv6) {
            val v6RestorePerApp = if (normalizedPerAppMode == "only") {
                """
                  for duid in ${'$'}DNS_SYSTEM_UIDS ${'$'}TARGET_UIDS; do
                    echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p udp --dport 53 -j MARK --set-xmark ${'$'}MARK"
                    echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p udp --dport 53 -j RETURN"
                    echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 53 -j MARK --set-xmark ${'$'}MARK"
                    echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 53 -j RETURN"
                    echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 853 -j MARK --set-xmark ${'$'}MARK"
                    echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 853 -j RETURN"
                  done
                  $v6BypassMangleRestoreLines
                  for uid in ${'$'}TARGET_UIDS; do
                    echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}uid -j MARK --set-xmark ${'$'}MARK"
                  done
                """.trimIndent()
            } else {
                """
                  for uid in ${'$'}TARGET_UIDS; do
                    echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}uid -j RETURN"
                  done
                  echo "-A ${'$'}CHAIN -p udp --dport 53 -j MARK --set-xmark ${'$'}MARK"
                  echo "-A ${'$'}CHAIN -p udp --dport 53 -j RETURN"
                  echo "-A ${'$'}CHAIN -p tcp --dport 53 -j MARK --set-xmark ${'$'}MARK"
                  echo "-A ${'$'}CHAIN -p tcp --dport 53 -j RETURN"
                  echo "-A ${'$'}CHAIN -p tcp --dport 853 -j MARK --set-xmark ${'$'}MARK"
                  echo "-A ${'$'}CHAIN -p tcp --dport 853 -j RETURN"
                  $v6BypassMangleRestoreLines
                  echo "-A ${'$'}CHAIN -j MARK --set-xmark ${'$'}MARK"
                """.trimIndent()
            }
            val v6PerAppBody = if (normalizedPerAppMode == "only") {
                """
                for duid in ${'$'}DNS_SYSTEM_UIDS ${'$'}TARGET_UIDS; do
                  ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p udp --dport 53 -j MARK --set-xmark "${'$'}MARK" 2>/dev/null || true
                  ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p udp --dport 53 -j RETURN 2>/dev/null || true
                  ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 53 -j MARK --set-xmark "${'$'}MARK" 2>/dev/null || true
                  ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 53 -j RETURN 2>/dev/null || true
                  ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 853 -j MARK --set-xmark "${'$'}MARK" 2>/dev/null || true
                  ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 853 -j RETURN 2>/dev/null || true
                done
                $v6BypassMangleRules
                for uid in ${'$'}TARGET_UIDS; do
                  ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}uid" -j MARK --set-xmark "${'$'}MARK" 2>/dev/null || true
                done
                """.trimIndent()
            } else {
                """
                for uid in ${'$'}TARGET_UIDS; do
                  ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}uid" -j RETURN 2>/dev/null || true
                done
                ip6tables -w -t mangle -A "${'$'}CHAIN" -p udp --dport 53 -j MARK --set-xmark "${'$'}MARK" 2>/dev/null || true
                ip6tables -w -t mangle -A "${'$'}CHAIN" -p udp --dport 53 -j RETURN 2>/dev/null || true
                ip6tables -w -t mangle -A "${'$'}CHAIN" -p tcp --dport 53 -j MARK --set-xmark "${'$'}MARK" 2>/dev/null || true
                ip6tables -w -t mangle -A "${'$'}CHAIN" -p tcp --dport 53 -j RETURN 2>/dev/null || true
                ip6tables -w -t mangle -A "${'$'}CHAIN" -p tcp --dport 853 -j MARK --set-xmark "${'$'}MARK" 2>/dev/null || true
                ip6tables -w -t mangle -A "${'$'}CHAIN" -p tcp --dport 853 -j RETURN 2>/dev/null || true
                $v6BypassMangleRules
                ip6tables -w -t mangle -A "${'$'}CHAIN" -j MARK --set-xmark "${'$'}MARK" 2>/dev/null || true
                """.trimIndent()
            }
            """
            set +e
            ${RootTunnelRoutes.V6.install}
            while ip6tables -w -t mangle -D OUTPUT -j "${'$'}CHAIN" 2>/dev/null; do :; done
            V6_RESTORED=0
            if command -v ip6tables-restore >/dev/null 2>&1; then
              if {
                echo "*mangle"
                echo ":${'$'}CHAIN - [0:0]"
                echo "-F ${'$'}CHAIN"
                echo "-A ${'$'}CHAIN -m mark --mark ${'$'}EXEMPT_MARK -j RETURN"
                for self_u in ${'$'}SELF_UIDS; do
                  echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}self_u -j RETURN"
                done
                echo "-A ${'$'}CHAIN -o lo -j RETURN"
                $v6RestorePerApp
                echo "-A OUTPUT -j ${'$'}CHAIN"
                echo "COMMIT"
              } | ip6tables-restore --noflush -w 2>/dev/null; then
                V6_RESTORED=1
              fi
            fi
            if [ "${'$'}V6_RESTORED" -ne 1 ]; then
              ip6tables -w -t mangle -N "${'$'}CHAIN" 2>/dev/null || true
              ip6tables -w -t mangle -F "${'$'}CHAIN" 2>/dev/null || true
              ip6tables -w -t mangle -A "${'$'}CHAIN" -m mark --mark "${'$'}EXEMPT_MARK" -j RETURN 2>/dev/null || true
              for self_u in ${'$'}SELF_UIDS; do
                ip6tables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}self_u" -j RETURN 2>/dev/null || true
              done
              ip6tables -w -t mangle -A "${'$'}CHAIN" -o lo -j RETURN 2>/dev/null || true
              $v6PerAppBody
              ip6tables -w -t mangle -A OUTPUT -j "${'$'}CHAIN" 2>/dev/null || true
            fi
            """.trimIndent()
        } else {
            val v6BlockRestoreBody = if (normalizedPerAppMode == "only") {
                """
                  for duid in ${'$'}DNS_SYSTEM_UIDS ${'$'}TARGET_UIDS; do
                    echo "-A ${'$'}V6_BLOCK_CHAIN -m owner --uid-owner ${'$'}duid -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited"
                    echo "-A ${'$'}V6_BLOCK_CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited"
                    echo "-A ${'$'}V6_BLOCK_CHAIN -m owner --uid-owner ${'$'}duid -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited"
                  done
                  $v6BypassBlockRestoreLines
                  for uid in ${'$'}TARGET_UIDS; do
                    echo "-A ${'$'}V6_BLOCK_CHAIN -m owner --uid-owner ${'$'}uid -j REJECT --reject-with icmp6-adm-prohibited"
                  done
                """.trimIndent()
            } else {
                """
                  for uid in ${'$'}TARGET_UIDS; do
                    echo "-A ${'$'}V6_BLOCK_CHAIN -m owner --uid-owner ${'$'}uid -j RETURN"
                  done
                  echo "-A ${'$'}V6_BLOCK_CHAIN -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited"
                  echo "-A ${'$'}V6_BLOCK_CHAIN -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited"
                  echo "-A ${'$'}V6_BLOCK_CHAIN -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited"
                  $v6BypassBlockRestoreLines
                  echo "-A ${'$'}V6_BLOCK_CHAIN -j REJECT --reject-with icmp6-adm-prohibited"
                """.trimIndent()
            }
            val v6BlockBody = if (normalizedPerAppMode == "only") {
                """
                for duid in ${'$'}DNS_SYSTEM_UIDS ${'$'}TARGET_UIDS; do
                  ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -m owner --uid-owner "${'$'}duid" -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
                  ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
                  ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -m owner --uid-owner "${'$'}duid" -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
                done
                $v6BypassBlockRules
                for uid in ${'$'}TARGET_UIDS; do
                  ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -m owner --uid-owner "${'$'}uid" -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
                done
                """.trimIndent()
            } else {
                """
                for uid in ${'$'}TARGET_UIDS; do
                  ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -m owner --uid-owner "${'$'}uid" -j RETURN 2>/dev/null || true
                done
                ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
                ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
                ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
                $v6BypassBlockRules
                ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
                """.trimIndent()
            }
            """
            set +e
            while ip6tables -w -t filter -D OUTPUT -j "${'$'}V6_BLOCK_CHAIN" 2>/dev/null; do :; done
            V6_BLOCK_RESTORED=0
            if command -v ip6tables-restore >/dev/null 2>&1; then
              if {
                echo "*filter"
                echo ":${'$'}V6_BLOCK_CHAIN - [0:0]"
                echo "-F ${'$'}V6_BLOCK_CHAIN"
                echo "-A ${'$'}V6_BLOCK_CHAIN -m mark --mark ${'$'}EXEMPT_MARK -j RETURN"
                for self_u in ${'$'}SELF_UIDS; do
                  echo "-A ${'$'}V6_BLOCK_CHAIN -m owner --uid-owner ${'$'}self_u -j RETURN"
                done
                echo "-A ${'$'}V6_BLOCK_CHAIN -o lo -j RETURN"
                $v6BlockRestoreBody
                echo "-A OUTPUT -j ${'$'}V6_BLOCK_CHAIN"
                echo "COMMIT"
              } | ip6tables-restore --noflush -w 2>/dev/null; then
                V6_BLOCK_RESTORED=1
              fi
            fi
            if [ "${'$'}V6_BLOCK_RESTORED" -ne 1 ]; then
              ip6tables -w -t filter -N "${'$'}V6_BLOCK_CHAIN" 2>/dev/null || true
              ip6tables -w -t filter -F "${'$'}V6_BLOCK_CHAIN" 2>/dev/null || true
              ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -m mark --mark "${'$'}EXEMPT_MARK" -j RETURN 2>/dev/null || true
              for self_u in ${'$'}SELF_UIDS; do
                ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -m owner --uid-owner "${'$'}self_u" -j RETURN 2>/dev/null || true
              done
              ip6tables -w -t filter -A "${'$'}V6_BLOCK_CHAIN" -o lo -j RETURN 2>/dev/null || true
              $v6BlockBody
              ip6tables -w -t filter -A OUTPUT -j "${'$'}V6_BLOCK_CHAIN" 2>/dev/null || true
            fi
            """.trimIndent()
        }

        val setupScript = """
            #!/system/bin/sh
            set -e

            # Wipe any stale iptables/ip rules or leftover bridge processes inside the same
            # single `su` session so startup avoids a separate `su` invocation.
            if [ -r $qTeardown ]; then
              /system/bin/sh $qTeardown || true
            fi

            CHAIN='$CHAIN'
            V6_BLOCK_CHAIN='$V6_BLOCK_CHAIN'
            TUN_IF='$TUN'
            TABLE_ID='$TABLE'
            RULE_PRIO='$PRIORITY'
            SUBNET_PRIO='$SUBNET_PRIORITY'
            MARK='$MARK'
            EXEMPT_MARK='$FWMARK_EXEMPT'
            OOM_SCORE='$OOM_SCORE'
            CORE_PID='$corePid'
            APP_UID='$appUid'
            APP_PKG='$appPkg'
            DNS_SYSTEM_UIDS='0 1051'

            # Discover Android multi-user / work-profile / dual-app user IDs (e.g. 0, 10, 999)
            # and expand package UIDs across users where the package is actually installed.
            USER_IDS=""
            for udir in /data/user/*; do
              [ -d "${'$'}udir" ] || continue
              ubn=${'$'}(basename "${'$'}udir")
              case "${'$'}ubn" in
                ''|*[!0-9]*) ;;
                *) USER_IDS="${'$'}USER_IDS ${'$'}ubn" ;;
              esac
            done

            expand_pkg_uids() {
              _pkg="${'$'}1"
              _base_uid="${'$'}2"
              _app_id=${'$'}((_base_uid % 100000))
              _out="${'$'}_base_uid"
              if [ -n "${'$'}_pkg" ]; then
                for _u in ${'$'}USER_IDS; do
                  _pdir="/data/user/${'$'}_u/${'$'}_pkg"
                  if [ -d "${'$'}_pdir" ]; then
                    _st_uid=${'$'}(stat -c '%u' "${'$'}_pdir" 2>/dev/null || true)
                    case "${'$'}_st_uid" in
                      ''|*[!0-9]*) _cand=${'$'}((_u * 100000 + _app_id)) ;;
                      *)
                        if [ "${'$'}_st_uid" -ge 10000 ]; then
                          _cand="${'$'}_st_uid"
                        else
                          _cand=${'$'}((_u * 100000 + _app_id))
                        fi
                        ;;
                    esac
                    case " ${'$'}_out " in
                      *" ${'$'}_cand "*) ;;
                      *) _out="${'$'}_out ${'$'}_cand" ;;
                    esac
                  fi
                done
              fi
              echo "${'$'}_out"
            }

            SELF_UIDS=${'$'}(expand_pkg_uids "${'$'}APP_PKG" "${'$'}APP_UID")
            TARGET_UIDS=""
            while IFS=':' read -r _tpkg _tuid; do
              [ -n "${'$'}_tuid" ] || continue
              for _eu in ${'$'}(expand_pkg_uids "${'$'}_tpkg" "${'$'}_tuid"); do
                case " ${'$'}SELF_UIDS " in
                  *" ${'$'}_eu "*) continue ;;
                esac
                case " ${'$'}TARGET_UIDS " in
                  *" ${'$'}_eu "*) ;;
                  *) TARGET_UIDS="${'$'}TARGET_UIDS ${'$'}_eu" ;;
                esac
              done
            done <<'EOF_NOVAPROXY_TARGETS'
$targetAppSpecLines
EOF_NOVAPROXY_TARGETS

            mkdir -p /dev/net
            if [ ! -c /dev/net/tun ]; then
              mknod /dev/net/tun c 10 200
              chmod 600 /dev/net/tun
            fi

            if [ -f $qLog ]; then
              LOG_BYTES=${'$'}(wc -c < $qLog 2>/dev/null || echo 0)
              case "${'$'}LOG_BYTES" in
                ''|*[!0-9]*) LOG_BYTES=0 ;;
              esac
              if [ "${'$'}LOG_BYTES" -gt $MAX_BRIDGE_LOG_BYTES ]; then
                rm -f $qLog 2>/dev/null || : > $qLog 2>/dev/null || true
              fi
            fi

            if command -v nohup >/dev/null 2>&1; then
              nohup $qBin run -c $qCfg </dev/null >$qStdout 2>&1 &
            else
              $qBin run -c $qCfg </dev/null >$qStdout 2>&1 &
            fi
            BRIDGE_PID=${'$'}!
            echo "${'$'}BRIDGE_PID" > $qBridgePid
            chmod 644 $qBridgePid 2>/dev/null || true

            echo "${'$'}OOM_SCORE" > "/proc/${'$'}CORE_PID/oom_score_adj" 2>/dev/null || true
            echo "${'$'}OOM_SCORE" > "/proc/${'$'}BRIDGE_PID/oom_score_adj" 2>/dev/null || true

            i=0
            TUN_READY=0
            while [ "${'$'}i" -lt 25 ]; do
              if ip link show "${'$'}TUN_IF" >/dev/null 2>&1; then
                TUN_READY=1
                break
              fi
              if [ ! -d "/proc/${'$'}BRIDGE_PID" ]; then
                break
              fi
              sleep 0.25
              i=${'$'}((i + 1))
            done

            if [ "${'$'}TUN_READY" -ne 1 ]; then
              echo "Root TUN bridge interface ${'$'}TUN_IF did not appear" >&2
              tail -n 40 $qLog 2>/dev/null >&2 || true
              tail -n 40 $qStdout 2>/dev/null >&2 || true
              exit 1
            fi

            sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
            sysctl -w "net.ipv4.conf.${'$'}TUN_IF.rp_filter=0" >/dev/null 2>&1 || true
            echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || true
            echo 0 > "/proc/sys/net/ipv4/conf/${'$'}TUN_IF/rp_filter" 2>/dev/null || true
            ip link set dev "${'$'}TUN_IF" up
            ${RootTunnelRoutes.V4.install}

            while iptables -w -t mangle -D OUTPUT -j "${'$'}CHAIN" 2>/dev/null; do :; done
            V4_RESTORED=0
            if command -v iptables-restore >/dev/null 2>&1; then
              if {
                echo "*mangle"
                echo ":${'$'}CHAIN - [0:0]"
                echo "-F ${'$'}CHAIN"
                echo "-A ${'$'}CHAIN -m mark --mark ${'$'}EXEMPT_MARK -j RETURN"
                for self_u in ${'$'}SELF_UIDS; do
                  echo "-A ${'$'}CHAIN -m owner --uid-owner ${'$'}self_u -j RETURN"
                done
                echo "-A ${'$'}CHAIN -o lo -j RETURN"
                $v4RestorePerApp
                echo "-A OUTPUT -j ${'$'}CHAIN"
                echo "COMMIT"
              } | iptables-restore --noflush -w 2>/dev/null; then
                V4_RESTORED=1
              fi
            fi
            if [ "${'$'}V4_RESTORED" -ne 1 ]; then
              iptables -w -t mangle -N "${'$'}CHAIN" 2>/dev/null || true
              iptables -w -t mangle -F "${'$'}CHAIN"
              iptables -w -t mangle -A "${'$'}CHAIN" -m mark --mark "${'$'}EXEMPT_MARK" -j RETURN
              for self_u in ${'$'}SELF_UIDS; do
                iptables -w -t mangle -A "${'$'}CHAIN" -m owner --uid-owner "${'$'}self_u" -j RETURN
              done
              iptables -w -t mangle -A "${'$'}CHAIN" -o lo -j RETURN
              $v4PerAppBody
              iptables -w -t mangle -A OUTPUT -j "${'$'}CHAIN"
            fi

            $ipv6Section

            # Keep oom_score_adj pinned, cap tun-bridge.log in place, and auto-teardown all
            # iptables/ip rules + bridge if the app or bridge exits unexpectedly (crash, LMK,
            # force-stop, or APK upgrade) so device connectivity can never be blackholed.
            (
              set +e
              trap '' HUP
              trap 'exit 0' TERM INT
              LOG_TICK=0
              while [ -f $qBridgePid ] && [ -d "/proc/${'$'}CORE_PID" ] && [ -d "/proc/${'$'}BRIDGE_PID" ]; do
                CUR_BPID=""
                read -r CUR_BPID < $qBridgePid 2>/dev/null || true
                [ "${'$'}CUR_BPID" = "${'$'}BRIDGE_PID" ] || break
                if [ -n "${'$'}APP_PKG" ]; then
                  C_CMD=${'$'}(tr '\0' ' ' < "/proc/${'$'}CORE_PID/cmdline" 2>/dev/null || true)
                  case "${'$'}C_CMD" in
                    *"${'$'}APP_PKG"*) ;;
                    *) break ;;
                  esac
                fi
                B_CMD=${'$'}(tr '\0' ' ' < "/proc/${'$'}BRIDGE_PID/cmdline" 2>/dev/null || true)
                case "${'$'}B_CMD" in
                  *libsingbox.so*root-tun-bridge.json*) ;;
                  *) break ;;
                esac
                echo "${'$'}OOM_SCORE" > "/proc/${'$'}CORE_PID/oom_score_adj" 2>/dev/null || true
                echo "${'$'}OOM_SCORE" > "/proc/${'$'}BRIDGE_PID/oom_score_adj" 2>/dev/null || true
                LOG_TICK=${'$'}((LOG_TICK + 1))
                if [ "${'$'}LOG_TICK" -ge 4 ]; then
                  LOG_TICK=0
                  if [ -f $qLog ]; then
                    LOG_BYTES=${'$'}(wc -c < $qLog 2>/dev/null || echo 0)
                    case "${'$'}LOG_BYTES" in
                      ''|*[!0-9]*) LOG_BYTES=0 ;;
                    esac
                    if [ "${'$'}LOG_BYTES" -gt $MAX_BRIDGE_LOG_BYTES ]; then
                      : > $qLog 2>/dev/null || true
                    fi
                  fi
                fi
                sleep 8
              done
              CUR_BPID=""
              read -r CUR_BPID < $qBridgePid 2>/dev/null || true
              if [ -f $qBridgePid ] && [ "${'$'}CUR_BPID" = "${'$'}BRIDGE_PID" ]; then
                if [ -r $qTeardown ]; then
                  exec /system/bin/sh $qTeardown
                fi
              fi
            ) </dev/null >/dev/null 2>&1 &
            echo "${'$'}!" > $qOomPid
            chmod 644 $qOomPid 2>/dev/null || true
            exit 0
        """.trimIndent() + "\n"

        val res = RootShell.runScript(context, "setup-root-tun.sh", setupScript, timeoutSeconds = 30L)
        if (res.code != 0) {
            teardown(context)
            return Result.failure(TunnelFailure.rootSetup(res.code))
        }
        return Result.success(Unit)
    }

    internal fun buildTeardownScriptBody(
        corePid: Int,
        bridgePidPath: String,
        oomPidPath: String,
        logFilePath: String
    ): String {
        val qBridgePid = RootShell.shellSingleQuote(bridgePidPath)
        val qOomPid = RootShell.shellSingleQuote(oomPidPath)
        val qLog = RootShell.shellSingleQuote(logFilePath)

        return """
            #!/system/bin/sh
            CHAIN='$CHAIN'
            V6_BLOCK_CHAIN='$V6_BLOCK_CHAIN'
            TUN_IF='$TUN'
            TABLE_ID='$TABLE'
            RULE_PRIO='$PRIORITY'
            SUBNET_PRIO='$SUBNET_PRIORITY'
            MARK='$MARK'
            CORE_PID='$corePid'

            while iptables -w -t mangle -D OUTPUT -j "${'$'}CHAIN" 2>/dev/null; do :; done
            iptables -w -t mangle -F "${'$'}CHAIN" 2>/dev/null || true
            iptables -w -t mangle -X "${'$'}CHAIN" 2>/dev/null || true

            while ip6tables -w -t mangle -D OUTPUT -j "${'$'}CHAIN" 2>/dev/null; do :; done
            ip6tables -w -t mangle -F "${'$'}CHAIN" 2>/dev/null || true
            ip6tables -w -t mangle -X "${'$'}CHAIN" 2>/dev/null || true

            while ip6tables -w -t filter -D OUTPUT -j "${'$'}V6_BLOCK_CHAIN" 2>/dev/null; do :; done
            ip6tables -w -t filter -F "${'$'}V6_BLOCK_CHAIN" 2>/dev/null || true
            ip6tables -w -t filter -X "${'$'}V6_BLOCK_CHAIN" 2>/dev/null || true

            ${RootTunnelRoutes.V4.cleanup}
            ${RootTunnelRoutes.V6.cleanup}
            ip link set dev "${'$'}TUN_IF" down 2>/dev/null || true

            if [ -f $qOomPid ]; then
              OOM_PID=${'$'}(cat $qOomPid 2>/dev/null || true)
              case "${'$'}OOM_PID" in
                ''|*[!0-9]*) ;;
                *)
                  if [ "${'$'}OOM_PID" != "${'$'}${'$'}" ] && [ -r "/proc/${'$'}OOM_PID/cmdline" ]; then
                    OOM_CMD=${'$'}(tr '\0' ' ' < "/proc/${'$'}OOM_PID/cmdline" 2>/dev/null || true)
                    case "${'$'}OOM_CMD" in
                      *setup-root-tun.sh*) kill "${'$'}OOM_PID" 2>/dev/null || true ;;
                    esac
                  fi
                  ;;
              esac
              rm -f $qOomPid 2>/dev/null || true
            fi

            if [ -f $qBridgePid ]; then
              B_PID=${'$'}(cat $qBridgePid 2>/dev/null || true)
              case "${'$'}B_PID" in
                ''|*[!0-9]*) ;;
                *)
                  if [ -r "/proc/${'$'}B_PID/cmdline" ]; then
                    B_CMD=${'$'}(tr '\0' ' ' < "/proc/${'$'}B_PID/cmdline" 2>/dev/null || true)
                    case "${'$'}B_CMD" in
                      *libsingbox.so*root-tun-bridge.json*)
                        kill "${'$'}B_PID" 2>/dev/null || true
                        k=0
                        while [ "${'$'}k" -lt 8 ] && [ -d "/proc/${'$'}B_PID" ]; do
                          sleep 0.1
                          k=${'$'}((k + 1))
                        done
                        if [ -d "/proc/${'$'}B_PID" ]; then
                          B_CMD2=${'$'}(tr '\0' ' ' < "/proc/${'$'}B_PID/cmdline" 2>/dev/null || true)
                          case "${'$'}B_CMD2" in
                            *libsingbox.so*root-tun-bridge.json*)
                              kill -9 "${'$'}B_PID" 2>/dev/null || true
                              ;;
                          esac
                        fi
                        ;;
                    esac
                  fi
                  ;;
              esac
              rm -f $qBridgePid 2>/dev/null || true
            fi

            if [ -f $qLog ]; then
              LOG_BYTES=${'$'}(wc -c < $qLog 2>/dev/null || echo 0)
              case "${'$'}LOG_BYTES" in
                ''|*[!0-9]*) LOG_BYTES=0 ;;
              esac
              if [ "${'$'}LOG_BYTES" -gt $MAX_BRIDGE_LOG_BYTES ]; then
                rm -f $qLog 2>/dev/null || true
              fi
            fi

            echo 0 > "/proc/${'$'}CORE_PID/oom_score_adj" 2>/dev/null || true
            exit 0
        """.trimIndent() + "\n"
    }

    private fun buildTeardownScript(context: Context): String {
        return buildTeardownScriptBody(
            corePid = Process.myPid(),
            bridgePidPath = bridgePidFile(context).canonicalPath,
            oomPidPath = oomGuardPidFile(context).canonicalPath,
            logFilePath = bridgeLogFile(context).canonicalPath
        )
    }

    fun teardown(context: Context, timeoutSeconds: Long = 15L): RootShell.Result {
        return RootShell.runScript(
            context,
            "teardown-root-tun.sh",
            buildTeardownScript(context),
            timeoutSeconds
        )
    }

    fun isBridgeRunning(context: Context): Boolean {
        val pidFile = bridgePidFile(context)
        if (!pidFile.exists()) return false
        val pid = try {
            pidFile.readText(Charsets.UTF_8).trim().toIntOrNull()
        } catch (_: Throwable) {
            null
        } ?: return false
        if (pid <= 0) return false

        val procDir = File("/proc/$pid")
        if (procDir.exists()) {
            val cmdlineFile = File(procDir, "cmdline")
            val cmdline = try {
                if (cmdlineFile.canRead()) {
                    cmdlineFile.readBytes().toString(Charsets.UTF_8).replace('\u0000', ' ')
                } else {
                    null
                }
            } catch (_: Throwable) {
                null
            }
            if (!cmdline.isNullOrBlank()) {
                return cmdline.contains("libsingbox.so") && cmdline.contains("root-tun-bridge.json")
            }
        }

        // Under hidepid=2 or strict SELinux, untrusted_app may not see root-owned /proc/<pid>.
        // Check the TUN interface directly first to avoid spamming `su` prompts/toasts on every poll.
        val tunPresent = try {
            val iface = java.net.NetworkInterface.getByName(TUN)
            iface != null && iface.isUp
        } catch (_: Throwable) {
            false
        }
        if (tunPresent) {
            return true
        }

        // A stop may have arrived while reading /proc or looking up the interface.
        if (Thread.currentThread().isInterrupted) return false
        // Confirm via root shell before declaring the bridge dead.
        val checkScript = """
            if [ ! -d "/proc/$pid" ]; then exit 1; fi
            B_CMD=${'$'}(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
            case "${'$'}B_CMD" in
              *libsingbox.so*root-tun-bridge.json*) exit 0 ;;
              *) exit 1 ;;
            esac
        """.trimIndent()
        val res = RootShell.execWithTimeout(listOf("su", "-c", checkScript), timeoutSeconds = 5L)
        return res.code == 0
    }

    fun readTunTrafficStats(): Pair<Long, Long> {
        return try {
            val procFile = File("/proc/net/dev")
            if (!procFile.exists()) return 0L to 0L
            val targetPrefix = "$TUN:"
            procFile.useLines { lines ->
                for (line in lines) {
                    val trimmed = line.trim()
                    if (!trimmed.startsWith(targetPrefix)) continue
                    val afterColon = trimmed.substringAfter(':', "").trim()
                    val cols = afterColon.split(Regex("\\s+"))
                    if (cols.size >= 9) {
                        val rx = cols[0].toLongOrNull() ?: 0L
                        val tx = cols[8].toLongOrNull() ?: 0L
                        return rx to tx
                    }
                    break
                }
            }
            0L to 0L
        } catch (_: Throwable) {
            0L to 0L
        }
    }
}
