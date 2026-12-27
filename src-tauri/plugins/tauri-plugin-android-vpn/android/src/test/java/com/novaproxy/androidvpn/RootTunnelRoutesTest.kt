package com.novaproxy.androidvpn

import java.io.File
import org.junit.Test

/** A shell function captures arguments. PATH is deliberately unusable, so
 * no program on the host can read or change any routing state. */
private fun runMock(script: String, conflict: Boolean): List<String> {
    val fixture = """
        PATH=/dev/null
        TUN_IF=novatun0 TABLE_ID=2024 RULE_PRIO=5010 SUBNET_PRIO=5009 MARK=0x2024
        ip() {
            printf '%s\n' "${'$'}*"
            case "${'$'}*" in
              *"rule del"*) return 1 ;;
              *"route add"*) return ${if (conflict) 1 else 0} ;;
            esac
            return 0
        }
        set +e
        $script
    """.trimIndent()
    val proc = ProcessBuilder("sh", "-c", fixture).redirectErrorStream(true).start()
    val lines = proc.inputStream.bufferedReader().use { it.readLines() }
    check(proc.waitFor() == if (conflict) 1 else 0)
    return lines
}

class RootTunnelRoutesTest {
    @Test
    fun ipv4CleanupSetupAndConflict() = checkRoutes(RootTunnelRoutes.V4)

    @Test
    fun ipv6CleanupSetupAndConflict() = checkRoutes(RootTunnelRoutes.V6)

    private fun checkRoutes(family: RootTunnelRoutes) {
        val v6 = family == RootTunnelRoutes.V6
        val prefix = if (v6) "-6 " else ""
        val subnet = if (v6) "fdfe:dcba:9876::/126" else "172.19.0.0/30"
        val subnetRule = "to $subnet table 2024 priority 5009"
        val markRule = "fwmark 0x2024 table 2024 priority 5010"
        val route = "default dev novatun0 table 2024"
        val cleanup = listOf("rule del $subnetRule", "rule del $markRule", "route del $route")
            .map { prefix + it }
        val install = listOf("route add $route", "rule add $subnetRule", "rule add $markRule")
            .map { prefix + it }
        // Validate the entire command sequence even on Windows hosts without sh.
        fun expand(script: String) = script.lines().map { line ->
            line.trim().replace("\"\$TABLE_ID\"", "2024").replace("\"\$SUBNET_PRIO\"", "5009")
                .replace("\"\$RULE_PRIO\"", "5010").replace("\"\$MARK\"", "0x2024")
                .replace("\"\$TUN_IF\"", "novatun0")
        }
        val removal = cleanup.take(2).map { "while ip $it 2>/dev/null; do :; done" } +
            "ip ${cleanup.last()} 2>/dev/null || true"
        check(expand(family.cleanup) == removal)
        check(expand(family.install) == removal + install.map { "ip $it || exit 1" })
        if (File.separatorChar == '\\') return

        check(runMock(family.cleanup, false) == cleanup)
        check(runMock(family.install, false) == cleanup + install)
        check(runMock(family.install, true) == cleanup + install.first())
    }
}
