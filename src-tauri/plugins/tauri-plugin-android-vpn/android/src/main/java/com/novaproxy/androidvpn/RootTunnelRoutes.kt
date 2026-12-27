package com.novaproxy.androidvpn

/** Match the exact policy selectors that this tunnel installs. Priorities
 * and table numbers alone are not exclusive to this app. */
internal enum class RootTunnelRoutes(ip: String, subnet: String) {
    V4("ip", "172.19.0.0/30"),
    V6("ip -6", "fdfe:dcba:9876::/126");

    private val subnetRule = "to $subnet table \"\$TABLE_ID\" priority \"\$SUBNET_PRIO\""
    private val markedRule = "fwmark \"\$MARK\" table \"\$TABLE_ID\" priority \"\$RULE_PRIO\""
    private val defaultRoute = "default dev \"\$TUN_IF\" table \"\$TABLE_ID\""

    val cleanup = """
        while $ip rule del $subnetRule 2>/dev/null; do :; done
        while $ip rule del $markedRule 2>/dev/null; do :; done
        $ip route del $defaultRoute 2>/dev/null || true
    """.trimIndent()

    // A conflicting default route belongs to another owner. Abort setup
    // before adding rules, including in the IPv6 section under set +e.
    val install = """
        $cleanup
        $ip route add $defaultRoute || exit 1
        $ip rule add $subnetRule || exit 1
        $ip rule add $markedRule || exit 1
    """.trimIndent()
}
